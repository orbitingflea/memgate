"""Shared parsing, cgroup memory reading, and Unix socket identity helpers for memgate."""

from __future__ import annotations

import contextlib
import math
import os
import re
import socket
import struct
import sys
from typing import NoReturn

MIN_CLAIM = 16 << 20
PAGE = os.sysconf("SC_PAGE_SIZE")
UID = os.getuid()
UNIT_RE = re.compile(r"[a-z][a-z0-9-]{0,31}-[0-9]+-[0-9a-f]{8}\.scope")
CGROUP_ROOT = "/sys/fs/cgroup"
SELF_CGROUP = "/proc/self/cgroup"
SLICE = f"{CGROUP_ROOT}/user.slice/user-{UID}.slice/user@{UID}.service"
SLICE += "/memgate.slice"
UNITS = {"k": 1 << 10, "m": 1 << 20, "g": 1 << 30, "t": 1 << 40}
DURATION_UNITS = {
    "ms": 0.001,
    "s": 1.0,
    "m": 60.0,
    "h": 3600.0,
    "d": 86400.0,
}
MEMINFO = "/proc/meminfo"
NONRECLAIM = ["active_anon", "inactive_anon", "unevictable", "kernel", "sock"]
_NONRECLAIM_NEEDLES = tuple(f"\n{k}".encode() for k in NONRECLAIM)
_RECLAIM_NEEDLE = b"\nslab_reclaimable"
_WS = b" \t\r\n"


def warn(msg: object) -> None:
    if sys.stderr:
        data = f"memgate: {msg}\n".encode(errors="backslashreplace")
        with contextlib.suppress(OSError):
            os.write(sys.stderr.fileno(), data)


def fail(code: int, msg: object) -> NoReturn:
    warn(msg)
    sys.exit(code)


def parse_size(spec: str) -> int:
    m = re.fullmatch(r"([0-9]*\.?[0-9]+)(?:([kmgt])(?:i?b)?|b)?", spec.strip().lower())
    if not m or not math.isfinite(size := float(m[1]) * UNITS.get(m[2], 1)):
        raise ValueError(f"bad size {spec!r}")
    return int(size)


def parse_duration(spec: str) -> float:
    m = re.fullmatch(r"([0-9]*\.?[0-9]+)(ms|[smhd])?", spec.strip().lower())
    if not m or not math.isfinite(
        seconds := float(m[1]) * DURATION_UNITS.get(m[2], 1.0)
    ):
        raise ValueError(f"bad duration {spec!r}")
    return seconds


def parse_claim(spec: str) -> int:
    if (claim := parse_size(spec) // PAGE * PAGE) < MIN_CLAIM:
        raise ValueError(f"claim {spec!r} is below 16M")
    return claim


def parse_reserve(spec: str, total: int) -> int:
    if spec.endswith("%"):
        if not 0 <= (pct := float(spec[:-1])) < 100:
            raise ValueError(f"reserve {spec!r} is not in [0%, 100%)")
        return int(total * pct / 100)
    if (reserve := parse_size(spec)) >= total:
        raise ValueError(f"reserve {spec!r} is not below total memory")
    return reserve


def read_bytes(path: str) -> bytes:
    fd = os.open(path, os.O_RDONLY)
    try:
        chunks: list[bytes] = []
        while chunk := os.read(fd, 8192):
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def find_int(buf: bytes, needle: bytes) -> int | None:
    pos = 0
    while (i := buf.find(needle, pos)) != -1:
        after = i + len(needle)
        if buf[after] in _WS:
            end = buf.find(b"\n", after)
            parts = buf[after:end].split(None, 1)
            if not parts:
                raise ValueError(f"missing value for {needle[1:].decode()}")
            return int(parts[0])
        pos = after
    return None


def read_kv(path: str) -> dict[str, int]:
    with open(path) as f:
        return {k.rstrip(":"): int(v) for k, v, *_ in map(str.split, f)}


def read_non_reclaimable(cg_dir: str) -> int:
    buf = b"\n" + read_bytes(f"{cg_dir}/memory.stat") + b"\n"
    total = 0
    for needle in _NONRECLAIM_NEEDLES:
        if (val := find_int(buf, needle)) is not None:
            total += val
    if (reclaim := find_int(buf, _RECLAIM_NEEDLE)) is not None:
        total -= reclaim
    return max(0, total)


def _within_root(path: str, root: str) -> bool:
    prefix = "/" if root == "/" else f"{root}/"
    return path == root or path.startswith(prefix)


def _self_cgroup(root: str) -> str:
    try:
        buf = b"\n" + read_bytes(SELF_CGROUP) + b"\n"
    except OSError:
        return root
    pos = buf.find(b"\n0::")
    if pos == -1:
        return root
    end = buf.find(b"\n", pos + 4)
    rel = buf[pos + 4 : end].decode("utf-8", errors="surrogateescape").strip("\r\n/")
    if not rel:
        return root
    cg = os.path.normpath(f"{root}/{rel}")
    return cg if _within_root(cg, root) else root


def _cgroup_ancestors(cg: str, root: str) -> list[str]:
    cg = os.path.normpath(cg)
    if not _within_root(cg, root):
        return [cg]
    rel = cg[len(root) :].strip("/")
    if not rel:
        return [root]
    dirs = [root]
    cur = "" if root == "/" else root
    for part in rel.split("/"):
        cur = f"{cur}/{part}"
        dirs.append(cur)
    return dirs


def mem_limits(cg: str | None = None) -> tuple[int, int]:
    """Return effective total and available memory across meminfo and cgroup ancestors."""
    buf = b"\n" + read_bytes(MEMINFO) + b"\n"
    total = find_int(buf, b"\nMemTotal:")
    avail = find_int(buf, b"\nMemAvailable:")
    if total is None or avail is None:
        raise ValueError(f"missing MemTotal or MemAvailable in {MEMINFO}")
    total *= 1024
    avail *= 1024
    root = os.path.normpath(CGROUP_ROOT)
    target = _self_cgroup(root) if cg is None else cg
    for d in _cgroup_ancestors(target, root):
        try:
            cap = int(read_bytes(f"{d}/memory.max"))
        except (OSError, ValueError):
            continue
        if cap < 0:
            continue
        total = min(total, cap)
        try:
            used = read_non_reclaimable(d)
        except (OSError, ValueError):
            avail = 0
        else:
            avail = min(avail, max(0, cap - used))
    return total, avail


def peer_cred(sock: socket.socket) -> tuple[int, int]:
    """Return the process ID and user ID of the peer."""
    size = struct.calcsize("iII")
    cred = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, size)
    pid, uid, _ = struct.unpack("iII", cred)
    return pid, uid


def socket_path(arg: str | None) -> str:
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    path = arg or os.environ.get("MEMGATED_SOCKET")
    path = path or (runtime and f"{runtime}/memgated.sock")
    if not path:
        fail(2, "set --socket, MEMGATED_SOCKET or XDG_RUNTIME_DIR")
    return path


def _has_ancestor(ancestor: int) -> bool:
    pid = os.getpid()
    with contextlib.suppress(OSError):
        while pid := find_int(read_bytes(f"/proc/{pid}/status"), b"\nPPid:") or 0:
            if pid == ancestor:
                return True
    return False


def in_job() -> bool:
    watchdog = os.environ.get("MEMRUN_WATCHDOG_PID", "")
    if watchdog.isdecimal() and _has_ancestor(int(watchdog)):
        return True
    unit = os.environ.get("MEMRUN_JOB", "")
    if not UNIT_RE.fullmatch(unit):
        return False
    try:
        with open("/proc/self/cgroup") as f:
            rel = next((s[3:].strip() for s in f if s.startswith("0::")), "")
        if not rel.endswith((f"/memgate.slice/{unit}", f"/memgate.slice/{unit}/job")):
            return False
        with open(f"/sys/fs/cgroup{rel}/memory.max") as f:
            return int(f.read()) > 0
    except (OSError, ValueError):
        return False
