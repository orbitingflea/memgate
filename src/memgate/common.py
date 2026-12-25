"""Shared parsing, cgroup memory reading, and Unix socket identity helpers for memgate.

Targets Linux cgroup v2 with systemd --user >= 254 (Ubuntu 24.04+).
"""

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
SLICE = f"/sys/fs/cgroup/user.slice/user-{UID}.slice/user@{UID}.service"
SLICE += "/memgate.slice"
UNITS = {"": 1, "k": 1 << 10, "m": 1 << 20, "g": 1 << 30, "t": 1 << 40}
NONRECLAIM = ["anon", "shmem", "slab_unreclaimable", "kernel_stack", "pagetables"]


def warn(msg: object) -> None:
    if sys.stderr:
        data = f"memgate: {msg}\n".encode(errors="backslashreplace")
        with contextlib.suppress(OSError):
            os.write(sys.stderr.fileno(), data)


def fail(code: int, msg: object) -> NoReturn:
    warn(msg)
    sys.exit(code)


def parse_size(spec: str) -> int:
    m = re.fullmatch(r"([0-9]*\.?[0-9]+)([kmgt]?)(i?b)?", spec.strip().lower())
    if not m or not math.isfinite(size := float(m[1]) * UNITS[m[2]]):
        raise ValueError(f"bad size {spec!r}")
    return int(size)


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


def read_kv(path: str) -> dict[str, int]:
    with open(path) as f:
        return {k.rstrip(":"): int(v) for k, v, *_ in map(str.split, f)}


def read_non_reclaimable(cg_dir: str) -> int:
    stats = read_kv(f"{cg_dir}/memory.stat")
    return sum(stats.get(k, 0) for k in NONRECLAIM)


def mem_limits(cg: str = "/sys/fs/cgroup") -> tuple[int, int]:
    info = read_kv("/proc/meminfo")
    total, avail = info["MemTotal"] * 1024, info["MemAvailable"] * 1024
    try:
        with open(f"{cg}/memory.max") as f:
            cap = int(f.read())
    except (OSError, ValueError):
        return total, avail
    cap_total = min(total, max(0, cap))
    try:
        used = read_non_reclaimable(cg)
    except (OSError, ValueError):
        return cap_total, 0
    return cap_total, min(avail, max(0, cap - used))


def peer_uid(sock: socket.socket) -> int:
    size = struct.calcsize("iII")
    cred = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, size)
    return struct.unpack("iII", cred)[1]


def socket_path(arg: str | None) -> str:
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    path = arg or os.environ.get("MEMGATED_SOCKET")
    path = path or (runtime and f"{runtime}/memgated.sock")
    if not path:
        fail(2, "set --socket, MEMGATED_SOCKET or XDG_RUNTIME_DIR")
    return path
