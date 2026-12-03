"""Client for memgated: reserve memory and run a command in a capped systemd scope.

Usage:
  memrun --mem SIZE [--name NAME] [--quiet] [--socket PATH]
         [--stats-file PATH] [--pass-fd FD ...] -- CMD [ARGS...]
  memrun --status [--socket PATH]

Targets Linux cgroup v2 with systemd --user >= 254 (Ubuntu 24.04+).
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import json
import os
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
from collections.abc import Sequence

from memgate.common import (
    SLICE,
    UID,
    UNIT_RE,
    fail,
    parse_claim,
    peer_uid,
    read_kv,
    socket_path,
    warn,
)

SYSTEMD_RUN = [
    "systemd-run",
    "--user",
    "--scope",
    "--quiet",
    "--expand-environment=no",
    "--slice=memgate.slice",
    "-p",
    "MemorySwapMax=0",
    "-p",
    "OOMPolicy=kill",
]
CAP_GUARD = """die() { echo "memrun-guard: $1" >&2; exit 125; }
cg=/sys/fs/cgroup$(sed -n "s/^0:://p" /proc/self/cgroup)
case "$cg" in */memgate.slice/"$2") ;; *) die "expected scope $2" ;; esac
[ "$(cat "$cg/memory.max" 2>/dev/null)" = "$1" ] || die "memory.max != $1"
ppid=; while read -r k v; do [ "$k" = "PPid:" ] && ppid=$v && break; done < /proc/self/status
[ "$ppid" = "$3" ] || die "parent memrun exited"
k=$4; fds=$5; shift 5
if [ -n "$k" ]; then
  (trap '' INT TERM HUP; eval "exec 0<&$k $k<&- 1>/dev/null 2>&1"; for f in $fds; do eval "exec $f<&-"; done; read -r _) &
  eval "exec $k<&-"
fi
exec "$@" """


def connect(path: str) -> socket.socket:
    sock = socket.socket(socket.AF_UNIX)
    try:
        sock.connect(path)
    except OSError as e:
        fail(97, f"daemon unreachable at {path}: {e.strerror}")
    if peer_uid(sock) != UID:
        fail(97, f"daemon at {path} runs as another user")
    return sock


def in_job() -> bool:
    unit = os.environ.get("MEMRUN_JOB", "")
    if not UNIT_RE.fullmatch(unit):
        return False
    try:
        with open("/proc/self/cgroup") as f:
            rel = next((s[3:].strip() for s in f if s.startswith("0::")), "")
        if not rel.endswith(f"/memgate.slice/{unit}"):
            return False
        with open(f"/sys/fs/cgroup{rel}/memory.max") as f:
            return int(f.read()) > 0
    except (OSError, ValueError):
        return False


def systemctl(*args: str) -> str | None:
    cmd = ["systemctl", "--user", *args]
    with contextlib.suppress(OSError):
        out = subprocess.run(
            cmd, check=False, stdin=subprocess.DEVNULL, capture_output=True
        )
        return out.stdout.decode()
    return None


def cgroup_oom_killed(unit: str) -> bool:
    try:
        return read_kv(f"{SLICE}/{unit}/memory.events").get("oom_kill", 0) > 0
    except (OSError, ValueError):
        return False


def cgroup_memory_peak(unit: str) -> int | None:
    try:
        with open(f"{SLICE}/{unit}/memory.peak") as f:
            return int(f.read())
    except (OSError, ValueError):
        return None


def write_stats(
    path: str,
    unit: str,
    claim: int,
    peak: int | None,
    oom: bool,
    returncode: int,
) -> None:
    data = {
        "unit": unit,
        "claim_bytes": claim,
        "peak_bytes": peak,
        "oom_killed": oom,
        "returncode": returncode,
    }
    payload = json.dumps(data) + "\n"
    parent = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=parent, prefix=".memrun-stats-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(payload)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def parse_fd(spec: str) -> int:
    try:
        fd = int(spec)
    except ValueError as e:
        raise argparse.ArgumentTypeError(f"invalid fd {spec!r}") from e
    if fd < 3:
        raise argparse.ArgumentTypeError(f"fd must be >= 3, got {fd}")
    return fd


SI_KERNEL = 0x80


def wait_child(proc: subprocess.Popen[bytes]) -> int:
    sigs = {signal.SIGINT, signal.SIGTERM, signal.SIGCHLD}
    signal.pthread_sigmask(signal.SIG_BLOCK, sigs)
    try:
        while (rc := proc.poll()) is None:
            info = signal.sigwaitinfo(sigs)
            if info.si_signo == signal.SIGINT and info.si_code != SI_KERNEL:
                with contextlib.suppress(OSError):
                    proc.send_signal(signal.SIGINT)
            elif info.si_signo == signal.SIGTERM:
                with contextlib.suppress(OSError):
                    proc.send_signal(signal.SIGTERM)
                return -signal.SIGTERM
        return rc
    finally:
        while signal.sigtimedwait(sigs, 0) is not None:
            pass
        signal.pthread_sigmask(signal.SIG_UNBLOCK, sigs)


def launch(
    claim: int,
    unit: str,
    argv: Sequence[str],
    *,
    stats_file: str | None = None,
    pass_fds: Sequence[int] = (),
) -> int:
    stem = unit.removesuffix(".scope")
    keep_r: int | None = None
    keep_w: int | None = None
    popen_fds = tuple(pass_fds)
    if stats_file:
        keep_r, keep_w = os.pipe()
        popen_fds = (*popen_fds, keep_r)
    shell = ["/bin/bash", "-p", "-c"] if keep_r is not None else ["/bin/sh", "-c"]
    cmd = SYSTEMD_RUN + [f"--unit={stem}", "-p", f"MemoryMax={claim}", "--"]
    cmd += [
        *shell,
        CAP_GUARD,
        "memrun-guard",
        str(claim),
        unit,
        str(os.getpid()),
        "" if keep_r is None else str(keep_r),
        " ".join(str(fd) for fd in pass_fds),
        *argv,
    ]
    try:
        try:
            proc = subprocess.Popen(
                cmd,
                env={**os.environ, "MEMRUN_JOB": unit},
                pass_fds=popen_fds,
            )
        except OSError as e:
            fail(125, f"cannot start systemd-run: {e.strerror}")
        finally:
            if keep_r is not None:
                os.close(keep_r)
        raw_rc = wait_child(proc)
        peak = cgroup_memory_peak(unit) if stats_file else None
        oom = cgroup_oom_killed(unit)
    finally:
        if keep_w is not None:
            os.close(keep_w)
    systemctl("stop", unit)
    result = systemctl("show", "-p", "Result", "--value", unit)
    systemctl("reset-failed", unit)
    proc.poll()
    oom = oom or result == "oom-kill\n"
    rc = 99 if oom else (raw_rc if raw_rc >= 0 else 128 - raw_rc)
    if stats_file:
        try:
            write_stats(stats_file, unit, claim, peak, oom, rc)
        except OSError as e:
            warn(f"cannot write stats file {stats_file}: {e}")
    if oom:
        warn(f"job hit MemoryMax={claim}; retry with a larger --mem")
    return rc


def run(
    sock_arg: str | None,
    mem: str,
    name: str,
    quiet: bool,
    argv: Sequence[str],
    *,
    stats_file: str | None = None,
    pass_fds: Sequence[int] = (),
) -> int:
    if not argv:
        fail(2, "missing command after --")
    fds = tuple(dict.fromkeys(pass_fds))
    if any(fd < 3 for fd in fds):
        fail(2, "--pass-fd requires fd >= 3")
    try:
        claim = parse_claim(mem)
    except ValueError as e:
        fail(2, e)
    if in_job():
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
        try:
            os.execvp(argv[0], list(argv))
        except OSError as e:
            fail(127 if e.errno == errno.ENOENT else 126, f"{argv[0]}: {e}")
    unit = f"memrun-{os.getpid()}-{secrets.token_hex(4)}.scope"
    name = name or argv[0]
    msg = {"op": "claim", "mem": claim, "unit": unit, "name": name}
    with connect(socket_path(sock_arg)) as sock:
        if sock.fileno() in fds:
            fail(2, f"--pass-fd {sock.fileno()} is not an open inherited fd")
        try:
            sock.sendall(json.dumps(msg).encode() + b"\n")
            with sock.makefile() as f:
                for event in map(json.loads, f):
                    if event["event"] == "admitted":
                        break
                    if event["event"] == "refused":
                        fail(98, f"refused: max claim is {event['max_claim']}")
                    if not quiet:
                        warn(f"queued at position {event['position']}")
                else:
                    fail(97, "daemon stopped")
        except (OSError, ValueError):
            fail(97, "daemon stopped")
        return launch(
            claim,
            unit,
            argv,
            stats_file=stats_file,
            pass_fds=fds,
        )


def status(sock_arg: str | None) -> int:
    reply = ""
    with connect(socket_path(sock_arg)) as sock, contextlib.suppress(OSError):
        sock.sendall(b'{"op": "status"}\n')
        with sock.makefile() as f:
            reply = f.readline().strip()
    if not reply:
        fail(97, "daemon stopped")
    print(reply)
    return 0


def main(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="memrun")
    parser.add_argument("--socket")
    parser.add_argument("--status", action="store_true")
    parser.add_argument("--mem")
    parser.add_argument("--name", default="")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--stats-file")
    parser.add_argument("--pass-fd", action="append", type=parse_fd, default=[])
    parser.add_argument("argv", nargs=argparse.REMAINDER)
    a = parser.parse_args(argv)
    if a.status:
        if a.mem or a.stats_file or a.pass_fd or a.argv:
            parser.error("--status cannot be combined with run options or a command")
        return status(a.socket)
    if not a.mem:
        parser.error("the following arguments are required: --mem")
    cmd = a.argv[1:] if a.argv[:1] == ["--"] else a.argv
    return run(
        a.socket,
        a.mem,
        a.name,
        a.quiet,
        cmd,
        stats_file=a.stats_file,
        pass_fds=a.pass_fd,
    )


def entrypoint() -> None:
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    entrypoint()
