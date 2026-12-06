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
import time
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

SYSTEMD_RUN_BASE = [
    "systemd-run",
    "--user",
    "--scope",
    "--quiet",
    "--expand-environment=no",
    "--slice=memgate.slice",
    "-p",
    "MemorySwapMax=0",
]
SYSTEMD_RUN = [*SYSTEMD_RUN_BASE, "-p", "OOMPolicy=kill"]
SYSTEMD_RUN_STATS = [
    *SYSTEMD_RUN_BASE,
    "-p",
    "OOMPolicy=continue",
    "-p",
    "Delegate=memory",
]
KEEP_CAP = 8 << 20
TERM_GRACE = 1.0
MAX_FD = (1 << 31) - 1

CAP_GUARD = """die() { echo "memrun-guard: $1" >&2; exit 125; }
cg=/sys/fs/cgroup$(sed -n "s/^0:://p" /proc/self/cgroup)
case "$cg" in */memgate.slice/"$2") ;; *) die "expected scope $2" ;; esac
[ "$(cat "$cg/memory.max" 2>/dev/null)" = "$1" ] || die "memory.max != $1"
ppid=; while read -r k v; do [ "$k" = "PPid:" ] && ppid=$v && break; done < /proc/self/status
[ "$ppid" = "$3" ] || die "parent memrun exited"
shift 3
exec "$@" """

CAP_GUARD_STATS = """die() { echo "memrun-guard: $1" >&2; exit 125; }
cg=/sys/fs/cgroup$(sed -n "s/^0:://p" /proc/self/cgroup)
case "$cg" in */memgate.slice/"$2") ;; *) die "expected scope $2" ;; esac
ppid=; while read -r k v; do [ "$k" = "PPid:" ] && ppid=$v && break; done < /proc/self/status
[ "$ppid" = "$3" ] || die "parent memrun exited"
mkdir "$cg/job" "$cg/keep" || die "mkdir sub-cgroups failed"
echo $$ > "$cg/job/cgroup.procs" || die "enter job cgroup failed"
echo +memory > "$cg/cgroup.subtree_control" || die "enable memory subtree failed"
echo "$1" > "$cg/job/memory.max" || die "set job memory.max failed"
echo 0 > "$cg/job/memory.swap.max" || die "set job memory.swap.max failed"
echo 1 > "$cg/job/memory.oom.group" || die "set job memory.oom.group failed"
echo "$4" > "$cg/keep/memory.max" || die "set keep memory.max failed"
[ "$(cat "$cg/job/memory.max" 2>/dev/null)" = "$1" ] || die "job memory.max != $1"
k=$5; s=$6; fds=$7; shift 7
(
  trap '' INT TERM HUP
  echo "$BASHPID" > "$cg/keep/cgroup.procs" || exit 1
  eval "exec 0<&$k $k<&- $s>&- 1>/dev/null 2>&1"
  for f in $fds; do eval "exec $f<&-"; done
  ( read -r _ ) <&0 &
) || die "start scope keeper failed"
eval "exec $k<&-"
eval "printf 1 >&$s; exec $s>&-"
exec -- "$@" """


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
        if not rel.endswith((f"/memgate.slice/{unit}", f"/memgate.slice/{unit}/job")):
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


def _unit_cgroup(unit: str) -> str | None:
    if not UNIT_RE.fullmatch(unit):
        return None
    return f"{SLICE}/{unit}"


def cgroup_oom_killed(unit: str) -> bool:
    base = _unit_cgroup(unit)
    if base is None:
        return False
    for path in (
        f"{base}/job/memory.events",
        f"{base}/memory.events",
    ):
        try:
            if read_kv(path).get("oom_kill", 0) > 0:
                return True
        except (OSError, ValueError):
            continue
    return False


def cgroup_memory_peak(unit: str) -> int | None:
    base = _unit_cgroup(unit)
    if base is None:
        return None
    for path in (
        f"{base}/job/memory.peak",
        f"{base}/memory.peak",
    ):
        try:
            with open(path) as f:
                return int(f.read())
        except (OSError, ValueError):
            continue
    return None


def _kill_cgroup(unit: str, *, job_only: bool = False) -> bool:
    base = _unit_cgroup(unit)
    if base is None:
        return False
    paths = (
        (f"{base}/job/cgroup.kill", f"{base}/cgroup.kill")
        if job_only
        else (f"{base}/cgroup.kill",)
    )
    for path in paths:
        try:
            fd = os.open(path, os.O_WRONLY)
            try:
                os.write(fd, b"1")
            finally:
                os.close(fd)
            return True
        except OSError:
            continue
    return False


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
    if fd < 3 or fd > MAX_FD:
        raise argparse.ArgumentTypeError(f"fd must be between 3 and {MAX_FD}, got {fd}")
    return fd


def _validate_pass_fds(fds: Sequence[int]) -> None:
    for fd in fds:
        if fd < 3 or fd > MAX_FD:
            fail(2, f"--pass-fd requires 3 <= fd <= {MAX_FD}, got {fd}")
        try:
            os.fstat(fd)
        except OSError:
            fail(2, f"--pass-fd {fd} is not an open inherited fd")


SI_KERNEL = 0x80


def _cgroup_populated(unit: str, *, job_only: bool) -> bool:
    base = _unit_cgroup(unit)
    if base is None:
        return False
    path = f"{base}/job/cgroup.events" if job_only else f"{base}/cgroup.events"
    try:
        return read_kv(path).get("populated", 0) > 0
    except (OSError, ValueError):
        return False


def _term_cgroup(unit: str, *, job_only: bool, signaled: set[int]) -> None:
    base = _unit_cgroup(unit)
    if base is None:
        return
    job_dir = f"{base}/job"
    use_job = job_only and os.path.isdir(job_dir)
    target = job_dir if use_job else base
    self_pid = os.getpid()
    for root, dirs, _files in os.walk(target):
        if job_only and not use_job and root == base and "keep" in dirs:
            dirs.remove("keep")
        try:
            with open(f"{root}/cgroup.procs") as f:
                lines = f.read().splitlines()
        except OSError:
            continue
        for line in lines:
            try:
                pid = int(line)
            except ValueError:
                continue
            if pid <= 0 or pid == self_pid or pid in signaled:
                continue
            signaled.add(pid)
            with contextlib.suppress(OSError):
                os.kill(pid, signal.SIGTERM)


def _reap_after_sigterm(
    proc: subprocess.Popen[bytes], unit: str, *, job_only: bool
) -> None:
    signaled: set[int] = set()
    pid = getattr(proc, "pid", None)
    with contextlib.suppress(OSError):
        proc.send_signal(signal.SIGTERM)
    if isinstance(pid, int):
        signaled.add(pid)
    _term_cgroup(unit, job_only=job_only, signaled=signaled)
    deadline = time.monotonic() + TERM_GRACE
    rechecked_after_exit = False
    while (alive := proc.poll() is None) or _cgroup_populated(unit, job_only=job_only):
        if not alive and not rechecked_after_exit:
            _term_cgroup(unit, job_only=job_only, signaled=signaled)
            rechecked_after_exit = True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        if alive:
            signal.sigtimedwait({signal.SIGCHLD}, min(remaining, 0.05))
        else:
            time.sleep(min(remaining, 0.02))
    if proc.poll() is None or _cgroup_populated(unit, job_only=job_only):
        _kill_cgroup(unit, job_only=job_only)
        if proc.poll() is None:
            with contextlib.suppress(OSError):
                proc.kill()
            with contextlib.suppress(OSError):
                proc.wait()
        drain_deadline = time.monotonic() + 0.5
        while (
            _cgroup_populated(unit, job_only=job_only)
            and time.monotonic() < drain_deadline
        ):
            time.sleep(0.01)


def wait_child(
    proc: subprocess.Popen[bytes],
    unit: str = "",
    *,
    terminated: list[bool] | None = None,
    job_only: bool = False,
) -> int:
    sigs = {signal.SIGINT, signal.SIGTERM, signal.SIGCHLD}
    signal.pthread_sigmask(signal.SIG_BLOCK, sigs)
    try:
        if terminated and terminated[0]:
            _reap_after_sigterm(proc, unit, job_only=job_only)
            return -signal.SIGTERM
        while (rc := proc.poll()) is None:
            info = signal.sigwaitinfo(sigs)
            if info.si_signo == signal.SIGINT and info.si_code != SI_KERNEL:
                with contextlib.suppress(OSError):
                    proc.send_signal(signal.SIGINT)
            elif info.si_signo == signal.SIGTERM:
                if terminated is not None:
                    terminated[0] = True
                _reap_after_sigterm(proc, unit, job_only=job_only)
                return -signal.SIGTERM
        return rc
    finally:
        while signal.sigtimedwait(sigs, 0) is not None:
            pass
        signal.pthread_sigmask(signal.SIG_UNBLOCK, sigs)


def _read_started(start_r: int) -> bool:
    try:
        os.set_blocking(start_r, False)
        return bool(os.read(start_r, 1))
    except OSError:
        return False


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
    start_r: int | None = None
    start_w: int | None = None
    popen_fds = tuple(pass_fds)
    if stats_file:
        keep_r, keep_w = os.pipe()
        start_r, start_w = os.pipe()
        popen_fds = (*popen_fds, keep_r, start_w)
        cmd = SYSTEMD_RUN_STATS + [
            f"--unit={stem}",
            "-p",
            f"MemoryMax={claim + KEEP_CAP}",
            "--",
            "/bin/bash",
            "-p",
            "-c",
            CAP_GUARD_STATS,
            "memrun-guard",
            str(claim),
            unit,
            str(os.getpid()),
            str(KEEP_CAP),
            str(keep_r),
            str(start_w),
            " ".join(str(fd) for fd in pass_fds),
            *argv,
        ]
    else:
        cmd = SYSTEMD_RUN + [
            f"--unit={stem}",
            "-p",
            f"MemoryMax={claim}",
            "--",
            "/bin/sh",
            "-c",
            CAP_GUARD,
            "memrun-guard",
            str(claim),
            unit,
            str(os.getpid()),
            *argv,
        ]
    terminated = [False]

    def _on_sigterm(_signum: int, _frame: object) -> None:
        terminated[0] = True

    prev_term = signal.signal(signal.SIGTERM, _on_sigterm)
    try:
        started = True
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
                if start_w is not None:
                    os.close(start_w)
            raw_rc = wait_child(
                proc,
                unit,
                terminated=terminated,
                job_only=bool(stats_file),
            )
            if start_r is not None:
                started = _read_started(start_r)
            peak = cgroup_memory_peak(unit) if stats_file and started else None
            oom = cgroup_oom_killed(unit)
        finally:
            if keep_w is not None:
                os.close(keep_w)
            if start_r is not None:
                os.close(start_r)
        systemctl("stop", unit)
        result = systemctl("show", "-p", "Result", "--value", unit)
        systemctl("reset-failed", unit)
        if proc.poll() is None:
            with contextlib.suppress(OSError):
                proc.wait()
        if stats_file and not started:
            return 143 if terminated[0] else 125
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
    finally:
        signal.signal(signal.SIGTERM, prev_term)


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
    _validate_pass_fds(fds)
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
    try:
        json.loads(reply)
    except ValueError:
        fail(97, "daemon returned truncated status")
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
