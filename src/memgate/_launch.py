"""Run a command in a capped systemd scope and report how it ended."""

from __future__ import annotations

import contextlib
import json
import os
import signal
import subprocess
import tempfile
import time
from collections.abc import Mapping, Sequence
from typing import Protocol

from memgate._cgroup import MemoryPressure, Scope, systemctl
from memgate.common import SLICE, fail, warn

SYSTEMD_RUN = [
    "systemd-run",
    "--user",
    "--scope",
    "--quiet",
    "--expand-environment=no",
    "--slice=memgate.slice",
    "--property=MemorySwapMax=0",
    "--property=TimeoutStopSec=2s",
]
KEEP_CAP = 8 << 20
DRAIN_GRACE = 0.2
TERM_GRACE = 1.0
KILL_WAIT = 2.0
SI_KERNEL = 0x80
SIGNALS = {signal.SIGINT, signal.SIGTERM, signal.SIGCHLD}

GUARD = """(
    die() { echo "memrun-guard: $1" >&2; exit 1; }
    claim=$1 unit=$2 parent=$3 split=$4
    cg=/sys/fs/cgroup$(sed -n "s/^0:://p" /proc/self/cgroup)
    case "$cg" in */memgate.slice/"$unit") ;; *) die "expected scope $unit" ;; esac
    [ "$PPID" = "$parent" ] || die "parent memrun exited"
    if [ "$split" ]; then
        mkdir "$cg/job" "$cg/keep" &&
            (
                trap "" HUP INT QUIT TERM
                tail -f /dev/null --pid="$parent" </dev/null >/dev/null 2>&1 &
                echo $! >"$cg/keep/cgroup.procs"
            ) &&
            echo 0 >"$cg/job/cgroup.procs" &&
            echo $$ >"$cg/job/cgroup.procs" &&
            echo +memory >"$cg/cgroup.subtree_control" &&
            echo 1 >"$cg/job/memory.oom.group" &&
            echo "$claim" >"$cg/job/memory.max" || die "cannot set up job cgroup"
        cg=$cg/job
    fi
    [ "$(cat "$cg/memory.max")" = "$claim" ] || die "memory.max != $claim"
) || exit 125
shift 4
exec "$@"
"""


class JobProcesses(Protocol):
    def job_pids(self) -> set[int]: ...
    def job_populated(self) -> bool: ...
    def kill_job(self) -> None: ...


def _write_stats(path: str, data: dict[str, object]) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=parent, prefix=".memrun-stats-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(data) + "\n")
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _terminate(proc: subprocess.Popen[bytes], scope: JobProcesses) -> None:
    pids = scope.job_pids()
    if proc.poll() is None:
        pids.add(proc.pid)
    for pid in pids:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.kill(pid, signal.SIGTERM)
    deadline = time.monotonic() + TERM_GRACE
    while time.monotonic() < deadline and (
        proc.poll() is None or scope.job_populated()
    ):
        time.sleep(0.02)
    scope.kill_job()
    kill_deadline = time.monotonic() + KILL_WAIT
    if proc.poll() is None:
        with contextlib.suppress(PermissionError):
            proc.kill()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=KILL_WAIT)
    while time.monotonic() < kill_deadline and scope.job_populated():
        time.sleep(0.01)


def start(
    cmd: Sequence[str], env: Mapping[str, str], pass_fds: Sequence[int]
) -> subprocess.Popen[bytes]:
    """Start cmd with env added, and block SIGNALS here for wait() and finish()."""
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
    try:
        return subprocess.Popen(
            cmd,
            env={**os.environ, **env},
            pass_fds=pass_fds,
            preexec_fn=lambda: signal.pthread_sigmask(  # noqa: PLW1509
                signal.SIG_SETMASK, mask
            ),
        )
    except OSError as e:
        fail(125, f"cannot start {cmd[0]}: {e.strerror}")


def wait(
    proc: subprocess.Popen[bytes],
    scope: JobProcesses,
    *,
    timeout: float | None = None,
) -> int | None:
    deadline = None if timeout is None else time.monotonic() + timeout
    while (rc := proc.poll()) is None:
        if deadline is None:
            info = signal.sigwaitinfo(SIGNALS)
        else:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _terminate(proc, scope)
                return None
            info = signal.sigtimedwait(SIGNALS, min(remaining, 3600.0))
            if info is None:
                continue
        if info.si_signo == signal.SIGTERM:
            _terminate(proc, scope)
            return -signal.SIGTERM
        if info.si_signo == signal.SIGINT and info.si_code != SI_KERNEL:
            with contextlib.suppress(PermissionError):
                proc.send_signal(signal.SIGINT)
    return rc


def drain(proc: subprocess.Popen[bytes], scope: JobProcesses) -> None:
    """End what the command left behind."""
    deadline = time.monotonic() + DRAIN_GRACE
    while time.monotonic() < deadline and scope.job_populated():
        time.sleep(0.01)
    if scope.job_populated():
        _terminate(proc, scope)


def finish(
    claim: int,
    unit: str,
    rc: int,
    oom: bool,
    peak: int | None,
    stats_file: str | None,
    *,
    memory_max_events: int | None = None,
    pressure: MemoryPressure | None = None,
    timed_out: bool = False,
    timeout_spec: str | None = None,
) -> int:
    """Report how the job ended and return memrun's exit status."""
    if oom:
        warn(f"job hit MemoryMax={claim}; retry with a larger --mem")
        rc = 99
        timed_out = False
    elif signal.SIGTERM in signal.sigpending():
        rc = -signal.SIGTERM
        timed_out = False
    elif timed_out:
        msg = f"job timed out after {timeout_spec}" if timeout_spec else "job timed out"
        warn(msg)
        rc = 124
    status = rc if rc >= 0 else 128 - rc
    if stats_file:
        stats: dict[str, object] = {
            "unit": unit,
            "claim_bytes": claim,
            "peak_bytes": peak,
            "oom_killed": oom,
            "timed_out": timed_out,
            "returncode": status,
            "memory_max_events": memory_max_events,
            "pressure_some_us": None if pressure is None else pressure.some_us,
            "pressure_full_us": None if pressure is None else pressure.full_us,
        }
        try:
            _write_stats(stats_file, stats)
        except OSError as e:
            warn(f"cannot write stats file {stats_file}: {e}")
    return status


def _retire(unit: str, *, exited: bool) -> bool:
    """Leave no trace of the scope in systemd; return whether it ran out of memory.

    A signal can end systemd-run before its scope starts, so only a normal exit
    lets an inactive scope skip the stop.
    """
    query = ("show", "-p", "ActiveState", "-p", "Result", unit)
    state = (systemctl(*query) if exited else None) or ""
    if "ActiveState=inactive\n" not in state:
        systemctl("stop", unit)
        state = systemctl(*query) or ""
    if "Result=success\n" not in state:
        systemctl("reset-failed", unit)
    return "Result=oom-kill\n" in state


def launch(
    claim: int,
    unit: str,
    argv: Sequence[str],
    *,
    stats_file: str | None = None,
    pass_fds: Sequence[int] = (),
    timeout: float | None = None,
    timeout_spec: str | None = None,
) -> int:
    """Run argv in the scope named unit and return memrun's exit status.

    Leaves SIGNALS blocked so teardown cannot be interrupted; exit after calling.
    """
    scope = Scope(unit, f"{SLICE}/{unit}")
    if stats_file:
        limits = ["OOMPolicy=continue", "Delegate=memory"]
        limits.append(f"MemoryMax={claim + KEEP_CAP}")
    else:
        limits = ["OOMPolicy=kill", f"MemoryMax={claim}"]
    cmd = [
        *SYSTEMD_RUN,
        *(f"--property={limit}" for limit in limits),
        f"--unit={unit}",
        "--",
        *("/bin/sh", "-c", GUARD, "memrun-guard"),
        *(str(claim), unit, str(os.getpid()), "split" if stats_file else ""),
        *argv,
    ]
    proc = start(cmd, {"MEMRUN_JOB": unit}, pass_fds)
    rc = wait(proc, scope, timeout=timeout)
    timed_out = rc is None
    started = scope.capped_at(claim)
    if started:
        drain(proc, scope)
    events = scope.memory_events()
    oom = bool(events and events.get("oom_kill", 0) > 0)
    if stats_file and started:
        peak = scope.memory_peak()
        max_events = None if events is None else events.get("max")
        pressure = scope.memory_pressure()
    else:
        peak = max_events = pressure = None
    scope.kill_keeper()
    oom = _retire(unit, exited=rc is not None and rc >= 0) or oom
    if stats_file and not started:
        stats_file = None
        if rc is not None:
            rc = min(rc, 0) or 125
    return finish(
        claim,
        unit,
        124 if rc is None else rc,
        oom,
        peak,
        stats_file,
        memory_max_events=max_events,
        pressure=pressure,
        timed_out=timed_out,
        timeout_spec=timeout_spec,
    )
