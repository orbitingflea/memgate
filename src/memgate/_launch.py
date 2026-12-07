"""Systemd scope launcher, cgroup stats collection, and atomic stats writer."""

from __future__ import annotations

import contextlib
import json
import os
import signal
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from typing import Literal

from memgate._cgroup import Scope, systemctl
from memgate._wait import wait_child
from memgate.common import fail, warn

SYSTEMD_RUN_BASE = [
    "systemd-run",
    "--user",
    "--scope",
    "--quiet",
    "--expand-environment=no",
    "--slice=memgate.slice",
    "-p",
    "MemorySwapMax=0",
    "-p",
    "TimeoutStopSec=2s",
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
GUARD_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_guard.py")

CAP_GUARD = """die() { echo "memrun-guard: $1" >&2; exit 125; }
cg=/sys/fs/cgroup$(sed -n "s/^0:://p" /proc/self/cgroup)
case "$cg" in */memgate.slice/"$2") ;; *) die "expected scope $2" ;; esac
[ "$(cat "$cg/memory.max" 2>/dev/null)" = "$1" ] || die "memory.max != $1"
ppid=; while read -r k v; do [ "$k" = "PPid:" ] && ppid=$v && break; done < /proc/self/status
[ "$ppid" = "$3" ] || die "parent memrun exited"
shift 3
exec "$@" """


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


def _read_start_state(
    start_r: int,
) -> Literal["started", "guard_failed", "exec_failed"]:
    chunks = bytearray()
    try:
        os.set_blocking(start_r, False)
        while len(chunks) < 16:
            chunk = os.read(start_r, 16 - len(chunks))
            if not chunk:
                break
            chunks.extend(chunk)
    except OSError:
        pass
    if chunks == b"1":
        return "started"
    if chunks.startswith(b"1"):
        return "exec_failed"
    return "guard_failed"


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
        try:
            keep_r, keep_w = os.pipe()
            start_r, start_w = os.pipe()
        except OSError as e:
            for fd in (keep_r, keep_w):
                if fd is not None:
                    with contextlib.suppress(OSError):
                        os.close(fd)
            fail(125, f"cannot create stats pipes: {e.strerror}")
        popen_fds = (*popen_fds, keep_r, start_w)
        cmd = SYSTEMD_RUN_STATS + [
            f"--unit={stem}",
            "-p",
            f"MemoryMax={claim + KEEP_CAP}",
            "--",
            sys.executable,
            "-I",
            "-S",
            GUARD_PATH,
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

    def _ignore_sigint(_signum: int, _frame: object) -> None:
        pass

    prev_term = signal.signal(signal.SIGTERM, _on_sigterm)
    prev_chld = signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    prev_int = signal.getsignal(signal.SIGINT)
    if prev_int != signal.SIG_IGN:
        signal.signal(signal.SIGINT, _ignore_sigint)
    try:
        start_state: Literal["started", "guard_failed", "exec_failed"] = "started"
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
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            if start_r is not None:
                start_state = _read_start_state(start_r)
            scope = Scope.parse(unit)
            peak = (
                scope.memory_peak()
                if stats_file and start_state == "started" and scope is not None
                else None
            )
            oom = scope.oom_killed() if scope is not None else False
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
        if stats_file and start_state != "started":
            if terminated[0]:
                return 128 + signal.SIGTERM
            if start_state == "exec_failed":
                return raw_rc if raw_rc >= 0 else 128 - raw_rc
            return 125
        oom = oom or result == "oom-kill\n"
        if oom:
            rc = 99
        elif terminated[0]:
            rc = 128 + signal.SIGTERM
        else:
            rc = raw_rc if raw_rc >= 0 else 128 - raw_rc
        if stats_file:
            try:
                write_stats(stats_file, unit, claim, peak, oom, rc)
            except OSError as e:
                warn(f"cannot write stats file {stats_file}: {e}")
        if oom:
            warn(f"job hit MemoryMax={claim}; retry with a larger --mem")
        return rc
    finally:
        if prev_int is not None:
            signal.signal(signal.SIGINT, prev_int)
        if prev_chld is not None:
            signal.signal(signal.SIGCHLD, prev_chld)
        if prev_term is not None:
            signal.signal(signal.SIGTERM, prev_term)
