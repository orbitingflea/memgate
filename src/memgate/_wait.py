"""Signal waiting and graceful cgroup SIGTERM reaping for memrun child scopes."""

from __future__ import annotations

import contextlib
import signal
import subprocess
import time

from memgate._cgroup import Scope

TERM_GRACE = 1.0
SI_KERNEL = 0x80


def _reap_after_sigterm(
    proc: subprocess.Popen[bytes], scope: Scope | None, *, job_only: bool
) -> None:
    signaled: set[int] = set()
    pid = getattr(proc, "pid", None)
    with contextlib.suppress(OSError):
        proc.send_signal(signal.SIGTERM)
    if isinstance(pid, int):
        signaled.add(pid)
    if scope is not None:
        scope.term_procs(job_only=job_only, signaled=signaled)
    deadline = time.monotonic() + TERM_GRACE
    rechecked_after_exit = False
    while (alive := proc.poll() is None) or (
        scope is not None and scope.populated(job_only=job_only)
    ):
        if not alive and not rechecked_after_exit:
            if scope is not None:
                scope.term_procs(job_only=job_only, signaled=signaled)
            rechecked_after_exit = True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        if alive:
            signal.sigtimedwait({signal.SIGCHLD}, min(remaining, 0.05))
        else:
            time.sleep(min(remaining, 0.02))
    if proc.poll() is None or (
        scope is not None and scope.populated(job_only=job_only)
    ):
        if scope is not None:
            scope.kill(job_only=job_only)
        if proc.poll() is None:
            with contextlib.suppress(OSError):
                proc.kill()
            with contextlib.suppress(OSError):
                proc.wait()
        drain_deadline = time.monotonic() + 0.5
        while (
            scope is not None
            and scope.populated(job_only=job_only)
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
    scope = Scope.parse(unit)
    sigs = {signal.SIGINT, signal.SIGTERM, signal.SIGCHLD}
    prev_chld = signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_BLOCK, sigs)
    try:
        if terminated and terminated[0]:
            _reap_after_sigterm(proc, scope, job_only=job_only)
            return -signal.SIGTERM
        while (rc := proc.poll()) is None:
            info = signal.sigwaitinfo(sigs)
            if info.si_signo == signal.SIGINT and info.si_code != SI_KERNEL:
                with contextlib.suppress(OSError):
                    proc.send_signal(signal.SIGINT)
            elif info.si_signo == signal.SIGTERM:
                if terminated is not None:
                    terminated[0] = True
                _reap_after_sigterm(proc, scope, job_only=job_only)
                return -signal.SIGTERM
        return rc
    finally:
        while (pending := signal.sigtimedwait(sigs, 0)) is not None:
            if pending.si_signo == signal.SIGTERM and terminated is not None:
                terminated[0] = True
        signal.pthread_sigmask(signal.SIG_UNBLOCK, sigs)
        if prev_chld is not None:
            signal.signal(signal.SIGCHLD, prev_chld)
