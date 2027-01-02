"""Run a command whose memory limit is enforced by polling its processes.

For machines without a systemd user manager or a writable cgroup v2 hierarchy.
A job can exceed its claim for up to POLL seconds before it is killed.
"""

from __future__ import annotations

import contextlib
import ctypes
import os
import resource
import signal
import subprocess
import threading
import time
from collections.abc import Sequence

from memgate import _proctree
from memgate._launch import KILL_WAIT, drain, finish, start, wait
from memgate.common import fail, warn

POLL = 0.25
PR_SET_CHILD_SUBREAPER = 36


class Tree:
    """Every process below this one, which must be a subreaper to keep orphans.

    A thread enforces the claim from construction until stop().
    """

    def __init__(self, leader: int, claim: int) -> None:
        self.leader, self.claim = leader, claim
        self.peak = 0
        self.oom_killed = False
        self.failed = False
        self._main = threading.get_ident()
        self._stopped = threading.Event()
        self._thread = threading.Thread(target=self._watch, daemon=True)
        self._thread.start()

    def _fail(self, err: BaseException) -> None:
        if not self.failed:
            self.failed = True
            warn(f"watchdog failed: {err}")
        try:
            with contextlib.suppress(OSError, ValueError):
                self._kill_all()
        finally:
            signal.pthread_kill(self._main, signal.SIGTERM)

    def _watch(self) -> None:
        try:
            self.enforce()
            while not self._stopped.wait(POLL):
                self.enforce()
        except (OSError, ValueError) as e:
            self._fail(e)
        except BaseException as e:
            self._fail(e)
            raise

    def _live(self) -> dict[int, _proctree.Process]:
        """Reap adopted orphans that exited and return the job's other processes."""
        me = os.getpid()
        job = _proctree.subtree(me)
        for pid, proc in job.items():
            if proc.zombie and proc.parent == me and pid != self.leader:
                with contextlib.suppress(ChildProcessError):
                    os.waitpid(pid, os.WNOHANG)
        return {pid: proc for pid, proc in job.items() if not proc.zombie}

    def enforce(self) -> None:
        if self.failed or self._stopped.is_set():
            return
        job = self._live()
        used = sum(proc.rss for proc in job.values())
        if used > self.claim:
            used = _proctree.non_reclaimable(job, job)
        self.peak = max(self.peak, used)
        if used > self.claim:
            self.oom_killed = True
            self.kill_job()

    def job_pids(self) -> set[int]:
        return set() if self.failed else set(self._live())

    def job_populated(self) -> bool:
        return False if self.failed else bool(self._live())

    def _kill_all(self) -> None:
        deadline = time.monotonic() + KILL_WAIT
        while (job := self._live()) and time.monotonic() < deadline:
            _proctree.kill(job)
            time.sleep(0.01)

    def kill_job(self) -> None:
        """Kill until nothing is left, since a process can fork before it is hit."""
        if not self.failed:
            self._kill_all()

    def stop(self) -> None:
        self._stopped.set()
        self._thread.join()
        if not self.failed:
            with contextlib.suppress(OSError, ValueError):
                self._live()
        # Covers a peak between two polls, for the largest process of the job. It
        # includes file pages, which do not count toward the claim, so cap it there.
        largest = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss * 1024
        self.peak = max(self.peak, min(self.claim, largest))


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
    """Run argv under a Tree and return memrun's exit status, like _launch.launch."""
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    if prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0):
        fail(125, f"cannot adopt orphans: {os.strerror(ctypes.get_errno())}")
    cmd = ["/bin/sh", "-c", 'exec "$@"', "memrun", *argv]
    env = {"MEMRUN_JOB": unit, "MEMRUN_WATCHDOG_PID": str(os.getpid())}
    proc = start(cmd, env, pass_fds)
    tree: Tree | None = None
    rc: int | None = 125
    try:
        tree = Tree(proc.pid, claim)
        rc = wait(proc, tree, timeout=timeout)
        if not tree.failed:
            drain(proc, tree)
    except (OSError, ValueError) as e:
        if tree is None or not tree.failed:
            warn(f"watchdog failed: {e}")
        if tree is not None:
            tree.failed = True
            with contextlib.suppress(OSError, ValueError):
                tree._kill_all()
    finally:
        if tree is not None:
            tree.stop()
        if proc.poll() is None:
            with contextlib.suppress(OSError):
                proc.kill()
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=KILL_WAIT)
    if tree is None or (tree.failed and not tree.oom_killed):
        return 125
    timed_out = rc is None
    return finish(
        claim,
        unit,
        124 if rc is None else rc,
        tree.oom_killed,
        tree.peak,
        stats_file,
        timed_out=timed_out,
        timeout_spec=timeout_spec,
    )
