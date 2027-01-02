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
import sys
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
        self._leader_reaped = False
        self._leader_fd: int | None = None
        with contextlib.suppress(OSError):
            self._leader_fd = os.pidfd_open(leader)
        self._stopped = threading.Event()
        self._thread = threading.Thread(target=self._watch, daemon=True)
        try:
            self._thread.start()
        except BaseException:
            self._close_leader_fd()
            raise

    def _close_leader_fd(self) -> None:
        if self._leader_fd is not None:
            os.close(self._leader_fd)
            self._leader_fd = None

    def _kill_leader(self) -> None:
        if self._leader_fd is not None:
            with contextlib.suppress(OSError):
                signal.pidfd_send_signal(self._leader_fd, signal.SIGKILL)
        elif not self._leader_reaped:
            with contextlib.suppress(OSError):
                os.kill(self.leader, signal.SIGKILL)

    def _fail(self, err: object) -> None:
        self.failed = True
        warn(f"watchdog failed: {err}")
        try:
            with contextlib.suppress(OSError, ValueError):
                self.kill_job()
        finally:
            self._kill_leader()

    def _watch(self) -> None:
        done = False
        try:
            self.enforce()
            while not self._stopped.wait(POLL):
                self.enforce()
            done = True
        except (OSError, ValueError) as e:
            done = True
            self._fail(e)
        finally:
            if not done:
                self._fail(sys.exc_info()[1])

    def _live(self) -> dict[int, _proctree.Process]:
        """Reap adopted orphans that exited and return the job's other processes."""
        me, procs = os.getpid(), _proctree.processes()
        job = {pid: procs[pid] for pid in _proctree.descendants([me], procs)}
        for pid, proc in job.items():
            if proc.zombie and proc.parent == me and pid != self.leader:
                with contextlib.suppress(ChildProcessError):
                    os.waitpid(pid, os.WNOHANG)
        return {pid: proc for pid, proc in job.items() if not proc.zombie}

    def enforce(self) -> None:
        job = self._live()
        used = sum(proc.rss for proc in job.values())
        if used > self.claim:
            used = _proctree.non_reclaimable(job, job)
        self.peak = max(self.peak, used)
        if used > self.claim:
            self.oom_killed = True
            self.kill_job()

    def job_pids(self) -> set[int]:
        return set(self._live())

    def job_populated(self) -> bool:
        return bool(self._live())

    def kill_job(self) -> None:
        """Kill until nothing is left, since a process can fork before it is hit."""
        deadline = time.monotonic() + KILL_WAIT
        while (job := self._live()) and time.monotonic() < deadline:
            _proctree.kill(job)
            time.sleep(0.01)

    def stop(self) -> None:
        self._stopped.set()
        self._thread.join()
        self._close_leader_fd()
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
) -> int:
    """Run argv under a Tree and return memrun's exit status, like _launch.launch."""
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    if prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0):
        fail(125, f"cannot adopt orphans: {os.strerror(ctypes.get_errno())}")
    cmd = ["/bin/sh", "-c", 'exec "$@"', "memrun", *argv]
    env = {"MEMRUN_JOB": unit, "MEMRUN_WATCHDOG_PID": str(os.getpid())}
    proc = start(cmd, env, pass_fds)
    tree = Tree(proc.pid, claim)
    rc = 125
    try:
        rc = wait(proc, tree)
        tree._leader_reaped = True
        if not tree.failed:
            drain(proc, tree)
    except (OSError, ValueError) as e:
        tree.failed = True
        warn(f"watchdog failed: {e}")
    finally:
        tree.stop()
    if tree.failed and not tree.oom_killed:
        fail_rc = rc if rc == -signal.SIGTERM else 125
        return finish(claim, unit, fail_rc, False, tree.peak, None)
    return finish(claim, unit, rc, tree.oom_killed, tree.peak, stats_file)
