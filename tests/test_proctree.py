from __future__ import annotations

import os
import subprocess
import sys
import time
from collections.abc import Callable, Iterator

import pytest
from helpers import M, running, unit

from memgate import _proctree
from memgate._admission import Admission
from memgate._proctree import Process, TaggedJob

SHARE = (
    "import os, time\n"
    "b = b'x' * (40 << 20)\n"
    "for _ in range(3):\n"
    "    if not os.fork(): break\n"
    "print(flush=True)\n"
    "time.sleep(60)\n"
)


def _wait_until(done: Callable[[], bool]) -> None:
    deadline = time.monotonic() + 10
    while not done():
        assert time.monotonic() < deadline
        time.sleep(0.02)


@pytest.fixture
def job() -> Iterator[tuple[TaggedJob, subprocess.Popen[str]]]:
    """A tagged job of four processes that share 40M."""
    job = TaggedJob(unit(os.getpid()), os.getpid())
    env = {**os.environ, "MEMRUN_JOB": job.unit}
    cmd = [sys.executable, "-c", SHARE]
    with running(cmd, env=env, text=True, stdout=subprocess.PIPE) as proc:
        assert proc.stdout is not None
        for _ in range(4):
            proc.stdout.readline()
        yield job, proc
        job.kill()


def test_descendants_exclude_roots_and_strangers() -> None:
    procs = {
        pid: Process(parent, False, 0)
        for pid, parent in {1: 0, 5: 1, 6: 5, 7: 6, 8: 1}.items()
    }
    assert _proctree.descendants([5], procs) == {6, 7}
    assert _proctree.descendants([99], procs) == set()


def test_shared_pages_count_once(job: tuple[TaggedJob, subprocess.Popen[str]]) -> None:
    procs = _proctree.processes()
    pids = {job[1].pid} | _proctree.descendants([job[1].pid], procs)
    assert len(pids) == 4
    assert sum(procs[pid].rss for pid in pids) > 160 * M
    used, scope_used = job[0].sample_non_reclaimable()
    assert used == scope_used and 40 * M < used < 100 * M


def test_job_with_a_cleared_environment_is_measured() -> None:
    cmd = [sys.executable, "-c", SHARE]
    with running(cmd, env={}, text=True, stdout=subprocess.PIPE) as proc:
        assert proc.stdout is not None
        for _ in range(4):
            proc.stdout.readline()
        job = TaggedJob(unit(os.getpid()), os.getpid())
        assert job.sample_non_reclaimable()[0] > 40 * M
        assert job.non_reclaimable() == 0
        children = _proctree.descendants([proc.pid], _proctree.processes())
        _proctree.kill({proc.pid, *children})


def test_tagged_job_kill_reaches_every_process(
    job: tuple[TaggedJob, subprocess.Popen[str]],
) -> None:
    pids = {job[1].pid} | _proctree.descendants([job[1].pid], _proctree.processes())
    TaggedJob(unit(2), os.getpid()).kill()
    assert job[1].poll() is None
    job[0].kill()
    job[1].wait(timeout=5)

    def gone() -> bool:
        procs = _proctree.processes()
        return all(pid not in procs or procs[pid].zombie for pid in pids)

    _wait_until(gone)
    assert job[0].non_reclaimable() == 0


def test_unreadable_smaps_falls_back_to_rss(monkeypatch: pytest.MonkeyPatch) -> None:
    def deny(path: str) -> bytes:
        raise ProcessLookupError if "/1/" in path else PermissionError

    monkeypatch.setattr(_proctree, "read_bytes", deny)
    procs = {1: Process(0, False, 5 * M), 2: Process(0, False, 7 * M)}
    assert _proctree.non_reclaimable(procs, procs) == 7 * M


def test_watchdog_admission_counts_tagged_processes(
    job: tuple[TaggedJob, subprocess.Popen[str]],
) -> None:
    limits = (1000 * M, 1000 * M)
    admission = Admission("0%", limits=lambda: limits, watchdog=True)
    with pytest.raises(ValueError, match="unit"):
        admission.submit("bad", 100 * M, "../x", os.getpid())
    claim = admission.submit("job", 300 * M, *job[0])
    assert admission.step() == [(claim, {"event": "admitted", "watchdog": True})]
    assert 200 * M < admission.budget().unused_claims < 260 * M
    admission.release(claim)
    admission.step()
    job[1].wait(timeout=5)
