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
    assert _proctree.descendants([0, -1], procs) == set()


def test_descendants_exclude_roots_under_cycles_and_non_positive_pids() -> None:
    cyclic = {
        0: Process(5, False, 0),
        -2: Process(5, False, 0),
        5: Process(6, False, 0),
        6: Process(5, False, 0),
        7: Process(6, False, 0),
    }
    assert _proctree.descendants([5], cyclic) == {6, 7}
    self_loop = {5: Process(5, False, 0), 6: Process(5, False, 0)}
    assert _proctree.descendants([5], self_loop) == {6}


def test_zero_peer_pid_does_not_measure_unrelated_processes() -> None:
    job = TaggedJob(unit(os.getpid()), 0)
    assert job.sample_non_reclaimable() == (0, 0)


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


def test_smaps_without_pss_fields_falls_back_to_rss(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payloads = {
        "/proc/1/smaps_rollup": b"0-1 ---p 0 0:0 0 [rollup]\nRss: 500 kB\nPss: 400 kB\n",
        "/proc/2/smaps_rollup": b"0-1 ---p 0 0:0 0 [rollup]\nPss_Anon: 100 kB\n",
        "/proc/3/smaps_rollup": b"",
    }
    monkeypatch.setattr(_proctree, "read_bytes", payloads.__getitem__)
    procs = {
        1: Process(0, False, 5 * M),
        2: Process(0, False, 7 * M),
        3: Process(0, False, 9 * M),
    }
    assert _proctree.non_reclaimable(procs, procs) == 12 * M


def test_smaps_rollup_supported(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _proctree.smaps_rollup_supported() is True
    monkeypatch.setattr(
        _proctree, "read_bytes", lambda _p: b"Pss_Anon: 1 kB\nPss_Shmem: 0 kB\n"
    )
    assert _proctree.smaps_rollup_supported() is True
    monkeypatch.setattr(_proctree, "read_bytes", lambda _p: b"Rss: 1 kB\n")
    assert _proctree.smaps_rollup_supported() is False

    def missing(_p: str) -> bytes:
        raise FileNotFoundError

    monkeypatch.setattr(_proctree, "read_bytes", missing)
    assert _proctree.smaps_rollup_supported() is False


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


ZOMBIE_LEADER = """
import ctypes, sys, threading, time
mb = int(sys.argv[1])
ready = threading.Event()
def worker():
    buf = bytearray(mb << 20)
    for i in range(0, len(buf), 4096):
        buf[i] = 1
    ready.set()
    time.sleep(60)
threading.Thread(target=worker).start()
ready.wait()
print("ready", flush=True)
ctypes.CDLL(None).pthread_exit(None)
"""


def test_zombie_leader_with_live_worker_thread_is_measured_and_killed() -> None:
    job = TaggedJob(unit(os.getpid()), os.getpid())
    env = {**os.environ, "MEMRUN_JOB": job.unit}
    cmd = [sys.executable, "-c", ZOMBIE_LEADER, "30"]
    with running(cmd, env=env, text=True, stdout=subprocess.PIPE) as proc:
        assert proc.stdout is not None
        assert proc.stdout.readline().strip() == "ready"
        _wait_until(
            lambda: b"\nState:\tZ" in _proctree.read_bytes(f"/proc/{proc.pid}/status")
        )
        procs = _proctree.processes()
        assert proc.pid in procs
        assert not procs[proc.pid].zombie
        assert procs[proc.pid].rss > 20 * M
        assert _proctree.non_reclaimable({proc.pid}, procs) > 20 * M
        assert job.non_reclaimable() > 20 * M
        job.kill()
        assert proc.wait(timeout=5) == -9
        assert job.non_reclaimable() == 0


ZOMBIE_LEADER_GROW = """
import ctypes, os, sys, threading, time
mb = int(sys.argv[1])
def worker():
    pid = os.getpid()
    while b"\\nState:\\tZ" not in open(f"/proc/{pid}/status", "rb").read():
        time.sleep(0.01)
    buf = bytearray(mb << 20)
    for i in range(0, len(buf), 4096):
        buf[i] = 1
    time.sleep(60)
threading.Thread(target=worker).start()
ctypes.CDLL(None).pthread_exit(None)
"""


def test_watchdog_enforces_limit_when_leader_thread_exits() -> None:
    runner = (
        "import sys; from memgate import _watchdog; "
        f"sys.exit(_watchdog.launch({48 * M}, {unit(os.getpid())!r}, sys.argv[1:]))"
    )
    res = subprocess.run(
        [sys.executable, "-c", runner, sys.executable, "-c", ZOMBIE_LEADER_GROW, "96"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert res.returncode == 99
    assert "MemoryMax" in res.stderr


def test_read_environ_falls_back_on_empty_or_exiting_sibling(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payloads: dict[str, bytes | Exception] = {
        "/proc/100/environ": b"",
        "/proc/100/status": b"Name:\tapp\nState:\tZ (zombie)\nThreads:\t3\n",
        "/proc/100/task/101/environ": PermissionError(),
        "/proc/100/task/102/environ": b"MEMRUN_JOB=job-1-deadbeef.scope\0",
    }

    def fake_read(path: str) -> bytes:
        val = payloads[path]
        if isinstance(val, Exception):
            raise val
        return val

    monkeypatch.setattr(_proctree, "read_bytes", fake_read)
    monkeypatch.setattr(_proctree, "_other_tids", lambda _pid: ["101", "102"])
    assert _proctree._read_environ("100") == b"MEMRUN_JOB=job-1-deadbeef.scope\0"


@pytest.mark.skipif(not _proctree._pidfd_supported(), reason="needs pidfd")
def test_tagged_job_kill_ignores_reused_root_pid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    job = TaggedJob(unit(os.getpid()), os.getpid())
    with running([sys.executable, "-c", "import time; time.sleep(60)"]) as unrelated:
        monkeypatch.setattr(TaggedJob, "_tagged", lambda _self: {unrelated.pid})
        job.kill()
        time.sleep(0.05)
        assert unrelated.poll() is None


@pytest.mark.skipif(not _proctree._pidfd_supported(), reason="needs pidfd")
def test_tagged_job_kill_ignores_reused_descendant_pid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    job = TaggedJob(unit(os.getpid()), os.getpid())
    env = {**os.environ, "MEMRUN_JOB": job.unit}
    sleep_cmd = [sys.executable, "-c", "import time; time.sleep(60)"]
    with (
        running(sleep_cmd, env=env) as target,
        running(sleep_cmd) as unrelated,
    ):
        real_processes = _proctree.processes

        def spoofed() -> dict[int, Process]:
            procs = real_processes()
            procs[unrelated.pid] = Process(target.pid, False, 0)
            return procs

        monkeypatch.setattr(_proctree, "processes", spoofed)
        job.kill()
        assert target.wait(timeout=5) == -9
        time.sleep(0.05)
        assert unrelated.poll() is None


def test_tagged_job_kill_reaches_cleared_env_descendant() -> None:
    job = TaggedJob(unit(os.getpid()), os.getpid())
    env = {**os.environ, "MEMRUN_JOB": job.unit}
    spawn = (
        "import subprocess, sys, time; "
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], env={}); "
        "print(p.pid, flush=True); "
        "time.sleep(60)"
    )
    with running(
        [sys.executable, "-c", spawn], env=env, text=True, stdout=subprocess.PIPE
    ) as parent:
        assert parent.stdout is not None
        child_pid = int(parent.stdout.readline().strip())
        job.kill()
        assert parent.wait(timeout=5) == -9
        _wait_until(
            lambda: child_pid not in (procs := _proctree.processes())
            or procs[child_pid].zombie
        )


def test_tagged_job_kill_falls_back_when_pidfd_send_signal_denied(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def deny(_fd: int, _sig: int) -> None:
        raise PermissionError

    monkeypatch.setattr(_proctree.signal, "pidfd_send_signal", deny, raising=False)
    assert _proctree._pidfd_supported() is False
    job = TaggedJob(unit(os.getpid()), os.getpid())
    env = {**os.environ, "MEMRUN_JOB": job.unit}
    with running([sys.executable, "-c", "import time; time.sleep(60)"], env=env) as p:
        job.kill()
        assert p.wait(timeout=5) == -9
