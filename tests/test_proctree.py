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


def test_smaps_lazyfree_preserves_shared_anon_and_shmem(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cases = [
        (b"Pss_Anon: 90\nPss_Shmem: 10\nAnonymous: 90\nLazyFree: 40\n", 60),
        (
            b"Pss_Anon: 30\nPss_Shmem: 5\nAnonymous: 65\nShared_Clean: 40\nPss_Dirty: 25\nLazyFree: 40\n",
            30,
        ),
        (
            b"Pss_Anon: 100\nPss_Shmem: 0\nAnonymous: 150\nShared_Clean: 6\nPss_Dirty: 50\nLazyFree: 50\n",
            50,
        ),
        (
            b"Pss_Anon: 100\nPss_Shmem: 0\nAnonymous: 150\nShared_Clean: 0\nLazyFree: 50\n",
            50,
        ),
        (
            b"Pss_Anon: 10\nPss_Shmem: 20\nAnonymous: 10\nPss_Dirty: 0\nLazyFree: 50\n",
            20,
        ),
        (
            b"Pss_Anon: 101\nPss_Shmem: 0\nAnonymous: 101\nPss_Dirty: 0\nLazyFree: 1\n",
            100,
        ),
        (b"Pss_Anon: 30\nPss_Shmem: 5\nLazyFree: 40\n", 35),
    ]
    procs = {1: Process(0, False, 999 * 1024)}
    for payload, expected_kb in cases:
        monkeypatch.setattr(_proctree, "read_bytes", lambda _p, b=payload: b)
        assert _proctree.non_reclaimable({1}, procs) == expected_kb * 1024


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


def test_tagged_by_unit_parses_multiple_units_in_one_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    u1, u2, u3 = unit(1), unit(2), unit(3)
    env_map: dict[str, bytes | Exception] = {
        "10": f"FOO=1\0MEMRUN_JOB={u1}\0BAR=2\0".encode(),
        "11": f"MEMRUN_JOB=\0MEMRUN_JOB={u2}\0".encode(),
        "12": f"MEMRUN_JOB={u1}\0MEMRUN_JOB={u2}\0".encode(),
        "13": f"XMEMRUN_JOB={u1}\0MEMRUN_JOB={u1}.extra\0MEMRUN_JOB={u2}".encode(),
        "14": b"",
        "15": PermissionError(),
    }
    list_calls = 0
    read_pids: list[str] = []

    def fake_listdir(path: str) -> list[str]:
        nonlocal list_calls
        assert path == "/proc"
        list_calls += 1
        return ["self", *env_map]

    def fake_read_environ(pid: str) -> bytes:
        read_pids.append(pid)
        val = env_map[pid]
        if isinstance(val, Exception):
            raise val
        return val

    monkeypatch.setattr(os, "listdir", fake_listdir)
    monkeypatch.setattr(_proctree, "_read_environ", fake_read_environ)

    assert _proctree._tagged_by_unit(()) == {}
    assert list_calls == 0

    got = _proctree._tagged_by_unit((u1, u2, u3))
    assert got == {u1: {10, 12}, u2: {11, 12}, u3: set()}
    assert list_calls == 1
    assert read_pids == ["10", "11", "12", "13", "14", "15"]


def test_sample_jobs_matches_individual_measurement_and_caches_pids(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    u1, u2, u3 = unit(1), unit(2), unit(3)
    j1 = TaggedJob(u1, 100)
    j2 = TaggedJob(u2, 0)
    j3 = TaggedJob(u3, 200)
    procs = {
        100: Process(1, False, 1 * M),
        101: Process(100, False, 10 * M),
        102: Process(101, False, 20 * M),
        200: Process(1, False, 2 * M),
        201: Process(200, False, 30 * M),
        300: Process(1, False, 40 * M),
    }
    env_map = {
        "100": b"",
        "101": b"",
        "102": f"MEMRUN_JOB={u1}\0".encode(),
        "200": b"",
        "201": b"",
        "300": f"MEMRUN_JOB={u2}\0MEMRUN_JOB={u3}\0".encode(),
    }
    smaps = {
        101: b"Pss_Anon: 10240 kB\nPss_Shmem: 0 kB\n",
        102: b"Pss_Anon: 20480 kB\nPss_Shmem: 0 kB\n",
        201: b"Pss_Anon: 30720 kB\nPss_Shmem: 0 kB\n",
        300: b"Pss_Anon: 40960 kB\nPss_Shmem: 0 kB\n",
    }
    smaps_reads: list[int] = []

    monkeypatch.setattr(os, "listdir", lambda _p: list(env_map))
    monkeypatch.setattr(_proctree, "_read_environ", env_map.__getitem__)
    monkeypatch.setattr(_proctree, "processes", lambda: procs)

    def fake_smaps(pid: int) -> bytes:
        smaps_reads.append(pid)
        return smaps[pid]

    monkeypatch.setattr(_proctree, "_read_smaps_rollup", fake_smaps)

    assert _proctree.sample_jobs([], []) == ([], [])

    jobs_used, scopes_used = _proctree.sample_jobs([j1, j2], [j3])
    assert jobs_used == [30 * M, 40 * M]
    assert scopes_used == [30 * M, 40 * M, 40 * M]
    assert sorted(smaps_reads) == [101, 102, 300]

    assert [j.sample_non_reclaimable()[0] for j in (j1, j2)] == jobs_used
    assert j3.non_reclaimable() == scopes_used[-1]


def test_watchdog_admission_batches_proc_scans_for_budget_and_dying(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from memgate._admission import KILL_WINDOW

    now = [100.0]
    adm = Admission(
        "100M",
        limits=lambda: (1000 * M, 1000 * M),
        clock=lambda: now[0],
        mono_clock=lambda: now[0],
        watchdog=True,
    )
    pid = os.getpid()
    jobs = [
        adm.submit(f"j{i}", 64 * M, f"batch-{pid}-{i:08x}.scope", 999990 + i)
        for i in range(1, 8)
    ]
    assert len(adm.step()) == 7
    for job in jobs[4:]:
        adm.release(job)
    assert len(adm.running) == 4 and len(adm.dying) == 3

    proc_calls = 0
    tag_calls = 0
    real_processes = _proctree.processes
    real_tagged = _proctree._tagged_by_unit

    def spy_processes() -> dict[int, Process]:
        nonlocal proc_calls
        proc_calls += 1
        return real_processes()

    def spy_tagged(units: object) -> dict[str, set[int]]:
        nonlocal tag_calls
        tag_calls += 1
        assert isinstance(units, (set, tuple, list))
        return real_tagged(units)

    monkeypatch.setattr(_proctree, "processes", spy_processes)
    monkeypatch.setattr(_proctree, "_tagged_by_unit", spy_tagged)

    adm.budget()
    assert proc_calls == 2 and tag_calls == 2

    proc_calls = tag_calls = 0
    st = adm.status()
    assert proc_calls == 2 and tag_calls == 2
    assert len(st["running"]) == 4 and st["dying"] == 3

    proc_calls = tag_calls = 0
    assert adm.step() == []
    assert tag_calls == 1 and proc_calls == 0
    assert len(adm.dying) == 3

    now[0] += KILL_WINDOW
    proc_calls = tag_calls = 0
    assert adm.step() == []
    assert tag_calls == 1 and proc_calls == 0
    assert not adm.dying


@pytest.mark.parametrize("use_pidfd", [True, False])
def test_kill_jobs_kills_multiple_jobs_in_one_pass_and_spares_unrelated(
    monkeypatch: pytest.MonkeyPatch, use_pidfd: bool
) -> None:
    if use_pidfd and not _proctree._pidfd_supported():
        pytest.skip("needs pidfd")
    monkeypatch.setattr(_proctree, "_pidfd_supported", lambda: use_pidfd)

    pid = os.getpid()
    j1 = TaggedJob(f"kill-{pid}-00000001.scope", pid)
    j2 = TaggedJob(f"kill-{pid}-00000002.scope", pid)
    spawn = (
        "import subprocess, sys, time; "
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], env={}); "
        "print(p.pid, flush=True); "
        "time.sleep(60)"
    )
    sleep_cmd = [sys.executable, "-c", "import time; time.sleep(60)"]
    with (
        running(
            [sys.executable, "-c", spawn],
            env={**os.environ, "MEMRUN_JOB": j1.unit},
            text=True,
            stdout=subprocess.PIPE,
        ) as p1,
        running(sleep_cmd, env={**os.environ, "MEMRUN_JOB": j2.unit}) as p2,
        running(sleep_cmd) as unrelated,
    ):
        assert p1.stdout is not None
        child_pid = int(p1.stdout.readline().strip())
        proc_calls = 0
        tag_calls = 0
        real_processes = _proctree.processes
        real_tagged = _proctree._tagged_by_unit

        def spy_processes() -> dict[int, Process]:
            nonlocal proc_calls
            proc_calls += 1
            return real_processes()

        def spy_tagged(units: object) -> dict[str, set[int]]:
            nonlocal tag_calls
            tag_calls += 1
            assert isinstance(units, (set, tuple, list))
            return real_tagged(units)

        monkeypatch.setattr(_proctree, "processes", spy_processes)
        monkeypatch.setattr(_proctree, "_tagged_by_unit", spy_tagged)

        _proctree.kill_jobs([j1, j2])
        assert tag_calls == 1 and proc_calls == 1
        assert p1.wait(timeout=5) == -9
        assert p2.wait(timeout=5) == -9
        _wait_until(
            lambda: child_pid not in (procs := _proctree.processes())
            or procs[child_pid].zombie
        )
        time.sleep(0.05)
        assert unrelated.poll() is None


def test_kill_jobs_without_pidfd_deduplicates_overlapping_pids(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    u1, u2 = f"dup-{os.getpid()}-00000001.scope", f"dup-{os.getpid()}-00000002.scope"
    j1, j2 = TaggedJob(u1, 1), TaggedJob(u2, 2)
    procs = {
        10: Process(1, False, 0),
        11: Process(10, False, 0),
        12: Process(11, False, 0),
    }
    killed: list[int] = []
    monkeypatch.setattr(_proctree, "_pidfd_supported", lambda: False)
    monkeypatch.setattr(_proctree, "_tagged_by_unit", lambda _u: {u1: {10}, u2: {11}})
    monkeypatch.setattr(_proctree, "processes", lambda: procs)
    monkeypatch.setattr(_proctree, "kill", lambda pids: killed.extend(pids))

    _proctree.kill_jobs([j1, j2])
    assert sorted(killed) == [10, 11, 12]
