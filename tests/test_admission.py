from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from helpers import M, unit, write_stat

from memgate import _cgroup
from memgate._admission import KILL_WINDOW, REFUSE_GRACE, Admission, Job


class Host:
    """An Admission over a fake machine with 1000M total and a 100M reserve."""

    def __init__(self, slice_dir: Path) -> None:
        self.slice_dir = slice_dir
        self.total = self.avail = 1000 * M
        self.wall, self.mono = 5000.0, 100.0
        self.on_limits: Callable[[], None] = lambda: None
        self.admission = Admission(
            "100M",
            str(slice_dir),
            self._limits,
            clock=lambda: self.wall,
            mono_clock=lambda: self.mono,
        )

    def _limits(self) -> tuple[int, int]:
        self.on_limits()
        return self.total, self.avail

    def submit(self, n: int, mem: int) -> Job:
        return self.admission.submit(f"j{n}", mem * M, unit(n), n)

    def step(self) -> list[tuple[str, str]]:
        return [(job.name, ev["event"]) for job, ev in self.admission.step()]

    def run(self, n: int, mem: int) -> Job:
        job = self.submit(n, mem)
        assert self.step() == [(f"j{n}", "admitted")]
        return job

    def scope(self, n: int) -> Path:
        return self.slice_dir / unit(n)


@pytest.fixture
def host(tmp_path: Path) -> Host:
    return Host(tmp_path)


def test_admits_in_fifo_order(host: Host) -> None:
    first = host.run(1, 600)
    host.submit(2, 400)
    host.submit(3, 16)
    assert host.step() == []
    host.admission.release(first)
    assert host.step() == [("j2", "admitted"), ("j3", "admitted")]


def test_impossible_claim_is_refused_from_anywhere_in_the_queue(host: Host) -> None:
    host.run(1, 600)
    host.submit(2, 400)
    host.submit(3, 901)
    [(job, event)] = host.admission.step()
    assert job.name == "j3"
    assert event == {"event": "refused", "max_claim": 900 * M, "reserve": 100 * M}
    assert [job.name for job in host.admission.queue] == ["j2"]


@pytest.mark.parametrize("mem", [True, None, 1.5, 16 * M - 1])
def test_bad_size_is_rejected(host: Host, mem: Any) -> None:
    with pytest.raises(ValueError):
        host.admission.submit("", mem, unit(1), 1)


def test_bad_unit_is_rejected(host: Host) -> None:
    with pytest.raises(ValueError):
        host.admission.submit("", 64 * M, "x.scope", 1)


def test_unit_is_reusable_only_after_its_kill_window(host: Host) -> None:
    job = host.run(1, 64)
    with pytest.raises(ValueError):
        host.submit(1, 64)
    host.admission.release(job)
    with pytest.raises(ValueError):
        host.submit(1, 64)
    host.mono += KILL_WINDOW
    host.step()
    host.run(1, 64)


def test_released_scope_is_killed_even_if_it_appears_late(host: Host) -> None:
    host.admission.release(host.run(1, 64))
    host.scope(1).mkdir()
    kill = host.scope(1) / "cgroup.kill"
    host.step()
    assert not kill.exists()
    kill.touch()
    host.step()
    assert kill.read_text() == "1"


def test_queued_release_kills_nothing(host: Host) -> None:
    host.run(1, 600)
    waiting = host.submit(2, 400)
    host.step()
    host.admission.release(waiting)
    assert not host.admission.queue and not host.admission.dying


def test_used_memory_is_not_counted_twice(host: Host) -> None:
    host.run(1, 500)
    host.avail = 300 * M
    write_stat(host.scope(1), 200 * M)
    b = host.admission.budget()
    assert (b.unused_claims, b.max_claim) == (300 * M, 400 * M)


def test_keeper_memory_counts_for_max_claim_only(host: Host) -> None:
    host.run(1, 500)
    host.avail = 300 * M
    write_stat(host.scope(1), 208 * M)
    write_stat(host.scope(1) / "job", 200 * M)
    b = host.admission.budget()
    assert (b.unused_claims, b.max_claim) == (300 * M, 408 * M)


def test_job_growing_while_memory_is_read_gets_no_credit(host: Host) -> None:
    host.run(1, 600)
    host.avail = 600 * M
    host.on_limits = lambda: write_stat(host.scope(1), 400 * M)
    b = host.admission.budget()
    assert (b.unused_claims, b.max_claim) == (600 * M, 900 * M)


def test_dying_memory_keeps_the_head_queued(host: Host) -> None:
    host.admission.release(host.run(1, 400))
    write_stat(host.scope(1), 400 * M)
    host.avail = 400 * M
    host.on_limits = lambda: (host.scope(1) / "memory.stat").unlink(missing_ok=True)
    assert host.admission.budget().max_claim == 700 * M
    write_stat(host.scope(1), 400 * M)
    job = host.submit(2, 500)
    assert host.step() == [] and job.unfit_since is None


def test_reserve_above_shrunk_total_admits_nothing(host: Host) -> None:
    host.total = host.avail = 90 * M
    b = host.admission.budget()
    assert (b.reserve, b.max_claim) == (90 * M, 0)


def test_short_memory_dips_do_not_refuse_the_head(host: Host) -> None:
    host.run(1, 300)
    host.submit(2, 500)
    host.submit(3, 100)
    for avail in (500, 700, 500):
        host.avail = avail * M
        assert host.step() == []
        host.mono += REFUSE_GRACE - 1
    host.avail = 1000 * M
    assert host.step() == [("j2", "admitted"), ("j3", "admitted")]


def test_lasting_memory_loss_refuses_the_head(host: Host) -> None:
    host.run(1, 200)
    write_stat(host.scope(1), 100 * M)
    host.avail = 400 * M
    host.submit(2, 500)
    host.submit(3, 100)
    assert host.step() == []
    host.mono += REFUSE_GRACE
    assert host.step() == [("j2", "refused"), ("j3", "admitted")]


def test_status_times_survive_a_wall_clock_jump(host: Host) -> None:
    host.run(1, 600)
    host.submit(2, 400)
    host.mono += 10
    host.wall -= 1000
    st = host.admission.status()
    assert st["now"] == host.wall and st["mem_total"] == 1000 * M
    j1 = {"name": "j1", "mem": 600 * M, "unit": unit(1)}
    j2 = {"name": "j2", "mem": 400 * M, "unit": unit(2)}
    then = host.wall - 10
    assert st["running"] == [{**j1, "queued_at": then, "started_at": then, "used": 0}]
    assert st["queued"] == [{**j2, "queued_at": then, "started_at": None}]


def test_step_reuses_one_budget_snapshot_across_burst_admissions(host: Host) -> None:
    calls = 0

    def count() -> None:
        nonlocal calls
        calls += 1

    host.on_limits = count
    for n, mem in ((1, 300), (2, 300), (3, 300), (4, 100)):
        host.submit(n, mem)
    assert host.step() == [("j1", "admitted"), ("j2", "admitted"), ("j3", "admitted")]
    assert [job.name for job in host.admission.queue] == ["j4"]
    assert calls == 1
    host.admission.release(host.admission.queue[0])
    assert host.step() == []
    assert calls == 1


def test_step_reuses_one_budget_snapshot_across_refusals(host: Host) -> None:
    calls = 0

    def count() -> None:
        nonlocal calls
        calls += 1

    host.run(1, 200)
    write_stat(host.scope(1), 100 * M)
    host.avail = 400 * M
    host.submit(2, 500)
    host.submit(3, 100)
    host.submit(4, 150)
    assert host.step() == []
    host.mono += REFUSE_GRACE
    host.submit(5, 901)
    host.submit(6, 950)
    host.on_limits = count
    events = host.admission.step()
    refused = {"event": "refused", "max_claim": 400 * M, "reserve": 100 * M}
    assert [(job.name, ev) for job, ev in events] == [
        ("j5", refused),
        ("j6", refused),
        ("j2", refused),
        ("j3", {"event": "admitted"}),
    ]
    assert [job.name for job in host.admission.queue] == ["j4"]
    assert calls == 1
    assert events[0][1] is not events[1][1]


def test_budget_reads_plain_running_scope_once_per_sample(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    host.run(1, 500)
    host.admission.release(host.run(2, 200))
    write_stat(host.scope(1), 120 * M)
    write_stat(host.scope(2), 80 * M)
    host.avail = 300 * M

    seen: list[str] = []
    real_read = _cgroup.read_non_reclaimable

    def spy(cg_dir: str) -> int:
        seen.append(cg_dir)
        return real_read(cg_dir)

    monkeypatch.setattr(_cgroup, "read_non_reclaimable", spy)
    b = host.admission.budget()
    assert (b.unused_claims, b.max_claim) == (380 * M, 400 * M)
    assert seen.count(str(host.scope(1))) == 2
    assert seen.count(str(host.scope(2))) == 2


def test_madv_free_is_not_double_credited_and_sock_prevents_false_refusal(
    host: Host,
) -> None:
    host.run(1, 600)
    host.scope(1).mkdir(exist_ok=True)
    (host.scope(1) / "memory.stat").write_text(
        f"anon {600 * M}\nactive_anon 0\ninactive_anon 0\ninactive_file {600 * M}\n"
    )
    host.submit(2, 600)
    assert host.step() == []

    (host.scope(1) / "memory.stat").write_text(
        f"active_anon 0\nunevictable {100 * M}\nsock {200 * M}\n"
    )
    host.avail = 700 * M
    host.mono += REFUSE_GRACE
    host.admission.queue[0].mem = 800 * M
    assert host.step() == [] and host.admission.queue[0].unfit_since is None


def test_admission_default_limits_follow_slice_or_self_cgroup(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from memgate import common

    meminfo = tmp_path / "meminfo"
    meminfo.write_text(f"MemTotal: {1000 * 1024} kB\nMemAvailable: {900 * 1024} kB\n")
    root = tmp_path / "cgroup"
    user_slice = root / "user.slice" / "user-1000.slice"
    slice_dir = user_slice / "user@1000.service" / "memgate.slice"
    daemon_cg = root / "system.slice" / "memgated.service"
    user_slice.mkdir(parents=True)
    daemon_cg.mkdir(parents=True)
    (user_slice / "memory.max").write_text(f"{300 * M}\n")
    write_stat(user_slice, 50 * M)
    (daemon_cg / "memory.max").write_text(f"{80 * M}\n")
    write_stat(daemon_cg, 10 * M)
    self_cg = tmp_path / "self_cgroup"
    self_cg.write_text("0::/system.slice/memgated.service\n")

    monkeypatch.setattr(common, "MEMINFO", str(meminfo))
    monkeypatch.setattr(common, "CGROUP_ROOT", str(root))
    monkeypatch.setattr(common, "SELF_CGROUP", str(self_cg))

    systemd_adm = Admission("0%", str(slice_dir))
    sb = systemd_adm.budget()
    assert (sb.mem_total, sb.mem_available) == (300 * M, 250 * M)

    watchdog_adm = Admission("0%", str(slice_dir), watchdog=True)
    wb = watchdog_adm.budget()
    assert (wb.mem_total, wb.mem_available) == (80 * M, 70 * M)


def test_status_reports_mode_admissible_dying_and_metrics(
    host: Host, tmp_path: Path
) -> None:
    st0 = host.admission.status()
    assert st0["mode"] == "systemd"
    assert st0["admissible"] == 900 * M
    assert st0["dying"] == 0
    assert st0["metrics"] == {
        "admitted": 0,
        "refused": 0,
        "released": 0,
        "cancelled": 0,
        "wait_seconds_total": 0.0,
        "max_queue_depth": 0,
        "uptime_seconds": 0.0,
    }

    j1 = host.run(1, 600)
    host.submit(2, 400)
    j3 = host.submit(3, 200)
    host.submit(4, 950)
    assert host.step() == [("j4", "refused")]
    assert host.admission.status()["admissible"] == 300 * M

    host.mono += 4.0
    host.admission.release(j3)
    host.admission.release(j1)
    assert host.admission.status()["dying"] == 1
    assert host.step() == [("j2", "admitted")]

    host.mono += KILL_WINDOW
    assert host.step() == []
    host.avail = 300 * M
    host.submit(5, 500)
    assert host.step() == []
    host.mono += REFUSE_GRACE
    assert host.step() == [("j5", "refused")]
    st = host.admission.status()
    assert st["dying"] == 0
    assert st["metrics"] == {
        "admitted": 2,
        "refused": 2,
        "released": 1,
        "cancelled": 1,
        "wait_seconds_total": 4.0,
        "max_queue_depth": 2,
        "uptime_seconds": 4.0 + KILL_WINDOW + REFUSE_GRACE,
    }
    assert st["metrics"]["admitted"] == st["metrics"]["released"] + len(st["running"])
    assert (
        5
        == len(st["queued"])
        + st["metrics"]["admitted"]
        + st["metrics"]["refused"]
        + st["metrics"]["cancelled"]
    )

    wd = Admission(
        "100M",
        str(tmp_path),
        lambda: (1000 * M, 1000 * M),
        clock=lambda: 10.0,
        mono_clock=lambda: 10.0,
        watchdog=True,
    )
    assert wd.status()["mode"] == "watchdog"


def _make_scope(
    slice_dir: Path,
    n: int,
    mem_max: int | str,
    used: int,
    *,
    populated: int = 1,
    split_max: int | str | None = None,
    keep_used: int = 0,
) -> Path:
    d = slice_dir / unit(n)
    d.mkdir(parents=True, exist_ok=True)
    (d / "cgroup.events").write_text(f"populated {populated}\n")
    (d / "memory.max").write_text(f"{mem_max}\n")
    write_stat(d, used + keep_used)
    if split_max is not None:
        job = d / "job"
        job.mkdir(exist_ok=True)
        (job / "memory.max").write_text(f"{split_max}\n")
        write_stat(job, used)
    return d


def test_recovers_surviving_plain_and_split_scopes_and_prunes_on_exit(
    tmp_path: Path,
) -> None:
    d1 = _make_scope(tmp_path, 1, 400 * M, 100 * M)
    _make_scope(tmp_path, 2, 308 * M, 200 * M, split_max=300 * M, keep_used=8 * M)
    _make_scope(tmp_path, 3, 208 * M, 0, split_max="max")
    _make_scope(tmp_path, 4, 100 * M, 50 * M, populated=0)
    _make_scope(tmp_path, 5, "max", 50 * M)
    (tmp_path / "not-a-scope").mkdir()
    (tmp_path / unit(6)).symlink_to(d1)

    avail = 692 * M
    now = [100.0]
    adm = Admission(
        "100M",
        str(tmp_path),
        limits=lambda: (1000 * M, avail),
        clock=lambda: now[0],
        mono_clock=lambda: now[0],
    )
    assert [(s.unit, c) for s, c in adm.surviving.items()] == [
        (unit(1), 400 * M),
        (unit(2), 300 * M),
        (unit(3), 208 * M),
    ]
    b = adm.budget()
    assert b.unused_claims == (300 + 100 + 208) * M
    assert b.max_claim == 900 * M

    with pytest.raises(ValueError):
        adm.submit("dup", 64 * M, unit(1), 1)

    waiting = adm.submit("j7", 300 * M, unit(7), 7)
    assert adm.step() == []
    assert waiting.unfit_since is None

    (d1 / "cgroup.events").write_text("populated 0\n")
    (tmp_path / unit(2) / "cgroup.events").write_text("populated 0\n")
    (tmp_path / unit(3) / "cgroup.events").write_text("populated 0\n")
    avail = 1000 * M
    assert [(j.name, ev["event"]) for j, ev in adm.step()] == [("j7", "admitted")]
    assert not adm.surviving
    assert adm.status()["surviving"] == []


def test_surviving_scope_prevents_over_admission_and_false_refusal(
    tmp_path: Path,
) -> None:
    d1 = _make_scope(tmp_path, 1, 600 * M, 100 * M)
    avail = [900 * M]
    now = [100.0]
    adm = Admission(
        "100M",
        str(tmp_path),
        limits=lambda: (1000 * M, avail[0]),
        clock=lambda: now[0],
        mono_clock=lambda: now[0],
    )
    j2 = adm.submit("j2", 400 * M, unit(2), 2)
    assert adm.step() == []
    assert j2.unfit_since is None

    write_stat(d1, 550 * M)
    avail[0] = 450 * M
    now[0] += REFUSE_GRACE + 1.0
    assert adm.step() == []
    assert j2.unfit_since is None

    st = adm.status()
    assert st["surviving"] == [{"unit": unit(1), "mem": 600 * M, "used": 550 * M}]
    assert st["unused_claims"] == 50 * M
    assert st["max_claim"] == 900 * M

    (d1 / "cgroup.events").write_text("populated 0\n")
    avail[0] = 1000 * M
    assert adm.status()["surviving"] == []
    assert [(j.name, ev["event"]) for j, ev in adm.step()] == [("j2", "admitted")]


def test_surviving_scope_growing_during_budget_gets_no_credit(tmp_path: Path) -> None:
    d1 = _make_scope(tmp_path, 1, 600 * M, 0)
    avail = 600 * M

    def limits() -> tuple[int, int]:
        write_stat(d1, 400 * M)
        return 1000 * M, avail

    adm = Admission("100M", str(tmp_path), limits=limits)
    b = adm.budget()
    assert (b.unused_claims, b.max_claim) == (600 * M, 900 * M)


def test_transient_read_error_does_not_prune_surviving_scope(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import errno

    d1 = _make_scope(tmp_path, 1, 600 * M, 100 * M)
    adm = Admission(
        "100M",
        str(tmp_path),
        limits=lambda: (1000 * M, 900 * M),
    )
    assert len(adm.surviving) == 1

    real_read_kv = _cgroup.read_kv

    def fail_emfile(_path: str) -> dict[str, int]:
        raise OSError(errno.EMFILE, "Too many open files")

    monkeypatch.setattr(_cgroup, "read_kv", fail_emfile)
    adm.submit("j2", 600 * M, unit(2), 2)
    assert adm.step() == []
    assert len(adm.surviving) == 1

    monkeypatch.setattr(_cgroup, "read_kv", real_read_kv)
    (d1 / "cgroup.events").unlink()
    assert [(j.name, ev["event"]) for j, ev in adm.step()] == [("j2", "admitted")]
    assert not adm.surviving


def test_watchdog_mode_skips_cgroup_recovery(tmp_path: Path) -> None:
    _make_scope(tmp_path, 1, 400 * M, 100 * M)
    adm = Admission(
        "100M",
        str(tmp_path),
        limits=lambda: (1000 * M, 900 * M),
        watchdog=True,
    )
    assert not adm.surviving
    adm.recover()
    assert not adm.surviving


def test_status_reports_per_job_used_memory_without_extra_reads(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _make_scope(tmp_path, 9, 200 * M, 40 * M)
    adm = Admission("100M", str(tmp_path), lambda: (1000 * M, 960 * M))
    j1 = adm.submit("plain", 300 * M, unit(1), 1)
    j2 = adm.submit("split", 400 * M, unit(2), 2)
    admitted = adm.step()
    assert [ev["event"] for _, ev in admitted] == ["admitted", "admitted"]
    assert admitted[0][1] is not admitted[1][1]
    adm.submit("waiting", 400 * M, unit(3), 3)
    write_stat(tmp_path / unit(1), 120 * M)
    write_stat(tmp_path / unit(2), 208 * M)
    write_stat(tmp_path / unit(2) / "job", 200 * M)

    seen: list[str] = []
    real_read = _cgroup.read_non_reclaimable

    def spy(cg_dir: str) -> int:
        seen.append(cg_dir)
        return real_read(cg_dir)

    monkeypatch.setattr(_cgroup, "read_non_reclaimable", spy)
    st = adm.status()
    assert [(j["name"], j["mem"], j["used"]) for j in st["running"]] == [
        ("plain", 300 * M, 120 * M),
        ("split", 400 * M, 200 * M),
    ]
    assert st["surviving"] == [{"unit": unit(9), "mem": 200 * M, "used": 40 * M}]
    assert "used" not in st["queued"][0]
    active = [*st["running"], *st["surviving"]]
    assert sum(max(0, j["mem"] - j["used"]) for j in active) == st["unused_claims"]
    assert seen.count(str(tmp_path / unit(1))) == 2
    assert seen.count(str(tmp_path / unit(2) / "job")) == 2
    assert seen.count(str(tmp_path / unit(9))) == 2
    assert j1 in adm.running and j2 in adm.running


def test_status_used_matches_bracketed_min_on_growing_job(host: Host) -> None:
    host.run(1, 600)
    host.avail = 600 * M
    host.on_limits = lambda: write_stat(host.scope(1), 400 * M)
    st = host.admission.status()
    assert st["running"][0]["used"] == 0
    assert st["unused_claims"] == 600 * M
