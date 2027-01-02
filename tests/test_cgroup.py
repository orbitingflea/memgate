from __future__ import annotations

from pathlib import Path

import pytest
from helpers import M, unit

from memgate import _cgroup


def test_scope_parse_rejects_invalid_units(tmp_path: Path) -> None:
    invalid = (
        "",
        "x.scope",
        unit(1) + "\n",
        "../" + unit(1),
        "Worker-1-00000000.scope",
        "-bad-1-00000000.scope",
        "a" * 33 + "-1-00000000.scope",
    )
    for bad in invalid:
        assert _cgroup.Scope.parse(bad, str(tmp_path)) is None
    scope = _cgroup.Scope.parse(unit(1), str(tmp_path))
    assert scope == _cgroup.Scope(unit(1), str(tmp_path / unit(1)))


def test_scope_non_reclaimable(tmp_path: Path) -> None:
    u = unit(13)
    scope = _cgroup.Scope.parse(u, str(tmp_path))
    assert scope is not None
    scope_dir = tmp_path / u
    job_dir = scope_dir / "job"
    job_dir.mkdir(parents=True)
    (scope_dir / "memory.stat").write_text(f"active_anon {208 * M}\nfile {9 * M}\n")
    (job_dir / "memory.stat").write_text(f"active_anon {200 * M}\nfile {5 * M}\n")

    assert scope.non_reclaimable() == 208 * M

    (scope_dir / "memory.stat").write_text("active_anon bad\n")
    assert scope.non_reclaimable() == 0

    (scope_dir / "memory.stat").unlink()
    assert scope.non_reclaimable() == 0


def test_scope_sample_non_reclaimable_reads_plain_scope_once(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    u = unit(14)
    scope = _cgroup.Scope.parse(u, str(tmp_path))
    assert scope is not None
    scope_dir = tmp_path / u
    job_dir = scope_dir / "job"
    job_dir.mkdir(parents=True)
    (scope_dir / "memory.stat").write_text(f"active_anon {208 * M}\nfile {9 * M}\n")
    (job_dir / "memory.stat").write_text(f"active_anon {200 * M}\nfile {5 * M}\n")

    seen: list[str] = []
    real_read = _cgroup.read_non_reclaimable

    def spy(cg_dir: str) -> int:
        seen.append(cg_dir)
        return real_read(cg_dir)

    monkeypatch.setattr(_cgroup, "read_non_reclaimable", spy)

    assert scope.sample_non_reclaimable() == (200 * M, 208 * M)
    assert seen == [str(job_dir), str(scope_dir)]

    seen.clear()
    (job_dir / "memory.stat").unlink()
    assert scope.sample_non_reclaimable() == (208 * M, 208 * M)
    assert seen == [str(job_dir), str(scope_dir)]

    seen.clear()
    (job_dir / "memory.stat").write_text("active_anon bad\n")
    assert scope.sample_non_reclaimable() == (208 * M, 208 * M)
    assert seen == [str(job_dir), str(scope_dir)]

    seen.clear()
    (job_dir / "memory.stat").unlink()
    (scope_dir / "memory.stat").unlink()
    assert scope.sample_non_reclaimable() == (0, 0)
    assert seen == [str(job_dir), str(scope_dir)]


def test_systemctl_returns_none_on_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess

    def hang(*_args: object, **_kwargs: object) -> object:
        raise subprocess.TimeoutExpired(cmd="systemctl", timeout=10.0)

    monkeypatch.setattr(subprocess, "run", hang)
    assert _cgroup.systemctl("status") is None


def test_scope_memory_events(tmp_path: Path) -> None:
    u = unit(15)
    scope = _cgroup.Scope.parse(u, str(tmp_path))
    assert scope is not None
    job_dir = tmp_path / u / "job"
    job_dir.mkdir(parents=True)
    assert scope.memory_events() is None

    (job_dir / "memory.events").write_text(
        "low 0\nhigh 3\nmax 12\noom 1\noom_kill 1\noom_group_kill 1\n"
    )
    assert scope.memory_events() == {
        "low": 0,
        "high": 3,
        "max": 12,
        "oom": 1,
        "oom_kill": 1,
        "oom_group_kill": 1,
    }

    (job_dir / "memory.events").write_text("max bad\n")
    assert scope.memory_events() is None


def test_scope_memory_pressure(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import errno

    u = unit(16)
    scope = _cgroup.Scope.parse(u, str(tmp_path))
    assert scope is not None
    job_dir = tmp_path / u / "job"
    job_dir.mkdir(parents=True)
    assert scope.memory_pressure() is None

    pressure = job_dir / "memory.pressure"
    pressure.write_text(
        "some avg10=1.46 avg60=0.83 avg300=0.67 total=5003843\n"
        "full avg10=0.16 avg60=0.16 avg300=0.19 total=1926352\n"
    )
    assert scope.memory_pressure() == _cgroup.MemoryPressure(5003843, 1926352)

    pressure.write_text(
        "full total=42 avg10=0.00 extra=1\n"
        "other total=999\n"
        "some avg10=0.00 total=100\n"
    )
    assert scope.memory_pressure() == _cgroup.MemoryPressure(100, 42)

    for bad in (
        "",
        "some avg10=0.00 total=10\n",
        "full avg10=0.00 total=10\n",
        "some avg10=0.00\nfull avg10=0.00 total=10\n",
        "some total=abc\nfull total=10\n",
        "some total=-1\nfull total=10\n",
        "some total=10\nfull total=-5\n",
    ):
        pressure.write_text(bad)
        assert scope.memory_pressure() is None

    def raise_opnotsupp(*_args: object, **_kwargs: object) -> object:
        raise OSError(errno.EOPNOTSUPP, "Operation not supported")

    monkeypatch.setattr("builtins.open", raise_opnotsupp)
    assert scope.memory_pressure() is None


def test_scope_populated_and_memory_max(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import errno

    u = unit(17)
    scope = _cgroup.Scope.parse(u, str(tmp_path))
    assert scope is not None
    scope_dir = tmp_path / u
    job_dir = scope_dir / "job"
    assert scope.populated() is False
    assert scope.memory_max() is None

    scope_dir.mkdir()
    (scope_dir / "cgroup.events").write_text("populated 1\nfrozen 0\n")
    (scope_dir / "memory.max").write_text(f"{64 * M}\n")
    assert scope.populated() is True
    assert scope.memory_max() == 64 * M

    job_dir.mkdir()
    (job_dir / "memory.max").write_text("max\n")
    (scope_dir / "memory.max").write_text(f"{72 * M}\n")
    assert scope.memory_max() == 72 * M

    (job_dir / "memory.max").write_text(f"{64 * M}\n")
    assert scope.memory_max() == 64 * M

    (job_dir / "memory.max").write_text("0\n")
    (scope_dir / "memory.max").write_text("max\n")
    assert scope.memory_max() is None

    (scope_dir / "cgroup.events").write_text("populated 0\n")
    assert scope.populated() is False

    (scope_dir / "cgroup.events").write_text("populated bad\n")
    assert scope.populated() is None

    def raise_emfile(*_args: object, **_kwargs: object) -> object:
        raise OSError(errno.EMFILE, "Too many open files")

    monkeypatch.setattr(_cgroup, "read_kv", raise_emfile)
    assert scope.populated() is None


def test_discover_scopes_filters_live_capped_directories(tmp_path: Path) -> None:
    assert _cgroup.discover_scopes(str(tmp_path / "missing")) == {}

    live = tmp_path / unit(21)
    live.mkdir()
    (live / "cgroup.events").write_text("populated 1\n")
    (live / "memory.max").write_text(f"{64 * M}\n")

    empty = tmp_path / unit(22)
    empty.mkdir()
    (empty / "cgroup.events").write_text("populated 0\n")
    (empty / "memory.max").write_text(f"{64 * M}\n")

    uncapped = tmp_path / unit(23)
    uncapped.mkdir()
    (uncapped / "cgroup.events").write_text("populated 1\n")
    (uncapped / "memory.max").write_text("max\n")

    (tmp_path / unit(24)).symlink_to(live)
    (tmp_path / "other.scope").mkdir()

    found = _cgroup.discover_scopes(str(tmp_path))
    assert found == {_cgroup.Scope(unit(21), str(live)): 64 * M}
