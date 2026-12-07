from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from memgate import _cgroup

M = 1 << 20


def unit(n: int) -> str:
    return f"memrun-{n}-{n:08x}.scope"


def test_scope_parse_rejects_invalid_units(tmp_path: Path) -> None:
    for bad in ("", ".", "..", "../other", "x.scope", unit(1) + "\n"):
        assert _cgroup.Scope.parse(bad, str(tmp_path)) is None
    scope = _cgroup.Scope.parse(unit(1), str(tmp_path))
    assert scope == _cgroup.Scope(unit(1), str(tmp_path / unit(1)))


def test_scope_memory_peak(tmp_path: Path) -> None:
    u = unit(10)
    scope = _cgroup.Scope.parse(u, str(tmp_path))
    assert scope is not None
    assert scope.memory_peak() is None
    scope_dir = tmp_path / u
    scope_dir.mkdir()
    (scope_dir / "memory.peak").write_text("12345678\n")
    assert scope.memory_peak() == 12345678
    job = scope_dir / "job"
    job.mkdir()
    (job / "memory.peak").write_text("87654321\n")
    assert scope.memory_peak() == 87654321
    (job / "memory.peak").write_text("not-a-number\n")
    assert scope.memory_peak() == 12345678
    (scope_dir / "memory.peak").write_text("not-a-number\n")
    assert scope.memory_peak() is None


def test_scope_oom_killed_does_not_fall_through_from_job(tmp_path: Path) -> None:
    u = unit(12)
    scope = _cgroup.Scope.parse(u, str(tmp_path))
    assert scope is not None
    scope_dir = tmp_path / u
    job_dir = scope_dir / "job"
    job_dir.mkdir(parents=True)

    (scope_dir / "memory.events").write_text("low 0\noom_kill 1\n")
    (job_dir / "memory.events").write_text("low 0\noom_kill 0\n")
    assert not scope.oom_killed()

    (job_dir / "memory.events").write_text("low 0\noom_kill 1\n")
    assert scope.oom_killed()

    (job_dir / "memory.events").unlink()
    assert scope.oom_killed()


def test_scope_non_reclaimable_job_only(tmp_path: Path) -> None:
    u = unit(13)
    scope = _cgroup.Scope.parse(u, str(tmp_path))
    assert scope is not None
    scope_dir = tmp_path / u
    job_dir = scope_dir / "job"
    job_dir.mkdir(parents=True)
    (scope_dir / "memory.stat").write_text(f"anon {208 * M}\nfile {9 * M}\n")
    (job_dir / "memory.stat").write_text(f"anon {200 * M}\nfile {5 * M}\n")

    assert scope.non_reclaimable() == 208 * M
    assert scope.non_reclaimable(job_only=True) == 200 * M

    (job_dir / "memory.stat").unlink()
    assert scope.non_reclaimable(job_only=True) == 208 * M


def test_scope_kill_requires_existing_control_file(tmp_path: Path) -> None:
    u = unit(11)
    scope_dir = tmp_path / u
    scope_dir.mkdir()
    scope = _cgroup.Scope.parse(u, str(tmp_path))
    assert scope is not None
    kill_file = scope_dir / "cgroup.kill"
    assert not scope.kill()
    assert not kill_file.exists()
    kill_file.write_text("")
    assert scope.kill()
    assert kill_file.read_text() == "1"


def test_in_job_accepts_generic_scope(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    u = "worker-42-0123abcd.scope"
    rel = f"/user.slice/memgate.slice/{u}"
    (tmp_path / "cgroup").write_text(f"0::{rel}\n")
    (tmp_path / "max").write_text(f"{64 * M}\n")
    files = {
        "/proc/self/cgroup": tmp_path / "cgroup",
        f"/sys/fs/cgroup{rel}/memory.max": tmp_path / "max",
    }

    def fake_open(path: str) -> Any:
        return open(files[path])

    monkeypatch.setattr(_cgroup, "open", fake_open, raising=False)
    monkeypatch.setenv("MEMRUN_JOB", u)
    assert _cgroup.in_job()

    rel_job = f"/user.slice/memgate.slice/{u}/job"
    (tmp_path / "cgroup").write_text(f"0::{rel_job}\n")
    files[f"/sys/fs/cgroup{rel_job}/memory.max"] = tmp_path / "max"
    assert _cgroup.in_job()

    (tmp_path / "max").write_text("max\n")
    assert not _cgroup.in_job()
