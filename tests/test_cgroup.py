from __future__ import annotations

from pathlib import Path
from typing import Any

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


def test_scope_sample_non_reclaimable_reads_plain_scope_once(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    u = unit(14)
    scope = _cgroup.Scope.parse(u, str(tmp_path))
    assert scope is not None
    scope_dir = tmp_path / u
    job_dir = scope_dir / "job"
    job_dir.mkdir(parents=True)
    (scope_dir / "memory.stat").write_text(f"anon {208 * M}\nfile {9 * M}\n")
    (job_dir / "memory.stat").write_text(f"anon {200 * M}\nfile {5 * M}\n")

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
    (job_dir / "memory.stat").write_text("anon bad\n")
    assert scope.sample_non_reclaimable() == (208 * M, 208 * M)
    assert seen == [str(job_dir), str(scope_dir)]

    seen.clear()
    (job_dir / "memory.stat").unlink()
    (scope_dir / "memory.stat").unlink()
    assert scope.sample_non_reclaimable() == (0, 0)
    assert seen == [str(job_dir), str(scope_dir)]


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
