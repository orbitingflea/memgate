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
