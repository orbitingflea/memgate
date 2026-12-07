from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from memgate import _guard, memrun

M = 1 << 20


class _GuardExit(BaseException):
    def __init__(self, code: int) -> None:
        self.code = code


def test_guard_cli_isolated_mode_exits_125_without_command() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            memrun.GUARD_PATH,
            str(64 * M),
            "memrun-1-00000001.scope",
            "1",
            str(8 * M),
            "3",
            "4",
            "",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 125
    assert "missing command" in proc.stderr


def test_guard_validation_failures(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def fake_exit(code: int) -> None:
        raise _GuardExit(code)

    monkeypatch.setattr(os, "_exit", fake_exit)
    unit = "memrun-7-00000007.scope"
    proc_cg = tmp_path / "proc.cgroup"
    proc_cg.write_text("0::/memgate.slice/other-1-00000001.scope\n")
    with pytest.raises(_GuardExit) as exc:
        _guard.run(
            [str(64 * M), unit, str(os.getppid()), str(8 * M), "3", "4", "", "true"],
            proc_cgroup=str(proc_cg),
            cgroup_root=str(tmp_path),
        )
    assert exc.value.code == 125

    proc_cg.write_text(f"0::/memgate.slice/{unit}\n")
    with pytest.raises(_GuardExit) as exc:
        _guard.run(
            [str(64 * M), unit, "-1", str(8 * M), "3", "4", "", "true"],
            proc_cgroup=str(proc_cg),
            cgroup_root=str(tmp_path),
        )
    assert exc.value.code == 125
