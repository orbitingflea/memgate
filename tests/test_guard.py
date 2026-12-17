from __future__ import annotations

import builtins
import errno
import os
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from memgate import _guard, _launch

M = 1 << 20


class _GuardExit(BaseException):
    def __init__(self, code: int) -> None:
        self.code = code


class _ExecCalled(BaseException):
    def __init__(self, file: str, argv: list[str]) -> None:
        self.file = file
        self.argv = argv


def test_guard_cli_isolated_mode_exits_125_without_command() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            _launch.GUARD_PATH,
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


def test_guard_optional_memory_swap_max(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def fake_exit(code: int) -> None:
        raise _GuardExit(code)

    def fake_execvp(file: str, argv: list[str]) -> None:
        raise _ExecCalled(file, argv)

    real_open = builtins.open
    real_mkdir = os.mkdir
    real_os_open = os.open

    def run_case(name: str, swap_mode: str) -> Path:
        unit = f"memrun-{name}-00000001.scope"
        scope = tmp_path / "memgate.slice" / unit
        scope.mkdir(parents=True)
        proc_cg = tmp_path / f"{name}.cgroup"
        proc_cg.write_text(f"0::/memgate.slice/{unit}\n")

        swap_path = str(scope / "job" / "memory.swap.max")

        def kernfs_open(path: Any, mode: str = "r", *args: Any, **kw: Any) -> Any:
            if str(path) == swap_path and "w" in mode and swap_mode == "absent":
                raise PermissionError(errno.EACCES, "Permission denied", str(path))
            return real_open(path, mode, *args, **kw)

        def kernfs_os_open(path: Any, flags: int, *args: Any, **kw: Any) -> int:
            if (
                swap_mode == "readonly"
                and str(path) == swap_path
                and flags & (os.O_WRONLY | os.O_RDWR)
            ):
                raise PermissionError(errno.EACCES, "Permission denied", str(path))
            return real_os_open(path, flags, *args, **kw)

        def kernfs_mkdir(path: Any, *args: Any, **kw: Any) -> None:
            real_mkdir(path, *args, **kw)
            if str(path) == str(scope / "job") and swap_mode != "absent":
                p = Path(path) / "memory.swap.max"
                p.write_text("max\n")

        monkeypatch.setattr(_guard, "open", kernfs_open, raising=False)
        monkeypatch.setattr(os, "mkdir", kernfs_mkdir)
        monkeypatch.setattr(os, "open", kernfs_os_open)
        monkeypatch.setattr(os, "_exit", fake_exit)
        monkeypatch.setattr(os, "fork", lambda: 99999)
        monkeypatch.setattr(os, "waitpid", lambda _pid, _opts: (99999, 0))
        monkeypatch.setattr(os, "execvp", fake_execvp)

        keep_r, keep_w = os.pipe()
        start_r, start_w = os.pipe()
        try:
            _guard.run(
                [
                    str(64 * M),
                    unit,
                    str(os.getppid()),
                    str(8 * M),
                    str(keep_r),
                    str(start_w),
                    "",
                    "true",
                ],
                proc_cgroup=str(proc_cg),
                cgroup_root=str(tmp_path),
            )
        finally:
            for fd in (keep_r, keep_w, start_r, start_w):
                try:
                    os.close(fd)
                except OSError:
                    pass
        return scope

    prev_pipe = signal.getsignal(signal.SIGPIPE)
    prev_xfsz = signal.getsignal(signal.SIGXFSZ) if hasattr(signal, "SIGXFSZ") else None
    try:
        with pytest.raises(_ExecCalled) as exc:
            run_case("absent", "absent")
        assert exc.value.argv == ["true"]
        assert not (
            tmp_path
            / "memgate.slice"
            / "memrun-absent-00000001.scope"
            / "job"
            / "memory.swap.max"
        ).exists()

        with pytest.raises(_ExecCalled) as exc:
            run_case("present", "writable")
        assert exc.value.argv == ["true"]
        assert (
            tmp_path
            / "memgate.slice"
            / "memrun-present-00000001.scope"
            / "job"
            / "memory.swap.max"
        ).read_text() == "0\n"

        with pytest.raises(_GuardExit) as gexc:
            run_case("ro", "readonly")
        assert gexc.value.code == 125
    finally:
        signal.signal(signal.SIGPIPE, prev_pipe)
        if prev_xfsz is not None and hasattr(signal, "SIGXFSZ"):
            signal.signal(signal.SIGXFSZ, prev_xfsz)
