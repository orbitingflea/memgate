from __future__ import annotations

import os
import signal
import socket
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from memgate import memgated, memrun

M = 1 << 20


def unit(n: int) -> str:
    return f"memrun-{n}-{n:08x}.scope"


def test_cli(
    tmp_path: Path, run_cli: Callable[..., subprocess.CompletedProcess[str]]
) -> None:
    assert run_cli("memgate.memgated", "--help", strip_socket_env=True).returncode == 0
    assert run_cli("memgate.memrun", "--status", strip_socket_env=True).returncode == 2
    assert (
        run_cli(
            "memgate.memrun", "--mem", "1M", "--", "true", strip_socket_env=True
        ).returncode
        == 2
    )
    assert (
        run_cli(
            "memgate.memrun",
            "--status",
            "--socket",
            tmp_path / "x",
            strip_socket_env=True,
        ).returncode
        == 97
    )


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

    monkeypatch.setattr(memrun, "open", fake_open, raising=False)
    monkeypatch.setenv("MEMRUN_JOB", u)
    assert memrun.in_job()

    rel_job = f"/user.slice/memgate.slice/{u}/job"
    (tmp_path / "cgroup").write_text(f"0::{rel_job}\n")
    files[f"/sys/fs/cgroup{rel_job}/memory.max"] = tmp_path / "max"
    assert memrun.in_job()

    (tmp_path / "max").write_text("max\n")
    assert not memrun.in_job()


def test_in_job_skips_stats_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    stats = tmp_path / "nested-stats.json"
    exec_calls: list[tuple[str, list[str]]] = []

    def fake_execvp(file: str, args: list[str]) -> None:
        exec_calls.append((file, args))
        raise SystemExit(0)

    monkeypatch.setattr(memrun, "in_job", lambda: True)
    monkeypatch.setattr(os, "execvp", fake_execvp)
    prev_pipe = signal.getsignal(signal.SIGPIPE)
    try:
        with pytest.raises(SystemExit) as exc:
            memrun.run(None, "64M", "", True, ["true"], stats_file=str(stats))
        assert exc.value.code == 0
    finally:
        signal.signal(signal.SIGPIPE, prev_pipe)
    assert exec_calls == [("true", ["true"])]
    assert not stats.exists()


def test_pass_fd_validation_and_forwarding(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    run_cli: Callable[..., subprocess.CompletedProcess[str]],
) -> None:
    for bad in ["0", "1", "2", "-1", "abc", str(1 << 31)]:
        assert (
            run_cli(
                "memgate.memrun",
                "--mem",
                "64M",
                "--pass-fd",
                bad,
                "--",
                "true",
                strip_socket_env=True,
            ).returncode
            == 2
        )
    assert (
        run_cli(
            "memgate.memrun", "--status", "--pass-fd", "4", strip_socket_env=True
        ).returncode
        == 2
    )
    assert (
        run_cli(
            "memgate.memrun",
            "--status",
            "--stats-file",
            tmp_path / "s.json",
            strip_socket_env=True,
        ).returncode
        == 2
    )

    seen_kw: dict[str, Any] = {}

    class FakeProc:
        def poll(self) -> int:
            return 0

    def fake_popen(*_a: Any, **kw: Any) -> FakeProc:
        seen_kw.update(kw)
        return FakeProc()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    monkeypatch.setattr(memrun, "wait_child", lambda _p, *_a, **_kw: 0)
    monkeypatch.setattr(memrun, "systemctl", lambda *_a: "success\n")
    monkeypatch.setattr(memrun, "SLICE", str(tmp_path))

    rc = memrun.launch(64 * M, unit(13), ["true"], pass_fds=(4, 5))
    assert rc == 0
    assert seen_kw["pass_fds"] == (4, 5)

    recorded: dict[str, Any] = {}

    def fake_run(
        sock_arg: str | None,
        mem: str,
        name: str,
        quiet: bool,
        argv: Any,
        *,
        stats_file: str | None = None,
        pass_fds: Any = (),
    ) -> int:
        recorded.update(
            stats_file=stats_file, pass_fds=tuple(pass_fds), argv=list(argv)
        )
        return 0

    monkeypatch.setattr(memrun, "run", fake_run)
    assert (
        memrun.main(
            [
                "--mem",
                "64M",
                "--stats-file",
                str(tmp_path / "out.json"),
                "--pass-fd",
                "4",
                "--pass-fd",
                "7",
                "--",
                "echo",
                "hi",
            ]
        )
        == 0
    )
    assert recorded == {
        "stats_file": str(tmp_path / "out.json"),
        "pass_fds": (4, 7),
        "argv": ["echo", "hi"],
    }


def test_run_rejects_daemon_socket_fd_collision(
    daemon: tuple[memgated.Daemon, str],
) -> None:
    _, path = daemon
    probe = socket.socket(socket.AF_UNIX)
    expected_fd = probe.fileno()
    probe.close()
    assert expected_fd >= 3
    with pytest.raises(SystemExit) as exc:
        memrun.run(path, "64M", "", True, ["true"], pass_fds=(expected_fd,))
    assert exc.value.code == 2


def test_run_rejects_unopened_pass_fd_before_connect(tmp_path: Path) -> None:
    probe = socket.socket(socket.AF_UNIX)
    closed_fd = probe.fileno()
    probe.close()
    with pytest.raises(SystemExit) as exc:
        memrun.run(
            str(tmp_path / "nonexistent.sock"),
            "64M",
            "",
            True,
            ["true"],
            pass_fds=(closed_fd,),
        )
    assert exc.value.code == 2
