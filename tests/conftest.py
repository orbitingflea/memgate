from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from memgate import _daemon, common, memgated

M = 1 << 20
SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")


class _CompletedProc:
    def poll(self) -> int:
        return 0


class _TermStubProc:
    def __init__(self, *, exit_on_term: bool = False) -> None:
        self.alive = True
        self.exit_on_term = exit_on_term
        self.sent: list[int] = []
        self.killed = False
        self.waited = False

    def poll(self) -> int | None:
        return None if self.alive else -signal.SIGKILL

    def send_signal(self, sig: int) -> None:
        self.sent.append(sig)
        if self.exit_on_term:
            self.alive = False

    def kill(self) -> None:
        self.killed = True
        self.alive = False

    def wait(self) -> int:
        self.waited = True
        self.alive = False
        return -signal.SIGKILL


def _unit(n: int) -> str:
    return f"memrun-{n}-{n:08x}.scope"


def _write_stat(cg: Path, anon: int) -> None:
    cg.mkdir(exist_ok=True)
    stat = {k: 0 for k in common.NONRECLAIM} | {"anon": anon, "file": 9}
    (cg / "memory.stat").write_text("".join(f"{k} {v}\n" for k, v in stat.items()))


def _send(path: str, msg: Any) -> tuple[socket.socket, Any]:
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(5)
    s.connect(path)
    s.sendall(json.dumps(msg).encode() + b"\n")
    return s, s.makefile()


def _claim(path: str, mem: int, n: int) -> tuple[socket.socket, Any, Any]:
    s, f = _send(path, {"op": "claim", "mem": mem, "unit": _unit(n)})
    return s, f, json.loads(f.readline())


def _run_cli(
    module: str,
    *args: object,
    strip_socket_env: bool = False,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    if strip_socket_env:
        env.pop("XDG_RUNTIME_DIR", None)
        env.pop("MEMGATED_SOCKET", None)
    env["PYTHONPATH"] = SRC_DIR
    cmd = [sys.executable, "-m", module, *(str(a) for a in args)]
    return subprocess.run(cmd, check=False, env=env, capture_output=True, text=True)


def _wait_until(
    predicate: Callable[[], bool],
    timeout: float = 2.0,
    interval: float = 0.01,
) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline, "timed out waiting for condition"
        time.sleep(interval)


def _signal_start_popen(proc_factory: Callable[[], Any] = _CompletedProc) -> Any:
    def _popen(_cmd: Any, **kw: Any) -> Any:
        pass_fds = kw.get("pass_fds", ())
        if pass_fds:
            os.write(pass_fds[-1], b"1")
        return proc_factory()

    return _popen


@pytest.fixture(autouse=True)
def _clear_memrun_job(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MEMRUN_JOB", raising=False)


@pytest.fixture
def start_daemon(tmp_path: Path) -> Callable[..., tuple[_daemon.Daemon, str]]:
    bounds: list[memgated.BoundSocket] = []

    def _start(
        *,
        reserve: str = "100M",
        limits: Callable[[], tuple[int, int]] | None = None,
        clock: Callable[[], float] = time.time,
        mono_clock: Callable[[], float] | None = None,
        sock_name: str = "s",
    ) -> tuple[_daemon.Daemon, str]:
        d = _daemon.Daemon(
            reserve,
            str(tmp_path),
            limits or (lambda: (1000 * M, 1000 * M)),
            clock=clock,
            mono_clock=mono_clock,
        )
        path = str(tmp_path / sock_name)
        bound = memgated.bind(path)
        bounds.append(bound)
        threading.Thread(target=d.loop, args=(bound.sock,), daemon=True).start()
        return d, path

    return _start


@pytest.fixture
def daemon(
    start_daemon: Callable[..., tuple[_daemon.Daemon, str]],
) -> tuple[_daemon.Daemon, str]:
    return start_daemon()


@pytest.fixture
def write_stat() -> Callable[[Path, int], None]:
    return _write_stat


@pytest.fixture
def send() -> Callable[[str, Any], tuple[socket.socket, Any]]:
    return _send


@pytest.fixture
def claim() -> Callable[[str, int, int], tuple[socket.socket, Any, Any]]:
    return _claim


@pytest.fixture
def run_cli() -> Callable[..., subprocess.CompletedProcess[str]]:
    return _run_cli


@pytest.fixture
def wait_until() -> Callable[..., None]:
    return _wait_until


@pytest.fixture
def signal_start_popen() -> Callable[..., Any]:
    return _signal_start_popen


@pytest.fixture
def term_stub_proc() -> Callable[..., _TermStubProc]:
    return _TermStubProc
