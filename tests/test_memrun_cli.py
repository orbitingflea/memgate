from __future__ import annotations

import contextlib
import errno
import json
import os
import socket
import subprocess
import sys
import threading
from collections.abc import Generator
from pathlib import Path

import pytest
from helpers import SRC

from memgate import memrun

STATUS = ("--status",)
RUN = ("--mem", "64M")
CMD = ("--", "true")


@pytest.mark.parametrize(
    ("args", "code"),
    [
        (STATUS, 97),
        ((*RUN, *CMD), 97),
        ((*RUN, "--pass-fd", "2", *CMD), 2),
        ((*RUN, "--pass-fd", "abc", *CMD), 2),
        ((*RUN, "--pass-fd", "987654", *CMD), 2),
        ((*RUN, "--pass-fd", str(1 << 40), *CMD), 2),
        (("--mem", "1M", *CMD), 2),
        (RUN, 2),
        (CMD, 2),
        ((*STATUS, "--stats-file", "s"), 2),
        ((*STATUS, "--name", "n"), 2),
        ((*STATUS, "--quiet"), 2),
        ((*STATUS, *CMD), 2),
    ],
)
def test_exit_codes_without_daemon(
    args: tuple[str, ...],
    code: int,
) -> None:
    with pytest.raises(SystemExit) as exc:
        memrun.main(["--socket", "/nonexistent/s", *args])
    assert exc.value.code == code


def test_status_rejects_open_pass_fd(capsys: pytest.CaptureFixture[str]) -> None:
    r, w = os.pipe()
    try:
        with pytest.raises(SystemExit) as exc:
            memrun.main(["--socket", "/nonexistent/s", *STATUS, "--pass-fd", str(r)])
    finally:
        os.close(r)
        os.close(w)
    assert exc.value.code == 2 and "cannot be combined" in capsys.readouterr().err


@pytest.mark.parametrize("args", [STATUS, (*RUN, *CMD)])
def test_socket_must_be_configured(
    monkeypatch: pytest.MonkeyPatch, args: tuple[str, ...]
) -> None:
    monkeypatch.delenv("MEMGATED_SOCKET", raising=False)
    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    with pytest.raises(SystemExit) as exc:
        memrun.main(args)
    assert exc.value.code == 2


@pytest.mark.parametrize(
    ("argv", "target", "rc"),
    [
        (["memrun", "--mem", "64M", "--", "true"], "run", 7),
        (["memrun", "--status"], "status", 0),
    ],
)
def test_entrypoint_fast_exits_after_run_and_status(
    monkeypatch: pytest.MonkeyPatch,
    argv: list[str],
    target: str,
    rc: int,
) -> None:
    flushed: list[str] = []
    exited: list[int] = []

    class _Stream:
        def __init__(self, name: str) -> None:
            self.name = name

        def flush(self) -> None:
            flushed.append(self.name)

    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(sys, "stdout", _Stream("out"))
    monkeypatch.setattr(sys, "stderr", _Stream("err"))
    monkeypatch.setattr(memrun, target, lambda *a, **kw: rc)
    monkeypatch.setattr(os, "_exit", exited.append)

    memrun.entrypoint()
    assert flushed == ["out", "err"]
    assert exited == [rc]


def test_entrypoint_fast_exit_ignores_closed_or_broken_stdio(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    exited: list[int] = []

    class _Broken:
        def flush(self) -> None:
            raise BrokenPipeError

    class _Closed:
        def flush(self) -> None:
            raise ValueError("I/O operation on closed file")

    monkeypatch.setattr(sys, "argv", ["memrun", "--mem", "64M", "--", "true"])
    monkeypatch.setattr(memrun, "run", lambda *a, **kw: 9)
    monkeypatch.setattr(os, "_exit", exited.append)

    for out, err in [(None, None), (_Broken(), _Closed())]:
        exited.clear()
        monkeypatch.setattr(sys, "stdout", out)
        monkeypatch.setattr(sys, "stderr", err)
        memrun.entrypoint()
        assert exited == [9]


def test_entrypoint_keeps_normal_exit_for_help_interrupt_and_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fast_exits: list[int] = []
    monkeypatch.setattr(os, "_exit", fast_exits.append)

    monkeypatch.setattr(sys, "argv", ["memrun", "--help"])
    with pytest.raises(SystemExit) as exc:
        memrun.entrypoint()
    assert exc.value.code == 0 and not fast_exits

    def _interrupt(*_a: object, **_kw: object) -> int:
        raise KeyboardInterrupt

    def _fail(*_a: object, **_kw: object) -> int:
        sys.exit(97)

    for argv, target in [
        (["memrun", "--mem", "64M", "--", "true"], "run"),
        (["memrun", "--status"], "status"),
    ]:
        monkeypatch.setattr(sys, "argv", argv)
        monkeypatch.setattr(memrun, target, _interrupt)
        with pytest.raises(SystemExit) as exc:
            memrun.entrypoint()
        assert exc.value.code == 130 and not fast_exits

        monkeypatch.setattr(memrun, target, _fail)
        with pytest.raises(SystemExit) as exc:
            memrun.entrypoint()
        assert exc.value.code == 97 and not fast_exits


def test_main_returns_in_process_without_os_exit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(memrun, "run", lambda *a, **kw: 11)
    monkeypatch.setattr(memrun, "status", lambda _sock: 0)
    monkeypatch.setattr(
        os,
        "_exit",
        lambda code: pytest.fail(f"main() must not call os._exit({code})"),
    )
    assert memrun.main(["--mem", "64M", "--", "true"]) == 11
    assert memrun.main(["--status"]) == 0


@pytest.mark.parametrize(
    "err",
    [OSError(errno.ENOSPC, "No space left on device"), BrokenPipeError()],
)
def test_status_stdout_flush_failure_propagates_without_fast_exit(
    monkeypatch: pytest.MonkeyPatch,
    err: OSError,
) -> None:
    fast_exits: list[int] = []

    @contextlib.contextmanager
    def fake_connect(_path: str) -> Generator[socket.socket]:
        client, server = socket.socketpair()
        try:
            server.sendall(b'{"active":[]}\n')
            yield client
        finally:
            client.close()
            server.close()

    class _FailingFlush:
        def write(self, data: str) -> int:
            return len(data)

        def flush(self) -> None:
            raise err

    monkeypatch.setattr(sys, "argv", ["memrun", "--socket", "/fake/s", "--status"])
    monkeypatch.setattr(sys, "stdout", _FailingFlush())
    monkeypatch.setattr(memrun, "connect", fake_connect)
    monkeypatch.setattr(os, "_exit", fast_exits.append)

    with pytest.raises(type(err)):
        memrun.entrypoint()
    assert not fast_exits


def test_status_stdout_write_failure_exits_nonzero(tmp_path: Path) -> None:
    sock_path = str(tmp_path / "s")
    stop = threading.Event()
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("MEMRUN_JOB", "MEMGATED_SOCKET")
    }
    env["PYTHONPATH"] = SRC
    cmd = [sys.executable, "-m", "memgate.memrun", "--socket", sock_path, "--status"]
    with socket.socket(socket.AF_UNIX) as lsock:
        lsock.bind(sock_path)
        lsock.listen(4)
        lsock.settimeout(0.05)

        def serve() -> None:
            while not stop.is_set():
                try:
                    conn, _ = lsock.accept()
                except TimeoutError:
                    continue
                with conn:
                    conn.recv(1024)
                    conn.sendall(b'{"active":[]}\n')

        thread = threading.Thread(target=serve)
        thread.start()
        try:
            ok = subprocess.run(
                cmd,
                env=env,
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert ok.returncode == 0 and json.loads(ok.stdout) == {"active": []}

            with open("/dev/full", "wb") as full:
                full_proc = subprocess.run(
                    cmd,
                    env=env,
                    check=False,
                    stdout=full,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=10,
                )
            assert full_proc.returncode != 0

            r, w = os.pipe()
            os.close(r)
            try:
                pipe_proc = subprocess.run(
                    cmd,
                    env=env,
                    check=False,
                    stdout=w,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=10,
                )
            finally:
                os.close(w)
            assert pipe_proc.returncode != 0
        finally:
            stop.set()
            thread.join(timeout=5)


def test_memrun_defers_heavy_imports_until_non_nested_run() -> None:
    code = (
        "import os, sys\n"
        "from memgate import memrun\n"
        "blocked = {\n"
        "    'memgate._cgroup',\n"
        "    'memgate._launch',\n"
        "    'subprocess',\n"
        "    'tempfile',\n"
        "    'secrets',\n"
        "}\n"
        "assert blocked.isdisjoint(sys.modules), blocked & sys.modules.keys()\n"
        "try:\n"
        "    memrun.main(['--socket', '/nonexistent/s', '--status'])\n"
        "except SystemExit as exc:\n"
        "    assert exc.code == 97\n"
        "assert blocked.isdisjoint(sys.modules), blocked & sys.modules.keys()\n"
        "memrun.in_job = lambda: True\n"
        "exec_calls = []\n"
        "def fake_execv(path, argv):\n"
        "    exec_calls.append((path, argv))\n"
        "    raise SystemExit(0)\n"
        "os.execv = fake_execv\n"
        "try:\n"
        "    memrun.main(['--mem', '64M', '--', 'true'])\n"
        "except SystemExit as exc:\n"
        "    assert exc.code == 0\n"
        "assert len(exec_calls) == 1\n"
        "assert blocked.isdisjoint(sys.modules), blocked & sys.modules.keys()\n"
        "memrun.in_job = lambda: False\n"
        "loaded_before_connect = []\n"
        "def fake_connect(path):\n"
        "    loaded_before_connect.append('memgate._launch' in sys.modules)\n"
        "    raise SystemExit(97)\n"
        "memrun.connect = fake_connect\n"
        "try:\n"
        "    memrun.main(['--socket', '/nonexistent/s', '--mem', '64M', '--', 'true'])\n"
        "except SystemExit as exc:\n"
        "    assert exc.code == 97\n"
        "assert loaded_before_connect == [True]\n"
        "assert 'secrets' not in sys.modules\n"
    )
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("MEMRUN_JOB", "MEMGATED_SOCKET")
    }
    env["PYTHONPATH"] = SRC
    proc = subprocess.run(
        [sys.executable, "-c", code],
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
