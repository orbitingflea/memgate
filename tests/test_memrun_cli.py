from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from helpers import clean_env

from memgate import _launch, memgated, memrun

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
        ((*STATUS, "--mem", ""), 2),
        ((*STATUS, "--stats-file", "s"), 2),
        ((*STATUS, "--stats-file", ""), 2),
        ((*RUN, "--stats-file", "", *CMD), 2),
        ((*STATUS, "--name", "n"), 2),
        ((*STATUS, "--name", ""), 2),
        ((*STATUS, "--quiet"), 2),
        ((*STATUS, *CMD), 2),
        ((*STATUS, "--format", "yaml"), 2),
        (("--format", "text"), 2),
        ((*RUN, "--format", "text", *CMD), 2),
        ((*RUN, "--format", "json", *CMD), 2),
        ((*RUN, "--wait-timeout", "-1s", *CMD), 2),
        ((*RUN, "--wait-timeout", "bad", *CMD), 2),
        ((*STATUS, "--wait-timeout", "5s"), 2),
        ((*STATUS, "--wait-timeout", ""), 2),
        ((*RUN, "--timeout", "0", *CMD), 2),
        ((*RUN, "--timeout", "0s", *CMD), 2),
        ((*RUN, "--timeout", "-1s", *CMD), 2),
        ((*RUN, "--timeout", "bad", *CMD), 2),
        ((*RUN, "--timeout", "", *CMD), 2),
        ((*STATUS, "--timeout", "5s"), 2),
        ((*STATUS, "--timeout", ""), 2),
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
    exited: list[int] = []
    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(memrun, target, lambda *a, **kw: rc)
    monkeypatch.setattr(os, "_exit", exited.append)

    memrun.entrypoint()
    assert exited == [rc]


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


def test_status_rejects_bad_format_argument() -> None:
    with pytest.raises(ValueError, match="bad status format"):
        memrun.status("/nonexistent/s", fmt="yaml")


def test_main_returns_in_process_without_os_exit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(memrun, "run", lambda *a, **kw: 11)
    monkeypatch.setattr(memrun, "status", lambda _sock, **_kw: 0)
    monkeypatch.setattr(
        os,
        "_exit",
        lambda code: pytest.fail(f"main() must not call os._exit({code})"),
    )
    assert memrun.main(["--mem", "64M", "--", "true"]) == 11
    assert memrun.main(["--status"]) == 0


def test_claim_name_capped_under_max_request(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sock_path = str(tmp_path / "s")
    received: list[bytes] = []
    stop = threading.Event()
    monkeypatch.setattr(_launch, "launch", lambda *a, **kw: 0)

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
                    buf = b""
                    while b"\n" not in buf:
                        chunk = conn.recv(memgated.MAX_REQUEST)
                        if not chunk:
                            break
                        buf += chunk
                    received.append(buf)
                    conn.sendall(b'{"event": "admitted"}\n')

        thread = threading.Thread(target=serve)
        thread.start()
        try:
            cases = [
                ("a" * 5000, ["true"], "a" * 256),
                ("é" * 2000, ["true"], "é" * 256),
                ("\U0001f600" * 500, ["true"], "\U0001f600" * 256),
                ("", ["\U0001f600" * 500], "\U0001f600" * 256),
            ]
            for name, argv, _ in cases:
                assert memrun.run(sock_path, "64M", name, True, argv) == 0
        finally:
            stop.set()
            thread.join(timeout=5)

    assert len(received) == len(cases)
    for raw, (_, _, expected) in zip(received, cases, strict=True):
        line, nl, rest = raw.partition(b"\n")
        assert nl == b"\n" and not rest
        assert len(line) < memgated.MAX_REQUEST
        assert json.loads(line)["name"] == expected


def test_status_stdout_write_failure_exits_nonzero(tmp_path: Path) -> None:
    sock_path = str(tmp_path / "s")
    stop = threading.Event()
    env = clean_env()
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
        "    'memgate._format',\n"
        "    'memgate._launch',\n"
        "    'subprocess',\n"
        "    'tempfile',\n"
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
    )
    env = clean_env()
    proc = subprocess.run(
        [sys.executable, "-c", code],
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr


def _run_mock_claim_server(
    sock_path: str,
    handler: object,
) -> tuple[socket.socket, threading.Event, threading.Thread]:
    stop = threading.Event()
    lsock = socket.socket(socket.AF_UNIX)
    lsock.bind(sock_path)
    lsock.listen(4)
    lsock.settimeout(0.05)

    def serve() -> None:
        assert callable(handler)
        while not stop.is_set():
            try:
                conn, _ = lsock.accept()
            except TimeoutError:
                continue
            with conn:
                buf = b""
                while b"\n" not in buf:
                    chunk = conn.recv(memgated.MAX_REQUEST)
                    if not chunk:
                        break
                    buf += chunk
                if buf:
                    handler(conn, stop)

    thread = threading.Thread(target=serve)
    thread.start()
    return lsock, stop, thread


def test_wait_timeout_zero_handles_admitted_refused_and_queued(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
) -> None:
    sock_path = str(tmp_path / "s")
    launched: list[int] = []
    replies = iter(
        [
            b'{"event": "admitted"}\n',
            b'{"event": "refused", "max_claim": 100}\n',
            b'{"event": "queued", "position": 2}\n',
            b'{"event": "queued", "position": 1}\n{"event": "admitted"}\n',
        ]
    )
    monkeypatch.setattr(_launch, "launch", lambda *a, **kw: (launched.append(1), 0)[1])

    def handle(conn: socket.socket, stop: threading.Event) -> None:
        conn.sendall(next(replies))
        while not stop.is_set():
            conn.settimeout(0.05)
            try:
                if not conn.recv(16):
                    break
            except TimeoutError:
                continue

    lsock, stop, thread = _run_mock_claim_server(sock_path, handle)
    try:
        assert memrun.run(sock_path, "64M", "", False, ["true"], wait_timeout="0") == 0
        with pytest.raises(SystemExit) as refused:
            memrun.run(sock_path, "64M", "", False, ["true"], wait_timeout="0s")
        assert refused.value.code == 98

        stats = tmp_path / "stats.json"
        with pytest.raises(SystemExit) as timed_out:
            memrun.run(
                sock_path,
                "64M",
                "",
                False,
                ["true"],
                stats_file=str(stats),
                wait_timeout=" 0 ",
            )
        assert timed_out.value.code == 124
        assert not stats.exists()

        assert memrun.run(sock_path, "64M", "", False, ["true"], wait_timeout="0") == 0
    finally:
        stop.set()
        thread.join(timeout=5)
        lsock.close()

    assert len(launched) == 2
    err = capfd.readouterr().err
    assert "timed out waiting for admission after 0" in err
    assert "queued at position" not in err


def test_wait_timeout_positive_admits_times_out_and_handles_disconnect(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sock_path = str(tmp_path / "s")
    launched: list[int] = []
    modes = iter(["admit_soon", "refuse_soon", "hang", "drop", "admit_soon"])
    monkeypatch.setattr(_launch, "launch", lambda *a, **kw: (launched.append(1), 0)[1])

    def handle(conn: socket.socket, stop: threading.Event) -> None:
        mode = next(modes)
        conn.sendall(b'{"event": "queued", "position": 1}\n')
        if mode == "admit_soon":
            stop.wait(0.02)
            conn.sendall(b'{"event": "admitted"}\n')
        elif mode == "refuse_soon":
            stop.wait(0.02)
            conn.sendall(b'{"event": "refused", "max_claim": 100}\n')
        elif mode == "drop":
            stop.wait(0.02)
            return
        else:
            conn.settimeout(0.05)
            while not stop.is_set():
                try:
                    if not conn.recv(16):
                        break
                except TimeoutError:
                    continue

    lsock, stop, thread = _run_mock_claim_server(sock_path, handle)
    try:
        assert (
            memrun.run(sock_path, "64M", "", True, ["true"], wait_timeout="500ms") == 0
        )
        with pytest.raises(SystemExit) as refused:
            memrun.run(sock_path, "64M", "", True, ["true"], wait_timeout="500ms")
        assert refused.value.code == 98

        with pytest.raises(SystemExit) as timed_out:
            memrun.run(sock_path, "64M", "", True, ["true"], wait_timeout="40ms")
        assert timed_out.value.code == 124

        with pytest.raises(SystemExit) as dropped:
            memrun.run(sock_path, "64M", "", True, ["true"], wait_timeout="500ms")
        assert dropped.value.code == 97

        assert (
            memrun.run(sock_path, "64M", "", True, ["true"], wait_timeout="1000000d")
            == 0
        )
    finally:
        stop.set()
        thread.join(timeout=5)
        lsock.close()

    assert len(launched) == 2


def test_wait_timeout_validates_before_nested_exec(
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
) -> None:
    exec_calls: list[tuple[str, list[str]]] = []
    monkeypatch.setattr(memrun, "in_job", lambda: True)
    monkeypatch.setattr(
        os,
        "execv",
        lambda path, argv: (
            exec_calls.append((path, list(argv))),
            (_ for _ in ()).throw(SystemExit(0)),
        ),
    )

    prev_sigpipe = signal.getsignal(signal.SIGPIPE)
    try:
        for spec in ("-1s", "bad"):
            with pytest.raises(SystemExit) as bad:
                memrun.main(["--mem", "64M", f"--wait-timeout={spec}", "--", "true"])
            assert bad.value.code == 2 and not exec_calls
            assert "bad duration" in capfd.readouterr().err

        with pytest.raises(SystemExit) as bad_run:
            memrun.main(["--mem", "64M", "--timeout", "0", "--", "true"])
        assert bad_run.value.code == 2 and not exec_calls
        assert "must be positive" in capfd.readouterr().err

        with pytest.raises(SystemExit) as bad_stats:
            memrun.main(["--mem", "64M", "--stats-file", "", "--", "true"])
        assert bad_stats.value.code == 2 and not exec_calls
        assert "stats-file" in capfd.readouterr().err

        with pytest.raises(SystemExit) as bad_direct:
            memrun.run("/nonexistent/s", "64M", None, True, ["true"], stats_file="")
        assert bad_direct.value.code == 2 and not exec_calls

        with pytest.raises(SystemExit) as ok:
            memrun.main(
                ["--mem", "64M", "--wait-timeout", "0", "--timeout", "5s", "--", "true"]
            )
        assert ok.value.code == 0 and len(exec_calls) == 1
    finally:
        signal.signal(signal.SIGPIPE, prev_sigpipe)


def test_protocol_rejects_unknown_event_and_bad_utf8_status(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sock_path = str(tmp_path / "s")
    monkeypatch.setattr(_launch, "launch", lambda *a, **kw: 0)
    replies = iter([b'{"event": "mystery"}\n{"event": "admitted"}\n', b"\xff\xfe\n"])

    def handle(conn: socket.socket, _stop: threading.Event) -> None:
        conn.sendall(next(replies))

    lsock, stop, thread = _run_mock_claim_server(sock_path, handle)
    try:
        with pytest.raises(SystemExit) as claim_exc:
            memrun.run(sock_path, "64M", None, True, ["true"])
        assert claim_exc.value.code == 97

        with pytest.raises(SystemExit) as status_exc:
            memrun.status(sock_path)
        assert status_exc.value.code == 97
    finally:
        stop.set()
        thread.join(timeout=5)
        lsock.close()
