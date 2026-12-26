from __future__ import annotations

import os
import subprocess
import sys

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


def test_entrypoint_fast_exits_after_job_run(monkeypatch: pytest.MonkeyPatch) -> None:
    flushed: list[str] = []
    exited: list[int] = []

    class _Stream:
        def __init__(self, name: str) -> None:
            self.name = name

        def flush(self) -> None:
            flushed.append(self.name)

    monkeypatch.setattr(sys, "argv", ["memrun", "--mem", "64M", "--", "true"])
    monkeypatch.setattr(sys, "stdout", _Stream("out"))
    monkeypatch.setattr(sys, "stderr", _Stream("err"))
    monkeypatch.setattr(memrun, "run", lambda *a, **kw: 7)
    monkeypatch.setattr(os, "_exit", exited.append)

    memrun.entrypoint()
    assert flushed == ["out", "err"]
    assert exited == [7]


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


def test_entrypoint_keeps_normal_exit_for_non_job_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fast_exits: list[int] = []
    monkeypatch.setattr(os, "_exit", fast_exits.append)

    monkeypatch.setattr(sys, "argv", ["memrun", "--status"])
    monkeypatch.setattr(memrun, "status", lambda sock: 0)
    with pytest.raises(SystemExit) as exc:
        memrun.entrypoint()
    assert exc.value.code == 0 and not fast_exits

    monkeypatch.setattr(sys, "argv", ["memrun", "--help"])
    with pytest.raises(SystemExit) as exc:
        memrun.entrypoint()
    assert exc.value.code == 0 and not fast_exits

    def _interrupt(*_a: object, **_kw: object) -> int:
        raise KeyboardInterrupt

    monkeypatch.setattr(sys, "argv", ["memrun", "--mem", "64M", "--", "true"])
    monkeypatch.setattr(memrun, "run", _interrupt)
    with pytest.raises(SystemExit) as exc:
        memrun.entrypoint()
    assert exc.value.code == 130 and not fast_exits

    def _fail(*_a: object, **_kw: object) -> int:
        sys.exit(97)

    monkeypatch.setattr(memrun, "run", _fail)
    with pytest.raises(SystemExit) as exc:
        memrun.entrypoint()
    assert exc.value.code == 97 and not fast_exits


def test_main_returns_in_process_without_os_exit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(memrun, "run", lambda *a, **kw: 11)
    monkeypatch.setattr(
        os,
        "_exit",
        lambda code: pytest.fail(f"main() must not call os._exit({code})"),
    )
    assert memrun.main(["--mem", "64M", "--", "true"]) == 11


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
