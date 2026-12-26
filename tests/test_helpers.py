from __future__ import annotations

import signal
import subprocess
import sys
from pathlib import Path

import helpers
import pytest


def test_running_sends_sigterm_before_killing(tmp_path: Path) -> None:
    stopped = tmp_path / "stopped"
    code = (
        "import pathlib, signal, sys, time\n"
        "def stop(*_args):\n"
        "    pathlib.Path(sys.argv[1]).touch()\n"
        "    sys.exit(0)\n"
        "signal.signal(signal.SIGTERM, stop)\n"
        "print('ready', flush=True)\n"
        "time.sleep(60)\n"
    )
    with helpers.running(
        [sys.executable, "-c", code, str(stopped)], stdout=subprocess.PIPE
    ) as proc:
        assert proc.stdout is not None and proc.stdout.readline() == b"ready\n"
    assert proc.returncode == 0 and stopped.exists()


def test_running_kills_process_that_ignores_sigterm(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(helpers, "STOP_TIMEOUT", 0.2)
    code = (
        "import signal, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "print('ready', flush=True)\n"
        "time.sleep(60)\n"
    )
    with (
        pytest.raises(subprocess.TimeoutExpired),
        helpers.running([sys.executable, "-c", code], stdout=subprocess.PIPE) as proc,
    ):
        assert proc.stdout is not None and proc.stdout.readline() == b"ready\n"
        proc.wait(timeout=0.05)
    assert proc.returncode == -signal.SIGKILL
