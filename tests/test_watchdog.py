from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from helpers import SRC, unit


def _run_watchdog_case(tmp_path: Path, body: str) -> tuple[int, str, Path]:
    stats = tmp_path / "stats.json"
    env = {**os.environ, "PYTHONPATH": SRC}
    proc = subprocess.run(
        [sys.executable, "-c", body, unit(os.getpid()), str(stats)],
        env=env,
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    return proc.returncode, proc.stderr, stats


def test_watchdog_fails_closed_on_scan_error(tmp_path: Path) -> None:
    body = """
import os, sys
from memgate import _proctree, _watchdog

def boom():
    raise OSError("scan boom")

_proctree.processes = boom
rc = _watchdog.launch(64 << 20, sys.argv[1], ["sleep", "60"], stats_file=sys.argv[2])
os._exit(rc)
"""
    rc, err, stats = _run_watchdog_case(tmp_path, body)
    assert rc == 125
    assert err == "memgate: watchdog failed: scan boom\n"
    assert not stats.exists()


def test_watchdog_fails_closed_without_pidfd(tmp_path: Path) -> None:
    body = """
import os, sys
from memgate import _proctree, _watchdog

def no_pidfd(_pid):
    raise PermissionError("blocked")

def boom():
    raise OSError("scan boom")

os.pidfd_open = no_pidfd
_proctree.processes = boom
rc = _watchdog.launch(64 << 20, sys.argv[1], ["sleep", "60"], stats_file=sys.argv[2])
os._exit(rc)
"""
    rc, err, stats = _run_watchdog_case(tmp_path, body)
    assert rc == 125
    assert err == "memgate: watchdog failed: scan boom\n"
    assert not stats.exists()


def test_watchdog_fails_closed_on_memory_read_error(tmp_path: Path) -> None:
    body = """
import os, sys
from memgate import _proctree, _watchdog

def boom(_pids, _procs):
    raise RuntimeError("smaps boom")

_proctree.non_reclaimable = boom
cmd = ["sh", "-c", "sleep 60 & exec sleep 60"]
rc = _watchdog.launch(1, sys.argv[1], cmd, stats_file=sys.argv[2])
os._exit(rc)
"""
    rc, err, stats = _run_watchdog_case(tmp_path, body)
    assert rc == 125
    assert "watchdog failed: smaps boom" in err
    assert not stats.exists()
