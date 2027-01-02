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
from memgate import _watchdog

def deny(_pid):
    raise PermissionError("pidfd blocked")

os.pidfd_open = deny
rc = _watchdog.launch(64 << 20, sys.argv[1], ["sleep", "60"], stats_file=sys.argv[2])
os._exit(rc)
"""
    rc, err, stats = _run_watchdog_case(tmp_path, body)
    assert rc == 125
    assert err == "memgate: watchdog failed: pidfd blocked\n"
    assert not stats.exists()


def test_watchdog_fails_closed_on_memory_read_error(tmp_path: Path) -> None:
    child_pid_file = tmp_path / "child.pid"
    body = f"""
import os, sys
from memgate import _proctree, _watchdog

_watchdog.POLL = 0.02
pid_path = {str(child_pid_file)!r}

def boom(pids, _procs):
    if len(pids) < 2 or not os.path.exists(pid_path):
        return 0
    raise RuntimeError("smaps boom")

_proctree.non_reclaimable = boom
cmd = [
    "sh",
    "-c",
    "sleep 60 & echo $! > " + pid_path + ".tmp && mv " + pid_path + ".tmp " + pid_path + "; exec sleep 60",
]
rc = _watchdog.launch(1, sys.argv[1], cmd, stats_file=sys.argv[2])
os._exit(rc)
"""
    rc, err, stats = _run_watchdog_case(tmp_path, body)
    assert rc == 125
    assert "memgate: watchdog failed: smaps boom\n" in err
    assert not stats.exists()
    child_pid = int(child_pid_file.read_text().strip())
    assert not Path(f"/proc/{child_pid}").exists()


def test_watchdog_fails_closed_on_drain_error(tmp_path: Path) -> None:
    body = """
import os, sys
from memgate import _proctree, _watchdog

def fail_drain(_proc, _scope):
    raise OSError("drain boom")

_watchdog.drain = fail_drain
rc = _watchdog.launch(64 << 20, sys.argv[1], ["true"], stats_file=sys.argv[2])
os._exit(rc)
"""
    rc, err, stats = _run_watchdog_case(tmp_path, body)
    assert rc == 125
    assert err == "memgate: watchdog failed: drain boom\n"
    assert not stats.exists()
