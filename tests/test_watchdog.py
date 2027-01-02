from __future__ import annotations

import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from helpers import clean_env, unit, wait_until

from memgate import _proctree


def _run_watchdog_case(tmp_path: Path, body: str) -> tuple[int, str, Path]:
    stats = tmp_path / "stats.json"
    proc = subprocess.run(
        [sys.executable, "-c", body, unit(os.getpid()), str(stats)],
        env=clean_env(),
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    return proc.returncode, proc.stderr, stats


def _child_gone(pid: int) -> bool:
    procs = _proctree.processes()
    return pid not in procs or procs[pid].zombie


def test_watchdog_fails_closed_on_scan_error(tmp_path: Path) -> None:
    ready = tmp_path / "ready"
    body = f"""
import os, sys
from memgate import _proctree, _watchdog

_watchdog.POLL = 0.02
ready_path = {str(ready)!r}
real_listdir = _proctree.os.listdir

def boom(path):
    if path.startswith("/proc/") and os.path.exists(ready_path):
        raise OSError("scan boom")
    return real_listdir(path)

_proctree.os.listdir = boom
cmd = ["sh", "-c", 'trap "" TERM; : > "$1"; exec sleep 60', "sh", ready_path]
rc = _watchdog.launch(64 << 20, sys.argv[1], cmd, stats_file=sys.argv[2])
os._exit(rc)
"""
    rc, err, stats = _run_watchdog_case(tmp_path, body)
    assert rc == 125
    assert err == "memgate: watchdog failed: scan boom\n"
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
    'sleep 60 & echo $! > "$1.tmp" && mv "$1.tmp" "$1"; exec sleep 60',
    "sh",
    pid_path,
]
rc = _watchdog.launch(1, sys.argv[1], cmd, stats_file=sys.argv[2])
os._exit(rc)
"""
    rc, err, stats = _run_watchdog_case(tmp_path, body)
    assert rc == 125
    assert "memgate: watchdog failed: smaps boom\n" in err
    assert not stats.exists()
    child_pid = int(child_pid_file.read_text().strip())
    wait_until(lambda: _child_gone(child_pid), timeout=5.0)


def test_watchdog_fails_closed_on_drain_error(tmp_path: Path) -> None:
    child_pid_file = tmp_path / "drain-child.pid"
    body = f"""
import os, sys
from memgate import _watchdog

pid_path = {str(child_pid_file)!r}

def fail_drain(_proc, _scope):
    raise OSError("drain boom")

_watchdog.drain = fail_drain
cmd = [
    "sh",
    "-c",
    'env -i sleep 60 & echo $! > "$1.tmp" && mv "$1.tmp" "$1"',
    "sh",
    pid_path,
]
rc = _watchdog.launch(64 << 20, sys.argv[1], cmd, stats_file=sys.argv[2])
os._exit(rc)
"""
    rc, err, stats = _run_watchdog_case(tmp_path, body)
    assert rc == 125
    assert err == "memgate: watchdog failed: drain boom\n"
    assert not stats.exists()
    child_pid = int(child_pid_file.read_text().strip())
    wait_until(lambda: _child_gone(child_pid), timeout=5.0)


def test_watchdog_enforce_is_noop_when_failed_or_stopped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from memgate import _watchdog

    tree = object.__new__(_watchdog.Tree)
    tree.leader = 1
    tree.claim = 100
    tree.peak = 40
    tree.oom_killed = False
    tree.failed = True
    tree._stopped = _watchdog.threading.Event()

    called = False

    def fail_live() -> dict[int, _proctree.Process]:
        nonlocal called
        called = True
        return {}

    monkeypatch.setattr(tree, "_live", fail_live)
    tree.enforce()
    assert not called and tree.peak == 40 and not tree.oom_killed

    tree.failed = False
    tree._stopped.set()
    tree.enforce()
    assert not called and tree.peak == 40 and not tree.oom_killed


def test_subtree_catches_reparented_child_and_blocks_pid_reuse(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    me = os.getpid()
    tid = str(threading.get_native_id())
    root_reads = 0

    def fake_listdir(path: str) -> list[str]:
        if path == f"/proc/{me}/task":
            return [tid]
        if path == "/proc/100/task":
            return ["100"]
        if path == "/proc/200/task":
            return ["200"]
        if path == "/proc/300/task":
            return ["300"]
        raise AssertionError(f"unexpected listdir: {path}")

    def fake_read_bytes(path: str) -> bytes:
        nonlocal root_reads
        if path == f"/proc/{me}/task/{tid}/children":
            root_reads += 1
            return b"100 300\n" if root_reads == 1 else b"200\n"
        if path == "/proc/100/status":
            return f"Name:\ta\nState:\tS (sleeping)\nPPid:\t{me}\nThreads:\t1\nRssAnon:\t10 kB\n".encode()
        if path == "/proc/100/task/100/children":
            return b""
        if path == "/proc/200/status":
            return f"Name:\tb\nState:\tS (sleeping)\nPPid:\t{me}\nThreads:\t1\nRssAnon:\t20 kB\n".encode()
        if path == "/proc/200/task/200/children":
            return b""
        if path == "/proc/300/status":
            return b"Name:\tc\nState:\tS (sleeping)\nPPid:\t1\nThreads:\t1\nRssAnon:\t999 kB\n"
        raise AssertionError(f"unexpected read: {path}")

    monkeypatch.setattr(_proctree.os, "listdir", fake_listdir)
    monkeypatch.setattr(_proctree, "read_bytes", fake_read_bytes)
    monkeypatch.setattr(
        _proctree,
        "processes",
        lambda: (_ for _ in ()).throw(AssertionError("unexpected full scan")),
    )
    found = _proctree.subtree(me)
    assert set(found) == {200}
    assert found[200].parent == me and found[200].rss == 20 * 1024


def test_subtree_falls_back_when_children_unsupported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    me = os.getpid()
    tid = str(threading.get_native_id())
    fallback_called = False

    def fake_listdir(path: str) -> list[str]:
        if path == f"/proc/{me}/task":
            return [tid]
        raise AssertionError(path)

    def fake_read_bytes(path: str) -> bytes:
        if path.endswith("/children"):
            raise FileNotFoundError(path)
        raise AssertionError(path)

    def fake_processes() -> dict[int, _proctree.Process]:
        nonlocal fallback_called
        fallback_called = True
        return {
            me: _proctree.Process(1, False, 0),
            555: _proctree.Process(me, False, 4096),
        }

    monkeypatch.setattr(_proctree.os, "listdir", fake_listdir)
    monkeypatch.setattr(_proctree, "read_bytes", fake_read_bytes)
    monkeypatch.setattr(_proctree, "processes", fake_processes)
    found = _proctree.subtree(me)
    assert fallback_called and set(found) == {555}


def test_subtree_handles_zombie_leader_without_full_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    me = os.getpid()
    tid = str(threading.get_native_id())

    def fake_listdir(path: str) -> list[str]:
        if path == f"/proc/{me}/task":
            return [tid]
        if path == "/proc/400/task":
            return ["400", "401"]
        if path == "/proc/402/task":
            return ["402"]
        raise AssertionError(path)

    def fake_read_bytes(path: str) -> bytes:
        if path == f"/proc/{me}/task/{tid}/children":
            return b"400\n"
        if path == "/proc/400/status":
            return f"Name:\tz\nState:\tZ (zombie)\nPPid:\t{me}\nThreads:\t2\n".encode()
        if path == "/proc/400/task/401/status":
            return f"Name:\tz\nState:\tS (sleeping)\nPPid:\t{me}\nThreads:\t2\nRssAnon:\t32 kB\n".encode()
        if path == "/proc/400/task/400/children":
            return b""
        if path == "/proc/400/task/401/children":
            return b"402\n"
        if path == "/proc/402/status":
            return b"Name:\tk\nState:\tS (sleeping)\nPPid:\t400\nThreads:\t1\nRssAnon:\t8 kB\n"
        if path == "/proc/402/task/402/children":
            return b""
        raise AssertionError(path)

    monkeypatch.setattr(_proctree.os, "listdir", fake_listdir)
    monkeypatch.setattr(_proctree, "read_bytes", fake_read_bytes)
    monkeypatch.setattr(
        _proctree,
        "processes",
        lambda: (_ for _ in ()).throw(AssertionError("unexpected full scan")),
    )
    found = _proctree.subtree(me)
    assert set(found) == {400, 402}
    assert not found[400].zombie and found[400].rss == 32 * 1024
    assert found[402].parent == 400 and found[402].rss == 8 * 1024


def test_subtree_real_nondumpable_child_and_reparented_grandchild() -> None:
    code = """
import ctypes, os, sys, time
from memgate import _proctree
ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0)
r, w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r)
    gpid = os.fork()
    if gpid == 0:
        ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0)
        b = bytearray(8 << 20)
        for i in range(0, len(b), 4096):
            b[i] = 1
        os.write(w, f"{os.getpid()}\\n".encode())
        os.close(w)
        time.sleep(30)
        os._exit(0)
    os.close(w)
    os._exit(0)
os.close(w)
os.waitpid(pid, 0)
gpid = int(os.read(r, 64).decode().strip())
os.close(r)
try:
    sub = _proctree.subtree(os.getpid())
    assert gpid in sub, sub
    assert not sub[gpid].zombie and sub[gpid].rss >= (7 << 20), sub[gpid]
finally:
    os.kill(gpid, 9)
    os.waitpid(gpid, 0)
"""
    proc = subprocess.run(
        [sys.executable, "-c", code],
        env=clean_env(),
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode == 0, proc.stderr
