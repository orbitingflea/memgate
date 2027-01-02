from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from helpers import SRC, unit

from memgate import _proctree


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
    ready = tmp_path / "ready"
    body = f"""
import os, sys
from memgate import _proctree, _watchdog

_watchdog.POLL = 0.02
ready_path = {str(ready)!r}
real_processes = _proctree.processes

def boom():
    if not os.path.exists(ready_path):
        return real_processes()
    raise OSError("scan boom")

_proctree.processes = boom
cmd = ["sh", "-c", "trap '' TERM; : > " + ready_path + "; exec sleep 60"]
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
    deadline = time.monotonic() + 5
    while True:
        procs = _proctree.processes()
        if child_pid not in procs or procs[child_pid].zombie:
            break
        assert time.monotonic() < deadline
        time.sleep(0.02)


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
    "env -i sleep 60 & echo $! > " + pid_path + ".tmp && mv " + pid_path + ".tmp " + pid_path,
]
rc = _watchdog.launch(64 << 20, sys.argv[1], cmd, stats_file=sys.argv[2])
os._exit(rc)
"""
    rc, err, stats = _run_watchdog_case(tmp_path, body)
    assert rc == 125
    assert err == "memgate: watchdog failed: drain boom\n"
    assert not stats.exists()
    child_pid = int(child_pid_file.read_text().strip())
    deadline = time.monotonic() + 5
    while True:
        procs = _proctree.processes()
        if child_pid not in procs or procs[child_pid].zombie:
            break
        assert time.monotonic() < deadline
        time.sleep(0.02)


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


def test_watchdog_kills_forked_workers_sharing_lazyfree_pages(tmp_path: Path) -> None:
    worker = """
import ctypes, mmap, os, time
libc = ctypes.CDLL(None, use_errno=True)
chunk = 10 << 20
buf = mmap.mmap(-1, 5 * chunk, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
base = ctypes.addressof(ctypes.c_char.from_buffer(buf))
for off in range(0, 5 * chunk, chunk):
    for i in range(off, off + chunk, 4096):
        buf[i] = 1
    if libc.madvise(ctypes.c_void_p(base + off), ctypes.c_size_t(chunk), 8) != 0:
        raise OSError(ctypes.get_errno(), "madvise")
r, w = os.pipe()
pids = []
for _ in range(3):
    pid = os.fork()
    if pid == 0:
        os.close(r)
        live = bytearray(30 << 20)
        for i in range(0, len(live), 4096):
            live[i] = 2
        os.write(w, b"x")
        time.sleep(5)
        os._exit(0)
    pids.append(pid)
os.close(w)
got = b""
while len(got) < 3:
    part = os.read(r, 3 - len(got))
    if not part:
        raise RuntimeError("child exited early")
    got += part
os.close(r)
time.sleep(2)
for pid in pids:
    os.waitpid(pid, 0)
"""
    body = f"""
import os, sys
from memgate import _watchdog

_watchdog.POLL = 0.05
rc = _watchdog.launch(
    48 << 20,
    sys.argv[1],
    [sys.executable, "-c", {worker!r}],
    stats_file=sys.argv[2],
)
os._exit(rc)
"""
    rc, err, stats = _run_watchdog_case(tmp_path, body)
    assert rc == 99
    assert "retry with a larger --mem" in err
    data = json.loads(stats.read_text())
    assert data["oom_killed"] is True
    assert data["returncode"] == 99
    assert data["peak_bytes"] > 48 << 20


def test_watchdog_credits_unshared_lazyfree_pages(tmp_path: Path) -> None:
    worker = """
import ctypes, mmap, time
libc = ctypes.CDLL(None, use_errno=True)
chunk = 10 << 20
buf = mmap.mmap(-1, 6 * chunk, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
base = ctypes.addressof(ctypes.c_char.from_buffer(buf))
for off in range(0, 6 * chunk, chunk):
    for i in range(off, off + chunk, 4096):
        buf[i] = 1
    if libc.madvise(ctypes.c_void_p(base + off), ctypes.c_size_t(chunk), 8) != 0:
        raise OSError(ctypes.get_errno(), "madvise")
time.sleep(0.3)
"""
    body = f"""
import os, sys
from memgate import _watchdog

_watchdog.POLL = 0.05
rc = _watchdog.launch(
    48 << 20,
    sys.argv[1],
    [sys.executable, "-c", {worker!r}],
    stats_file=sys.argv[2],
)
os._exit(rc)
"""
    rc, err, stats = _run_watchdog_case(tmp_path, body)
    assert rc == 0, err
    assert json.loads(stats.read_text())["oom_killed"] is False


def test_watchdog_credits_private_lazyfree_with_shared_live_anon(
    tmp_path: Path,
) -> None:
    worker = """
import ctypes, mmap, os, tempfile, time
libc = ctypes.CDLL(None, use_errno=True)
live = bytearray(30 << 20)
for i in range(0, len(live), 4096):
    live[i] = 1
tf = tempfile.TemporaryFile()
tf.write(b"\\x03" * (20 << 20))
tf.flush()
os.fsync(tf.fileno())
fm = mmap.mmap(tf.fileno(), 20 << 20, mmap.MAP_SHARED, mmap.PROT_READ)
_ = sum(fm[i] for i in range(0, 20 << 20, 4096))
sfd = os.memfd_create("wd_shmem")
os.ftruncate(sfd, 20 << 20)
sm = mmap.mmap(sfd, 20 << 20, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
for i in range(0, 20 << 20, 4096):
    sm[i] = 4
def alloc_lazy():
    chunk = 4 << 20
    buf = mmap.mmap(-1, 6 * chunk, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
    base = ctypes.addressof(ctypes.c_char.from_buffer(buf))
    for off in range(0, 6 * chunk, chunk):
        for i in range(off, off + chunk, 4096):
            buf[i] = 2
        if libc.madvise(ctypes.c_void_p(base + off), ctypes.c_size_t(chunk), 8) != 0:
            raise OSError(ctypes.get_errno(), "madvise")
    return buf
r, w = os.pipe()
r2, w2 = os.pipe()
pids = []
for _ in range(2):
    pid = os.fork()
    if pid == 0:
        os.close(r); os.close(w2)
        _ = sum(fm[i] for i in range(0, 20 << 20, 4096))
        _ = sum(sm[i] for i in range(0, 20 << 20, 4096))
        keep = alloc_lazy()
        os.write(w, b"x")
        os.read(r2, 1)
        os._exit(0)
    pids.append(pid)
os.close(w); os.close(r2)
keep = alloc_lazy()
got = b""
while len(got) < 2:
    part = os.read(r, 2 - len(got))
    if not part:
        raise RuntimeError("child exited early")
    got += part
os.close(r)
time.sleep(0.3)
os.write(w2, b"go")
os.close(w2)
for pid in pids:
    os.waitpid(pid, 0)
"""
    body = f"""
import os, sys
from memgate import _watchdog

_watchdog.POLL = 0.05
rc = _watchdog.launch(
    96 << 20,
    sys.argv[1],
    [sys.executable, "-c", {worker!r}],
    stats_file=sys.argv[2],
)
os._exit(rc)
"""
    rc, err, stats = _run_watchdog_case(tmp_path, body)
    assert rc == 0, err
    assert json.loads(stats.read_text())["oom_killed"] is False


def test_watchdog_credits_shared_lazyfree_in_shared_live_vma(tmp_path: Path) -> None:
    if b"\nPss_Dirty:" not in Path("/proc/self/smaps_rollup").read_bytes():
        pytest.skip("kernel does not expose Pss_Dirty")
    worker = """
import ctypes, mmap, os, time
libc = ctypes.CDLL(None, use_errno=True)
buf = mmap.mmap(-1, 60 << 20, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
base = ctypes.addressof(ctypes.c_char.from_buffer(buf))
for i in range(0, 30 << 20, 4096):
    buf[i] = 1
chunk = 5 << 20
for off in range(30 << 20, 60 << 20, chunk):
    for i in range(off, off + chunk, 4096):
        buf[i] = 2
    if libc.madvise(ctypes.c_void_p(base + off), ctypes.c_size_t(chunk), 8) != 0:
        raise OSError(ctypes.get_errno(), "madvise")
r, w = os.pipe()
r2, w2 = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r); os.close(w2)
    os.write(w, b"x")
    os.read(r2, 1)
    os._exit(0)
os.close(w); os.close(r2)
if not os.read(r, 1):
    raise RuntimeError("child exited early")
os.close(r)
time.sleep(0.3)
os.write(w2, b"x")
os.close(w2)
os.waitpid(pid, 0)
"""
    body = f"""
import os, sys
from memgate import _watchdog

_watchdog.POLL = 0.05
rc = _watchdog.launch(
    52 << 20,
    sys.argv[1],
    [sys.executable, "-c", {worker!r}],
    stats_file=sys.argv[2],
)
os._exit(rc)
"""
    rc, err, stats = _run_watchdog_case(tmp_path, body)
    assert rc == 0, err
    assert json.loads(stats.read_text())["oom_killed"] is False
