from __future__ import annotations

import ctypes
import json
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
    if (isinstance(path, int) or path.startswith("/proc")) and os.path.exists(ready_path):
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


def test_watchdog_launch_bounds_proc_wait_on_unkillable_leader(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import signal

    from memgate import _watchdog

    wait_timeouts: list[float | None] = []

    class _UnkillableProc:
        pid = 4444

        def poll(self) -> None:
            return None

        def kill(self) -> None:
            raise PermissionError("operation not permitted")

        def wait(self, timeout: float | None = None) -> int:
            wait_timeouts.append(timeout)
            assert timeout is not None
            raise subprocess.TimeoutExpired(["sleep"], timeout)

    class _FakeTree:
        def __init__(self, leader: int, claim: int) -> None:
            self.leader, self.claim = leader, claim
            self.peak = 1024
            self.oom_killed = False
            self.failed = False
            self.stopped = False

        def stop(self) -> None:
            self.stopped = True

    class _FakeLibc:
        def prctl(self, *_a: object) -> int:
            return 0

    monkeypatch.setattr(_watchdog.ctypes, "CDLL", lambda *_a, **_kw: _FakeLibc())
    monkeypatch.setattr(_watchdog, "start", lambda *_a, **_kw: _UnkillableProc())
    monkeypatch.setattr(_watchdog, "Tree", _FakeTree)
    monkeypatch.setattr(_watchdog, "wait", lambda *_a, **_kw: None)
    monkeypatch.setattr(_watchdog, "drain", lambda *_a, **_kw: None)
    monkeypatch.setattr(signal, "sigpending", set)

    stats = tmp_path / "stats.json"
    rc = _watchdog.launch(
        64 << 20,
        unit(10),
        ["sleep", "60"],
        stats_file=str(stats),
        timeout=1.0,
        timeout_spec="1s",
    )
    assert rc == 124
    assert wait_timeouts == [_watchdog.KILL_WAIT]
    data = json.loads(stats.read_text())
    assert data["timed_out"] is True and data["returncode"] == 124


def _patch_procfs(
    monkeypatch: pytest.MonkeyPatch,
    tids_by_pid: dict[int, list[str]],
    files: dict[tuple[int, str], bytes | BaseException],
) -> None:
    open_fds: dict[int, tuple[int, str]] = {}
    next_fd = 10000

    def fake_open(path: str, flags: int, dir_fd: int | None = None) -> int:
        nonlocal next_fd
        if dir_fd is None:
            pid = int(path.removeprefix("/proc/"))
            kind = "proc"
        else:
            pid, base = open_fds[dir_fd]
            assert base == "proc" and path == "task"
            kind = "task"
        fd = next_fd
        next_fd += 1
        open_fds[fd] = (pid, kind)
        return fd

    def fake_close(fd: int) -> None:
        open_fds.pop(fd)

    def fake_listdir(target: int | str) -> list[str]:
        assert isinstance(target, int)
        pid, kind = open_fds[target]
        assert kind == "task"
        return list(tids_by_pid[pid])

    def fake_read_at(dfd: int, rel: str) -> bytes:
        pid, kind = open_fds[dfd]
        key = (pid, f"task/{rel}" if kind == "task" else rel)
        val = files[key]
        if isinstance(val, BaseException):
            raise val
        return val

    monkeypatch.setattr(_proctree.os, "open", fake_open)
    monkeypatch.setattr(_proctree.os, "close", fake_close)
    monkeypatch.setattr(_proctree.os, "listdir", fake_listdir)
    monkeypatch.setattr(_proctree, "_read_at", fake_read_at)


def test_subtree_catches_reparented_child_and_blocks_pid_reuse(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    me = os.getpid()
    tid = str(threading.get_native_id())
    p1, p2, p3 = me + 1000, me + 1001, me + 1002
    root_reads = 0

    tids_by_pid = {me: [tid], p1: [str(p1)], p2: [str(p2)], p3: [str(p3)]}
    files: dict[tuple[int, str], bytes | BaseException] = {
        (p1, "status"): (
            f"Name:\ta\nState:\tS (sleeping)\nPPid:\t{me}\nThreads:\t1\nRssAnon:\t10 kB\n".encode()
        ),
        (p1, f"task/{p1}/children"): b"",
        (p2, "status"): (
            f"Name:\tb\nState:\tS (sleeping)\nPPid:\t{me}\nThreads:\t1\nRssAnon:\t20 kB\n".encode()
        ),
        (p2, f"task/{p2}/children"): b"",
        (p3, "status"): (
            b"Name:\tc\nState:\tS (sleeping)\nPPid:\t1\nThreads:\t1\nRssAnon:\t999 kB\n"
        ),
    }
    _patch_procfs(monkeypatch, tids_by_pid, files)
    orig_read_at = _proctree._read_at

    def read_with_reparent(dfd: int, rel: str) -> bytes:
        nonlocal root_reads
        if rel == f"{tid}/children":
            root_reads += 1
            return f"{p1} {p3}\n".encode() if root_reads == 1 else f"{p2}\n".encode()
        return orig_read_at(dfd, rel)

    monkeypatch.setattr(_proctree, "_read_at", read_with_reparent)
    monkeypatch.setattr(
        _proctree,
        "processes",
        lambda: (_ for _ in ()).throw(AssertionError("unexpected full scan")),
    )
    found = _proctree.subtree(me)
    assert set(found) == {p2}
    assert found[p2].parent == me and found[p2].rss == 20 * 1024


@pytest.mark.parametrize("mode", ["empty_task", "reused_pid"])
def test_subtree_retries_on_empty_task_dir_or_reused_child_pid(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    me = os.getpid()
    tid = str(threading.get_native_id())
    reaper, exiting, grand = me + 4000, me + 4001, me + 4002
    root_reads = 0
    reaper_reads = 0

    tids_by_pid = {
        me: [tid],
        reaper: [str(reaper)],
        exiting: [] if mode == "empty_task" else [str(exiting)],
        grand: [str(grand)],
    }
    exiting_ppid = me if mode == "empty_task" else 1
    files: dict[tuple[int, str], bytes | BaseException] = {
        (reaper, "status"): (
            f"Name:\tr\nState:\tS (sleeping)\nPPid:\t{me}\nThreads:\t1\nRssAnon:\t8 kB\n".encode()
        ),
        (exiting, "status"): (
            f"Name:\te\nState:\tS (sleeping)\nPPid:\t{exiting_ppid}\nThreads:\t1\nRssAnon:\t4 kB\n".encode()
        ),
        (grand, "status"): (
            f"Name:\tg\nState:\tS (sleeping)\nPPid:\t{reaper}\nThreads:\t1\nRssAnon:\t12 kB\n".encode()
        ),
        (grand, f"task/{grand}/children"): b"",
    }
    _patch_procfs(monkeypatch, tids_by_pid, files)
    orig_read_at = _proctree._read_at

    def read_race(dfd: int, rel: str) -> bytes:
        nonlocal root_reads, reaper_reads
        if rel == f"{tid}/children":
            root_reads += 1
            return (
                f"{exiting} {reaper}\n".encode()
                if root_reads == 1
                else f"{reaper}\n".encode()
            )
        if rel == f"{reaper}/children":
            reaper_reads += 1
            return b"" if reaper_reads == 1 else f"{grand}\n".encode()
        return orig_read_at(dfd, rel)

    monkeypatch.setattr(_proctree, "_read_at", read_race)
    monkeypatch.setattr(
        _proctree,
        "processes",
        lambda: (_ for _ in ()).throw(AssertionError("unexpected full scan")),
    )
    found = _proctree.subtree(me)
    assert set(found) == {reaper, grand}
    assert found[grand].parent == reaper and found[grand].rss == 12 * 1024


@pytest.mark.parametrize(
    ("on_root", "exc"),
    [
        (True, FileNotFoundError("no children")),
        (False, PermissionError("denied")),
    ],
)
def test_subtree_falls_back_on_unsupported_or_denied_children(
    monkeypatch: pytest.MonkeyPatch, on_root: bool, exc: BaseException
) -> None:
    me = os.getpid()
    tid = str(threading.get_native_id())
    child = me + 2000
    fallback_called = False
    tids_by_pid = {me: [tid], child: [str(child)]}
    files: dict[tuple[int, str], bytes | BaseException] = {
        (me, f"task/{tid}/children"): exc if on_root else f"{child}\n".encode(),
        (child, "status"): (
            f"Name:\tk\nState:\tS (sleeping)\nPPid:\t{me}\nThreads:\t1\nRssAnon:\t4 kB\n".encode()
        ),
        (child, f"task/{child}/children"): exc,
    }
    _patch_procfs(monkeypatch, tids_by_pid, files)

    def fake_processes() -> dict[int, _proctree.Process]:
        nonlocal fallback_called
        fallback_called = True
        return {
            me: _proctree.Process(1, False, 0),
            child: _proctree.Process(me, False, 4096),
        }

    monkeypatch.setattr(_proctree, "processes", fake_processes)
    found = _proctree.subtree(me)
    assert fallback_called and set(found) == {child}


def test_subtree_handles_zombie_leader_without_full_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    me = os.getpid()
    tid = str(threading.get_native_id())
    zl, worker, kid = me + 3000, me + 3001, me + 3002
    tids_by_pid = {me: [tid], zl: [str(zl), str(worker)], kid: [str(kid)]}
    files: dict[tuple[int, str], bytes | BaseException] = {
        (me, f"task/{tid}/children"): f"{zl}\n".encode(),
        (zl, "status"): (
            f"Name:\tz\nState:\tZ (zombie)\nPPid:\t{me}\nThreads:\t2\n".encode()
        ),
        (zl, f"task/{worker}/status"): (
            f"Name:\tz\nState:\tS (sleeping)\nPPid:\t{me}\nThreads:\t2\nRssAnon:\t32 kB\n".encode()
        ),
        (zl, f"task/{zl}/children"): b"",
        (zl, f"task/{worker}/children"): f"{kid}\n".encode(),
        (kid, "status"): (
            f"Name:\tk\nState:\tS (sleeping)\nPPid:\t{zl}\nThreads:\t1\nRssAnon:\t8 kB\n".encode()
        ),
        (kid, f"task/{kid}/children"): b"",
    }
    _patch_procfs(monkeypatch, tids_by_pid, files)
    monkeypatch.setattr(
        _proctree,
        "processes",
        lambda: (_ for _ in ()).throw(AssertionError("unexpected full scan")),
    )
    found = _proctree.subtree(me)
    assert set(found) == {zl, kid}
    assert not found[zl].zombie and found[zl].rss == 32 * 1024
    assert found[kid].parent == zl and found[kid].rss == 8 * 1024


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


def _is_disk_backed(path: Path) -> bool:
    class _Statfs(ctypes.Structure):
        _fields_ = [("f_type", ctypes.c_long), ("_pad", ctypes.c_byte * 256)]

    st = _Statfs()
    if ctypes.CDLL(None).statfs(os.fsencode(path), ctypes.byref(st)) != 0:
        return False
    return st.f_type not in (0x01021994, 0x858458F6)


def test_watchdog_credits_private_lazyfree_with_shared_clean_file_pages(
    tmp_path: Path,
) -> None:
    backing_dir = next(
        (
            d
            for d in (tmp_path, Path("/var/tmp"))
            if os.access(d, os.W_OK) and _is_disk_backed(d)
        ),
        None,
    )
    if backing_dir is None:
        pytest.skip("needs disk-backed directory for clean file mapping")
    worker = f"""
import ctypes, mmap, os, tempfile, time
libc = ctypes.CDLL(None, use_errno=True)
M = 1 << 20
chunk = 4 * M
def make_lazyfree():
    lf = mmap.mmap(-1, 32 * M, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
    base = ctypes.addressof(ctypes.c_char.from_buffer(lf))
    for off in range(0, 32 * M, chunk):
        for i in range(off, off + chunk, 4096):
            lf[i] = 3
        if libc.madvise(ctypes.c_void_p(base + off), ctypes.c_size_t(chunk), 8) != 0:
            raise OSError(ctypes.get_errno(), "madvise")
    return lf
with tempfile.TemporaryFile(dir={str(backing_dir)!r}) as f:
    f.write(b"\\x01" * (32 * M))
    f.flush()
    os.fsync(f.fileno())
    file_map = mmap.mmap(f.fileno(), 32 * M, mmap.MAP_SHARED, mmap.PROT_READ)
    for i in range(0, 32 * M, 4096):
        _ = file_map[i]
    live = mmap.mmap(-1, 64 * M, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
    for i in range(0, 64 * M, 4096):
        live[i] = 2
    r1, w1 = os.pipe()
    r2, w2 = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r1)
        os.close(w2)
        for i in range(0, 32 * M, 4096):
            _ = file_map[i]
        lf = make_lazyfree()
        os.write(w1, b"1")
        os.read(r2, 1)
        os._exit(0)
    os.close(w1)
    os.close(r2)
    lf = make_lazyfree()
    assert os.read(r1, 1) == b"1"
    time.sleep(0.35)
    os.write(w2, b"x")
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
    data = json.loads(stats.read_text())
    assert data["oom_killed"] is False
    assert data["peak_bytes"] <= 96 << 20
