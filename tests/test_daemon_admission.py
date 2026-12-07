from __future__ import annotations

import errno
import json
import os
import resource
import socket
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from memgate import memgated

M = 1 << 20


def unit(n: int) -> str:
    return f"memrun-{n}-{n:08x}.scope"


def test_bind_refuses_live_and_replaces_stale(tmp_path: Path) -> None:
    path = str(tmp_path / "s")
    live = memgated.bind(path)
    assert os.stat(path).st_mode & 0o077 == 0
    with pytest.raises(SystemExit):
        memgated.bind(path)
    live.close()
    memgated.bind(path).close()
    Path(path).unlink()
    Path(path).write_text("")
    with pytest.raises(SystemExit):
        memgated.bind(path)
    assert os.stat(path).st_size == 0


def test_bad_claims_are_dropped(
    daemon: tuple[memgated.Daemon, str],
    send: Callable[[str, Any], tuple[socket.socket, Any]],
) -> None:
    d, path = daemon
    for msg in [
        {"op": "claim", "mem": True, "unit": unit(1)},
        {"op": "claim", "mem": 64 * M, "unit": "x.scope"},
        {"op": "claim", "mem": 64 * M, "unit": unit(1) + "\n"},
        [1],
    ] + [
        {"op": "claim", "mem": 64 * M, "unit": bad}
        for bad in [
            "../memrun-1-00000000.scope",
            "Worker-1-00000000.scope",
            "-bad-1-00000000.scope",
            "a" * 33 + "-1-00000000.scope",
        ]
    ]:
        _, f = send(path, msg)
        assert f.readline() == "" and not d.running and not d.queue


def test_duplicate_active_unit_is_rejected(
    daemon: tuple[memgated.Daemon, str],
    send: Callable[[str, Any], tuple[socket.socket, Any]],
    claim: Callable[[str, int, int], tuple[socket.socket, Any, Any]],
) -> None:
    _, path = daemon
    s1, f1, ev1 = claim(path, 100 * M, 1)
    assert ev1 == {"event": "admitted"}
    s2, f2 = send(path, {"op": "claim", "mem": 100 * M, "unit": unit(1)})
    assert f2.readline() == ""
    f2.close()
    s2.close()
    f1.close()
    s1.close()


def test_fifo_admission_and_kill_on_disconnect(
    daemon: tuple[memgated.Daemon, str],
    tmp_path: Path,
    send: Callable[[str, Any], tuple[socket.socket, Any]],
    claim: Callable[[str, int, int], tuple[socket.socket, Any, Any]],
) -> None:
    _, path = daemon
    a, _, ev = claim(path, 600 * M, 1)
    assert ev == {"event": "admitted"}
    _, fb, ev = claim(path, 400 * M, 2)
    assert ev == {"event": "queued", "position": 1}
    _, fc, ev = claim(path, 16 * M, 3)
    assert ev == {"event": "queued", "position": 2}
    _, fd, ev = claim(path, 901 * M, 4)
    assert ev == {"event": "refused", "max_claim": 900 * M, "reserve": 100 * M}
    assert fd.readline() == ""
    scope1 = tmp_path / unit(1)
    scope1.mkdir()
    (scope1 / "cgroup.kill").write_text("")
    a.close()
    assert json.loads(fb.readline()) == {"event": "admitted"}
    assert json.loads(fc.readline()) == {"event": "admitted"}
    assert (scope1 / "cgroup.kill").read_text() == "1"
    _, f = send(path, {"op": "status"})
    st = json.loads(f.readline())
    assert [j["unit"] for j in st["running"]] == [unit(2), unit(3)]
    assert st["queued"] == [] and st["unused_claims"] == 416 * M


def test_generic_scope_unit_is_accounted_and_killed(
    daemon: tuple[memgated.Daemon, str],
    tmp_path: Path,
    send: Callable[[str, Any], tuple[socket.socket, Any]],
    write_stat: Callable[[Path, int], None],
    wait_until: Callable[..., None],
) -> None:
    _, path = daemon
    u = "worker-42-0123abcd.scope"
    s, f = send(path, {"op": "claim", "mem": 300 * M, "unit": u, "name": "w"})
    assert json.loads(f.readline()) == {"event": "admitted"}
    write_stat(tmp_path / u, 100 * M)
    kill = tmp_path / u / "cgroup.kill"
    kill.write_text("")
    _, fs = send(path, {"op": "status"})
    st = json.loads(fs.readline())
    assert len(st["running"]) == 1
    job = st["running"][0]
    assert (job["name"], job["mem"], job["unit"]) == ("w", 300 * M, u)
    assert isinstance(st["now"], float)
    assert isinstance(job["queued_at"], float)
    assert isinstance(job["started_at"], float)
    assert job["queued_at"] <= job["started_at"] <= st["now"]
    assert st["unused_claims"] == 200 * M
    f.close()
    s.close()
    wait_until(lambda: kill.read_text() == "1", timeout=1.0)
    assert kill.read_text() == "1"


def test_late_scope_is_killed_after_disconnect(
    daemon: tuple[memgated.Daemon, str],
    tmp_path: Path,
    claim: Callable[[str, int, int], tuple[socket.socket, Any, Any]],
    wait_until: Callable[..., None],
) -> None:
    _, path = daemon
    a, fa, ev = claim(path, 64 * M, 1)
    assert ev == {"event": "admitted"}
    fa.close()
    a.close()
    time.sleep(0.05)
    scope = tmp_path / unit(1)
    scope.mkdir()
    kill = scope / "cgroup.kill"
    kill.write_text("")
    wait_until(lambda: kill.read_text() == "1", timeout=1.0)
    assert kill.read_text() == "1"


def test_bind_uses_flock_to_prevent_shutdown_and_startup_races(
    tmp_path: Path,
) -> None:
    path = str(tmp_path / "flock.sock")
    live = memgated.bind(path)
    try:
        assert Path(f"{path}.lock").exists()
        # Closing only the listener simulates the shutdown window before unlink:
        # the held flock must still block a replacement daemon from binding.
        live.sock.close()
        with pytest.raises(SystemExit):
            memgated.bind(path)
        assert Path(path).exists()
    finally:
        live.close(unlink=True)
    assert not Path(path).exists()

    results: list[Any] = []
    barrier = threading.Barrier(2)

    def try_bind() -> None:
        barrier.wait()
        try:
            results.append(memgated.bind(path))
        except SystemExit as e:
            results.append(e.code)

    threads = [threading.Thread(target=try_bind) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)
    winners = [r for r in results if isinstance(r, memgated.BoundSocket)]
    losers = [r for r in results if not isinstance(r, memgated.BoundSocket)]
    try:
        assert len(winners) == 1
        assert losers == [1]
        with socket.socket(socket.AF_UNIX) as probe:
            probe.settimeout(1.0)
            probe.connect(path)
    finally:
        for w in winners:
            w.close(unlink=True)


def test_idle_init_client_is_reaped_after_timeout(
    monkeypatch: pytest.MonkeyPatch,
    start_daemon: Callable[..., tuple[memgated.Daemon, str]],
) -> None:
    monkeypatch.setattr(memgated, "INIT_TIMEOUT", 0.05)
    _, path = start_daemon(sock_name="init-timeout.sock")
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(1.0)
        s.connect(path)
        assert s.recv(1) == b""


def test_emfile_on_accept_pauses_listener_without_spinning(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(memgated, "ACCEPT_BACKOFF", 0.05)
    path = str(tmp_path / "emfile.sock")
    raw = socket.socket(socket.AF_UNIX)
    raw.bind(path)
    raw.listen(16)
    raw.setblocking(False)
    calls = [0]
    fail_emfile = [True]

    class _EmfileSocket:
        def fileno(self) -> int:
            return raw.fileno()

        def accept(self) -> tuple[socket.socket, Any]:
            calls[0] += 1
            if fail_emfile[0]:
                raise OSError(errno.EMFILE, "Too many open files")
            return raw.accept()

    d = memgated.Daemon("100M", str(tmp_path), lambda: (1000 * M, 1000 * M))
    proxy: Any = _EmfileSocket()
    threading.Thread(target=d.loop, args=(proxy,), daemon=True).start()

    with socket.socket(socket.AF_UNIX) as cli:
        cli.settimeout(2.0)
        cli.connect(path)
        time.sleep(0.15)
        assert calls[0] <= 10
        fail_emfile[0] = False
        cli.sendall(b'{"op": "status"}\n')
        with cli.makefile() as f:
            st = json.loads(f.readline())
        assert st["mem_total"] == 1000 * M


def test_raise_nofile_raises_soft_without_lowering(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[int, tuple[int, int]]] = []
    limit = [(1024, 1048576)]

    def fake_getrlimit(res: int) -> tuple[int, int]:
        assert res == resource.RLIMIT_NOFILE
        return limit[0]

    def fake_setrlimit(res: int, vals: tuple[int, int]) -> None:
        calls.append((res, vals))

    monkeypatch.setattr(resource, "getrlimit", fake_getrlimit)
    monkeypatch.setattr(resource, "setrlimit", fake_setrlimit)

    memgated._raise_nofile()
    assert calls == [(resource.RLIMIT_NOFILE, (memgated.MAX_NOFILE, 1048576))]

    calls.clear()
    limit[0] = (1048576, 1048576)
    memgated._raise_nofile()
    assert calls == []
