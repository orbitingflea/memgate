from __future__ import annotations

import contextlib
import json
import os
import resource
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Generator, Iterator
from pathlib import Path
from typing import Any

import pytest
from helpers import SRC, M, running, unit

from memgate import memgated, memrun
from memgate._admission import Admission


@contextlib.contextmanager
def open_server(
    tmp_path: Path,
) -> Generator[tuple[memgated.Server, str, list[Conn]]]:
    path = str(tmp_path / "s")
    admission = Admission("100M", str(tmp_path), lambda: (1000 * M, 1000 * M))
    conns: list[Conn] = []
    with (
        memgated.listen(path) as lsock,
        memgated.Server(lsock, admission) as server,
    ):
        assert not lsock.getblocking()
        try:
            yield server, path, conns
        finally:
            for conn in conns:
                conn.close()


@pytest.fixture
def path(tmp_path: Path) -> Iterator[str]:
    stop = threading.Event()

    def serve(server: memgated.Server) -> None:
        while not stop.is_set():
            server.serve_once(0.01)

    with open_server(tmp_path) as (server, socket_path, _):
        thread = threading.Thread(target=serve, args=(server,))
        thread.start()
        try:
            yield socket_path
        finally:
            stop.set()
            thread.join()


class Conn:
    def __init__(self, path: str) -> None:
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(5)
        self.sock.connect(path)
        self.file = self.sock.makefile()

    def send(self, msg: Any) -> Conn:
        self.sock.sendall(json.dumps(msg).encode() + b"\n")
        return self

    def recv(self) -> Any:
        line = self.file.readline()
        return json.loads(line) if line else None

    def claim(self, n: int, mem: int, **extra: Any) -> Any:
        msg = {"op": "claim", "mem": mem * M, "unit": unit(n), **extra}
        return self.send(msg).recv()

    def close(self) -> None:
        self.file.close()
        self.sock.close()


def test_claim_lifecycle(path: str, tmp_path: Path) -> None:
    conns = [Conn(path) for _ in range(5)]
    a, b, c, d, st = conns
    assert a.claim(1, 600, name="a") == {"event": "admitted"}
    assert b.claim(2, 400) == {"event": "queued", "position": 1}
    assert c.claim(3, 16) == {"event": "queued", "position": 2}
    refused = {"event": "refused", "max_claim": 900 * M, "reserve": 100 * M}
    assert d.claim(4, 1 << 40) == refused and d.recv() is None
    kill = tmp_path / unit(1) / "cgroup.kill"
    kill.parent.mkdir()
    kill.touch()
    a.close()
    assert b.recv() == {"event": "admitted"}
    assert c.recv() == {"event": "admitted"}
    assert kill.read_text() == "1"
    status = st.send({"op": "status"}).recv()
    assert [job["unit"] for job in status["running"]] == [unit(2), unit(3)]
    assert status["queued"] == [] and status["unused_claims"] == 416 * M
    for conn in conns:
        conn.close()


def test_bad_request_closes_the_connection(path: str) -> None:
    for msg in ([1], {"op": "claim", "mem": 64 * M}, {"op": "x"}, "y" * 9000):
        conn = Conn(path)
        with contextlib.suppress(BrokenPipeError):
            conn.send(msg)
        with contextlib.suppress(ConnectionResetError):
            assert conn.recv() is None
        conn.close()
    probe = Conn(path)
    assert probe.send({"op": "status"}).recv()["running"] == []
    probe.close()


def test_request_limit_spans_reads(path: str) -> None:
    conn = Conn(path)
    conn.sock.sendall(b"{" + b" " * 4000)
    time.sleep(0.1)
    conn.sock.sendall(b" " * 4000 + b'"op": "status"}\n')
    assert conn.recv() is None
    conn.close()


def test_client_that_leaves_while_queued_is_forgotten(path: str) -> None:
    a, b, c = Conn(path), Conn(path), Conn(path)
    a.claim(1, 600)
    b.claim(2, 400)
    b.close()
    assert c.claim(3, 200) == {"event": "admitted"}
    a.close()
    c.close()


def test_status_command_prints_the_reply(
    path: str, capsys: pytest.CaptureFixture[str]
) -> None:
    conns = []
    for n in range(1, 201):
        conns.append(Conn(path))
        assert conns[-1].claim(n, 600, name="n" * 2000)
    assert memrun.main(["--status", "--socket", path]) == 0
    status = json.loads(capsys.readouterr().out)
    assert len(status["running"]) == 1 and len(status["queued"]) == 199
    for conn in conns:
        conn.close()


def test_unread_status_does_not_hold_up_claims(path: str) -> None:
    conns = []
    for n in range(1, 201):
        conns.append(Conn(path))
        conns[-1].claim(n, 600, name="n" * 2000)
    reader = Conn(path).send({"op": "status"})
    assert reader.sock.recv(1, socket.MSG_PEEK)
    conns[0].close()
    assert conns[1].recv() == {"event": "admitted"}
    assert len(reader.recv()["queued"]) == 199
    for conn in [reader, *conns]:
        conn.close()


def test_status_command_rejects_a_cut_reply(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    path = str(tmp_path / "s")

    def serve(lsock: socket.socket) -> None:
        conn, _ = lsock.accept()
        with conn:
            conn.recv(4096)
            conn.sendall(b'{"mem_total": 123')

    with memgated.listen(path) as lsock:
        thread = threading.Thread(target=serve, args=(lsock,))
        thread.start()
        with pytest.raises(SystemExit) as exc:
            memrun.main(["--status", "--socket", path])
        thread.join()
    assert exc.value.code == 97 and "truncated" in capfd.readouterr().err


@pytest.mark.parametrize("fmt", ["text", "prometheus"])
@pytest.mark.parametrize("payload", [b'{"unexpected": true}\n', b"[1, 2]\n"])
def test_status_format_rejects_invalid_payload(
    tmp_path: Path, capfd: pytest.CaptureFixture[str], fmt: str, payload: bytes
) -> None:
    path = str(tmp_path / "s")

    def serve(lsock: socket.socket) -> None:
        conn, _ = lsock.accept()
        with conn:
            conn.recv(4096)
            conn.sendall(payload)

    with memgated.listen(path) as lsock:
        thread = threading.Thread(target=serve, args=(lsock,))
        thread.start()
        with pytest.raises(SystemExit) as exc:
            memrun.main(["--status", "--format", fmt, "--socket", path])
        thread.join()
    assert exc.value.code == 97 and "invalid status" in capfd.readouterr().err


def test_status_formats_end_to_end(
    path: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    a, b, c = Conn(path), Conn(path), Conn(path)
    try:
        assert a.claim(1, 600, name="alpha") == {"event": "admitted"}
        (tmp_path / unit(1)).mkdir()
        (tmp_path / unit(1) / "memory.stat").write_text(f"active_anon {150 * M}\n")
        assert b.claim(2, 500, name="beta") == {"event": "queued", "position": 1}
        assert c.claim(3, 950, name="huge")["event"] == "refused"

        assert memrun.main(["--status", "--format", "text", "--socket", path]) == 0
        text = capsys.readouterr().out
        assert "memgate (systemd, up " in text
        assert "claims: 150 MiB / 600 MiB used | 450 MiB unused |" in text
        assert "1 admitted | 0 released | 1 refused | 0 cancelled | max queue 1" in text
        assert "150 MiB / 600 MiB" in text and f"alpha  ({unit(1)})" in text
        assert f"beta  ({unit(2)})" in text

        assert (
            memrun.main(["--status", "--format", "prometheus", "--socket", path]) == 0
        )
        prom = capsys.readouterr().out
        assert 'memgate_info{mode="systemd"} 1' in prom
        assert f"memgate_memory_claimed_bytes {600 * M}" in prom
        assert f"memgate_memory_used_claims_bytes {150 * M}" in prom
        assert f"memgate_memory_unused_claims_bytes {450 * M}" in prom
        assert "memgate_jobs_running 1" in prom
        assert "memgate_jobs_queued 1" in prom
        assert "memgate_jobs_admitted_total 1" in prom
        assert "memgate_jobs_refused_total 1" in prom
        assert "memgate_queue_depth_max 1" in prom
    finally:
        a.close()
        b.close()
        c.close()


def test_listen_owns_the_path(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    file = tmp_path / "s"
    path = str(file)
    with socket.socket(socket.AF_UNIX) as stale:
        stale.bind(path)
    with memgated.listen(path):
        with pytest.raises(SystemExit) as exc, memgated.listen(path):
            pass
        assert exc.value.code == 1 and "already running" in capfd.readouterr().err
        Conn(path).close()
    assert not file.exists()
    file.write_text("data")
    with pytest.raises(SystemExit), memgated.listen(path):
        pass
    assert file.read_text() == "data"


def test_listen_does_not_follow_symlinks(tmp_path: Path) -> None:
    live, link = tmp_path / "live", tmp_path / "link"
    target, lock = tmp_path / "target", tmp_path / "other.lock"
    link.symlink_to(live)
    lock.symlink_to(target)
    with memgated.listen(str(live)):
        for path in link, tmp_path / "other":
            with pytest.raises(SystemExit), memgated.listen(str(path)):
                pass
        Conn(str(live)).close()
    assert link.is_symlink() and not target.exists()


def test_starts_when_the_file_limit_cannot_be_raised(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_args: object) -> None:
        raise PermissionError

    monkeypatch.setattr(resource, "setrlimit", refuse)
    monkeypatch.setattr(memgated.Server, "serve_forever", lambda _self: None)
    monkeypatch.setattr(os, "umask", lambda _mask: 0)
    monkeypatch.setattr(signal, "signal", lambda _sig, _handler: None)
    assert memgated.main(["--socket", str(tmp_path / "s")]) == 0


def test_bad_reserve_exits_2(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as exc:
        memgated.main(["--socket", str(tmp_path / "s"), "--reserve", "100%"])
    assert exc.value.code == 2


def test_watchdog_rejects_smaps_without_pss_fields(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
) -> None:
    from memgate import _proctree

    monkeypatch.setattr(
        _proctree,
        "read_bytes",
        lambda _p: b"0-1 ---p 0 0:0 0 [rollup]\nRss: 500 kB\nPss: 400 kB\n",
    )
    monkeypatch.setattr(memgated.Server, "serve_forever", lambda _self: None)
    monkeypatch.setattr(os, "umask", lambda _mask: 0)
    monkeypatch.setattr(signal, "signal", lambda _sig, _handler: None)
    with pytest.raises(SystemExit) as exc:
        memgated.main(["--socket", str(tmp_path / "s"), "--watchdog"])
    assert exc.value.code == 1 and "Pss_Anon" in capfd.readouterr().err


def test_reserve_checked_against_hierarchical_cgroup_cap(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from memgate import common

    meminfo = tmp_path / "meminfo"
    meminfo.write_text(f"MemTotal: {1000 * 1024} kB\nMemAvailable: {900 * 1024} kB\n")
    root = tmp_path / "cgroup"
    user_slice = root / "user.slice" / "user-1000.slice"
    slice_dir = user_slice / "user@1000.service" / "memgate.slice"
    pod_cg = root / "kubepods" / "pod1"
    user_slice.mkdir(parents=True)
    pod_cg.mkdir(parents=True)
    (user_slice / "memory.max").write_text(f"{128 * M}\n")
    (pod_cg / "memory.max").write_text(f"{256 * M}\n")
    self_cg = tmp_path / "self_cgroup"
    self_cg.write_text("0::/kubepods/pod1\n")

    monkeypatch.setattr(common, "MEMINFO", str(meminfo))
    monkeypatch.setattr(common, "CGROUP_ROOT", str(root))
    monkeypatch.setattr(common, "SELF_CGROUP", str(self_cg))
    monkeypatch.setattr(memgated, "SLICE", str(slice_dir))
    monkeypatch.setattr(memgated.Server, "serve_forever", lambda _self: None)
    monkeypatch.setattr(os, "umask", lambda _mask: 0)
    monkeypatch.setattr(signal, "signal", lambda _sig, _handler: None)

    with pytest.raises(SystemExit) as exc:
        memgated.main(["--socket", str(tmp_path / "s"), "--reserve", "200M"])
    assert exc.value.code == 2

    assert (
        memgated.main(
            ["--socket", str(tmp_path / "s"), "--reserve", "200M", "--watchdog"]
        )
        == 0
    )

    with pytest.raises(SystemExit) as exc:
        memgated.main(
            ["--socket", str(tmp_path / "s"), "--reserve", "300M", "--watchdog"]
        )
    assert exc.value.code == 2


def test_accept_drains_backlog_in_one_turn(tmp_path: Path) -> None:
    with open_server(tmp_path) as (server, path, conns):
        for _ in range(16):
            conns.append(Conn(path))
        server.serve_once(0.1)
        accepted = [k.data for k in server.sel.get_map().values() if k.data]
        assert len(accepted) == 16
        for i, conn in enumerate(conns, 1):
            conn.send({"op": "claim", "mem": 600 * M, "unit": unit(i)})
        server.serve_once(0.1)
        assert conns[0].recv() == {"event": "admitted"}
        assert [c.recv() for c in conns[1:]] == [
            {"event": "queued", "position": pos} for pos in range(1, 16)
        ]


def test_accept_drain_skips_foreign_peer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    uids = iter([memgated.UID, memgated.UID + 1, memgated.UID])
    monkeypatch.setattr(memgated, "peer_cred", lambda _sock: (1, next(uids)))
    with open_server(tmp_path) as (server, path, conns):
        for _ in range(3):
            conns.append(Conn(path))
        server.serve_once(0.1)
        accepted = [k.data for k in server.sel.get_map().values() if k.data]
        assert len(accepted) == 2
        assert conns[1].recv() is None
        conns[0].send({"op": "status"})
        conns[2].send({"op": "status"})
        server.serve_once(0.1)
        server.serve_once(0.1)
        assert conns[0].recv()["running"] == []
        assert conns[2].recv()["running"] == []


def test_accept_drain_bounds_work_per_turn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with open_server(tmp_path) as (server, path, conns):
        monkeypatch.setattr(memgated, "BACKLOG", 4)
        for _ in range(6):
            conns.append(Conn(path))
        server.serve_once(0.1)
        accepted = [k.data for k in server.sel.get_map().values() if k.data]
        assert len(accepted) == 4
        server.serve_once(0.1)
        accepted = [k.data for k in server.sel.get_map().values() if k.data]
        assert len(accepted) == 6


def test_daemon_process_starts_private_and_stops_clean(tmp_path: Path) -> None:
    file = tmp_path / "s"
    cmd = [sys.executable, "-m", "memgate.memgated", "--socket", str(file)]
    env = {**os.environ, "PYTHONPATH": SRC}
    with running(cmd, env=env, stdout=subprocess.PIPE) as daemon:
        assert daemon.stdout is not None and daemon.stdout.readline()
        assert file.stat().st_mode & 0o077 == 0
        daemon.terminate()
        assert daemon.wait(timeout=10) == 0 and not file.exists()


def test_restart_recovers_surviving_scope_and_admits_after_exit(
    tmp_path: Path,
) -> None:
    scope_dir = tmp_path / unit(1)
    scope_dir.mkdir()
    (scope_dir / "cgroup.events").write_text("populated 1\n")
    (scope_dir / "memory.max").write_text(f"{600 * M}\n")
    (scope_dir / "memory.stat").write_text(f"active_anon {100 * M}\n")

    avail = [900 * M]
    sock_path = str(tmp_path / "s")
    adm = Admission("100M", str(tmp_path), lambda: (1000 * M, avail[0]))
    with (
        memgated.listen(sock_path) as lsock,
        memgated.Server(lsock, adm) as server,
    ):
        assert server._poll_timeout() == 1.0
        c1 = Conn(sock_path)
        st = Conn(sock_path)
        try:
            server.serve_once(0.1)
            c1.send({"op": "claim", "mem": 400 * M, "unit": unit(2)})
            server.serve_once(0.1)
            assert c1.recv() == {"event": "queued", "position": 1}
            assert server._poll_timeout() == 0.2

            st.send({"op": "status"})
            server.serve_once(0.1)
            server.serve_once(0.1)
            status = st.recv()
            assert status["surviving"] == [
                {"unit": unit(1), "mem": 600 * M, "used": 100 * M}
            ]
            assert status["unused_claims"] == 500 * M

            (scope_dir / "cgroup.events").write_text("populated 0\n")
            avail[0] = 1000 * M
            server.serve_once(0.1)
            assert c1.recv() == {"event": "admitted"}
            assert server._poll_timeout() == 1.0
        finally:
            c1.close()
            st.close()


def test_server_close_releases_client_sockets_and_clears_claim_buf(
    tmp_path: Path,
) -> None:
    path = str(tmp_path / "s")
    admission = Admission("100M", str(tmp_path), lambda: (1000 * M, 1000 * M))
    with memgated.listen(path) as lsock:
        assert lsock.getblocking()
        with memgated.Server(lsock, admission) as server:
            assert not lsock.getblocking()
            c = Conn(path)
            try:
                c.send({"op": "claim", "mem": 64 * M, "unit": unit(1), "name": "a"})
                server.serve_once(0.1)
                server.serve_once(0.1)
                assert c.recv() == {"event": "admitted"}
                client = next(iter(server.claimants.values()))
                assert client.buf == b""
                server.close()
                server.close()
                assert client.sock.fileno() == -1
            finally:
                c.close()
