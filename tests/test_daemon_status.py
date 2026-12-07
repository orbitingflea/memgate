from __future__ import annotations

import json
import selectors
import socket
import subprocess
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from memgate import _admission, _daemon

M = 1 << 20


def unit(n: int) -> str:
    return f"memrun-{n}-{n:08x}.scope"


def test_status_lifecycle_timestamps(
    start_daemon: Callable[..., tuple[_daemon.Daemon, str]],
    send: Callable[[str, Any], tuple[socket.socket, Any]],
    run_cli: Callable[..., subprocess.CompletedProcess[str]],
) -> None:
    now = [1000.0]
    _, path = start_daemon(clock=lambda: now[0], sock_name="ts.sock")

    def query_status() -> dict[str, Any]:
        s, f = send(path, {"op": "status"})
        try:
            return json.loads(f.readline())
        finally:
            f.close()
            s.close()

    idle = query_status()
    assert set(idle) == {
        "mem_total",
        "mem_available",
        "reserve",
        "max_claim",
        "unused_claims",
        "now",
        "running",
        "queued",
    }
    assert idle["now"] == 1000.0
    assert idle["running"] == [] and idle["queued"] == []

    now[0] = 1010.0
    s1, f1 = send(path, {"op": "claim", "mem": 600 * M, "unit": unit(1), "name": "j1"})
    assert json.loads(f1.readline()) == {"event": "admitted"}

    now[0] = 1015.0
    s2, f2 = send(path, {"op": "claim", "mem": 400 * M, "unit": unit(2), "name": "j2"})
    assert json.loads(f2.readline()) == {"event": "queued", "position": 1}

    now[0] = 1020.0
    st1 = query_status()
    assert st1["now"] == 1020.0
    assert st1["running"] == [
        {
            "name": "j1",
            "mem": 600 * M,
            "unit": unit(1),
            "queued_at": 1010.0,
            "started_at": 1010.0,
        }
    ]
    assert st1["queued"] == [
        {
            "name": "j2",
            "mem": 400 * M,
            "unit": unit(2),
            "queued_at": 1015.0,
            "started_at": None,
        }
    ]

    now[0] = 1045.0
    f1.close()
    s1.close()
    assert json.loads(f2.readline()) == {"event": "admitted"}

    now[0] = 1060.0
    st2 = query_status()
    assert st2["now"] == 1060.0
    assert st2["queued"] == []
    assert st2["running"] == [
        {
            "name": "j2",
            "mem": 400 * M,
            "unit": unit(2),
            "queued_at": 1015.0,
            "started_at": 1045.0,
        }
    ]

    proc = run_cli("memgate.memrun", "--status", "--socket", path)
    assert proc.returncode == 0
    assert json.loads(proc.stdout) == st2

    f2.close()
    s2.close()


def test_status_timestamps_resist_backward_wall_clock_jump(
    start_daemon: Callable[..., tuple[_daemon.Daemon, str]],
    send: Callable[[str, Any], tuple[socket.socket, Any]],
) -> None:
    wall = [2000.0]
    mono = [100.0]
    _, path = start_daemon(
        clock=lambda: wall[0],
        mono_clock=lambda: mono[0],
        sock_name="mono.sock",
    )

    s1, f1 = send(path, {"op": "claim", "mem": 600 * M, "unit": unit(1), "name": "j1"})
    assert json.loads(f1.readline()) == {"event": "admitted"}
    mono[0] = 105.0
    s2, f2 = send(path, {"op": "claim", "mem": 400 * M, "unit": unit(2), "name": "j2"})
    assert json.loads(f2.readline()) == {"event": "queued", "position": 1}

    wall[0] = 1000.0
    mono[0] = 120.0
    f1.close()
    s1.close()
    assert json.loads(f2.readline()) == {"event": "admitted"}

    mono[0] = 130.0
    s_st, f_st = send(path, {"op": "status"})
    st = json.loads(f_st.readline())
    f_st.close()
    s_st.close()
    f2.close()
    s2.close()
    job = st["running"][0]
    assert st["now"] == 1000.0
    assert job["queued_at"] == 975.0
    assert job["started_at"] == 990.0
    assert job["queued_at"] <= job["started_at"] <= st["now"]


def test_large_status_reply_is_not_truncated(
    start_daemon: Callable[..., tuple[_daemon.Daemon, str]],
    send: Callable[[str, Any], tuple[socket.socket, Any]],
    run_cli: Callable[..., subprocess.CompletedProcess[str]],
) -> None:
    _, path = start_daemon(sock_name="big.sock")

    conns: list[tuple[socket.socket, Any]] = []
    try:
        s0, f0 = send(
            path,
            {"op": "claim", "mem": 800 * M, "unit": unit(1), "name": "x" * 2000},
        )
        conns.append((s0, f0))
        assert json.loads(f0.readline()) == {"event": "admitted"}
        for i in range(2, 220):
            si, fi = send(
                path,
                {
                    "op": "claim",
                    "mem": 200 * M,
                    "unit": unit(i),
                    "name": f"job-{i}-" + "y" * 2000,
                },
            )
            conns.append((si, fi))
            assert json.loads(fi.readline())["event"] == "queued"

        proc = run_cli("memgate.memrun", "--status", "--socket", path)
        assert proc.returncode == 0
        assert len(proc.stdout) > 400_000
        parsed = json.loads(proc.stdout)
        assert len(parsed["running"]) == 1
        assert len(parsed["queued"]) == 218
    finally:
        for s, f in conns:
            f.close()
            s.close()


def test_slow_status_readers_bounded_by_aggregate_limit(tmp_path: Path) -> None:
    d = _daemon.Daemon("100M", str(tmp_path), lambda: (1000 * M, 1000 * M))
    dummy_socks: list[socket.socket] = []
    peers: list[socket.socket] = []
    try:
        for i in range(1, 225):
            s = socket.socket(socket.AF_UNIX)
            dummy_socks.append(s)
            d.queue.append(
                _admission.Client(
                    i,
                    s,
                    claim=200 * M,
                    unit=unit(i),
                    name=f"job-{i}-" + "z" * 2000,
                    state="queued",
                )
            )

        status_clients: list[tuple[_admission.Client, socket.socket]] = []
        for cid in range(1000, 1045):
            srv, cli = socket.socketpair(socket.AF_UNIX)
            srv.setblocking(False)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            cli.settimeout(2.0)
            peers.append(cli)
            c = _admission.Client(cid, srv)
            d.sel.register(srv, selectors.EVENT_READ, c)
            d.on_line(c, b'{"op": "status"}')
            status_clients.append((c, cli))

        buffered = sum(len(x.out) for x in d.closing_clients.values())
        closed = [c for c, _ in status_clients if c.state == "closed"]
        pending = [(c, cli) for c, cli in status_clients if c.state != "closed"]

        assert buffered <= 8 * M
        assert len(closed) > 0
        assert len(pending) > 0
        for c, cli in status_clients:
            if c.state == "closed":
                assert cli.recv(4096) == b""

        first_c, first_cli = pending[0]
        chunks: list[bytes] = []
        while first_c.state != "closed":
            data = first_cli.recv(65536)
            assert data
            chunks.append(data)
            d._flush(first_c)
        while True:
            try:
                data = first_cli.recv(65536)
            except TimeoutError:
                break
            if not data:
                break
            chunks.append(data)
        parsed = json.loads(b"".join(chunks).decode())
        assert len(parsed["queued"]) == 224

        ref_srv, ref_cli = socket.socketpair(socket.AF_UNIX)
        peers.append(ref_cli)
        ref_srv.setblocking(False)
        ref_cli.settimeout(1.0)
        ref_c = _admission.Client(9999, ref_srv)
        d.sel.register(ref_srv, selectors.EVENT_READ, ref_c)
        ref_line = json.dumps(
            {"op": "claim", "mem": 950 * M, "unit": unit(999)}
        ).encode()
        d.on_line(ref_c, ref_line)
        assert json.loads(ref_cli.recv(4096).decode())["event"] == "refused"
    finally:
        for c in list(d.closing_clients.values()):
            d.disconnect(c, reschedule=False)
        for s in dummy_socks:
            s.close()
        for p in peers:
            p.close()


def test_status_rejects_truncated_json(
    tmp_path: Path, run_cli: Callable[..., subprocess.CompletedProcess[str]]
) -> None:
    path = str(tmp_path / "trunc.sock")
    lsock = socket.socket(socket.AF_UNIX)
    lsock.bind(path)
    lsock.listen(1)

    def serve() -> None:
        conn, _ = lsock.accept()
        with conn:
            conn.recv(4096)
            conn.sendall(b'{"mem_total": 123')
        lsock.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    proc = run_cli("memgate.memrun", "--status", "--socket", path)
    t.join(timeout=2)
    assert proc.returncode == 97
