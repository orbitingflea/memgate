from __future__ import annotations

import selectors
import socket
from pathlib import Path
from typing import Any

import pytest
from helpers import M, unit
from test_memgated import Conn, open_server

from memgate import memgated


def test_accept_sets_nonblocking_and_continues_after_peer_cred_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = 0

    def flaky_cred(_sock: socket.socket) -> tuple[int, int]:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise OSError("peer gone")
        return (calls, memgated.UID)

    monkeypatch.setattr(memgated, "peer_cred", flaky_cred)
    with open_server(tmp_path) as (server, path, conns):
        for _ in range(3):
            conns.append(Conn(path))
        server.serve_once(0.1)
        accepted = [k.data for k in server.sel.get_map().values() if k.data]
        assert len(accepted) == 2
        assert all(not c.sock.getblocking() for c in accepted)
        assert conns[0].recv() is None
        for conn in conns[1:]:
            conn.send({"op": "status"})
        server.serve_once(0.1)
        server.serve_once(0.1)
        assert conns[1].recv()["running"] == []
        assert conns[2].recv()["running"] == []


def test_read_blocking_io_preserves_running_queued_and_pending_clients(
    tmp_path: Path,
) -> None:
    with open_server(tmp_path) as (server, path, conns):
        c1, c2, c3 = Conn(path), Conn(path), Conn(path)
        conns.extend((c1, c2, c3))
        server.serve_once(0.1)
        c1.send({"op": "claim", "mem": 600 * M, "unit": unit(1)})
        c2.send({"op": "claim", "mem": 600 * M, "unit": unit(2)})
        c3.sock.sendall(b'{"op":')
        server.serve_once(0.1)
        assert c1.recv() == {"event": "admitted"}
        assert c2.recv() == {"event": "queued", "position": 1}

        clients = [k.data for k in server.sel.get_map().values() if k.data]
        assert len(clients) == 3
        assert all(not c.sock.getblocking() for c in clients)
        for client in clients:
            assert server._read(client) is None

        assert [j.scope.unit for j in server.admission.running] == [unit(1)]
        assert [j.scope.unit for j in server.admission.queue] == [unit(2)]
        assert not server.admission.dying
        assert len([k for k in server.sel.get_map().values() if k.data]) == 3

        c3.sock.sendall(b' "status"}\n')
        server.serve_once(0.1)
        server.serve_once(0.1)
        status = c3.recv()
        assert [j["unit"] for j in status["running"]] == [unit(1)]
        assert [j["unit"] for j in status["queued"]] == [unit(2)]


def test_write_status_retries_blocking_io_and_drops_on_error(
    tmp_path: Path,
) -> None:
    payload = b'{"running":[],"queued":[]}\n'

    class _FlakySock:
        def __init__(self, real: socket.socket, actions: list[int | OSError]) -> None:
            self._real, self._actions = real, list(actions)
            self.written, self.closed = bytearray(), False

        def fileno(self) -> int:
            return self._real.fileno()

        def send(self, data: bytes, _flags: int = 0) -> int:
            act = self._actions.pop(0)
            if isinstance(act, OSError):
                raise act
            chunk = data[:act]
            self.written.extend(chunk)
            return len(chunk)

        def close(self) -> None:
            self.closed = True
            self._real.close()

    with open_server(tmp_path) as (server, _path, _conns):
        a, b = socket.socketpair()
        try:
            s1: Any = _FlakySock(
                a, [BlockingIOError(), 7, BlockingIOError(), len(payload)]
            )
            c1 = memgated.Client(s1, 1, status=payload)
            server.sel.register(s1, selectors.EVENT_WRITE, c1)
            for _ in range(3):
                server._write_status(c1)
                assert not s1.closed
            server._write_status(c1)
            assert s1.closed and bytes(s1.written) == payload
        finally:
            b.close()

        for err_act in (BrokenPipeError(), 0):
            a, b = socket.socketpair()
            try:
                s2: Any = _FlakySock(a, [err_act])
                fd = s2.fileno()
                c2 = memgated.Client(s2, 2, status=payload)
                server.sel.register(s2, selectors.EVENT_WRITE, c2)
                server._write_status(c2)
                assert s2.closed and fd not in server.sel.get_map()
            finally:
                b.close()


def test_status_turns_skip_redundant_step_without_starving_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from memgate._admission import Admission

    now = [10.0]
    path = str(tmp_path / "s")
    adm = Admission(
        "100M",
        str(tmp_path),
        lambda: (1000 * M, 1000 * M),
        mono_clock=lambda: now[0],
    )
    steps = 0
    real_step = adm.step

    def counted_step() -> list[tuple[Any, dict[str, Any]]]:
        nonlocal steps
        steps += 1
        return real_step()

    monkeypatch.setattr(adm, "step", counted_step)
    with memgated.listen(path) as lsock, memgated.Server(lsock, adm) as server:
        c1, c2 = Conn(path), Conn(path)
        st = Conn(path)
        try:
            server.serve_once(0.1)
            c1.send({"op": "claim", "mem": 600 * M, "unit": unit(1)})
            c2.send({"op": "claim", "mem": 600 * M, "unit": unit(2)})
            server.serve_once(0.1)
            assert c1.recv() == {"event": "admitted"}
            assert c2.recv() == {"event": "queued", "position": 1}
            steps = 0

            now[0] = 10.4
            assert server._select_timeout() == pytest.approx(0.6)
            st.send({"op": "status"})
            server.serve_once(0.1)
            server.serve_once(0.1)
            assert len(st.recv()["queued"]) == 1
            assert steps == 0

            now[0] = 11.0
            assert server._select_timeout() == 0.0
            st2 = Conn(path)
            try:
                server.serve_once(0.1)
                assert steps == 1
                assert server._select_timeout() == pytest.approx(1.0)
            finally:
                st2.close()
        finally:
            c1.close()
            c2.close()
            st.close()


def test_post_step_send_failure_updates_next_step_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from memgate._admission import Admission

    now = [20.0]
    path = str(tmp_path / "s")
    adm = Admission(
        "100M",
        str(tmp_path),
        lambda: (1000 * M, 1000 * M),
        mono_clock=lambda: now[0],
    )
    with memgated.listen(path) as lsock, memgated.Server(lsock, adm) as server:
        c1, c2 = Conn(path), Conn(path)
        try:
            server.serve_once(0.1)
            c1.send({"op": "claim", "mem": 600 * M, "unit": unit(1)})
            c2.send({"op": "claim", "mem": 600 * M, "unit": unit(2)})

            real_send = server._send

            def fail_queued(client: memgated.Client, msg: dict[str, Any]) -> bool:
                if msg.get("event") == "queued":
                    return False
                return real_send(client, msg)

            monkeypatch.setattr(server, "_send", fail_queued)
            server.serve_once(0.1)
            assert c1.recv() == {"event": "admitted"}
            assert server._select_timeout() == 0.0

            c3 = Conn(path)
            try:
                c1.close()
                server.serve_once(0.1)
                assert adm.dying and server._select_timeout() == pytest.approx(0.05)
                now[0] = 23.0
                server.serve_once(0.1)
                assert not adm.dying and server._select_timeout() == pytest.approx(1.0)

                monkeypatch.setattr(server, "_send", lambda _c, _m: False)
                c3.send({"op": "claim", "mem": 100 * M, "unit": unit(3)})
                server.serve_once(0.1)
                assert adm.dying and server._select_timeout() == pytest.approx(0.05)
            finally:
                c3.close()
        finally:
            c1.close()
            c2.close()
