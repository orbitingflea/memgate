from __future__ import annotations

import json
import socket
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from memgate import memgated

M = 1 << 20


def unit(n: int) -> str:
    return f"memrun-{n}-{n:08x}.scope"


def test_usage_reduces_unused_claims(
    tmp_path: Path, write_stat: Callable[[Path, int], None]
) -> None:
    d = memgated.Daemon("100M", str(tmp_path), lambda: (1000 * M, 300 * M))
    with socket.socket(socket.AF_UNIX) as sock:
        d.running[1] = memgated.Client(1, sock, claim=500 * M, unit=unit(1))
        write_stat(tmp_path / unit(1), 200 * M)
        b = d.budget()
        assert (b.unused_claims, b.max_claim) == (300 * M, 400 * M)


def test_reserve_above_shrunk_total_admits_nothing(tmp_path: Path) -> None:
    d = memgated.Daemon("500M", str(tmp_path), lambda: (400 * M, 400 * M))
    b = d.budget()
    assert (b.reserve, b.max_claim) == (400 * M, 0)


def test_dying_unit_usage_preserves_max_claim_and_queue(
    tmp_path: Path, write_stat: Callable[[Path, int], None]
) -> None:
    d = memgated.Daemon("100M", str(tmp_path), lambda: (1000 * M, 400 * M))
    write_stat(tmp_path / unit(1), 400 * M)
    d.dying[unit(1)] = time.monotonic() + 2.0
    b = d.budget()
    assert b.max_claim == 700 * M
    s_a, s_b = socket.socketpair(socket.AF_UNIX)
    try:
        s_a.setblocking(False)
        c = memgated.Client(1, s_a, claim=500 * M, unit=unit(2), state="queued")
        d.sel.register(s_a, memgated.selectors.EVENT_READ, c)
        d.queue.append(c)
        d.schedule()
        assert d.queue == [c] and c.state == "queued"
    finally:
        d.disconnect(c, reschedule=False)
        s_b.close()


def test_budget_prevents_mixed_sample_double_credit(
    tmp_path: Path, write_stat: Callable[[Path, int], None]
) -> None:
    u = unit(1)

    def fake_limits() -> tuple[int, int]:
        write_stat(tmp_path / u, 400 * M)
        return (1000 * M, 600 * M)

    d = memgated.Daemon("100M", str(tmp_path), fake_limits)
    with socket.socket(socket.AF_UNIX) as sock:
        d.running[1] = memgated.Client(1, sock, claim=600 * M, unit=u)
        b = d.budget()
        assert b.unused_claims == 600 * M
        assert b.max_claim == 900 * M


def test_budget_brackets_dying_unit_usage_across_limits(
    tmp_path: Path, write_stat: Callable[[Path, int], None]
) -> None:
    u_dying = unit(50)
    write_stat(tmp_path / u_dying, 400 * M)

    def fake_limits() -> tuple[int, int]:
        (tmp_path / u_dying / "memory.stat").unlink(missing_ok=True)
        return (1000 * M, 400 * M)

    d = memgated.Daemon("100M", str(tmp_path), fake_limits)
    d.dying[u_dying] = time.monotonic() + 2.0
    b = d.budget()
    assert b.max_claim == 700 * M

    write_stat(tmp_path / u_dying, 400 * M)
    srv, cli = socket.socketpair(socket.AF_UNIX)
    try:
        srv.setblocking(False)
        cli.settimeout(1.0)
        c = memgated.Client(1, srv)
        d.sel.register(srv, memgated.selectors.EVENT_READ, c)
        line = json.dumps({"op": "claim", "mem": 500 * M, "unit": unit(51)}).encode()
        d.on_line(c, line)
        assert json.loads(cli.recv(4096).decode()) == {"event": "queued", "position": 1}
        assert c.state == "queued"
    finally:
        d.disconnect(c, reschedule=False)
        cli.close()


def test_shrinking_mem_available_refuses_impossible_head(
    monkeypatch: pytest.MonkeyPatch,
    start_daemon: Callable[..., tuple[memgated.Daemon, str]],
    claim: Callable[[str, int, int], tuple[socket.socket, Any, Any]],
) -> None:
    monkeypatch.setattr(memgated, "KILL_WINDOW", 0.05)
    monkeypatch.setattr(memgated, "REFUSE_GRACE", 0.05)
    avail = [1000 * M]
    _, path = start_daemon(limits=lambda: (1000 * M, avail[0]), sock_name="shrink.sock")

    s1, f1, ev1 = claim(path, 600 * M, 1)
    assert ev1 == {"event": "admitted"}
    s2, f2, ev2 = claim(path, 500 * M, 2)
    assert ev2 == {"event": "queued", "position": 1}
    s3, f3, ev3 = claim(path, 100 * M, 3)
    assert ev3 == {"event": "queued", "position": 2}

    avail[0] = 500 * M
    f1.close()
    s1.close()
    assert json.loads(f2.readline())["event"] == "refused"
    assert json.loads(f3.readline()) == {"event": "admitted"}
    f2.close()
    s2.close()
    f3.close()
    s3.close()


def test_transient_low_mem_available_does_not_refuse_queued_head(
    tmp_path: Path,
) -> None:
    avail = [1000 * M]
    total = [1000 * M]
    mono = [100.0]
    d = memgated.Daemon(
        "100M",
        str(tmp_path),
        lambda: (total[0], avail[0]),
        mono_clock=lambda: mono[0],
    )

    def add_client(cid: int, mem: int, u: str) -> tuple[memgated.Client, socket.socket]:
        srv, cli = socket.socketpair(socket.AF_UNIX)
        srv.setblocking(False)
        cli.settimeout(1.0)
        c = memgated.Client(cid, srv, claim=mem, unit=u, state="queued")
        d.sel.register(srv, memgated.selectors.EVENT_READ, c)
        d.queue.append(c)
        return c, cli

    c1, cli1 = add_client(1, 500 * M, unit(30))
    c2, cli2 = add_client(2, 100 * M, unit(31))
    try:
        avail[0] = 500 * M
        d.schedule()
        assert d.queue == [c1, c2]
        assert c1.state == "queued"

        mono[0] = 101.0
        avail[0] = 700 * M
        d.schedule()
        assert c1.state == "running"
        assert c2.state == "running"
        assert json.loads(cli1.recv(4096).decode()) == {"event": "admitted"}
        assert json.loads(cli2.recv(4096).decode()) == {"event": "admitted"}
    finally:
        d.disconnect(c1, reschedule=False)
        d.disconnect(c2, reschedule=False)
        cli1.close()
        cli2.close()

    d.dying.clear()
    c3, cli3 = add_client(3, 500 * M, unit(32))
    c4, cli4 = add_client(4, 100 * M, unit(33))
    try:
        avail[0] = 500 * M
        mono[0] = 200.0
        d.schedule()
        assert d.queue == [c3, c4] and c3.state == "queued"

        mono[0] = 201.0
        d.schedule()
        assert d.queue == [c3, c4] and c3.state == "queued"

        mono[0] = 220.0
        d.schedule()
        assert json.loads(cli3.recv(4096).decode())["event"] == "refused"
        assert json.loads(cli4.recv(4096).decode()) == {"event": "admitted"}
        assert c4.state == "running"
    finally:
        d.disconnect(c3, reschedule=False)
        d.disconnect(c4, reschedule=False)
        cli3.close()
        cli4.close()

    d.dying.clear()
    c5, cli5 = add_client(5, 500 * M, unit(34))
    try:
        total[0] = 500 * M
        avail[0] = 500 * M
        mono[0] = 300.0
        d.schedule()
        assert json.loads(cli5.recv(4096).decode())["event"] == "refused"
    finally:
        d.disconnect(c5, reschedule=False)
        cli5.close()


def test_budget_excludes_keep_usage_from_unused_claims_but_not_max_claim(
    tmp_path: Path, write_stat: Callable[[Path, int], None]
) -> None:
    d = memgated.Daemon("100M", str(tmp_path), lambda: (1000 * M, 300 * M))
    u = unit(60)
    write_stat(tmp_path / u, 208 * M)
    write_stat(tmp_path / u / "job", 200 * M)
    with socket.socket(socket.AF_UNIX) as sock:
        d.running[1] = memgated.Client(1, sock, claim=500 * M, unit=u)
        b = d.budget()
        assert b.unused_claims == 300 * M
        assert b.max_claim == 408 * M


def test_enqueue_honors_refuse_grace_on_transient_dip(tmp_path: Path) -> None:
    avail = [500 * M]
    mono = [100.0]
    d = memgated.Daemon(
        "100M",
        str(tmp_path),
        lambda: (1000 * M, avail[0]),
        mono_clock=lambda: mono[0],
    )

    srv1, cli1 = socket.socketpair(socket.AF_UNIX)
    srv2, cli2 = socket.socketpair(socket.AF_UNIX)
    try:
        for s in (srv1, srv2):
            s.setblocking(False)
        for s in (cli1, cli2):
            s.settimeout(1.0)

        c1 = memgated.Client(1, srv1)
        d.sel.register(srv1, memgated.selectors.EVENT_READ, c1)
        d.on_line(
            c1,
            json.dumps({"op": "claim", "mem": 500 * M, "unit": unit(61)}).encode(),
        )
        assert json.loads(cli1.recv(4096).decode()) == {
            "event": "queued",
            "position": 1,
        }
        assert c1.state == "queued"

        mono[0] = 101.0
        avail[0] = 700 * M
        d.schedule()
        assert json.loads(cli1.recv(4096).decode()) == {"event": "admitted"}
        assert c1.state == "running"
        d.disconnect(c1, reschedule=False)
        d.dying.clear()

        avail[0] = 500 * M
        mono[0] = 200.0
        c2 = memgated.Client(2, srv2)
        d.sel.register(srv2, memgated.selectors.EVENT_READ, c2)
        d.on_line(
            c2,
            json.dumps({"op": "claim", "mem": 500 * M, "unit": unit(62)}).encode(),
        )
        assert json.loads(cli2.recv(4096).decode()) == {
            "event": "queued",
            "position": 1,
        }
        mono[0] = 204.0
        d.schedule()
        assert c2.state == "queued"
        mono[0] = 206.0
        d.schedule()
        assert json.loads(cli2.recv(4096).decode())["event"] == "refused"
    finally:
        d.disconnect(c1, reschedule=False)
        if "c2" in locals():
            d.disconnect(c2, reschedule=False)
        cli1.close()
        cli2.close()


def test_schedule_refuses_impossible_head_while_other_job_running(
    tmp_path: Path, write_stat: Callable[[Path, int], None]
) -> None:
    mono = [100.0]
    d = memgated.Daemon(
        "100M",
        str(tmp_path),
        lambda: (1000 * M, 400 * M),
        mono_clock=lambda: mono[0],
    )
    run_srv, run_cli = socket.socketpair(socket.AF_UNIX)
    srv1, cli1 = socket.socketpair(socket.AF_UNIX)
    srv2, cli2 = socket.socketpair(socket.AF_UNIX)
    try:
        for s in (run_srv, srv1, srv2):
            s.setblocking(False)
        for s in (cli1, cli2):
            s.settimeout(1.0)
        write_stat(tmp_path / unit(63), 100 * M)
        running = memgated.Client(
            1, run_srv, claim=200 * M, unit=unit(63), state="running"
        )
        d.running[1] = running
        c1 = memgated.Client(2, srv1, claim=500 * M, unit=unit(64), state="queued")
        c2 = memgated.Client(3, srv2, claim=100 * M, unit=unit(65), state="queued")
        d.sel.register(srv1, memgated.selectors.EVENT_READ, c1)
        d.sel.register(srv2, memgated.selectors.EVENT_READ, c2)
        d.queue.extend([c1, c2])

        d.schedule()
        assert d.queue == [c1, c2]
        assert c1.state == "queued"

        mono[0] = 106.0
        d.schedule()
        assert json.loads(cli1.recv(4096).decode())["event"] == "refused"
        assert json.loads(cli2.recv(4096).decode()) == {"event": "admitted"}
        assert c2.state == "running"
        assert 1 in d.running
    finally:
        d.disconnect(c1, reschedule=False)
        d.disconnect(c2, reschedule=False)
        run_srv.close()
        run_cli.close()
        cli1.close()
        cli2.close()
