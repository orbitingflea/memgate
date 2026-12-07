from __future__ import annotations

import json
import os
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
