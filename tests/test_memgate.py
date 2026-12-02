from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from memgate import common, memgated, memrun

M = 1 << 20
SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")


def unit(n: int) -> str:
    return f"memrun-{n}-{n:08x}.scope"


def write_stat(cg: Path, anon: int) -> None:
    cg.mkdir(exist_ok=True)
    stat = {k: 0 for k in common.NONRECLAIM} | {"anon": anon, "file": 9}
    (cg / "memory.stat").write_text("".join(f"{k} {v}\n" for k, v in stat.items()))


def test_parse_sizes() -> None:
    assert common.parse_claim("1.5g") == 1536 * M
    assert common.parse_claim("32MiB") == common.parse_claim("32mb") == 32 * M
    assert common.parse_claim(str(16 * M + 1)) == 16 * M
    for spec in ["15M", "-1G", "inf", "nan", "1X", "", "1e9", "9" * 400 + "G"]:
        with pytest.raises(ValueError):
            common.parse_claim(spec)
    assert common.parse_reserve("15%", 1000) == 150
    assert common.parse_reserve("1M", 2 * M) == M
    for spec in ["100%", "-1%", "nan%", "inf%", "2M", "x"]:
        with pytest.raises(ValueError):
            common.parse_reserve(spec, 2 * M)


def test_mem_limits_cgroup_cap(tmp_path: Path) -> None:
    total, _ = common.mem_limits(str(tmp_path))
    (tmp_path / "memory.max").write_text(f"{total // 2}\n")
    write_stat(tmp_path, 1024)
    cap_total, cap_avail = common.mem_limits(str(tmp_path))
    assert cap_total == total // 2 and cap_avail <= total // 2 - 1024
    (tmp_path / "memory.max").write_text("max\n")
    assert common.mem_limits(str(tmp_path))[0] == total


def test_usage_reduces_unused_claims(tmp_path: Path) -> None:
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


@pytest.fixture
def daemon(tmp_path: Path) -> tuple[memgated.Daemon, str]:
    d = memgated.Daemon("100M", str(tmp_path), lambda: (1000 * M, 1000 * M))
    path = str(tmp_path / "s")
    lsock = memgated.bind(path)
    threading.Thread(target=d.loop, args=(lsock,), daemon=True).start()
    return d, path


def send(path: str, msg: Any) -> tuple[socket.socket, Any]:
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(5)
    s.connect(path)
    s.sendall(json.dumps(msg).encode() + b"\n")
    return s, s.makefile()


def claim(path: str, mem: int, n: int) -> tuple[socket.socket, Any, Any]:
    s, f = send(path, {"op": "claim", "mem": mem, "unit": unit(n)})
    return s, f, json.loads(f.readline())


def test_fifo_admission_and_kill_on_disconnect(
    daemon: tuple[memgated.Daemon, str], tmp_path: Path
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
    (tmp_path / unit(1)).mkdir()
    a.close()
    assert json.loads(fb.readline()) == {"event": "admitted"}
    assert json.loads(fc.readline()) == {"event": "admitted"}
    assert (tmp_path / unit(1) / "cgroup.kill").read_text() == "1"
    _, f = send(path, {"op": "status"})
    st = json.loads(f.readline())
    assert [j["unit"] for j in st["running"]] == [unit(2), unit(3)]
    assert st["queued"] == [] and st["unused_claims"] == 416 * M


def test_bad_claims_are_dropped(daemon: tuple[memgated.Daemon, str]) -> None:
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


def test_generic_scope_unit_is_accounted_and_killed(
    daemon: tuple[memgated.Daemon, str], tmp_path: Path
) -> None:
    _, path = daemon
    u = "worker-42-0123abcd.scope"
    s, f = send(path, {"op": "claim", "mem": 300 * M, "unit": u, "name": "w"})
    assert json.loads(f.readline()) == {"event": "admitted"}
    write_stat(tmp_path / u, 100 * M)
    _, fs = send(path, {"op": "status"})
    st = json.loads(fs.readline())
    assert st["running"] == [{"name": "w", "mem": 300 * M, "unit": u}]
    assert st["unused_claims"] == 200 * M
    f.close()
    s.close()
    kill = tmp_path / u / "cgroup.kill"
    deadline = time.monotonic() + 1.0
    while not kill.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert kill.read_text() == "1"


def test_in_job_accepts_generic_scope(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    u = "worker-42-0123abcd.scope"
    rel = f"/user.slice/memgate.slice/{u}"
    (tmp_path / "cgroup").write_text(f"0::{rel}\n")
    (tmp_path / "max").write_text(f"{64 * M}\n")
    files = {
        "/proc/self/cgroup": tmp_path / "cgroup",
        f"/sys/fs/cgroup{rel}/memory.max": tmp_path / "max",
    }

    def fake_open(path: str) -> Any:
        return open(files[path])

    monkeypatch.setattr(memrun, "open", fake_open, raising=False)
    monkeypatch.setenv("MEMRUN_JOB", u)
    assert memrun.in_job()
    (tmp_path / "max").write_text("max\n")
    assert not memrun.in_job()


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


def test_cli(tmp_path: Path) -> None:
    env = {k: v for k, v in os.environ.items() if k != "XDG_RUNTIME_DIR"}
    env.pop("MEMGATED_SOCKET", None)
    env["PYTHONPATH"] = SRC_DIR

    def cli(module: str, *args: object) -> int:
        cmd = [sys.executable, "-m", module, *(str(a) for a in args)]
        return subprocess.run(cmd, check=False, env=env, capture_output=True).returncode

    assert cli("memgate.memgated", "--help") == 0
    assert cli("memgate.memrun", "--status") == 2
    assert cli("memgate.memrun", "--mem", "1M", "--", "true") == 2
    assert cli("memgate.memrun", "--status", "--socket", tmp_path / "x") == 97


def test_late_scope_is_killed_after_disconnect(
    daemon: tuple[memgated.Daemon, str], tmp_path: Path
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
    deadline = time.monotonic() + 1.0
    while not kill.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert kill.read_text() == "1"


def test_launch_detects_oom_and_sigint_forwarding(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[tuple[str, ...]] = []
    sent: list[int] = []

    class FakeProc:
        def __init__(self, rc: int) -> None:
            self.rc = rc
            self.polls = 0

        def poll(self) -> int | None:
            self.polls += 1
            return None if self.polls <= 2 else self.rc

        def send_signal(self, sig: int) -> None:
            sent.append(sig)

    class FakeInfo:
        def __init__(self, si_signo: int, si_code: int) -> None:
            self.si_signo = si_signo
            self.si_code = si_code

    events = iter(
        [
            FakeInfo(signal.SIGINT, memrun.SI_KERNEL),
            FakeInfo(signal.SIGINT, 0),
        ]
    )
    monkeypatch.setattr(signal, "sigwaitinfo", lambda _s: next(events))
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **kw: FakeProc(-signal.SIGINT))
    monkeypatch.setattr(memrun, "SLICE", str(tmp_path))

    def fake_systemctl(*args: str) -> str:
        calls.append(args)
        if args[:1] == ("show",):
            return "oom-kill\n" if args[-1] == unit(2) else "success\n"
        return ""

    monkeypatch.setattr(memrun, "systemctl", fake_systemctl)

    assert memrun.launch(64 * M, unit(1), ["sleep", "1"]) == 130
    assert sent == [signal.SIGINT]

    calls.clear()
    monkeypatch.setattr(memrun, "wait_child", lambda _p: 137)
    assert memrun.launch(64 * M, unit(2), ["sh"]) == 99
    assert calls[0] == ("stop", unit(2))
    assert calls[1][0] == "show"

    scope3 = tmp_path / unit(3)
    scope3.mkdir()
    (scope3 / "memory.events").write_text("low 0\noom_kill 1\n")
    monkeypatch.setattr(memrun, "wait_child", lambda _p: 1)
    assert memrun.launch(64 * M, unit(3), ["sh"]) == 99
