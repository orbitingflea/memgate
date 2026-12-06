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


def test_status_lifecycle_timestamps(tmp_path: Path) -> None:
    now = [1000.0]
    d = memgated.Daemon(
        "100M",
        str(tmp_path),
        lambda: (1000 * M, 1000 * M),
        clock=lambda: now[0],
    )
    path = str(tmp_path / "ts.sock")
    lsock = memgated.bind(path)
    threading.Thread(target=d.loop, args=(lsock,), daemon=True).start()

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

    env = {**os.environ, "PYTHONPATH": SRC_DIR}
    proc = subprocess.run(
        [sys.executable, "-m", "memgate.memrun", "--status", "--socket", path],
        check=False,
        env=env,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0
    assert json.loads(proc.stdout) == st2

    f2.close()
    s2.close()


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
    kill = tmp_path / u / "cgroup.kill"
    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline:
        if kill.exists() and kill.read_text() == "1":
            break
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
    # Delegated stats sub-cgroup .../memgate.slice/<unit>/job is also recognized.
    rel_job = f"/user.slice/memgate.slice/{u}/job"
    (tmp_path / "cgroup").write_text(f"0::{rel_job}\n")
    files[f"/sys/fs/cgroup{rel_job}/memory.max"] = tmp_path / "max"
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
    while time.monotonic() < deadline:
        if kill.exists() and kill.read_text() == "1":
            break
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

        def wait(self) -> int:
            return self.rc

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
    monkeypatch.setattr(memrun, "wait_child", lambda _p, *_a, **_kw: 137)
    assert memrun.launch(64 * M, unit(2), ["sh"]) == 99
    assert calls[0] == ("stop", unit(2))
    assert calls[1][0] == "show"

    scope3 = tmp_path / unit(3)
    scope3.mkdir()
    (scope3 / "memory.events").write_text("low 0\noom_kill 1\n")
    monkeypatch.setattr(memrun, "wait_child", lambda _p, *_a, **_kw: 1)
    assert memrun.launch(64 * M, unit(3), ["sh"]) == 99


def test_cgroup_memory_peak(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(memrun, "SLICE", str(tmp_path))
    u = unit(10)
    assert memrun.cgroup_memory_peak(u) is None
    scope = tmp_path / u
    scope.mkdir()
    (scope / "memory.peak").write_text("12345678\n")
    assert memrun.cgroup_memory_peak(u) == 12345678
    job = scope / "job"
    job.mkdir()
    (job / "memory.peak").write_text("87654321\n")
    assert memrun.cgroup_memory_peak(u) == 87654321
    (job / "memory.peak").write_text("not-a-number\n")
    assert memrun.cgroup_memory_peak(u) == 12345678
    (scope / "memory.peak").write_text("not-a-number\n")
    assert memrun.cgroup_memory_peak(u) is None


def test_launch_stats_file_normal_and_oom(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(memrun, "SLICE", str(tmp_path))

    class FakeProc:
        def poll(self) -> int:
            return 0

    def fake_popen(_cmd: Any, **kw: Any) -> FakeProc:
        # Signal CAP_GUARD_STATS start_w (last fd in pass_fds).
        pass_fds = kw.get("pass_fds", ())
        if pass_fds:
            os.write(pass_fds[-1], b"1")
        return FakeProc()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    def fake_systemctl(*args: str) -> str:
        if args[:1] == ("stop",):
            for rel in ("job/memory.peak", "memory.peak"):
                peak = tmp_path / args[1] / rel
                if peak.exists():
                    peak.unlink()
        if args[:1] == ("show",):
            return "oom-kill\n" if args[-1] == unit(12) else "success\n"
        return ""

    monkeypatch.setattr(memrun, "systemctl", fake_systemctl)

    # Normal exit: job/memory.peak is read before systemctl("stop", unit) removes it.
    scope1 = tmp_path / unit(11) / "job"
    scope1.mkdir(parents=True)
    (scope1 / "memory.peak").write_text("4194304\n")
    stats1 = tmp_path / "stats-ok.json"
    monkeypatch.setattr(memrun, "wait_child", lambda _p, *_a, **_kw: 0)
    assert memrun.launch(64 * M, unit(11), ["true"], stats_file=str(stats1)) == 0
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == ""
    assert json.loads(stats1.read_text()) == {
        "unit": unit(11),
        "claim_bytes": 64 * M,
        "peak_bytes": 4194304,
        "oom_killed": False,
        "returncode": 0,
    }

    # OOM exit 99 with job/memory.peak preserved.
    scope2 = tmp_path / unit(12) / "job"
    scope2.mkdir(parents=True)
    (scope2 / "memory.peak").write_text("33554432\n")
    (scope2 / "memory.events").write_text("oom_kill 1\n")
    stats2 = tmp_path / "stats-oom.json"
    monkeypatch.setattr(memrun, "wait_child", lambda _p, *_a, **_kw: -signal.SIGKILL)
    assert memrun.launch(32 * M, unit(12), ["sh"], stats_file=str(stats2)) == 99
    assert json.loads(stats2.read_text()) == {
        "unit": unit(12),
        "claim_bytes": 32 * M,
        "peak_bytes": 33554432,
        "oom_killed": True,
        "returncode": 99,
    }

    # Guard / systemd-run failure before exec does not write stats_file and returns 125.
    monkeypatch.setattr(subprocess, "Popen", lambda *_a, **_kw: FakeProc())
    stats3 = tmp_path / "stats-not-started.json"
    monkeypatch.setattr(memrun, "wait_child", lambda _p, *_a, **_kw: 1)
    assert memrun.launch(32 * M, unit(15), ["sh"], stats_file=str(stats3)) == 125
    assert not stats3.exists()


def test_pass_fd_validation_and_forwarding(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    env = {k: v for k, v in os.environ.items() if k != "XDG_RUNTIME_DIR"}
    env.pop("MEMGATED_SOCKET", None)
    env["PYTHONPATH"] = SRC_DIR

    def cli(*args: object) -> int:
        cmd = [sys.executable, "-m", "memgate.memrun", *(str(a) for a in args)]
        return subprocess.run(cmd, check=False, env=env, capture_output=True).returncode

    for bad in ["0", "1", "2", "-1", "abc", str(1 << 31)]:
        assert cli("--mem", "64M", "--pass-fd", bad, "--", "true") == 2
    assert cli("--status", "--pass-fd", "4") == 2
    assert cli("--status", "--stats-file", tmp_path / "s.json") == 2

    seen_kw: dict[str, Any] = {}

    class FakeProc:
        def poll(self) -> int:
            return 0

    def fake_popen(*_a: Any, **kw: Any) -> FakeProc:
        seen_kw.update(kw)
        return FakeProc()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    monkeypatch.setattr(memrun, "wait_child", lambda _p, *_a, **_kw: 0)
    monkeypatch.setattr(memrun, "systemctl", lambda *_a: "success\n")
    monkeypatch.setattr(memrun, "SLICE", str(tmp_path))

    rc = memrun.launch(64 * M, unit(13), ["true"], pass_fds=(4, 5))
    assert rc == 0
    assert seen_kw["pass_fds"] == (4, 5)

    # main() parses repeatable --pass-fd and forwards through run().
    recorded: dict[str, Any] = {}

    def fake_run(
        sock_arg: str | None,
        mem: str,
        name: str,
        quiet: bool,
        argv: Any,
        *,
        stats_file: str | None = None,
        pass_fds: Any = (),
    ) -> int:
        recorded.update(
            stats_file=stats_file, pass_fds=tuple(pass_fds), argv=list(argv)
        )
        return 0

    monkeypatch.setattr(memrun, "run", fake_run)
    assert (
        memrun.main(
            [
                "--mem",
                "64M",
                "--stats-file",
                str(tmp_path / "out.json"),
                "--pass-fd",
                "4",
                "--pass-fd",
                "7",
                "--",
                "echo",
                "hi",
            ]
        )
        == 0
    )
    assert recorded == {
        "stats_file": str(tmp_path / "out.json"),
        "pass_fds": (4, 7),
        "argv": ["echo", "hi"],
    }


def test_run_rejects_daemon_socket_fd_collision(
    daemon: tuple[memgated.Daemon, str], tmp_path: Path
) -> None:
    _, path = daemon
    # Open and immediately close a probe socket to predict the next free fd.
    probe = socket.socket(socket.AF_UNIX)
    expected_fd = probe.fileno()
    probe.close()
    assert expected_fd >= 3
    with pytest.raises(SystemExit) as exc:
        memrun.run(path, "64M", "", True, ["true"], pass_fds=(expected_fd,))
    assert exc.value.code == 2


def test_in_job_skips_stats_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    stats = tmp_path / "nested-stats.json"
    exec_calls: list[tuple[str, list[str]]] = []

    def fake_execvp(file: str, args: list[str]) -> None:
        exec_calls.append((file, args))
        raise SystemExit(0)

    monkeypatch.setattr(memrun, "in_job", lambda: True)
    monkeypatch.setattr(os, "execvp", fake_execvp)
    prev_pipe = signal.getsignal(signal.SIGPIPE)
    try:
        with pytest.raises(SystemExit) as exc:
            memrun.run(None, "64M", "", True, ["true"], stats_file=str(stats))
        assert exc.value.code == 0
    finally:
        signal.signal(signal.SIGPIPE, prev_pipe)
    assert exec_calls == [("true", ["true"])]
    assert not stats.exists()


def test_launch_sigterm_teardown_and_stats(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[tuple[str, ...]] = []
    sent: list[int] = []
    killed: list[bool] = []
    waited: list[bool] = []

    class FakeProc:
        def __init__(self) -> None:
            self.alive = True

        def poll(self) -> int | None:
            return None if self.alive else -signal.SIGKILL

        def send_signal(self, sig: int) -> None:
            sent.append(sig)

        def kill(self) -> None:
            killed.append(True)
            self.alive = False

        def wait(self) -> int:
            waited.append(True)
            self.alive = False
            return -signal.SIGKILL

    class FakeInfo:
        def __init__(self, si_signo: int, si_code: int = 0) -> None:
            self.si_signo = si_signo
            self.si_code = si_code

    def fake_popen(_cmd: Any, **kw: Any) -> FakeProc:
        pass_fds = kw.get("pass_fds", ())
        if pass_fds:
            os.write(pass_fds[-1], b"1")
        return FakeProc()

    monkeypatch.setattr(memrun, "TERM_GRACE", 0.01)
    monkeypatch.setattr(signal, "sigwaitinfo", lambda _s: FakeInfo(signal.SIGTERM, 0))
    monkeypatch.setattr(signal, "sigtimedwait", lambda _s, _t: None)
    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    monkeypatch.setattr(memrun, "SLICE", str(tmp_path))

    scope = tmp_path / unit(14) / "job"
    scope.mkdir(parents=True)
    (scope / "memory.peak").write_text("8388608\n")

    def fake_systemctl(*args: str) -> str:
        calls.append(args)
        if args[:1] == ("stop",):
            peak = scope / "memory.peak"
            if peak.exists():
                peak.unlink()
            return ""
        if args[:1] == ("show",):
            return "success\n"
        return ""

    monkeypatch.setattr(memrun, "systemctl", fake_systemctl)
    stats = tmp_path / "term-stats.json"
    rc = memrun.launch(64 * M, unit(14), ["sleep", "60"], stats_file=str(stats))
    assert rc == 143
    assert sent == [signal.SIGTERM]
    assert killed == [True]
    assert waited == [True]
    assert calls[0] == ("stop", unit(14))
    assert calls[2] == ("reset-failed", unit(14))
    assert json.loads(stats.read_text()) == {
        "unit": unit(14),
        "claim_bytes": 64 * M,
        "peak_bytes": 8388608,
        "oom_killed": False,
        "returncode": 143,
    }


def test_large_status_reply_is_not_truncated(tmp_path: Path) -> None:
    d = memgated.Daemon("100M", str(tmp_path), lambda: (1000 * M, 1000 * M))
    path = str(tmp_path / "big.sock")
    lsock = memgated.bind(path)
    threading.Thread(target=d.loop, args=(lsock,), daemon=True).start()

    # Fill running/queued with many long-named entries exceeding typical AF_UNIX SNDBUF (~208 KiB).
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

        env = {**os.environ, "PYTHONPATH": SRC_DIR}
        proc = subprocess.run(
            [sys.executable, "-m", "memgate.memrun", "--status", "--socket", path],
            check=False,
            env=env,
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0
        assert len(proc.stdout) > 400_000
        parsed = json.loads(proc.stdout)
        assert len(parsed["running"]) == 1
        assert len(parsed["queued"]) == 218
    finally:
        for s, f in conns:
            f.close()
            s.close()


def test_status_timestamps_resist_backward_wall_clock_jump(tmp_path: Path) -> None:
    wall = [2000.0]
    mono = [100.0]
    d = memgated.Daemon(
        "100M",
        str(tmp_path),
        lambda: (1000 * M, 1000 * M),
        clock=lambda: wall[0],
        mono_clock=lambda: mono[0],
    )
    path = str(tmp_path / "mono.sock")
    lsock = memgated.bind(path)
    threading.Thread(target=d.loop, args=(lsock,), daemon=True).start()

    s1, f1 = send(path, {"op": "claim", "mem": 600 * M, "unit": unit(1), "name": "j1"})
    assert json.loads(f1.readline()) == {"event": "admitted"}
    mono[0] = 105.0
    s2, f2 = send(path, {"op": "claim", "mem": 400 * M, "unit": unit(2), "name": "j2"})
    assert json.loads(f2.readline()) == {"event": "queued", "position": 1}

    # Wall clock jumps backward by 1000 seconds before admission and status query.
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


def test_shrinking_mem_available_refuses_impossible_head(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(memgated, "KILL_WINDOW", 0.05)
    monkeypatch.setattr(memgated, "REFUSE_GRACE", 0.05)
    avail = [1000 * M]
    d = memgated.Daemon("100M", str(tmp_path), lambda: (1000 * M, avail[0]))
    path = str(tmp_path / "shrink.sock")
    lsock = memgated.bind(path)
    threading.Thread(target=d.loop, args=(lsock,), daemon=True).start()

    s1, f1, ev1 = claim(path, 600 * M, 1)
    assert ev1 == {"event": "admitted"}
    s2, f2, ev2 = claim(path, 500 * M, 2)
    assert ev2 == {"event": "queued", "position": 1}
    s3, f3, ev3 = claim(path, 100 * M, 3)
    assert ev3 == {"event": "queued", "position": 2}

    # Available memory drops permanently to 500M (max_claim=400M < 500M head).
    avail[0] = 500 * M
    f1.close()
    s1.close()
    assert json.loads(f2.readline())["event"] == "refused"
    assert json.loads(f3.readline()) == {"event": "admitted"}
    f2.close()
    s2.close()
    f3.close()
    s3.close()


def test_dying_unit_usage_preserves_max_claim_and_queue(tmp_path: Path) -> None:
    d = memgated.Daemon("100M", str(tmp_path), lambda: (1000 * M, 400 * M))
    write_stat(tmp_path / unit(1), 400 * M)
    d.dying[unit(1)] = time.monotonic() + 2.0
    b = d.budget()
    assert b.max_claim == 700 * M
    # Queued head exceeding idle avail-reserve is NOT refused while a dying scope exists.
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


def test_duplicate_active_unit_is_rejected(
    daemon: tuple[memgated.Daemon, str],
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


def test_budget_prevents_mixed_sample_double_credit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    usage_reads = iter([0, 400 * M])
    d = memgated.Daemon("100M", str(tmp_path), lambda: (1000 * M, 600 * M))
    monkeypatch.setattr(d, "usage", lambda _c: next(usage_reads))
    with socket.socket(socket.AF_UNIX) as sock:
        d.running[1] = memgated.Client(1, sock, claim=600 * M, unit=unit(1))
        b = d.budget()
        # min(0, 400M) = 0 -> unused stays 600M; max(0, 400M) = 400M -> max_claim stays 900M.
        assert b.unused_claims == 600 * M
        assert b.max_claim == 900 * M


def test_mem_limits_handles_missing_memory_stat(tmp_path: Path) -> None:
    total, avail = common.mem_limits(str(tmp_path))
    (tmp_path / "memory.max").write_text(f"{total // 2}\n")
    # memory.stat absent: should degrade cleanly without raising OSError.
    assert common.mem_limits(str(tmp_path)) == (total, avail)


def test_status_rejects_truncated_json(tmp_path: Path) -> None:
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
    env = {**os.environ, "PYTHONPATH": SRC_DIR}
    proc = subprocess.run(
        [sys.executable, "-m", "memgate.memrun", "--status", "--socket", path],
        check=False,
        env=env,
        capture_output=True,
        text=True,
    )
    t.join(timeout=2)
    assert proc.returncode == 97


def test_run_rejects_unopened_pass_fd_before_connect(tmp_path: Path) -> None:
    # Unopened fd must fail with exit 2 even before attempting daemon connection.
    probe = socket.socket(socket.AF_UNIX)
    closed_fd = probe.fileno()
    probe.close()
    with pytest.raises(SystemExit) as exc:
        memrun.run(
            str(tmp_path / "nonexistent.sock"),
            "64M",
            "",
            True,
            ["true"],
            pass_fds=(closed_fd,),
        )
    assert exc.value.code == 2


def _wait_file(path: Path, timeout: float = 2.0) -> None:
    deadline = time.monotonic() + timeout
    while not path.exists():
        assert time.monotonic() < deadline, f"timed out waiting for {path}"
        time.sleep(0.01)


def test_sigterm_signals_cgroup_descendants_before_kill(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(memrun, "SLICE", str(tmp_path))
    monkeypatch.setattr(memrun, "TERM_GRACE", 0.5)

    desc_code = (
        "import pathlib, signal, sys, time\n"
        "ready, marker, events = map(pathlib.Path, sys.argv[1:4])\n"
        "def on_term(_s, _f):\n"
        "    marker.write_text('term\\n')\n"
        "    events.write_text('populated 0\\n')\n"
        "    sys.exit(0)\n"
        "signal.signal(signal.SIGTERM, on_term)\n"
        "ready.write_text('1')\n"
        "time.sleep(10)\n"
    )
    child_code = (
        "import pathlib, signal, sys, time\n"
        "ready, count_file = map(pathlib.Path, sys.argv[1:3])\n"
        "hits = [0]\n"
        "def on_term(_s, _f):\n"
        "    hits[0] += 1\n"
        "signal.signal(signal.SIGTERM, on_term)\n"
        "ready.write_text('1')\n"
        "deadline = time.monotonic() + 10\n"
        "while not hits[0] and time.monotonic() < deadline:\n"
        "    time.sleep(0.01)\n"
        "time.sleep(0.05)\n"
        "count_file.write_text(f'{hits[0]}\\n')\n"
        "sys.exit(0)\n"
    )
    keep_code = (
        "import pathlib, signal, sys, time\n"
        "ready, marker = map(pathlib.Path, sys.argv[1:3])\n"
        "def on_term(_s, _f):\n"
        "    marker.write_text('term\\n')\n"
        "signal.signal(signal.SIGTERM, on_term)\n"
        "ready.write_text('1')\n"
        "time.sleep(10)\n"
    )

    # Case 1: standard scope (job_only=False) signals descendant and direct child once.
    u1 = unit(20)
    scope1 = tmp_path / u1
    scope1.mkdir()
    events1 = scope1 / "cgroup.events"
    kill1 = scope1 / "cgroup.kill"
    events1.write_text("populated 1\n")
    kill1.write_text("")
    d1_ready, d1_marker = tmp_path / "d1.ready", tmp_path / "d1.term"
    c1_ready, c1_count = tmp_path / "c1.ready", tmp_path / "c1.count"
    desc1 = subprocess.Popen(
        [sys.executable, "-c", desc_code, str(d1_ready), str(d1_marker), str(events1)],
        start_new_session=True,
    )
    child1 = subprocess.Popen(
        [sys.executable, "-c", child_code, str(c1_ready), str(c1_count)]
    )
    try:
        _wait_file(d1_ready)
        _wait_file(c1_ready)
        (scope1 / "cgroup.procs").write_text(f"{child1.pid}\n{desc1.pid}\n")
        rc = memrun.wait_child(child1, u1, terminated=[True], job_only=False)
        assert rc == -signal.SIGTERM
        assert desc1.wait(timeout=2) == 0
        assert d1_marker.read_text() == "term\n"
        assert c1_count.read_text() == "1\n"
        assert kill1.read_text() == ""
    finally:
        for p in (child1, desc1):
            if p.poll() is None:
                p.kill()
            p.wait()

    # Case 2: stats scope (job_only=True) signals job descendant, leaves keep untouched.
    u2 = unit(21)
    scope2 = tmp_path / u2
    job2, keep2 = scope2 / "job", scope2 / "keep"
    job2.mkdir(parents=True)
    keep2.mkdir(parents=True)
    events2 = job2 / "cgroup.events"
    kill2 = job2 / "cgroup.kill"
    events2.write_text("populated 1\n")
    kill2.write_text("")
    d2_ready, d2_marker = tmp_path / "d2.ready", tmp_path / "d2.term"
    c2_ready, c2_count = tmp_path / "c2.ready", tmp_path / "c2.count"
    k2_ready, k2_marker = tmp_path / "k2.ready", tmp_path / "k2.term"
    desc2 = subprocess.Popen(
        [sys.executable, "-c", desc_code, str(d2_ready), str(d2_marker), str(events2)],
        start_new_session=True,
    )
    child2 = subprocess.Popen(
        [sys.executable, "-c", child_code, str(c2_ready), str(c2_count)]
    )
    keeper2 = subprocess.Popen(
        [sys.executable, "-c", keep_code, str(k2_ready), str(k2_marker)],
        start_new_session=True,
    )
    try:
        _wait_file(d2_ready)
        _wait_file(c2_ready)
        _wait_file(k2_ready)
        (job2 / "cgroup.procs").write_text(f"{child2.pid}\n{desc2.pid}\n")
        (keep2 / "cgroup.procs").write_text(f"{keeper2.pid}\n")
        rc = memrun.wait_child(child2, u2, terminated=[True], job_only=True)
        assert rc == -signal.SIGTERM
        assert desc2.wait(timeout=2) == 0
        assert d2_marker.read_text() == "term\n"
        assert c2_count.read_text() == "1\n"
        assert kill2.read_text() == ""
        assert keeper2.poll() is None
        assert not k2_marker.exists()
    finally:
        for p in (child2, desc2, keeper2):
            if p.poll() is None:
                p.kill()
            p.wait()


def test_wait_child_empty_unit_never_targets_slice(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(memrun, "SLICE", str(tmp_path))
    slice_events = tmp_path / "cgroup.events"
    slice_kill = tmp_path / "cgroup.kill"
    slice_events.write_text("populated 1\n")
    slice_kill.write_text("")
    (tmp_path / "memory.events").write_text("oom_kill 1\n")
    (tmp_path / "memory.peak").write_text("999\n")

    sib_code = (
        "import pathlib, signal, sys, time\n"
        "ready, marker = map(pathlib.Path, sys.argv[1:3])\n"
        "def on_term(_s, _f):\n"
        "    marker.write_text('term\\n')\n"
        "signal.signal(signal.SIGTERM, on_term)\n"
        "ready.write_text('1')\n"
        "time.sleep(10)\n"
    )
    sib_ready, sib_marker = tmp_path / "sib.ready", tmp_path / "sib.term"
    sibling = subprocess.Popen(
        [sys.executable, "-c", sib_code, str(sib_ready), str(sib_marker)],
        start_new_session=True,
    )
    try:
        _wait_file(sib_ready)
        (tmp_path / "cgroup.procs").write_text(f"{sibling.pid}\n")

        class StubProc:
            def __init__(self, exit_on_term: bool) -> None:
                self.alive = True
                self.exit_on_term = exit_on_term
                self.sent: list[int] = []
                self.killed = False

            def poll(self) -> int | None:
                return None if self.alive else -signal.SIGKILL

            def send_signal(self, sig: int) -> None:
                self.sent.append(sig)
                if self.exit_on_term:
                    self.alive = False

            def kill(self) -> None:
                self.killed = True
                self.alive = False

            def wait(self) -> int:
                self.alive = False
                return -signal.SIGKILL

        monkeypatch.setattr(signal, "sigtimedwait", lambda _s, _t: None)

        # Default unit="" with job_only=False and job_only=True must never kill SLICE.
        monkeypatch.setattr(memrun, "TERM_GRACE", 0.02)
        for job_only in (False, True):
            p: Any = StubProc(exit_on_term=False)
            assert (
                memrun.wait_child(p, terminated=[True], job_only=job_only)
                == -signal.SIGTERM
            )
            assert p.sent == [signal.SIGTERM] and p.killed
            assert slice_kill.read_text() == ""
            assert not sib_marker.exists()

        # Exiting child must not stall on parent slice's populated=1.
        monkeypatch.setattr(memrun, "TERM_GRACE", 2.0)
        p_fast: Any = StubProc(exit_on_term=True)
        t0 = time.monotonic()
        assert memrun.wait_child(p_fast, terminated=[True]) == -signal.SIGTERM
        assert time.monotonic() - t0 < 0.5
        assert slice_kill.read_text() == ""
        assert not sib_marker.exists()

        # Empty or traversal units must never read parent slice cgroup files.
        for bad in ("", ".", "..", "../other"):
            assert not memrun.cgroup_oom_killed(bad)
            assert memrun.cgroup_memory_peak(bad) is None
    finally:
        if sibling.poll() is None:
            sibling.kill()
        sibling.wait()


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
        # One transient low MemAvailable sample (max_claim=400M < 500M) must not refuse head.
        avail[0] = 500 * M
        d.schedule()
        assert d.queue == [c1, c2]
        assert c1.state == "queued" and not c1.closing

        # Memory recovers shortly afterward -> head is admitted instead of permanently refused.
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

    # Sustained low MemAvailable still refuses the head and unblocks a smaller waiter.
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

    # Claim exceeding mem_total - reserve can never fit and is refused immediately.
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


def test_launch_stats_exec_failure_not_started_and_zero_fd_leak(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    slice_dir = tmp_path / "memgate.slice"
    slice_dir.mkdir()
    monkeypatch.setattr(memrun, "SLICE", str(slice_dir))
    monkeypatch.setattr(memrun, "systemctl", lambda *_a: "success\n")

    real_popen = subprocess.Popen

    def make_fake_popen(u: str) -> Any:
        scope = slice_dir / u
        scope.mkdir(exist_ok=True)
        proc_cg = tmp_path / f"{u}.cgroup"
        proc_cg.write_text(f"0::/memgate.slice/{u}\n")

        def fake_popen(cmd: Any, **kw: Any) -> subprocess.Popen[bytes]:
            idx = list(cmd).index("--")
            guard_cmd = [
                (
                    arg.replace("/proc/self/cgroup", str(proc_cg)).replace(
                        "/sys/fs/cgroup", str(tmp_path)
                    )
                    if isinstance(arg, str)
                    else arg
                )
                for arg in cmd[idx + 1 :]
            ]
            return real_popen(guard_cmd, **kw)

        return fake_popen

    # Missing executable (ENOENT): preserves 127 and does not write stats_file.
    u1 = unit(40)
    monkeypatch.setattr(subprocess, "Popen", make_fake_popen(u1))
    stats1 = tmp_path / "missing-stats.json"
    rc1 = memrun.launch(
        64 * M,
        u1,
        ["/nonexistent/memgate-missing-binary"],
        stats_file=str(stats1),
    )
    assert rc1 == 127
    assert not stats1.exists()

    # Non-executable file (EACCES): preserves 126 and does not write stats_file.
    u2 = unit(41)
    monkeypatch.setattr(subprocess, "Popen", make_fake_popen(u2))
    non_exec = tmp_path / "not-executable"
    non_exec.write_text("plain text\n")
    non_exec.chmod(0o644)
    stats2 = tmp_path / "noexec-stats.json"
    rc2 = memrun.launch(64 * M, u2, [str(non_exec)], stats_file=str(stats2))
    assert rc2 == 126
    assert not stats2.exists()

    # Command that starts and exits 127 still writes stats_file with returncode 127.
    u3 = unit(42)
    monkeypatch.setattr(subprocess, "Popen", make_fake_popen(u3))
    stats3 = tmp_path / "started-127-stats.json"
    rc3 = memrun.launch(
        64 * M,
        u3,
        [sys.executable, "-c", "import sys; sys.exit(127)"],
        stats_file=str(stats3),
    )
    assert rc3 == 127
    assert json.loads(stats3.read_text())["returncode"] == 127

    # Exec'd command sees zero leaked guard FDs (only 0, 1, 2, and pass_fds).
    u4 = unit(43)
    monkeypatch.setattr(subprocess, "Popen", make_fake_popen(u4))
    stats4 = tmp_path / "fd-leak-stats.json"
    fd_out = tmp_path / "child-fds.json"
    extra_r, extra_w = os.pipe()
    try:
        fd_probe = (
            "import json, os, sys; "
            "fds = []; "
            "max_fd = int(sys.argv[2]); "
            "\nfor fd in range(max_fd + 1):\n"
            "    try:\n"
            "        os.fstat(fd)\n"
            "    except OSError:\n"
            "        pass\n"
            "    else:\n"
            "        fds.append(fd)\n"
            "open(sys.argv[1], 'w').write(json.dumps(fds))"
        )
        rc4 = memrun.launch(
            64 * M,
            u4,
            [sys.executable, "-c", fd_probe, str(fd_out), str(max(extra_r, 64))],
            stats_file=str(stats4),
            pass_fds=(extra_r,),
        )
        assert rc4 == 0
        assert json.loads(fd_out.read_text()) == [0, 1, 2, extra_r]
        assert json.loads(stats4.read_text())["returncode"] == 0
    finally:
        os.close(extra_r)
        os.close(extra_w)


def test_budget_brackets_dying_unit_usage_across_limits(tmp_path: Path) -> None:
    u_dying = unit(50)
    write_stat(tmp_path / u_dying, 400 * M)

    def fake_limits() -> tuple[int, int]:
        # Dying unit depresses mem_available during limits(), then disappears before post-sample.
        (tmp_path / u_dying / "memory.stat").unlink(missing_ok=True)
        return (1000 * M, 400 * M)

    d = memgated.Daemon("100M", str(tmp_path), fake_limits)
    d.dying[u_dying] = time.monotonic() + 2.0
    b = d.budget()
    assert b.max_claim == 700 * M

    # Incoming claim within true max_claim must be queued, not falsely refused.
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


def test_slow_status_readers_bounded_by_aggregate_limit(tmp_path: Path) -> None:
    d = memgated.Daemon("100M", str(tmp_path), lambda: (1000 * M, 1000 * M))
    # Populate queue with long names so each status reply is ~460 KiB.
    dummy_socks: list[socket.socket] = []
    peers: list[socket.socket] = []
    try:
        for i in range(1, 225):
            s = socket.socket(socket.AF_UNIX)
            dummy_socks.append(s)
            d.queue.append(
                memgated.Client(
                    i,
                    s,
                    claim=200 * M,
                    unit=unit(i),
                    name=f"job-{i}-" + "z" * 2000,
                    state="queued",
                )
            )

        status_clients: list[tuple[memgated.Client, socket.socket]] = []
        for cid in range(1000, 1045):
            srv, cli = socket.socketpair(socket.AF_UNIX)
            srv.setblocking(False)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            cli.settimeout(2.0)
            peers.append(cli)
            c = memgated.Client(cid, srv)
            d.sel.register(srv, memgated.selectors.EVENT_READ, c)
            d.on_line(c, b'{"op": "status"}')
            status_clients.append((c, cli))

        buffered = sum(len(x.out) for x in d.closing_clients.values())
        closed = [c for c, _ in status_clients if c.state == "closed"]
        pending = [(c, cli) for c, cli in status_clients if c.state != "closed"]

        assert buffered <= 8 * M
        assert len(closed) > 0
        assert len(pending) > 0

        # Admitted slow reader still drains to a valid complete JSON status reply.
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

        # Claim refusals remain unaffected while status buffer is full.
        ref_srv, ref_cli = socket.socketpair(socket.AF_UNIX)
        peers.append(ref_cli)
        ref_srv.setblocking(False)
        ref_cli.settimeout(1.0)
        ref_c = memgated.Client(9999, ref_srv)
        d.sel.register(ref_srv, memgated.selectors.EVENT_READ, ref_c)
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


def test_launch_sigterm_during_teardown_overrides_exit_status(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(memrun, "SLICE", str(tmp_path))

    class FakeProc:
        def poll(self) -> int:
            return 0

    def fake_popen(_cmd: Any, **kw: Any) -> FakeProc:
        pass_fds = kw.get("pass_fds", ())
        if pass_fds:
            os.write(pass_fds[-1], b"1")
        return FakeProc()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    monkeypatch.setattr(memrun, "wait_child", lambda _p, *_a, **_kw: 0)

    def fake_systemctl(*args: str) -> str:
        if args[:1] == ("stop",):
            os.kill(os.getpid(), signal.SIGTERM)
            return ""
        if args[:1] == ("show",):
            return "success\n"
        return ""

    monkeypatch.setattr(memrun, "systemctl", fake_systemctl)

    # Started job with stats_file: SIGTERM during teardown must exit 143 and record 143.
    u1 = unit(60)
    (tmp_path / u1 / "job").mkdir(parents=True)
    (tmp_path / u1 / "job" / "memory.peak").write_text("2097152\n")
    stats1 = tmp_path / "teardown-term.json"
    rc1 = memrun.launch(64 * M, u1, ["true"], stats_file=str(stats1))
    assert rc1 == 143
    assert json.loads(stats1.read_text())["returncode"] == 143

    # Started job without stats_file: SIGTERM during teardown must also exit 143.
    u2 = unit(61)
    rc2 = memrun.launch(64 * M, u2, ["true"])
    assert rc2 == 143

    # OOM still takes precedence over teardown SIGTERM (exit 99, oom_killed=True).
    u3 = unit(62)
    (tmp_path / u3 / "job").mkdir(parents=True)
    (tmp_path / u3 / "job" / "memory.events").write_text("oom_kill 1\n")
    stats3 = tmp_path / "teardown-oom-term.json"
    rc3 = memrun.launch(64 * M, u3, ["true"], stats_file=str(stats3))
    assert rc3 == 99
    data3 = json.loads(stats3.read_text())
    assert data3["returncode"] == 99 and data3["oom_killed"] is True
