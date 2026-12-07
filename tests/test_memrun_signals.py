from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from memgate import _cgroup, _launch, _wait

M = 1 << 20

_DESC_TERM_SCRIPT = (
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

_CHILD_COUNT_SCRIPT = (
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

_TERM_MARKER_SCRIPT = (
    "import pathlib, signal, sys, time\n"
    "ready, marker = map(pathlib.Path, sys.argv[1:3])\n"
    "def on_term(_s, _f):\n"
    "    marker.write_text('term\\n')\n"
    "signal.signal(signal.SIGTERM, on_term)\n"
    "ready.write_text('1')\n"
    "time.sleep(10)\n"
)


def unit(n: int) -> str:
    return f"memrun-{n}-{n:08x}.scope"


class _SignalInfo:
    def __init__(self, si_signo: int, si_code: int = 0) -> None:
        self.si_signo = si_signo
        self.si_code = si_code


class _TermStubProc:
    def __init__(self, *, exit_on_term: bool = False) -> None:
        self.alive = True
        self.exit_on_term = exit_on_term
        self.sent: list[int] = []
        self.killed = False
        self.waited = False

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
        self.waited = True
        self.alive = False
        return -signal.SIGKILL


def test_launch_detects_oom_and_sigint_forwarding(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[tuple[str, ...]] = []
    sent: list[int] = []

    class PollProc:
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

    events = iter(
        [
            _SignalInfo(signal.SIGINT, _wait.SI_KERNEL),
            _SignalInfo(signal.SIGINT, 0),
        ]
    )
    monkeypatch.setattr(signal, "sigwaitinfo", lambda _s: next(events))
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **kw: PollProc(-signal.SIGINT))
    monkeypatch.setattr(_cgroup, "SLICE", str(tmp_path))

    def fake_systemctl(*args: str) -> str:
        calls.append(args)
        if args[:1] == ("show",):
            return "oom-kill\n" if args[-1] == unit(2) else "success\n"
        return ""

    monkeypatch.setattr(_launch, "systemctl", fake_systemctl)

    assert _launch.launch(64 * M, unit(1), ["sleep", "1"]) == 130
    assert sent == [signal.SIGINT]

    calls.clear()
    monkeypatch.setattr(_launch, "wait_child", lambda _p, *_a, **_kw: 137)
    assert _launch.launch(64 * M, unit(2), ["sh"]) == 99
    assert calls[0] == ("stop", unit(2))
    assert calls[1][0] == "show"

    scope3 = tmp_path / unit(3)
    scope3.mkdir()
    (scope3 / "memory.events").write_text("low 0\noom_kill 1\n")
    monkeypatch.setattr(_launch, "wait_child", lambda _p, *_a, **_kw: 1)
    assert _launch.launch(64 * M, unit(3), ["sh"]) == 99


def test_launch_sigterm_teardown_and_stats(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    signal_start_popen: Callable[..., Any],
) -> None:
    calls: list[tuple[str, ...]] = []
    proc = _TermStubProc()

    monkeypatch.setattr(_wait, "TERM_GRACE", 0.01)
    monkeypatch.setattr(signal, "sigwaitinfo", lambda _s: _SignalInfo(signal.SIGTERM))
    monkeypatch.setattr(signal, "sigtimedwait", lambda _s, _t: None)
    monkeypatch.setattr(subprocess, "Popen", signal_start_popen(lambda: proc))
    monkeypatch.setattr(_cgroup, "SLICE", str(tmp_path))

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

    monkeypatch.setattr(_launch, "systemctl", fake_systemctl)
    stats = tmp_path / "term-stats.json"
    rc = _launch.launch(64 * M, unit(14), ["sleep", "60"], stats_file=str(stats))
    assert rc == 143
    assert proc.sent == [signal.SIGTERM]
    assert proc.killed
    assert proc.waited
    assert calls[0] == ("stop", unit(14))
    assert calls[2] == ("reset-failed", unit(14))
    assert json.loads(stats.read_text()) == {
        "unit": unit(14),
        "claim_bytes": 64 * M,
        "peak_bytes": 8388608,
        "oom_killed": False,
        "returncode": 143,
    }


def test_sigterm_signals_cgroup_descendants_before_kill(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    wait_until: Callable[..., None],
) -> None:
    monkeypatch.setattr(_cgroup, "SLICE", str(tmp_path))
    monkeypatch.setattr(_wait, "TERM_GRACE", 0.5)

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
        [
            sys.executable,
            "-c",
            _DESC_TERM_SCRIPT,
            str(d1_ready),
            str(d1_marker),
            str(events1),
        ],
        start_new_session=True,
    )
    child1 = subprocess.Popen(
        [sys.executable, "-c", _CHILD_COUNT_SCRIPT, str(c1_ready), str(c1_count)]
    )
    try:
        wait_until(d1_ready.exists)
        wait_until(c1_ready.exists)
        (scope1 / "cgroup.procs").write_text(f"{child1.pid}\n{desc1.pid}\n")
        rc = _wait.wait_child(child1, u1, terminated=[True], job_only=False)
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
        [
            sys.executable,
            "-c",
            _DESC_TERM_SCRIPT,
            str(d2_ready),
            str(d2_marker),
            str(events2),
        ],
        start_new_session=True,
    )
    child2 = subprocess.Popen(
        [sys.executable, "-c", _CHILD_COUNT_SCRIPT, str(c2_ready), str(c2_count)]
    )
    keeper2 = subprocess.Popen(
        [sys.executable, "-c", _TERM_MARKER_SCRIPT, str(k2_ready), str(k2_marker)],
        start_new_session=True,
    )
    try:
        wait_until(d2_ready.exists)
        wait_until(c2_ready.exists)
        wait_until(k2_ready.exists)
        (job2 / "cgroup.procs").write_text(f"{child2.pid}\n{desc2.pid}\n")
        (keep2 / "cgroup.procs").write_text(f"{keeper2.pid}\n")
        rc = _wait.wait_child(child2, u2, terminated=[True], job_only=True)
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
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    wait_until: Callable[..., None],
) -> None:
    monkeypatch.setattr(_cgroup, "SLICE", str(tmp_path))
    slice_events = tmp_path / "cgroup.events"
    slice_kill = tmp_path / "cgroup.kill"
    slice_events.write_text("populated 1\n")
    slice_kill.write_text("")
    (tmp_path / "memory.events").write_text("oom_kill 1\n")
    (tmp_path / "memory.peak").write_text("999\n")

    sib_ready, sib_marker = tmp_path / "sib.ready", tmp_path / "sib.term"
    sibling = subprocess.Popen(
        [sys.executable, "-c", _TERM_MARKER_SCRIPT, str(sib_ready), str(sib_marker)],
        start_new_session=True,
    )
    try:
        wait_until(sib_ready.exists)
        (tmp_path / "cgroup.procs").write_text(f"{sibling.pid}\n")

        monkeypatch.setattr(signal, "sigtimedwait", lambda _s, _t: None)
        monkeypatch.setattr(_wait, "TERM_GRACE", 0.02)
        for job_only in (False, True):
            p: Any = _TermStubProc(exit_on_term=False)
            assert (
                _wait.wait_child(p, terminated=[True], job_only=job_only)
                == -signal.SIGTERM
            )
            assert p.sent == [signal.SIGTERM] and p.killed
            assert slice_kill.read_text() == ""
            assert not sib_marker.exists()

        monkeypatch.setattr(_wait, "TERM_GRACE", 2.0)
        p_fast: Any = _TermStubProc(exit_on_term=True)
        t0 = time.monotonic()
        assert _wait.wait_child(p_fast, terminated=[True]) == -signal.SIGTERM
        assert time.monotonic() - t0 < 0.5
        assert slice_kill.read_text() == ""
        assert not sib_marker.exists()

        for bad in ("", ".", "..", "../other"):
            assert _cgroup.Scope.parse(bad) is None
    finally:
        if sibling.poll() is None:
            sibling.kill()
        sibling.wait()


def test_launch_sigterm_during_teardown_overrides_exit_status(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    signal_start_popen: Callable[..., Any],
) -> None:
    monkeypatch.setattr(_cgroup, "SLICE", str(tmp_path))
    monkeypatch.setattr(subprocess, "Popen", signal_start_popen())
    monkeypatch.setattr(_launch, "wait_child", lambda _p, *_a, **_kw: 0)

    def fake_systemctl(*args: str) -> str:
        if args[:1] == ("stop",):
            os.kill(os.getpid(), signal.SIGTERM)
            return ""
        if args[:1] == ("show",):
            return "success\n"
        return ""

    monkeypatch.setattr(_launch, "systemctl", fake_systemctl)

    u1 = unit(60)
    (tmp_path / u1 / "job").mkdir(parents=True)
    (tmp_path / u1 / "job" / "memory.peak").write_text("2097152\n")
    stats1 = tmp_path / "teardown-term.json"
    rc1 = _launch.launch(64 * M, u1, ["true"], stats_file=str(stats1))
    assert rc1 == 143
    assert json.loads(stats1.read_text())["returncode"] == 143

    u2 = unit(61)
    rc2 = _launch.launch(64 * M, u2, ["true"])
    assert rc2 == 143

    u3 = unit(62)
    (tmp_path / u3 / "job").mkdir(parents=True)
    (tmp_path / u3 / "job" / "memory.events").write_text("oom_kill 1\n")
    stats3 = tmp_path / "teardown-oom-term.json"
    rc3 = _launch.launch(64 * M, u3, ["true"], stats_file=str(stats3))
    assert rc3 == 99
    data3 = json.loads(stats3.read_text())
    assert data3["returncode"] == 99 and data3["oom_killed"] is True


def test_launch_passes_bounded_timeout_stop_sec(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    signal_start_popen: Callable[..., Any],
) -> None:
    seen_cmds: list[list[str]] = []
    base_popen = signal_start_popen()

    def record_popen(cmd: Any, **kw: Any) -> Any:
        seen_cmds.append(list(cmd))
        return base_popen(cmd, **kw)

    monkeypatch.setattr(_cgroup, "SLICE", str(tmp_path))
    monkeypatch.setattr(subprocess, "Popen", record_popen)
    monkeypatch.setattr(_launch, "wait_child", lambda _p, *_a, **_kw: 0)
    monkeypatch.setattr(_launch, "systemctl", lambda *_a: "success\n")

    assert _launch.launch(64 * M, unit(63), ["true"]) == 0
    assert (
        _launch.launch(
            64 * M, unit(64), ["true"], stats_file=str(tmp_path / "tstop.json")
        )
        == 0
    )
    for cmd in seen_cmds:
        idx = cmd.index("TimeoutStopSec=2s")
        assert idx > 0 and cmd[idx - 1] == "-p"


def test_wait_child_preserves_pending_sigterm_in_finally_drain(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    signal_start_popen: Callable[..., Any],
) -> None:
    class RaceExitProc:
        def __init__(self) -> None:
            self.sent = False

        def poll(self) -> int:
            if not self.sent:
                self.sent = True
                os.kill(os.getpid(), signal.SIGTERM)
            return 0

    monkeypatch.setattr(_cgroup, "SLICE", str(tmp_path))
    monkeypatch.setattr(subprocess, "Popen", signal_start_popen(RaceExitProc))
    monkeypatch.setattr(_launch, "systemctl", lambda *_a: "success\n")

    u = unit(65)
    (tmp_path / u / "job").mkdir(parents=True)
    (tmp_path / u / "job" / "memory.peak").write_text("1048576\n")
    stats = tmp_path / "pending-term.json"

    rc = _launch.launch(64 * M, u, ["true"], stats_file=str(stats))
    assert rc == 143
    assert json.loads(stats.read_text())["returncode"] == 143


def test_wait_child_and_launch_handle_inherited_sigchld_ign(tmp_path: Path) -> None:
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    script = (
        "import signal, subprocess, sys\n"
        "from memgate import _cgroup, _launch, _wait\n"
        "signal.signal(signal.SIGCHLD, signal.SIG_IGN)\n"
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(0.05)'])\n"
        "assert _wait.wait_child(p) == 0\n"
        "signal.signal(signal.SIGCHLD, signal.SIG_IGN)\n"
        "_cgroup.SLICE = sys.argv[1]\n"
        "_launch.systemctl = lambda *_a: 'success\\n'\n"
        "real_popen = subprocess.Popen\n"
        "subprocess.Popen = lambda _cmd, **kw: real_popen("
        "[sys.executable, '-c', 'import sys; sys.exit(7)'])\n"
        "assert _launch.launch(64 << 20, 'memrun-66-00000042.scope', ['true']) == 7\n"
    )
    env = {**os.environ, "PYTHONPATH": src_dir}
    res = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path)],
        check=False,
        env=env,
        capture_output=True,
        text=True,
        timeout=3,
    )
    assert res.returncode == 0, res.stderr


def test_launch_protects_teardown_and_stats_from_second_sigint(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    signal_start_popen: Callable[..., Any],
) -> None:
    monkeypatch.setattr(_cgroup, "SLICE", str(tmp_path))
    monkeypatch.setattr(subprocess, "Popen", signal_start_popen())
    monkeypatch.setattr(_launch, "wait_child", lambda _p, *_a, **_kw: -signal.SIGINT)

    calls: list[tuple[str, ...]] = []

    def fake_systemctl(*args: str) -> str:
        calls.append(args)
        if args[:1] == ("stop",):
            os.kill(os.getpid(), signal.SIGINT)
            return ""
        if args[:1] == ("show",):
            return "success\n"
        return ""

    real_write_stats = _launch.write_stats

    def interrupt_write_stats(*args: Any, **kw: Any) -> None:
        os.kill(os.getpid(), signal.SIGINT)
        real_write_stats(*args, **kw)

    monkeypatch.setattr(_launch, "systemctl", fake_systemctl)
    monkeypatch.setattr(_launch, "write_stats", interrupt_write_stats)

    u = unit(67)
    (tmp_path / u / "job").mkdir(parents=True)
    (tmp_path / u / "job" / "memory.peak").write_text("2097152\n")
    stats = tmp_path / "sigint-teardown.json"
    prev_int = signal.getsignal(signal.SIGINT)

    rc = _launch.launch(64 * M, u, ["sleep", "10"], stats_file=str(stats))
    assert rc == 130
    assert calls == [
        ("stop", u),
        ("show", "-p", "Result", "--value", u),
        ("reset-failed", u),
    ]
    assert json.loads(stats.read_text())["returncode"] == 130
    assert signal.getsignal(signal.SIGINT) == prev_int


def test_launch_preserves_default_sigint_in_child(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(_cgroup, "SLICE", str(tmp_path))
    monkeypatch.setattr(_launch, "systemctl", lambda *_a: "success\n")
    out = tmp_path / "child-sigint.txt"
    real_popen = subprocess.Popen

    def spawn_probe(_cmd: Any, **kw: Any) -> subprocess.Popen[bytes]:
        probe = (
            "import pathlib, signal, sys; "
            "h = signal.getsignal(signal.SIGINT); "
            "pathlib.Path(sys.argv[1]).write_text("
            "'ign' if h == signal.SIG_IGN else 'ok')"
        )
        return real_popen(
            [sys.executable, "-c", probe, str(out)],
            env=kw.get("env"),
        )

    monkeypatch.setattr(subprocess, "Popen", spawn_probe)
    assert _launch.launch(64 * M, unit(68), ["true"]) == 0
    assert out.read_text() == "ok"
