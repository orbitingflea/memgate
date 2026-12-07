from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from memgate import _cgroup, _launch, _wait

M = 1 << 20


def unit(n: int) -> str:
    return f"memrun-{n}-{n:08x}.scope"


class _SignalInfo:
    def __init__(self, si_signo: int, si_code: int = 0) -> None:
        self.si_signo = si_signo
        self.si_code = si_code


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
    term_stub_proc: Callable[..., Any],
) -> None:
    calls: list[tuple[str, ...]] = []
    proc = term_stub_proc()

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
