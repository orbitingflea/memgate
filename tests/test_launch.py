from __future__ import annotations

import json
import os
import signal
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
from helpers import M, unit

from memgate import _launch
from memgate._cgroup import MemoryPressure, Scope


class _FakeProc:
    def __init__(self, pid: int, rc: int | None) -> None:
        self.pid = pid
        self.rc = rc
        self.killed = False
        self.waited = False

    def poll(self) -> int | None:
        return self.rc

    def kill(self) -> None:
        self.killed = True
        self.rc = -signal.SIGKILL

    def wait(self) -> int:
        self.waited = True
        return 0 if self.rc is None else self.rc


def test_terminate_skips_reaped_proc_pid_and_waits_for_empty_job(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    signaled: list[int] = []
    populated_seq = iter([True, True, True, False])
    kill_job_calls = 0

    class _Scope(Scope):
        def job_pids(self) -> set[int]:
            return {2222}

        def job_populated(self) -> bool:
            return next(populated_seq, False)

        def kill_job(self) -> None:
            nonlocal kill_job_calls
            kill_job_calls += 1

    now = [0.0]

    def fake_mono() -> float:
        return now[0]

    def fake_sleep(dt: float) -> None:
        now[0] += dt

    monkeypatch.setattr(os, "kill", lambda pid, _sig: signaled.append(pid))
    monkeypatch.setattr(time, "monotonic", fake_mono)
    monkeypatch.setattr(time, "sleep", fake_sleep)
    monkeypatch.setattr(_launch, "TERM_GRACE", 0.03)
    monkeypatch.setattr(_launch, "KILL_WAIT", 0.1)

    proc: Any = _FakeProc(pid=1111, rc=0)
    scope = _Scope(unit(1), f"/fake/{unit(1)}")
    _launch._terminate(proc, scope)

    assert signaled == [2222]
    assert not proc.killed and not proc.waited
    assert kill_job_calls == 1
    assert now[0] >= 0.04


def test_launch_drains_leftover_before_reading_peak_and_oom(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    events: list[str] = []
    populated = [True]
    mem_events_after_term: list[dict[str, int]] = [{"max": 0, "oom_kill": 0}]
    peak_after_term = [10 * M]
    pressure_after_term = [MemoryPressure(0, 0)]

    class _Scope(Scope):
        def capped_at(self, claim: int) -> bool:
            return True

        def job_populated(self) -> bool:
            return populated[0]

        def memory_events(self) -> dict[str, int]:
            events.append("events")
            return mem_events_after_term[0]

        def memory_peak(self) -> int | None:
            events.append("peak")
            return peak_after_term[0]

        def memory_pressure(self) -> MemoryPressure | None:
            events.append("pressure")
            return pressure_after_term[0]

        def kill_keeper(self) -> None:
            events.append("kill_keeper")

    def fake_terminate(_proc: Any, _scope: Scope) -> None:
        events.append("terminate")
        populated[0] = False
        mem_events_after_term[0] = {"max": 17, "oom_kill": 1}
        peak_after_term[0] = 64 * M
        pressure_after_term[0] = MemoryPressure(42000, 15000)

    monkeypatch.setattr(_launch, "Scope", _Scope)
    monkeypatch.setattr(subprocess, "Popen", lambda *_a, **_kw: _FakeProc(99, 0))
    monkeypatch.setattr(_launch, "wait", lambda _p, _s: 0)
    monkeypatch.setattr(_launch, "_terminate", fake_terminate)
    monkeypatch.setattr(_launch, "_retire", lambda _u, *, exited: False)
    monkeypatch.setattr(_launch, "DRAIN_GRACE", 0.0)
    monkeypatch.setattr(signal, "signal", lambda *_a: None)
    monkeypatch.setattr(signal, "pthread_sigmask", lambda *_a: set())
    monkeypatch.setattr(signal, "sigpending", set)

    stats = tmp_path / "stats.json"
    rc = _launch.launch(64 * M, unit(2), ["true"], stats_file=str(stats))
    assert rc == 99
    assert events == ["terminate", "events", "peak", "pressure", "kill_keeper"]
    data = json.loads(stats.read_text())
    assert data["oom_killed"] is True
    assert data["peak_bytes"] == 64 * M
    assert data["returncode"] == 99
    assert data["memory_max_events"] == 17
    assert data["pressure_some_us"] == 42000
    assert data["pressure_full_us"] == 15000


@pytest.mark.parametrize(
    ("wait_rc", "expected"),
    [(-signal.SIGKILL, 137), (-signal.SIGINT, 130), (1, 125), (0, 125)],
)
def test_launch_stats_preserves_signal_exit_when_not_started(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    wait_rc: int,
    expected: int,
) -> None:
    class _Scope(Scope):
        def capped_at(self, claim: int) -> bool:
            return False

        def memory_events(self) -> dict[str, int] | None:
            return None

        def memory_peak(self) -> int | None:
            return None

        def memory_pressure(self) -> MemoryPressure | None:
            return None

        def kill_keeper(self) -> None:
            pass

    monkeypatch.setattr(_launch, "Scope", _Scope)
    monkeypatch.setattr(subprocess, "Popen", lambda *_a, **_kw: _FakeProc(99, wait_rc))
    monkeypatch.setattr(_launch, "wait", lambda _p, _s: wait_rc)
    monkeypatch.setattr(_launch, "_retire", lambda _u, *, exited: False)
    monkeypatch.setattr(signal, "signal", lambda *_a: None)
    monkeypatch.setattr(signal, "pthread_sigmask", lambda *_a: set())
    monkeypatch.setattr(signal, "sigpending", set)

    stats = tmp_path / "stats.json"
    rc = _launch.launch(64 * M, unit(3), ["true"], stats_file=str(stats))
    assert rc == expected
    assert not stats.exists()


def test_launch_plain_skips_peak_and_pressure_and_stats_handles_missing_psi(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[str] = []

    class _Scope(Scope):
        def capped_at(self, claim: int) -> bool:
            return True

        def job_populated(self) -> bool:
            return False

        def memory_events(self) -> dict[str, int] | None:
            calls.append("events")
            return {"max": 3, "oom_kill": 0}

        def memory_peak(self) -> int | None:
            calls.append("peak")
            return 12 * M

        def memory_pressure(self) -> MemoryPressure | None:
            calls.append("pressure")
            return None

        def kill_keeper(self) -> None:
            calls.append("kill_keeper")

    monkeypatch.setattr(_launch, "Scope", _Scope)
    monkeypatch.setattr(subprocess, "Popen", lambda *_a, **_kw: _FakeProc(99, 0))
    monkeypatch.setattr(_launch, "wait", lambda _p, _s: 0)
    monkeypatch.setattr(_launch, "_retire", lambda _u, *, exited: False)
    monkeypatch.setattr(signal, "signal", lambda *_a: None)
    monkeypatch.setattr(signal, "pthread_sigmask", lambda *_a: set())
    monkeypatch.setattr(signal, "sigpending", set)

    assert _launch.launch(64 * M, unit(4), ["true"]) == 0
    assert calls == ["events", "kill_keeper"]

    calls.clear()
    stats = tmp_path / "stats.json"
    assert _launch.launch(64 * M, unit(5), ["true"], stats_file=str(stats)) == 0
    assert calls == ["events", "peak", "pressure", "kill_keeper"]
    data = json.loads(stats.read_text())
    assert data["memory_max_events"] == 3
    assert data["pressure_some_us"] is None
    assert data["pressure_full_us"] is None


def test_finish_defaults_cgroup_only_fields_to_null(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(signal, "sigpending", set)
    stats = tmp_path / "stats.json"
    rc = _launch.finish(64 * M, unit(6), 0, False, 10 * M, str(stats))
    assert rc == 0
    data = json.loads(stats.read_text())
    assert data["memory_max_events"] is None
    assert data["pressure_some_us"] is None
    assert data["pressure_full_us"] is None
