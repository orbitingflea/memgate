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

    def wait(self, timeout: float | None = None) -> int:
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


def test_terminate_bounds_proc_wait_on_unkillable_leader(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    wait_timeouts: list[float | None] = []
    now = [0.0]

    class _UnkillableProc:
        pid = 3333

        def poll(self) -> None:
            return None

        def kill(self) -> None:
            raise PermissionError("operation not permitted")

        def wait(self, timeout: float | None = None) -> int:
            wait_timeouts.append(timeout)
            assert timeout is not None
            now[0] += timeout
            raise subprocess.TimeoutExpired(["sleep"], timeout)

    class _PopulatedScope(Scope):
        def job_pids(self) -> set[int]:
            return {3333}

        def job_populated(self) -> bool:
            return True

        def kill_job(self) -> None:
            pass

    monkeypatch.setattr(os, "kill", lambda _pid, _sig: None)
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    monkeypatch.setattr(time, "sleep", lambda dt: now.__setitem__(0, now[0] + dt))
    monkeypatch.setattr(_launch, "TERM_GRACE", 0.03)
    monkeypatch.setattr(_launch, "KILL_WAIT", 0.1)

    proc: Any = _UnkillableProc()
    _launch._terminate(proc, _PopulatedScope(unit(9), f"/fake/{unit(9)}"))

    assert wait_timeouts == [pytest.approx(0.1)]
    assert now[0] < 0.16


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
    monkeypatch.setattr(_launch, "wait", lambda _p, _s, **_kw: 0)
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
    assert data["timed_out"] is False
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
    monkeypatch.setattr(_launch, "wait", lambda _p, _s, **_kw: wait_rc)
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
    monkeypatch.setattr(_launch, "wait", lambda _p, _s, **_kw: 0)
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
    assert data["timed_out"] is False
    assert data["memory_max_events"] is None
    assert data["pressure_some_us"] is None
    assert data["pressure_full_us"] is None


def test_wait_timeout_terminates_chunks_large_durations_and_handles_signals(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = [10.0]
    seen_timeouts: list[float] = []
    forwarded: list[int] = []
    terminated: list[bool] = []

    class _Proc:
        def __init__(self, polls: list[int | None]) -> None:
            self.pid = 4242
            self._polls = iter(polls)

        def poll(self) -> int | None:
            return next(self._polls, None)

        def send_signal(self, sig: int) -> None:
            forwarded.append(sig)

    scope = Scope(unit(7), f"/fake/{unit(7)}")
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    monkeypatch.setattr(_launch, "_terminate", lambda _p, _s: terminated.append(True))

    sigint = type("Info", (), {"si_signo": signal.SIGINT, "si_code": 0})()
    waits = iter([sigint, None])

    def fake_timedwait(_sigs: object, dt: float) -> object:
        seen_timeouts.append(dt)
        res = next(waits)
        now[0] += 0.2 if res is sigint else dt
        return res

    monkeypatch.setattr(signal, "sigtimedwait", fake_timedwait)
    proc: Any = _Proc([None, None, None])
    assert _launch.wait(proc, scope, timeout=1.0) is None
    assert forwarded == [signal.SIGINT]
    assert seen_timeouts == [pytest.approx(1.0), pytest.approx(0.8)]
    assert terminated == [True]

    seen_timeouts.clear()
    terminated.clear()
    now[0] = 0.0

    def chunk_timedwait(_sigs: object, dt: float) -> None:
        seen_timeouts.append(dt)
        now[0] += dt

    monkeypatch.setattr(signal, "sigtimedwait", chunk_timedwait)
    exited_proc: Any = _Proc([None, 5])
    assert _launch.wait(exited_proc, scope, timeout=1_000_000 * 86400.0) == 5
    assert seen_timeouts == [3600.0]
    assert not terminated


@pytest.mark.parametrize(
    (
        "wait_rc",
        "oom",
        "pending",
        "started",
        "expect_rc",
        "expect_timed_out",
        "expect_warn",
    ),
    [
        (None, False, set(), True, 124, True, "job timed out after 5s"),
        (124, False, set(), True, 124, False, None),
        (None, True, set(), True, 99, False, "retry with a larger --mem"),
        (None, False, {signal.SIGTERM}, True, 143, False, None),
        (None, False, set(), False, 124, None, "job timed out after 5s"),
    ],
)
def test_launch_timeout_precedence_and_unstarted_stats(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    wait_rc: int | None,
    oom: bool,
    pending: set[int],
    started: bool,
    expect_rc: int,
    expect_timed_out: bool | None,
    expect_warn: str | None,
) -> None:
    retire_exited: list[bool] = []
    warnings: list[str] = []

    class _Scope(Scope):
        def capped_at(self, claim: int) -> bool:
            return started

        def job_populated(self) -> bool:
            return False

        def memory_events(self) -> dict[str, int] | None:
            return {"max": 0, "oom_kill": 1 if oom else 0} if started else None

        def memory_peak(self) -> int | None:
            return 8 * M if started else None

        def memory_pressure(self) -> MemoryPressure | None:
            return MemoryPressure(10, 5) if started else None

        def kill_keeper(self) -> None:
            pass

    monkeypatch.setattr(_launch, "Scope", _Scope)
    monkeypatch.setattr(subprocess, "Popen", lambda *_a, **_kw: _FakeProc(99, 0))
    monkeypatch.setattr(_launch, "wait", lambda _p, _s, **_kw: wait_rc)
    monkeypatch.setattr(
        _launch,
        "_retire",
        lambda _u, *, exited: (retire_exited.append(exited), False)[1],
    )
    monkeypatch.setattr(_launch, "warn", lambda msg: warnings.append(str(msg)))
    monkeypatch.setattr(signal, "signal", lambda *_a: None)
    monkeypatch.setattr(signal, "pthread_sigmask", lambda *_a: set())
    monkeypatch.setattr(signal, "sigpending", lambda: pending)

    stats = tmp_path / "stats.json"
    rc = _launch.launch(
        64 * M,
        unit(8),
        ["true"],
        stats_file=str(stats),
        timeout=5.0,
        timeout_spec="5s",
    )
    assert rc == expect_rc
    assert retire_exited == [wait_rc is not None and wait_rc >= 0]
    if expect_warn is None:
        assert not warnings
    else:
        assert any(expect_warn in w for w in warnings)
    if expect_timed_out is None:
        assert not stats.exists()
    else:
        data = json.loads(stats.read_text())
        assert data["returncode"] == expect_rc
        assert data["timed_out"] is expect_timed_out
        assert data["oom_killed"] is oom
