"""Code-coupled assertions directly exercising memgate._launch and memgate._cgroup.

Catches regressions in GUARD, leftover drain/termination/kill-wait, reaped PID
handling, unstarted signal preservation, and systemctl timeout handling.
"""

from __future__ import annotations

import json
import signal
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "src"))

from memgate import _cgroup, _launch


class _FakeProc:
    def __init__(self, rc: int) -> None:
        self.pid = 999999
        self._rc = rc
        self.killed = False

    def poll(self) -> int:
        return self._rc

    def kill(self) -> None:
        self.killed = True

    def wait(self) -> int:
        return self._rc


def _check_leftover_oom(use_stats: bool) -> list[str]:
    state = {
        "populated": True,
        "kill_calls": 0,
        "post_kill_polls": 0,
        "oom": False,
        "peak": 10,
    }
    sent_pids: list[int] = []
    now = [0.0]

    def fake_sleep(dt: float) -> None:
        now[0] += dt

    class _OomScope:
        def __init__(self, unit: str, base: str) -> None:
            self.unit, self.base = unit, base

        def capped_at(self, _claim: int) -> bool:
            return True

        def job_populated(self) -> bool:
            if state["kill_calls"] > 0:
                state["post_kill_polls"] += 1
                if state["post_kill_polls"] >= 2:
                    state["populated"] = False
                    state["oom"] = True
                    state["peak"] = 99
            return state["populated"]

        def job_pids(self) -> set[int]:
            return {888888} if state["populated"] else set()

        def kill_job(self) -> None:
            state["kill_calls"] += 1

        def kill_keeper(self) -> None:
            pass

        def memory_peak(self) -> int:
            return state["peak"]

        def oom_killed(self) -> bool:
            return state["oom"]

    with tempfile.TemporaryDirectory() as tmp:
        stats_path = str(Path(tmp) / "s.json") if use_stats else None
        proc = _FakeProc(0)
        with (
            mock.patch.object(_launch, "Scope", _OomScope),
            mock.patch.object(_launch.subprocess, "Popen", return_value=proc),
            mock.patch.object(_launch, "_retire", return_value=False),
            mock.patch.object(_launch, "warn"),
            mock.patch.object(_launch.signal, "signal"),
            mock.patch.object(_launch.signal, "pthread_sigmask", return_value=set()),
            mock.patch.object(_launch.signal, "sigpending", return_value=set()),
            mock.patch.object(
                _launch.os, "kill", side_effect=lambda p, _s: sent_pids.append(p)
            ),
            mock.patch.object(_launch.time, "monotonic", side_effect=lambda: now[0]),
            mock.patch.object(_launch.time, "sleep", side_effect=fake_sleep),
        ):
            rc = _launch.launch(
                16 << 20,
                "memrun-1-00000001.scope",
                ["true"],
                stats_file=stats_path,
            )

        if rc != 99:
            return [f"L2 REAL_CODE: leftover OOM returned {rc} (stats={use_stats})"]
        if proc.pid in sent_pids or proc.killed:
            return ["L3 REAL_CODE: _terminate signaled reaped leader PID"]
        if stats_path:
            data = json.loads(Path(stats_path).read_text(encoding="utf-8"))
            if (
                data["oom_killed"] is not True
                or data["peak_bytes"] != 99
                or data["returncode"] != 99
            ):
                return [f"L4 REAL_CODE: bad stats {data}"]
    return []


def check_real_launch_code() -> list[str]:
    """Verify real _launch.py, GUARD, and _cgroup.py against L1-L5 contracts."""
    errors: list[str] = []

    for token in (
        "memory.max",
        "memory.oom.group",
        "+memory",
        ") || exit 125",
        'exec "$@"',
    ):
        if token not in _launch.GUARD:
            return [f"L1 REAL_CODE: GUARD missing {token!r}"]

    polite_state = {"polls": 0, "killed": False}
    polite_pids: list[int] = []

    class _PoliteScope:
        def __init__(self, unit: str, base: str) -> None:
            self.unit, self.base = unit, base

        def capped_at(self, _claim: int) -> bool:
            return True

        def job_populated(self) -> bool:
            polite_state["polls"] += 1
            return polite_state["polls"] <= 2

        def job_pids(self) -> set[int]:
            return {777777}

        def kill_job(self) -> None:
            polite_state["killed"] = True

        def kill_keeper(self) -> None:
            pass

        def memory_peak(self) -> int:
            return 1234

        def oom_killed(self) -> bool:
            return False

    now = [0.0]

    def fake_sleep(dt: float) -> None:
        now[0] += dt

    with (
        mock.patch.object(_launch, "Scope", _PoliteScope),
        mock.patch.object(_launch.subprocess, "Popen", return_value=_FakeProc(0)),
        mock.patch.object(_launch, "_retire", return_value=False),
        mock.patch.object(_launch, "warn"),
        mock.patch.object(_launch.signal, "signal"),
        mock.patch.object(_launch.signal, "pthread_sigmask", return_value=set()),
        mock.patch.object(_launch.signal, "sigpending", return_value=set()),
        mock.patch.object(
            _launch.os, "kill", side_effect=lambda p, _s: polite_pids.append(p)
        ),
        mock.patch.object(_launch.time, "monotonic", side_effect=lambda: now[0]),
        mock.patch.object(_launch.time, "sleep", side_effect=fake_sleep),
    ):
        rc = _launch.launch(16 << 20, "memrun-1-00000001.scope", ["true"])
    if rc != 0 or polite_state["killed"] or polite_pids:
        msg = (
            "L3 REAL_CODE: polite leftover was killed during DRAIN_GRACE "
            f"(rc={rc}, killed={polite_state['killed']}, pids={polite_pids})"
        )
        return [msg]

    for use_stats in (False, True):
        if errs := _check_leftover_oom(use_stats):
            return errs

    class _UnstartedScope:
        def __init__(self, unit: str, base: str) -> None:
            self.unit, self.base = unit, base

        def capped_at(self, _claim: int) -> bool:
            return False

        def memory_peak(self) -> int | None:
            return None

        def oom_killed(self) -> bool:
            return False

        def kill_keeper(self) -> None:
            pass

    for sig, expect in ((-signal.SIGKILL, 137), (-signal.SIGINT, 130), (0, 125)):
        with tempfile.TemporaryDirectory() as tmp:
            sp = str(Path(tmp) / "s.json")
            with (
                mock.patch.object(_launch, "Scope", _UnstartedScope),
                mock.patch.object(
                    _launch.subprocess, "Popen", return_value=_FakeProc(sig)
                ),
                mock.patch.object(_launch, "_retire", return_value=False),
                mock.patch.object(_launch, "warn"),
                mock.patch.object(_launch.signal, "signal"),
                mock.patch.object(
                    _launch.signal, "pthread_sigmask", return_value=set()
                ),
                mock.patch.object(_launch.signal, "sigpending", return_value=set()),
            ):
                rc = _launch.launch(
                    16 << 20, "memrun-1-00000001.scope", ["true"], stats_file=sp
                )
            if rc != expect:
                return [
                    f"L4 REAL_CODE: unstarted rc={sig} gave {rc}, expected {expect}"
                ]

    with mock.patch.object(
        _cgroup.subprocess,
        "run",
        side_effect=subprocess.TimeoutExpired(["systemctl"], _cgroup.SYSTEMCTL_TIMEOUT),
    ):
        if _cgroup.systemctl("show", "memrun-1-00000001.scope") is not None:
            return ["L3 REAL_CODE: systemctl() did not return None on TimeoutExpired"]

    print(
        "[launch_real_code] checked GUARD, drain grace, leftover OOM, "
        "reaped PID, unstarted signal, systemctl timeout; errors=0"
    )
    return errors


def run_all() -> list[str]:
    return check_real_launch_code()


if __name__ == "__main__":
    errs = run_all()
    for e in errs:
        print(e, file=sys.stderr)
    raise SystemExit(1 if errs else 0)
