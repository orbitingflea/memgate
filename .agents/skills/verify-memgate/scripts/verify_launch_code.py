"""Code-coupled assertions directly exercising memgate._launch and memgate._cgroup.

Catches regressions in GUARD, systemd-run properties, leftover drain/kill-wait,
reaped PID handling, _retire OOM/cleanup, SIGTERM status (L5), run timeout (L6),
memory events/pressure, unstarted signal preservation, and systemctl timeouts.
"""

from __future__ import annotations

import contextlib
import json
import signal
import subprocess
import sys
import tempfile
from collections.abc import Collection
from pathlib import Path
from typing import Any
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

    def wait(self, timeout: float | None = None) -> int:
        return self._rc


class _CleanScope:
    def __init__(self, unit: str, base: str) -> None:
        self.unit, self.base = unit, base

    def capped_at(self, _c: int) -> bool:
        return True

    def job_populated(self) -> bool:
        return False

    def memory_events(self) -> dict[str, int]:
        return {"max": 0, "oom_kill": 0}

    def memory_peak(self) -> int:
        return 100

    def memory_pressure(self) -> _cgroup.MemoryPressure:
        return _cgroup.MemoryPressure(0, 0)

    def kill_keeper(self) -> None:
        pass


def _run_launch(
    scope_cls: type[Any],
    *,
    claim: int = 16 << 20,
    stats_file: str | None = None,
    proc: _FakeProc | None = None,
    popen_side_effect: Any = None,
    retire_oom: bool = False,
    pending: Collection[int] | None = None,
    sent_pids: list[int] | None = None,
    fake_clock: bool = False,
    timeout: float | None = None,
    timeout_spec: str | None = None,
    wait_return: Any = ...,
    retire_exited: list[bool] | None = None,
) -> int:
    popen_kw: dict[str, Any] = (
        {"side_effect": popen_side_effect}
        if popen_side_effect is not None
        else {"return_value": proc or _FakeProc(0)}
    )
    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(_launch, "Scope", scope_cls))
        stack.enter_context(mock.patch.object(_launch.subprocess, "Popen", **popen_kw))
        if wait_return is not ...:
            stack.enter_context(
                mock.patch.object(_launch, "wait", return_value=wait_return)
            )
        if retire_exited is None:
            stack.enter_context(
                mock.patch.object(_launch, "_retire", return_value=retire_oom)
            )
        else:
            stack.enter_context(
                mock.patch.object(
                    _launch,
                    "_retire",
                    side_effect=lambda _u, *, exited: (
                        retire_exited.append(exited),
                        retire_oom,
                    )[1],
                )
            )
        stack.enter_context(mock.patch.object(_launch, "warn"))
        stack.enter_context(mock.patch.object(_launch.signal, "signal"))
        stack.enter_context(
            mock.patch.object(_launch.signal, "pthread_sigmask", return_value=set())
        )
        stack.enter_context(
            mock.patch.object(
                _launch.signal,
                "sigpending",
                return_value=set(pending) if pending else set(),
            )
        )

        def fake_kill(pid: int, _sig: int) -> None:
            if sent_pids is None:
                raise AssertionError(f"unexpected os.kill({pid})")
            sent_pids.append(pid)

        stack.enter_context(
            mock.patch.object(_launch.os, "kill", side_effect=fake_kill)
        )
        if fake_clock:
            now = [0.0]

            def fake_sleep(dt: float) -> None:
                now[0] += dt

            stack.enter_context(
                mock.patch.object(_launch.time, "monotonic", side_effect=lambda: now[0])
            )
            stack.enter_context(
                mock.patch.object(_launch.time, "sleep", side_effect=fake_sleep)
            )
        return _launch.launch(
            claim,
            "memrun-1-00000001.scope",
            ["true"],
            stats_file=stats_file,
            timeout=timeout,
            timeout_spec=timeout_spec,
        )


def _check_guard_and_cmd() -> list[str]:
    """Check GUARD cap enforcement and systemd-run properties (L1, L2)."""
    for token in (
        'echo +memory >"$cg/cgroup.subtree_control"',
        'echo 1 >"$cg/job/memory.oom.group"',
        'echo "$claim" >"$cg/job/memory.max"',
        '[ "$(cat "$cg/memory.max")" = "$claim" ] || die',
        ") || exit 125",
        'exec "$@"',
    ):
        if token not in _launch.GUARD:
            return [f"L1 REAL_CODE: GUARD missing {token!r}"]

    claim = 32 << 20
    for use_stats in (False, True):
        captured: list[list[str]] = []

        def fake_popen(
            cmd: list[str], out: list[list[str]] = captured, **_kw: Any
        ) -> _FakeProc:
            out.append(cmd)
            return _FakeProc(0)

        with tempfile.TemporaryDirectory() as tmp:
            sp = str(Path(tmp) / "s.json") if use_stats else None
            _run_launch(
                _CleanScope,
                claim=claim,
                stats_file=sp,
                popen_side_effect=fake_popen,
            )
        cmd = captured[0]
        if use_stats:
            expected = (
                "--property=OOMPolicy=continue",
                "--property=Delegate=memory",
                f"--property=MemoryMax={claim + _launch.KEEP_CAP}",
            )
        else:
            expected = ("--property=OOMPolicy=kill", f"--property=MemoryMax={claim}")
        for prop in expected:
            if prop not in cmd:
                return [f"L1/L2 REAL_CODE: cmd missing {prop!r} (stats={use_stats})"]
    return []


def _check_leftover_oom(use_stats: bool) -> list[str]:
    state: dict[str, Any] = {
        "populated": True,
        "kill_calls": 0,
        "post_kill_polls": 0,
        "oom": False,
        "max_events": 0,
        "peak": 10,
        "pressure": _cgroup.MemoryPressure(0, 0),
    }
    sent_pids: list[int] = []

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
                    state["max_events"] = 7
                    state["peak"] = 99
                    state["pressure"] = _cgroup.MemoryPressure(500, 200)
            return state["populated"]

        def job_pids(self) -> set[int]:
            return {888888} if state["populated"] else set()

        def kill_job(self) -> None:
            state["kill_calls"] += 1

        def kill_keeper(self) -> None:
            pass

        def memory_events(self) -> dict[str, int]:
            return {"max": state["max_events"], "oom_kill": 1 if state["oom"] else 0}

        def memory_peak(self) -> int:
            return state["peak"]

        def memory_pressure(self) -> _cgroup.MemoryPressure:
            return state["pressure"]

    with tempfile.TemporaryDirectory() as tmp:
        stats_path = str(Path(tmp) / "s.json") if use_stats else None
        proc = _FakeProc(0)
        rc = _run_launch(
            _OomScope,
            stats_file=stats_path,
            proc=proc,
            sent_pids=sent_pids,
            fake_clock=True,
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
                or data["memory_max_events"] != 7
                or data["pressure_some_us"] != 500
                or data["pressure_full_us"] != 200
            ):
                return [f"L4 REAL_CODE: bad stats {data}"]
    return []


def _check_retire_and_signals() -> list[str]:
    """Check _retire cleanup/OOM, SIGTERM handling (L5), and systemctl timeout (L3)."""
    calls: list[tuple[str, ...]] = []
    responses = iter(
        [
            "ActiveState=active\nResult=success\n",
            "",
            "ActiveState=failed\nResult=oom-kill\n",
            "",
        ]
    )

    def fake_sc(*args: str) -> str:
        calls.append(args)
        return next(responses, "")

    with mock.patch.object(_launch, "systemctl", side_effect=fake_sc):
        was_oom = _launch._retire("memrun-1-00000001.scope", exited=True)
    verbs = [c[0] for c in calls]
    if verbs != ["show", "stop", "show", "reset-failed"] or not was_oom:
        return [f"L2/L3 REAL_CODE: _retire verbs={verbs} was_oom={was_oom}"]

    for retire_oom, pending, expect in (
        (True, set(), 99),
        (True, {signal.SIGTERM}, 99),
        (False, {signal.SIGTERM}, 143),
    ):
        rc = _run_launch(_CleanScope, retire_oom=retire_oom, pending=pending)
        if rc != expect:
            msg = (
                f"L2/L5 REAL_CODE: retire_oom={retire_oom} pending={pending} "
                f"gave {rc}, expected {expect}"
            )
            return [msg]

    # wait handles SIGTERM by calling _terminate and returning -SIGTERM (L5)
    term_called = [False]

    class _RunningProc:
        pid = 12345

        def poll(self) -> int | None:
            return None

    sig_info = type("Info", (), {"si_signo": signal.SIGTERM, "si_code": 0})()
    p_any: Any = _RunningProc()
    s_any: Any = _CleanScope("memrun-1-00000001.scope", "/fake")
    with (
        mock.patch.object(_launch.signal, "sigwaitinfo", return_value=sig_info),
        mock.patch.object(
            _launch,
            "_terminate",
            side_effect=lambda _p, _s: term_called.__setitem__(0, True),
        ),
    ):
        w_rc = _launch.wait(p_any, s_any)
    if w_rc != -signal.SIGTERM or not term_called[0]:
        return [f"L5 REAL_CODE: wait SIGTERM gave rc={w_rc}, term={term_called[0]}"]

    # systemctl passes SYSTEMCTL_TIMEOUT and returns None on TimeoutExpired (L3)
    seen_timeout: list[Any] = []

    def fake_run(*_a: Any, **kw: Any) -> Any:
        seen_timeout.append(kw.get("timeout"))
        return type("Out", (), {"stdout": b"ok"})()

    with mock.patch.object(_cgroup.subprocess, "run", side_effect=fake_run):
        _cgroup.systemctl("show", "memrun-1-00000001.scope")
    if seen_timeout != [_cgroup.SYSTEMCTL_TIMEOUT] or _cgroup.SYSTEMCTL_TIMEOUT <= 0:
        return [f"L3 REAL_CODE: systemctl timeout={seen_timeout}"]

    with mock.patch.object(
        _cgroup.subprocess,
        "run",
        side_effect=subprocess.TimeoutExpired(["systemctl"], _cgroup.SYSTEMCTL_TIMEOUT),
    ):
        if _cgroup.systemctl("show", "memrun-1-00000001.scope") is not None:
            return ["L3 REAL_CODE: systemctl() did not return None on TimeoutExpired"]

    wait_dt: list[float | None] = []
    now = [0.0]

    class _UnkillableProc:
        pid = 12346

        def poll(self) -> None:
            return None

        def kill(self) -> None:
            raise PermissionError

        def wait(self, timeout: float | None = None) -> int:
            wait_dt.append(timeout)
            now[0] += timeout or 0.0
            raise subprocess.TimeoutExpired(["sleep"], timeout or 0.0)

    class _PopScope(_CleanScope):
        def job_pids(self) -> set[int]:
            return {12346}

        def job_populated(self) -> bool:
            return True

        def kill_job(self) -> None:
            pass

    up: Any = _UnkillableProc()
    ps: Any = _PopScope("memrun-1-00000001.scope", "/fake")
    with (
        mock.patch.object(_launch.os, "kill"),
        mock.patch.object(_launch.time, "monotonic", side_effect=lambda: now[0]),
        mock.patch.object(
            _launch.time,
            "sleep",
            side_effect=lambda dt: now.__setitem__(0, now[0] + dt),
        ),
    ):
        _launch._terminate(up, ps)
    if wait_dt != [_launch.KILL_WAIT]:
        return [f"L3 REAL_CODE: _terminate wait timeout={wait_dt}"]
    return []


def check_real_launch_code() -> list[str]:
    """Verify real _launch.py, GUARD, and _cgroup.py against L1-L6 contracts."""
    if errs := _check_guard_and_cmd():
        return errs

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

        def memory_events(self) -> dict[str, int]:
            return {"max": 0, "oom_kill": 0}

        def memory_peak(self) -> int:
            return 1234

        def memory_pressure(self) -> _cgroup.MemoryPressure:
            return _cgroup.MemoryPressure(0, 0)

    rc = _run_launch(_PoliteScope, sent_pids=polite_pids, fake_clock=True)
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

        def memory_events(self) -> dict[str, int] | None:
            return None

        def memory_peak(self) -> int | None:
            return None

        def memory_pressure(self) -> _cgroup.MemoryPressure | None:
            return None

        def kill_keeper(self) -> None:
            pass

    for sig, expect in ((-signal.SIGKILL, 137), (-signal.SIGINT, 130), (0, 125)):
        with tempfile.TemporaryDirectory() as tmp:
            sp = str(Path(tmp) / "s.json")
            rc = _run_launch(_UnstartedScope, stats_file=sp, proc=_FakeProc(sig))
            if rc != expect:
                return [
                    f"L4 REAL_CODE: unstarted rc={sig} gave {rc}, expected {expect}"
                ]
            if Path(sp).exists():
                return [f"L4 REAL_CODE: unstarted rc={sig} wrote stats file"]

    if errs := _check_retire_and_signals():
        return errs

    if errs := _check_timeout(_UnstartedScope):
        return errs

    with tempfile.TemporaryDirectory() as tmp:
        job_dir = Path(tmp) / "memrun-1-00000001.scope" / "job"
        job_dir.mkdir(parents=True)
        scope = _cgroup.Scope("memrun-1-00000001.scope", str(job_dir.parent))
        (job_dir / "memory.events").write_text("max 4\noom_kill 0\n", encoding="utf-8")
        (job_dir / "memory.pressure").write_text(
            "some avg10=0.00 avg60=0.00 avg300=0.00 total=120\n"
            "full avg10=0.00 avg60=0.00 avg300=0.00 total=45\n",
            encoding="utf-8",
        )
        if scope.memory_events() != {"max": 4, "oom_kill": 0}:
            return ["L4 REAL_CODE: Scope.memory_events() mismatch"]
        if scope.memory_pressure() != _cgroup.MemoryPressure(120, 45):
            return ["L4 REAL_CODE: Scope.memory_pressure() mismatch"]
        (job_dir / "memory.pressure").write_text(
            "some avg10=0.00 avg60=0.00 avg300=0.00 total=-5\n"
            "full avg10=0.00 avg60=0.00 avg300=0.00 total=45\n",
            encoding="utf-8",
        )
        if scope.memory_pressure() is not None:
            return ["L4 REAL_CODE: negative memory.pressure did not return None"]
        (job_dir / "memory.pressure").unlink()
        if scope.memory_pressure() is not None:
            return ["L4 REAL_CODE: missing memory.pressure did not return None"]

    print(
        "[launch_real_code] checked GUARD, systemd-run props, drain grace, "
        "leftover OOM, reaped PID, unstarted signal, _retire, SIGTERM, "
        "systemctl timeout, run timeout, memory events/pressure; errors=0"
    )
    return []


def _check_timeout(unstarted_scope: type[Any]) -> list[str]:
    """Check run timeout termination, chunking, precedence, and stats (L6)."""
    term_called = [False]
    seen_dt: list[float] = []
    now = [0.0]

    class _RunningProc:
        pid = 12345

        def poll(self) -> int | None:
            return None

    def fake_timedwait(_sigs: Any, dt: float) -> None:
        seen_dt.append(dt)
        now[0] += dt

    p_any: Any = _RunningProc()
    s_any: Any = _CleanScope("memrun-1-00000001.scope", "/fake")
    with (
        mock.patch.object(_launch.time, "monotonic", side_effect=lambda: now[0]),
        mock.patch.object(_launch.signal, "sigtimedwait", side_effect=fake_timedwait),
        mock.patch.object(
            _launch,
            "_terminate",
            side_effect=lambda _p, _s: term_called.__setitem__(0, True),
        ),
    ):
        w_rc = _launch.wait(p_any, s_any, timeout=7200.0)
    if w_rc is not None or not term_called[0] or seen_dt != [3600.0, 3600.0]:
        return [f"L6 REAL_CODE: wait timeout rc={w_rc} term={term_called} dt={seen_dt}"]

    cases = (
        (_CleanScope, None, False, set(), 124, True, False),
        (_CleanScope, 124, False, set(), 124, False, True),
        (_CleanScope, None, True, set(), 99, False, False),
        (_CleanScope, None, False, {signal.SIGTERM}, 143, False, False),
        (unstarted_scope, None, False, set(), 124, None, False),
    )
    for scope_cls, w_ret, r_oom, pend, expect_rc, expect_to, expect_exited in cases:
        exited_flags: list[bool] = []
        with tempfile.TemporaryDirectory() as tmp:
            sp = str(Path(tmp) / "s.json")
            rc = _run_launch(
                scope_cls,
                stats_file=sp,
                wait_return=w_ret,
                retire_oom=r_oom,
                pending=pend,
                timeout=5.0,
                timeout_spec="5s",
                retire_exited=exited_flags,
            )
            if rc != expect_rc or exited_flags != [expect_exited]:
                msg = (
                    f"L6 REAL_CODE: case rc={rc} (exp {expect_rc}) "
                    f"exited={exited_flags} (exp {[expect_exited]})"
                )
                return [msg]
            exists = Path(sp).exists()
            if expect_to is None:
                if exists:
                    return ["L6 REAL_CODE: unstarted timeout wrote stats file"]
            else:
                if not exists:
                    return ["L6 REAL_CODE: started timeout missed stats file"]
                data = json.loads(Path(sp).read_text(encoding="utf-8"))
                if (
                    data["timed_out"] is not expect_to
                    or data["returncode"] != expect_rc
                ):
                    return [f"L6 REAL_CODE: bad timeout stats {data}"]
    return []


def run_all() -> list[str]:
    return check_real_launch_code()


if __name__ == "__main__":
    errs = run_all()
    for e in errs:
        print(e, file=sys.stderr)
    raise SystemExit(1 if errs else 0)
