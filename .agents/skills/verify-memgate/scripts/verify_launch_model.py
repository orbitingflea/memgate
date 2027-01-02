"""Exhaustive explicit-state BFS for memgate scope launch and teardown (_launch.py).

Models GUARD, wait, _terminate, drain/kill waits, _retire, and stats write across
plain and --stats-file modes, checking invariants L1-L6.
"""

from __future__ import annotations

import sys
from collections import deque
from dataclasses import dataclass, replace


@dataclass(frozen=True)
class LaunchState:
    mode: str  # "plain" | "stats"
    pc: str
    proc: str
    bg: str  # "none" | "polite" | "ignore_term" | "dead"
    keeper: str  # "none" | "alive" | "dead"
    cg: str  # "none" | "base_only" | "split_uncapped" | "split_capped" | "pruned"
    oom_in_cg: bool
    peak: int
    unit_state: str  # "inactive_success" | "active" | "failed_oom"
    sigterm_pending: bool
    sigterm_before_check: bool
    timed_out: bool
    rc: int | None
    started: bool | None
    peak_read: int | None
    oom_read: bool
    retire_state: str
    oom_ever: bool
    stats_written: bool
    stats_oom: bool | None
    stats_timed_out: bool | None
    stats_peak: int | None
    stats_rc: int | None
    final_rc: int | None


def _proc_rc(proc: str) -> int | None:
    return {
        "exited_ok": 0,
        "exited_err": 7,
        "exited_125": 125,
        "killed_term": -15,
        "killed_sigkill": -9,
        "killed_oom": -9,
    }.get(proc)


def _job_populated(st: LaunchState) -> bool:
    proc_alive = st.proc in ("in_scope_pre_cap", "running")
    bg_alive = st.bg in ("polite", "ignore_term")
    return proc_alive or bg_alive


def _scope_populated(st: LaunchState) -> bool:
    return _job_populated(st) or st.keeper == "alive"


def _trace(
    parent: dict[LaunchState, tuple[LaunchState | None, str]], st: LaunchState
) -> str:
    lines = []
    cur: LaunchState | None = st
    while cur is not None:
        prev, act = parent[cur]
        lines.append(
            f"  {act} -> pc={cur.pc} proc={cur.proc} bg={cur.bg} "
            f"keep={cur.keeper} cg={cur.cg} unit={cur.unit_state} "
            f"rc={cur.rc} started={cur.started} oom={cur.oom_read} "
            f"peak={cur.peak_read} final={cur.final_rc}"
        )
        cur = prev
    return "\n".join(reversed(lines))


def _check_mode(mode: str) -> list[str]:
    inits = [
        LaunchState(
            mode=mode,
            pc="wait",
            proc=proc_init,
            bg="none",
            keeper="none",
            cg=cg_init,
            oom_in_cg=False,
            peak=0,
            unit_state=unit_init,
            sigterm_pending=False,
            sigterm_before_check=False,
            timed_out=False,
            rc=None,
            started=None,
            peak_read=None,
            oom_read=False,
            retire_state="",
            oom_ever=False,
            stats_written=False,
            stats_oom=None,
            stats_timed_out=None,
            stats_peak=None,
            stats_rc=None,
            final_rc=None,
        )
        for cg_init, proc_init, unit_init in (
            ("none", "not_in_scope", "inactive_success"),
            ("base_only", "in_scope_pre_cap", "active"),
        )
    ]
    visited = set(inits)
    parent: dict[LaunchState, tuple[LaunchState | None, str]] = {
        s: (None, "INIT") for s in inits
    }
    bfs: deque[LaunchState] = deque(inits)

    while bfs:
        st = bfs.popleft()
        if st.proc == "running" and (
            (mode == "plain" and st.cg != "base_only")
            or (mode == "stats" and st.cg != "split_capped")
        ):
            return [f"[{mode}] L1 UNCAPPED_EXEC:\n{_trace(parent, st)}"]
        if st.pc == "done":
            if _scope_populated(st):
                return [f"[{mode}] L3 LEAKED_PROCS:\n{_trace(parent, st)}"]
            if st.unit_state != "inactive_success":
                return [
                    f"[{mode}] L3 LEAKED_UNIT {st.unit_state}:\n{_trace(parent, st)}"
                ]
            if st.oom_ever:
                if st.final_rc != 99:
                    return [f"[{mode}] L2 OOM_RC={st.final_rc}:\n{_trace(parent, st)}"]
                if mode == "stats" and (
                    not st.stats_written
                    or st.stats_oom is not True
                    or st.stats_rc != 99
                ):
                    return [f"[{mode}] L2 OOM_BAD_STATS:\n{_trace(parent, st)}"]
            if mode == "stats" and st.stats_written:
                if st.stats_rc != st.final_rc:
                    return [f"[{mode}] L4 STATS_RC_MISMATCH:\n{_trace(parent, st)}"]
                if st.stats_peak is None or st.stats_peak < st.peak:
                    return [f"[{mode}] L4 STALE_PEAK:\n{_trace(parent, st)}"]
            if mode == "stats" and st.started and not st.stats_written:
                return [f"[{mode}] L4 MISSING_STATS:\n{_trace(parent, st)}"]
            if mode == "stats" and not st.started and st.stats_written:
                return [f"[{mode}] L4 UNSTARTED_WROTE_STATS:\n{_trace(parent, st)}"]
            if (
                not st.started
                and st.proc == "killed_sigkill"
                and not st.oom_ever
                and not st.sigterm_before_check
                and not st.timed_out
                and st.final_rc != 137
            ):
                return [
                    f"[{mode}] L4 UNSTARTED_SIGKILL_RC={st.final_rc}:\n{_trace(parent, st)}"
                ]
            if st.sigterm_before_check and not st.oom_ever and st.final_rc != 143:
                return [f"[{mode}] L5 SIGTERM_RC={st.final_rc}:\n{_trace(parent, st)}"]
            expect_to = st.timed_out and not st.oom_ever and not st.sigterm_before_check
            if expect_to and st.final_rc != 124:
                return [f"[{mode}] L6 TIMEOUT_RC={st.final_rc}:\n{_trace(parent, st)}"]
            if mode == "stats" and st.stats_written and st.stats_timed_out != expect_to:
                msg = f"[{mode}] L6 TIMEOUT_STATS={st.stats_timed_out}:\n{_trace(parent, st)}"
                return [msg]
            continue

        nxt_list: list[tuple[str, LaunchState]] = []

        if not st.sigterm_before_check:
            nxt_list.append(
                (
                    "env:SIGTERM",
                    replace(st, sigterm_pending=True, sigterm_before_check=True),
                )
            )

        if st.proc == "not_in_scope":
            nxt_list.append(("guard:fail_scope", replace(st, proc="exited_125")))
            nxt_list.append(("env:ext_kill_early", replace(st, proc="killed_sigkill")))
        elif st.proc == "in_scope_pre_cap":
            if mode == "plain":
                nxt_list.append(
                    ("guard:exec_plain", replace(st, proc="running", peak=1))
                )
                nxt_list.append(("guard:fail_plain", replace(st, proc="exited_125")))
            elif st.cg == "base_only":
                nxt_list.append(
                    (
                        "guard:setup_keep",
                        replace(st, cg="split_uncapped", keeper="alive"),
                    )
                )
                nxt_list.append(
                    ("guard:fail_before_keep", replace(st, proc="exited_125"))
                )
            elif st.cg == "split_uncapped":
                nxt_list.append(
                    (
                        "guard:cap_and_exec",
                        replace(st, cg="split_capped", proc="running", peak=1),
                    )
                )
                nxt_list.append(
                    ("guard:fail_after_keep", replace(st, proc="exited_125"))
                )
                nxt_list.append(
                    ("env:ext_kill_pre_cap", replace(st, proc="killed_sigkill"))
                )

        if st.proc == "running":
            if st.bg == "none":
                nxt_list.append(("job:spawn_bg_polite", replace(st, bg="polite")))
                nxt_list.append(("job:spawn_bg_ign", replace(st, bg="ignore_term")))
            nxt_list.append(("job:exit_0", replace(st, proc="exited_ok")))
            nxt_list.append(("job:exit_7", replace(st, proc="exited_err")))
            nxt_list.append(("job:ext_sigkill", replace(st, proc="killed_sigkill")))
            new_bg = "dead" if st.bg != "none" else "none"
            if mode == "plain":
                nxt_list.append(
                    (
                        "kernel:oom_plain",
                        replace(
                            st,
                            proc="killed_oom",
                            bg=new_bg,
                            oom_in_cg=True,
                            oom_ever=True,
                            unit_state="failed_oom",
                        ),
                    )
                )
            else:
                nxt_list.append(
                    (
                        "kernel:oom_stats",
                        replace(
                            st,
                            proc="killed_oom",
                            bg=new_bg,
                            oom_in_cg=True,
                            oom_ever=True,
                        ),
                    )
                )

        if _proc_rc(st.proc) is not None and st.bg in ("polite", "ignore_term"):
            nxt_list.append(("bg:exit", replace(st, bg="dead")))
            if st.cg in ("split_capped", "base_only"):
                if mode == "plain":
                    nxt_list.append(
                        (
                            "kernel:bg_oom_plain",
                            replace(
                                st,
                                bg="dead",
                                oom_in_cg=True,
                                oom_ever=True,
                                peak=2,
                                unit_state="failed_oom",
                            ),
                        )
                    )
                else:
                    nxt_list.append(
                        (
                            "kernel:bg_oom_stats",
                            replace(
                                st,
                                bg="dead",
                                oom_in_cg=True,
                                oom_ever=True,
                                peak=2,
                            ),
                        )
                    )

        if not _scope_populated(st) and st.cg not in ("none", "pruned"):
            new_unit = (
                "inactive_success" if st.unit_state == "active" else st.unit_state
            )
            nxt_list.append(
                (
                    "systemd:prune_empty",
                    replace(st, cg="pruned", unit_state=new_unit),
                )
            )

        if st.pc == "wait":
            code = _proc_rc(st.proc)
            if code is not None:
                nxt_list.append(
                    ("launch:wait_exit", replace(st, pc="read_capped", rc=code))
                )
            else:
                if st.sigterm_pending:
                    nxt_list.append(
                        (
                            "launch:wait_sigterm",
                            replace(st, pc="wait_term_sig", sigterm_pending=False),
                        )
                    )
                nxt_list.append(
                    (
                        "launch:wait_timeout",
                        replace(st, pc="wait_term_sig", timed_out=True),
                    )
                )
        elif st.pc == "wait_term_sig":
            new_bg = "dead" if st.bg == "polite" else st.bg
            if _proc_rc(st.proc) is None:
                nxt_list.append(
                    (
                        "term:sigterm_dies",
                        replace(st, pc="wait_term_kill", proc="killed_term", bg=new_bg),
                    )
                )
                nxt_list.append(
                    ("term:sigterm_ign", replace(st, pc="wait_term_kill", bg=new_bg))
                )
            else:
                nxt_list.append(
                    ("term:sigterm_reaped", replace(st, pc="wait_term_kill", bg=new_bg))
                )
        elif st.pc == "wait_term_kill":
            new_proc = st.proc if _proc_rc(st.proc) is not None else "killed_sigkill"
            new_bg = "dead" if st.bg in ("polite", "ignore_term") else st.bg
            nxt_list.append(
                (
                    "term:kill_and_wait_empty",
                    replace(
                        st,
                        pc="read_capped",
                        proc=new_proc,
                        bg=new_bg,
                        rc=None if st.timed_out else -15,
                    ),
                )
            )
        elif st.pc == "read_capped":
            started = (
                (st.cg == "base_only") if mode == "plain" else (st.cg == "split_capped")
            )
            next_pc = "drain_wait" if started else "read_events"
            nxt_list.append(
                ("launch:read_capped", replace(st, pc=next_pc, started=started))
            )
        elif st.pc == "drain_wait":
            if not _job_populated(st):
                nxt_list.append(("launch:drain_empty", replace(st, pc="read_events")))
            else:
                nxt_list.append(
                    ("launch:drain_expired", replace(st, pc="drain_term_sig"))
                )
        elif st.pc == "drain_term_sig":
            new_bg = "dead" if st.bg == "polite" else st.bg
            nxt_list.append(
                ("drain:sigterm", replace(st, pc="drain_term_kill", bg=new_bg))
            )
        elif st.pc == "drain_term_kill":
            new_bg = "dead" if st.bg in ("polite", "ignore_term") else st.bg
            nxt_list.append(
                ("drain:kill_and_wait_empty", replace(st, pc="read_events", bg=new_bg))
            )
        elif st.pc == "read_events":
            oom = (
                st.oom_in_cg
                if st.cg in ("base_only", "split_capped", "split_uncapped")
                else False
            )
            next_pc = "read_peak" if mode == "stats" and st.started else "kill_keeper"
            nxt_list.append(
                ("launch:read_events", replace(st, pc=next_pc, oom_read=oom))
            )
        elif st.pc == "read_peak":
            peak = (
                st.peak
                if st.cg in ("base_only", "split_capped", "split_uncapped")
                else None
            )
            nxt_list.append(
                ("launch:read_peak", replace(st, pc="read_pressure", peak_read=peak))
            )
        elif st.pc == "read_pressure":
            nxt_list.append(("launch:read_pressure", replace(st, pc="kill_keeper")))
        elif st.pc == "kill_keeper":
            new_keep = "dead" if st.keeper == "alive" else st.keeper
            nxt_list.append(
                ("launch:kill_keeper", replace(st, pc="retire_q1", keeper=new_keep))
            )
        elif st.pc == "retire_q1":
            exited = st.rc is not None and st.rc >= 0
            rstate = st.unit_state if exited else ""
            if rstate == "inactive_success":
                nxt_list.append(
                    (
                        "retire:fast_inactive",
                        replace(st, pc="decide", retire_state=rstate),
                    )
                )
            else:
                nxt_list.append(
                    (
                        "retire:need_stop",
                        replace(st, pc="retire_stop", retire_state=rstate),
                    )
                )
        elif st.pc == "retire_stop":
            new_proc = st.proc if _proc_rc(st.proc) is not None else "killed_term"
            new_bg = "dead" if st.bg in ("polite", "ignore_term") else st.bg
            new_keep = "dead" if st.keeper == "alive" else st.keeper
            new_cg = "pruned" if st.cg != "none" else "none"
            new_unit = (
                "failed_oom" if st.unit_state == "failed_oom" else "inactive_success"
            )
            nxt_list.append(
                (
                    "retire:stop",
                    replace(
                        st,
                        pc="retire_reset",
                        proc=new_proc,
                        bg=new_bg,
                        keeper=new_keep,
                        cg=new_cg,
                        unit_state=new_unit,
                        retire_state=new_unit,
                    ),
                )
            )
        elif st.pc == "retire_reset":
            new_oom = st.oom_read or (st.retire_state == "failed_oom")
            nxt_list.append(
                (
                    "retire:reset",
                    replace(
                        st,
                        pc="decide",
                        oom_read=new_oom,
                        unit_state="inactive_success",
                    ),
                )
            )
        elif st.pc == "decide":
            rc = 124 if st.rc is None else st.rc
            timed_out = st.timed_out
            if mode == "stats" and not st.started and st.rc is not None:
                rc = min(st.rc, 0) or 125
            if st.oom_read:
                rc, timed_out = 99, False
            elif st.sigterm_pending:
                rc, timed_out = -15, False
            elif timed_out:
                rc = 124
            status = rc if rc >= 0 else 128 - rc
            if mode == "stats" and st.started:
                nxt_list.append(
                    (
                        "launch:write_stats_done",
                        replace(
                            st,
                            pc="done",
                            stats_written=True,
                            stats_oom=st.oom_read,
                            stats_timed_out=timed_out,
                            stats_peak=st.peak_read,
                            stats_rc=status,
                            final_rc=status,
                        ),
                    )
                )
            else:
                nxt_list.append(
                    ("launch:done", replace(st, pc="done", final_rc=status))
                )

        for act, nxt in nxt_list:
            if nxt not in visited:
                visited.add(nxt)
                parent[nxt] = (st, act)
                bfs.append(nxt)

    print(f"[launch_bfs:{mode}] explored {len(visited)} reachable states, errors=0")
    return []


def check_launch_model() -> list[str]:
    """Exhaustive explicit-state BFS of _launch.py in plain and stats modes (L1-L6)."""
    for mode in ("plain", "stats"):
        if errs := _check_mode(mode):
            return errs
    return []


def run_all() -> list[str]:
    return check_launch_model()


if __name__ == "__main__":
    errs = run_all()
    for e in errs:
        print(e, file=sys.stderr)
    raise SystemExit(1 if errs else 0)
