"""Code-coupled formal verification for memgate Admission BFS (A1-A5).

Directly imports memgate._admission.Admission to check invariants A1-A5 over
exhaustive bounded state spaces.
"""

from __future__ import annotations

import errno
import sys
import tempfile
from collections import deque
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "src"))

from memgate import _cgroup
from memgate._admission import KILL_WINDOW, REFUSE_GRACE, Admission, Job
from memgate._cgroup import Scope

M = 1 << 20


def unit(jid: int) -> str:
    return f"memrun-{jid}-0000000{jid}.scope"


@dataclass(frozen=True)
class SimState:
    queue: tuple[int, ...]
    running: tuple[tuple[int, int], ...]
    dying: tuple[tuple[int, int, int], ...]
    head_unfit: int
    ext: int
    surv: tuple[bool, int] = (False, 0)


def _check_admission_profile(
    label: str, claims: tuple[int, ...], surv_claim: int | None = None
) -> list[str]:
    if REFUSE_GRACE <= 0 or KILL_WINDOW <= 0:
        return [
            f"[{label}] A5 BAD_TIMERS: REFUSE_GRACE={REFUSE_GRACE} KILL_WINDOW={KILL_WINDOW}"
        ]
    total = 100 * M
    reserve = 10 * M
    tick = 2.0  # KILL_WINDOW=2.0 (1 tick), REFUSE_GRACE=5.0 (3 ticks)
    real_read = _cgroup.read_non_reclaimable
    real_kill = _cgroup._kill_cgroup
    real_kv = _cgroup.read_kv
    mem_map: dict[str, int] = {}
    killed: set[str] = set()
    surv_pop = [False]

    def fake_read(cg_dir: str) -> int:
        if cg_dir.endswith("/job"):
            raise FileNotFoundError(cg_dir)
        return mem_map.get(cg_dir, 0)

    def fake_kill(cg_dir: str) -> None:
        killed.add(cg_dir)

    _cgroup.read_non_reclaimable = fake_read
    _cgroup._kill_cgroup = fake_kill
    _cgroup.read_kv = lambda _p: {"populated": 1 if surv_pop[0] else 0}

    surv_scope = Scope.parse(unit(9), "/fake")
    assert surv_scope is not None

    def build(st: SimState, now: float = 100.0) -> tuple[Admission, dict[int, Job]]:
        mem_map.clear()
        killed.clear()
        surv_pop[0] = st.surv[0]
        for jid, used in st.running:
            mem_map[f"/fake/{unit(jid)}"] = used
        for jid, _rem, mem in st.dying:
            mem_map[f"/fake/{unit(jid)}"] = mem
        if st.surv[0]:
            mem_map[surv_scope.base] = st.surv[1]
        avail = max(0, total - st.ext - sum(mem_map.values()))
        adm = Admission(
            "10M",
            "/fake",
            limits=lambda: (total, avail),
            clock=lambda: now,
            mono_clock=lambda: now,
        )
        if surv_claim is not None and st.surv[0]:
            adm.surviving[surv_scope] = surv_claim
        jobs: dict[int, Job] = {}
        for jid in st.queue:
            sc = Scope.parse(unit(jid), "/fake")
            assert sc is not None
            j = Job(f"j{jid}", claims[jid], sc, now)
            adm.queue.append(j)
            jobs[jid] = j
        if st.queue and st.head_unfit >= 0:
            adm.queue[0].unfit_since = now - st.head_unfit * tick
        for jid, _used in st.running:
            sc = Scope.parse(unit(jid), "/fake")
            assert sc is not None
            j = Job(f"j{jid}", claims[jid], sc, now, started=now)
            adm.running.append(j)
            jobs[jid] = j
        for jid, rem, _mem in st.dying:
            sc = Scope.parse(unit(jid), "/fake")
            assert sc is not None
            adm.dying[sc] = now + rem * tick
        return adm, jobs

    def extract(
        adm: Admission,
        run_mem: dict[int, int],
        die_mem: dict[int, int],
        now: float,
        ext: int,
        surv: tuple[bool, int],
    ) -> SimState:
        q = tuple(int(j.name[1:]) for j in adm.queue)
        r = tuple(
            sorted(
                (int(j.name[1:]), run_mem.get(int(j.name[1:]), 0)) for j in adm.running
            )
        )
        d = tuple(
            sorted(
                (
                    int(sc.unit.split("-")[1]),
                    max(0, round((dl - now) / tick)),
                    die_mem.get(int(sc.unit.split("-")[1]), 0),
                )
                for sc, dl in adm.dying.items()
            )
        )
        if adm.queue and adm.queue[0].unfit_since is not None:
            unfit = min(3, round((now - adm.queue[0].unfit_since) / tick))
        else:
            unfit = -1
        return SimState(q, r, d, unfit, ext, surv)

    init = SimState(
        queue=(),
        running=(),
        dying=(),
        head_unfit=-1,
        ext=0,
        surv=(surv_claim is not None, 0),
    )
    visited: set[SimState] = {init}
    parent: dict[SimState, tuple[SimState | None, str]] = {init: (None, "INIT")}
    bfs: deque[SimState] = deque([init])

    def trace(st: SimState) -> str:
        lines = []
        cur: SimState | None = st
        while cur is not None:
            prev, act = parent[cur]
            lines.append(f"  {act} -> {cur}")
            cur = prev
        return "\n".join(reversed(lines))

    try:
        while bfs:
            st = bfs.popleft()
            run_d = dict(st.running)
            die_d = {jid: mem for jid, _rem, mem in st.dying}
            active = set(st.queue) | set(run_d) | set(die_d)

            if (
                (set(st.queue) & set(run_d))
                or (set(st.queue) & set(die_d))
                or (set(run_d) & set(die_d))
            ):
                return [f"[{label}] A1 DISJOINTNESS:\n{trace(st)}"]

            transitions: list[tuple[str, SimState]] = []
            if surv_claim is not None and st.surv[0]:
                adm_dup, _ = build(st)
                try:
                    adm_dup.submit("dup", 32 * M, surv_scope.unit, 9)
                    return [f"[{label}] A1 DUPLICATE_SURVIVING:\n{trace(st)}"]
                except ValueError:
                    pass
                used_all = st.ext + sum(run_d.values()) + sum(die_d.values())
                if st.surv[1] == 0 and used_all + surv_claim <= total:
                    transitions.append(
                        (
                            "alloc(surv)",
                            SimState(
                                st.queue,
                                st.running,
                                st.dying,
                                st.head_unfit,
                                st.ext,
                                (True, surv_claim),
                            ),
                        )
                    )
                transitions.append(
                    (
                        "exit(surv)",
                        SimState(
                            st.queue,
                            st.running,
                            st.dying,
                            st.head_unfit,
                            st.ext,
                            (False, 0),
                        ),
                    )
                )
            for jid in range(len(claims)):
                adm, _ = build(st)
                if jid in active:
                    try:
                        adm.submit(f"j{jid}", claims[jid], unit(jid), jid)
                        return [f"[{label}] A1 DUPLICATE_UNIT j{jid}:\n{trace(st)}"]
                    except ValueError:
                        pass
                else:
                    adm.submit(f"j{jid}", claims[jid], unit(jid), jid)
                    nxt = extract(adm, run_d, die_d, 100.0, st.ext, st.surv)
                    transitions.append((f"submit(j{jid})", nxt))

            for jid in list(st.queue) + list(run_d):
                adm, jobs = build(st)
                was_run = jid in run_d
                adm.release(jobs[jid])
                if was_run:
                    dl = adm.dying.get(jobs[jid].scope)
                    if dl is None or dl <= 100.0:
                        return [f"[{label}] A5 RELEASE_NOT_DYING j{jid}:\n{trace(st)}"]
                new_die = dict(die_d)
                if was_run:
                    new_die[jid] = run_d[jid]
                nxt = extract(adm, run_d, new_die, 100.0, st.ext, st.surv)
                transitions.append((f"release(j{jid})", nxt))

            for jid, used in st.running:
                used_total = (
                    st.ext
                    + sum(run_d.values())
                    + sum(die_d.values())
                    + (st.surv[1] if st.surv[0] else 0)
                )
                if used == 0 and used_total + claims[jid] <= total:
                    new_r = tuple(
                        sorted(
                            (k, claims[jid] if k == jid else v) for k, v in st.running
                        )
                    )
                    transitions.append(
                        (
                            f"alloc(j{jid})",
                            SimState(
                                st.queue,
                                new_r,
                                st.dying,
                                st.head_unfit,
                                st.ext,
                                st.surv,
                            ),
                        )
                    )

            for jid, _rem, mem in st.dying:
                if mem > 0:
                    new_d = tuple(
                        sorted((k, r, 0 if k == jid else m) for k, r, m in st.dying)
                    )
                    transitions.append(
                        (
                            f"reap(j{jid})",
                            SimState(
                                st.queue,
                                st.running,
                                new_d,
                                st.head_unfit,
                                st.ext,
                                st.surv,
                            ),
                        )
                    )

            for new_ext in (0, 64 * M):
                used_jobs = (
                    sum(run_d.values())
                    + sum(die_d.values())
                    + (st.surv[1] if st.surv[0] else 0)
                )
                if new_ext != st.ext and new_ext + used_jobs <= total:
                    transitions.append(
                        (
                            f"ext({new_ext // M}M)",
                            SimState(
                                st.queue,
                                st.running,
                                st.dying,
                                st.head_unfit,
                                new_ext,
                                st.surv,
                            ),
                        )
                    )

            can_tick = all(mem == 0 for _jid, rem, mem in st.dying if rem <= 1)
            for dt in (0, 1) if can_tick else (0,):
                now = 100.0 + dt * tick
                adm, _ = build(st, now=100.0)
                adm.mono_clock = lambda n=now: n
                if surv_claim is not None and not st.surv[0]:
                    adm.surviving[surv_scope] = surv_claim
                pre_q = list(st.queue)
                pre_die = {jid for jid, _r, _m in st.dying}
                decided = adm.step()
                if (
                    surv_claim is not None
                    and not st.surv[0]
                    and surv_scope in adm.surviving
                ):
                    return [f"[{label}] A5 SURVIVING_NOT_PRUNED:\n{trace(st)}"]

                for jid in pre_die:
                    if f"/fake/{unit(jid)}" not in killed:
                        return [f"[{label}] A5 DYING_NOT_KILLED j{jid}:\n{trace(st)}"]
                for jid, rem, _mem in st.dying:
                    if rem <= dt:
                        sc_exp = Scope.parse(unit(jid), "/fake")
                        if sc_exp in adm.dying:
                            return [
                                f"[{label}] A5 DYING_NOT_EXPIRED j{jid}:\n{trace(st)}"
                            ]

                admitted = [
                    int(j.name[1:]) for j, ev in decided if ev["event"] == "admitted"
                ]
                refused = [
                    int(j.name[1:]) for j, ev in decided if ev["event"] == "refused"
                ]
                decided_ids = [int(j.name[1:]) for j, _ in decided]

                if len(decided_ids) != len(set(decided_ids)):
                    return [
                        f"[{label}] A1 DUPLICATE_DECISION {decided_ids}:\n{trace(st)}"
                    ]

                possible = [j for j in pre_q if claims[j] <= total - reserve]
                impossible = [j for j in pre_q if claims[j] > total - reserve]
                if set(impossible) != {j for j in refused if j in impossible}:
                    return [f"[{label}] A3 IMPOSSIBLE_NOT_REFUSED:\n{trace(st)}"]
                pos_decided = [j for j in decided_ids if j in possible]
                if pos_decided != possible[: len(pos_decided)]:
                    return [f"[{label}] A3 FIFO_VIOLATION:\n{trace(st)}"]

                if admitted:
                    surv_res = (
                        surv_claim if (surv_claim is not None and st.surv[0]) else 0
                    )
                    new_claims = (
                        sum(claims[j] for j in run_d)
                        + sum(claims[j] for j in admitted)
                        + surv_res
                    )
                    if new_claims + st.ext + sum(die_d.values()) + reserve > total:
                        return [f"[{label}] A2 OVER_ADMISSION:\n{trace(st)}"]

                for jid in refused:
                    if claims[jid] + st.ext + reserve <= total:
                        return [f"[{label}] A4 FALSE_REFUSAL j{jid}:\n{trace(st)}"]

                if (
                    not st.running
                    and not st.dying
                    and not st.surv[0]
                    and pre_q
                    and claims[pre_q[0]] + st.ext + reserve <= total
                    and pre_q[0] not in admitted
                ):
                    return [f"[{label}] A5 HEAD_STALLED j{pre_q[0]}:\n{trace(st)}"]

                if (
                    pre_q
                    and claims[pre_q[0]] <= total - reserve
                    and claims[pre_q[0]] + st.ext + reserve > total
                ):
                    elapsed = 0.0 if st.head_unfit < 0 else (st.head_unfit + dt) * tick
                    if elapsed < REFUSE_GRACE and pre_q[0] in refused:
                        return [
                            f"[{label}] A5 REFUSED_BEFORE_GRACE j{pre_q[0]}:\n{trace(st)}"
                        ]
                    if elapsed >= REFUSE_GRACE and pre_q[0] not in refused:
                        return [
                            f"[{label}] A5 UNFIT_NOT_REFUSED j{pre_q[0]}:\n{trace(st)}"
                        ]
                if (
                    adm.queue
                    and claims[int(adm.queue[0].name[1:])] + st.ext + reserve <= total
                    and adm.queue[0].unfit_since is not None
                ):
                    return [
                        f"[{label}] A5 UNFIT_NOT_RESET {adm.queue[0].name}:\n{trace(st)}"
                    ]

                for idx, j in enumerate(adm.queue):
                    if idx > 0 and j.unfit_since is not None:
                        return [f"[{label}] A5 STALE_UNFIT {j.name}:\n{trace(st)}"]

                nxt = extract(adm, run_d, die_d, now, st.ext, st.surv)
                transitions.append((f"step(dt={dt})", nxt))

            for act, nxt in transitions:
                if nxt not in visited:
                    visited.add(nxt)
                    parent[nxt] = (st, act)
                    bfs.append(nxt)
    finally:
        _cgroup.read_non_reclaimable = real_read
        _cgroup._kill_cgroup = real_kill
        _cgroup.read_kv = real_kv

    print(f"[admission_bfs:{label}] explored {len(visited)} reachable states, errors=0")
    return []


def check_admission_bfs() -> list[str]:
    """Exhaustive BFS over Admission.submit/release/step for A1-A5."""
    for label, claims, surv_claim in (
        ("normal_3jobs", (48 * M, 48 * M, 32 * M), None),
        ("with_impossible", (48 * M, 32 * M, 96 * M), None),
        ("with_surviving", (48 * M, 32 * M), 48 * M),
    ):
        if errs := _check_admission_profile(label, claims, surv_claim):
            return errs
    return []


def check_surviving_recovery() -> list[str]:
    """Verify real Admission.recover(), Scope.memory_max(), and Scope.populated()."""
    real_kv = _cgroup.read_kv
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        plain = root / unit(1)
        plain.mkdir()
        (plain / "cgroup.events").write_text("populated 1\n")
        (plain / "memory.max").write_text(f"{48 * M}\n")
        (plain / "memory.stat").write_text(f"active_anon {16 * M}\n")

        split = root / unit(2)
        (split / "job").mkdir(parents=True)
        (split / "cgroup.events").write_text("populated 1\n")
        (split / "memory.max").write_text(f"{40 * M}\n")
        (split / "job" / "memory.max").write_text(f"{32 * M}\n")
        (split / "memory.stat").write_text(f"active_anon {16 * M}\n")
        (split / "job" / "memory.stat").write_text(f"active_anon {8 * M}\n")

        unpop = root / unit(3)
        unpop.mkdir()
        (unpop / "cgroup.events").write_text("populated 0\n")
        (unpop / "memory.max").write_text(f"{32 * M}\n")

        uncapped = root / unit(4)
        uncapped.mkdir()
        (uncapped / "cgroup.events").write_text("populated 1\n")
        (uncapped / "memory.max").write_text("max\n")

        (root / "other.scope").mkdir()
        (root / unit(5)).symlink_to(plain)

        adm = Admission("16M", str(root), limits=lambda: (128 * M, 96 * M))
        got = [(s.unit, c) for s, c in adm.surviving.items()]
        want = [(unit(1), 48 * M), (unit(2), 32 * M)]
        if got != want:
            return [f"A2 RECOVER_MISMATCH: got={got} want={want}"]

        adm.submit("j6", 48 * M, unit(6), 6)
        if adm.step():
            return ["A2 RECOVER_OVER_ADMIT"]

        def fail_emfile(_p: str) -> dict[str, int]:
            raise OSError(errno.EMFILE, "Too many open files")

        _cgroup.read_kv = fail_emfile
        try:
            if adm.step() or len(adm.surviving) != 2:
                return ["A2 TRANSIENT_ERROR_PRUNED_SURVIVING"]
        finally:
            _cgroup.read_kv = real_kv

        (plain / "cgroup.events").write_text("populated 0\n")
        (split / "cgroup.events").unlink()
        decided = adm.step()
        if adm.surviving or [ev["event"] for _, ev in decided] != ["admitted"]:
            return ["A5 SURVIVING_PRUNE_AFTER_EXIT_FAILED"]

    print(
        "[surviving_recovery] checked real slice recovery & transient errors, errors=0"
    )
    return []


def run_all() -> list[str]:
    errs = check_surviving_recovery()
    if errs:
        return errs
    return check_admission_bfs()


if __name__ == "__main__":
    errs = run_all()
    for e in errs:
        print(e, file=sys.stderr)
    raise SystemExit(1 if errs else 0)
