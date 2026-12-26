"""Code-coupled formal verification for memgate Admission BFS and Server lifecycle.

Directly imports memgate._admission.Admission and memgate.memgated.Server to check
invariants A1-A6 over exhaustive bounded state spaces.
"""

from __future__ import annotations

import itertools
import json
import selectors
import sys
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "src"))

from memgate import _cgroup, memgated
from memgate._admission import REFUSE_GRACE, Admission, Job
from memgate._cgroup import Scope

M = 1 << 20


@dataclass(frozen=True)
class SimState:
    queue: tuple[int, ...]
    running: tuple[tuple[int, int], ...]
    dying: tuple[tuple[int, int, int], ...]
    head_unfit: int
    ext: int


def _check_admission_profile(label: str, claims: tuple[int, int, int]) -> list[str]:
    total = 100 * M
    reserve = 10 * M
    tick = 2.0  # KILL_WINDOW=2.0 (1 tick), REFUSE_GRACE=5.0 (3 ticks)
    real_read = _cgroup.read_non_reclaimable
    real_kill = _cgroup._kill_cgroup
    mem_map: dict[str, int] = {}
    killed: set[str] = set()

    def fake_read(cg_dir: str) -> int:
        if cg_dir.endswith("/job"):
            raise FileNotFoundError(cg_dir)
        return mem_map.get(cg_dir, 0)

    def fake_kill(cg_dir: str) -> None:
        killed.add(cg_dir)

    _cgroup.read_non_reclaimable = fake_read
    _cgroup._kill_cgroup = fake_kill

    def unit(jid: int) -> str:
        return f"memrun-{jid}-0000000{jid}.scope"

    def build(st: SimState, now: float = 100.0) -> tuple[Admission, dict[int, Job]]:
        mem_map.clear()
        killed.clear()
        for jid, used in st.running:
            mem_map[f"/fake/{unit(jid)}"] = used
        for jid, _rem, mem in st.dying:
            mem_map[f"/fake/{unit(jid)}"] = mem
        avail = max(0, total - st.ext - sum(mem_map.values()))
        adm = Admission(
            "10M",
            "/fake",
            limits=lambda: (total, avail),
            clock=lambda: now,
            mono_clock=lambda: now,
        )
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
        return SimState(q, r, d, unfit, ext)

    init = SimState(queue=(), running=(), dying=(), head_unfit=-1, ext=0)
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
            for jid in range(3):
                adm, _ = build(st)
                if jid in active:
                    try:
                        adm.submit(f"j{jid}", claims[jid], unit(jid))
                        return [f"[{label}] A1 DUPLICATE_UNIT j{jid}:\n{trace(st)}"]
                    except ValueError:
                        pass
                else:
                    adm.submit(f"j{jid}", claims[jid], unit(jid))
                    nxt = extract(adm, run_d, die_d, 100.0, st.ext)
                    transitions.append((f"submit(j{jid})", nxt))

            for jid in list(st.queue) + list(run_d):
                adm, jobs = build(st)
                was_run = jid in run_d
                adm.release(jobs[jid])
                if was_run and jobs[jid].scope not in adm.dying:
                    return [f"[{label}] A5 RELEASE_NOT_DYING j{jid}:\n{trace(st)}"]
                new_die = dict(die_d)
                if was_run:
                    new_die[jid] = run_d[jid]
                nxt = extract(adm, run_d, new_die, 100.0, st.ext)
                transitions.append((f"release(j{jid})", nxt))

            for jid, used in st.running:
                used_total = st.ext + sum(run_d.values()) + sum(die_d.values())
                if used == 0 and used_total + claims[jid] <= total:
                    new_r = tuple(
                        sorted(
                            (k, claims[jid] if k == jid else v) for k, v in st.running
                        )
                    )
                    transitions.append(
                        (
                            f"alloc(j{jid})",
                            SimState(st.queue, new_r, st.dying, st.head_unfit, st.ext),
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
                                st.queue, st.running, new_d, st.head_unfit, st.ext
                            ),
                        )
                    )

            for new_ext in (0, 64 * M):
                used_jobs = sum(run_d.values()) + sum(die_d.values())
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
                            ),
                        )
                    )

            can_tick = all(mem == 0 for _jid, rem, mem in st.dying if rem <= 1)
            for dt in (0, 1) if can_tick else (0,):
                now = 100.0 + dt * tick
                adm, _ = build(st, now=100.0)
                adm.mono_clock = lambda n=now: n
                pre_q = list(st.queue)
                pre_die = {jid for jid, _r, _m in st.dying}
                decided = adm.step()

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
                    new_claims = sum(claims[j] for j in run_d) + sum(
                        claims[j] for j in admitted
                    )
                    if new_claims + st.ext + sum(die_d.values()) + reserve > total:
                        return [f"[{label}] A2 OVER_ADMISSION:\n{trace(st)}"]

                for jid in refused:
                    if claims[jid] + st.ext + reserve <= total:
                        return [f"[{label}] A4 FALSE_REFUSAL j{jid}:\n{trace(st)}"]

                if (
                    not st.running
                    and not st.dying
                    and pre_q
                    and claims[pre_q[0]] + st.ext + reserve <= total
                    and pre_q[0] not in admitted
                ):
                    return [f"[{label}] A5 HEAD_STALLED j{pre_q[0]}:\n{trace(st)}"]

                if (
                    pre_q
                    and claims[pre_q[0]] <= total - reserve
                    and claims[pre_q[0]] + st.ext + reserve > total
                    and st.head_unfit >= 0
                    and (st.head_unfit + dt) * tick >= REFUSE_GRACE
                    and pre_q[0] not in refused
                ):
                    return [f"[{label}] A5 UNFIT_NOT_REFUSED j{pre_q[0]}:\n{trace(st)}"]

                for idx, j in enumerate(adm.queue):
                    if idx > 0 and j.unfit_since is not None:
                        return [f"[{label}] A5 STALE_UNFIT {j.name}:\n{trace(st)}"]

                nxt = extract(adm, run_d, die_d, now, st.ext)
                transitions.append((f"step(dt={dt})", nxt))

            for act, nxt in transitions:
                if nxt not in visited:
                    visited.add(nxt)
                    parent[nxt] = (st, act)
                    bfs.append(nxt)
    finally:
        _cgroup.read_non_reclaimable = real_read
        _cgroup._kill_cgroup = real_kill

    print(f"[admission_bfs:{label}] explored {len(visited)} reachable states, errors=0")
    return []


def check_admission_bfs() -> list[str]:
    """Exhaustive BFS over Admission.submit/release/step for A1-A5."""
    for label, claims in (
        ("normal_3jobs", (48 * M, 48 * M, 32 * M)),
        ("with_impossible", (48 * M, 32 * M, 96 * M)),
    ):
        if errs := _check_admission_profile(label, claims):
            return errs
    return []


class _FakeSock:
    _next_fd = 100

    def __init__(
        self, recvs: list[bytes | OSError], sends: list[int | OSError]
    ) -> None:
        _FakeSock._next_fd += 1
        self._fd = _FakeSock._next_fd
        self.recvs = list(recvs)
        self.sends = list(sends)
        self.closed = False

    def fileno(self) -> int:
        return self._fd

    def setblocking(self, _flag: bool) -> None:
        pass

    def recv(self, _n: int) -> bytes:
        if not self.recvs:
            return b""
        item = self.recvs.pop(0)
        if isinstance(item, OSError):
            raise item
        return item

    def send(self, data: bytes, _flags: int = 0) -> int:
        if not self.sends:
            return len(data)
        item = self.sends.pop(0)
        if isinstance(item, OSError):
            raise item
        return min(len(data), item)

    def close(self) -> None:
        self.closed = True


class _FakeSelector:
    def __init__(self) -> None:
        self.reg: dict[_FakeSock, tuple[int, Any]] = {}
        self.ready: list[_FakeSock] = []
        self.double_unregister = False

    def register(self, fileobj: Any, events: int, data: Any = None) -> None:
        self.reg[fileobj] = (events, data)

    def modify(self, fileobj: Any, events: int, data: Any = None) -> None:
        self.reg[fileobj] = (events, data)

    def unregister(self, fileobj: Any) -> None:
        if fileobj not in self.reg:
            self.double_unregister = True
            raise KeyError("double unregister")
        del self.reg[fileobj]

    def select(self, _timeout: float | None = None) -> list[tuple[Any, int]]:
        out = []
        for s in list(self.ready):
            if s in self.reg:
                ev, data = self.reg[s]
                out.append((type("Key", (), {"fileobj": s, "data": data})(), ev))
        self.ready.clear()
        return out


def check_server_lifecycle() -> list[str]:
    """Exhaustively check Server.serve_once() over all client orderings and send faults (A6)."""
    errors: list[str] = []
    real_read = _cgroup.read_non_reclaimable
    real_kill = _cgroup._kill_cgroup
    _cgroup.read_non_reclaimable = lambda _d: 0
    _cgroup._kill_cgroup = lambda _d: None

    claims = (50 * M, 50 * M, 200 * M)
    checked = 0
    admitted_failed_to_dying = 0
    try:
        for perm in itertools.permutations(range(3)):
            for modes in itertools.product(("ok", "epipe", "short"), repeat=3):
                lsock = _FakeSock([], [])
                adm = Admission(
                    "10M",
                    "/fake",
                    limits=lambda: (100 * M, 100 * M),
                    clock=lambda: 0.0,
                    mono_clock=lambda: 0.0,
                )
                decided_seen: list[tuple[Job, dict[str, Any]]] = []
                orig_step = adm.step

                def spy_step(
                    fn: Any = orig_step,
                    out: list[tuple[Job, dict[str, Any]]] = decided_seen,
                ) -> list[tuple[Job, dict[str, Any]]]:
                    res = fn()
                    out.extend(res)
                    return res

                adm_any: Any = adm
                adm_any.step = spy_step
                srv: Any = memgated.Server.__new__(memgated.Server)
                srv.lsock = lsock
                srv.admission = adm
                srv.claimants = {}
                sel = _FakeSelector()
                srv.sel = sel
                sel.register(lsock, selectors.EVENT_READ)

                socks: list[_FakeSock] = []
                mode_by_unit: dict[str, str] = {}
                for idx in perm:
                    unit_name = f"memrun-{idx}-0000000{idx}.scope"
                    mode_by_unit[unit_name] = modes[idx]
                    req = {
                        "op": "claim",
                        "mem": claims[idx],
                        "unit": unit_name,
                    }
                    s_res: list[int | OSError] = (
                        [BrokenPipeError()]
                        if modes[idx] == "epipe"
                        else ([1] if modes[idx] == "short" else [])
                    )
                    s = _FakeSock([json.dumps(req).encode() + b"\n"], s_res)
                    s_any: Any = s
                    sel.register(s, selectors.EVENT_READ, memgated.Client(s_any))
                    socks.append(s)

                sel.ready = list(socks)
                srv.serve_once(0.0)
                checked += 1

                adm_jobs = set(adm.queue) | set(adm.running)
                if set(srv.claimants) != adm_jobs:
                    errors.append(f"A6 CLAIMANTS_DESYNC: perm={perm} modes={modes}")
                    return errors
                if sel.double_unregister:
                    errors.append(f"A6 DOUBLE_UNREGISTER: perm={perm} modes={modes}")
                    return errors
                for j, c in srv.claimants.items():
                    sock_any: Any = c.sock
                    if sock_any not in sel.reg or sock_any.closed:
                        errors.append(
                            f"A6 CLOSED_CLAIMANT: perm={perm} modes={modes} {j.name}"
                        )
                        return errors
                for idx, s in zip(perm, socks):
                    if modes[idx] in ("epipe", "short") and not s.closed:
                        errors.append(
                            f"A6 FAILED_SEND_OPEN: perm={perm} modes={modes} idx={idx}"
                        )
                        return errors
                for job, ev in decided_seen:
                    if ev["event"] == "admitted":
                        if mode_by_unit[job.scope.unit] in ("epipe", "short"):
                            if job in adm.running or job.scope not in adm.dying:
                                errors.append(
                                    f"A6 ADMITTED_FAIL_NOT_DYING: perm={perm} "
                                    f"modes={modes} unit={job.scope.unit}"
                                )
                                return errors
                            admitted_failed_to_dying += 1
                        elif job not in adm.running:
                            errors.append(
                                f"A6 ADMITTED_OK_DROPPED: perm={perm} "
                                f"modes={modes} unit={job.scope.unit}"
                            )
                            return errors
    finally:
        _cgroup.read_non_reclaimable = real_read
        _cgroup._kill_cgroup = real_kill

    if admitted_failed_to_dying == 0:
        return [
            "A6 SERVER_VACUOUS: never observed admitted send failure moving to dying"
        ]
    print(
        f"[server_lifecycle] checked {checked} fault combinations "
        f"(admitted_fail_to_dying={admitted_failed_to_dying}), errors=0"
    )
    return errors


def run_all() -> list[str]:
    errors: list[str] = []
    errors.extend(check_admission_bfs())
    errors.extend(check_server_lifecycle())
    return errors


if __name__ == "__main__":
    errs = run_all()
    for e in errs:
        print(e, file=sys.stderr)
    raise SystemExit(1 if errs else 0)
