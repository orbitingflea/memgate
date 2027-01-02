"""Code-coupled formal verification for memgate Server socket lifecycle (A6).

Directly imports memgate.memgated.Server and memgate._admission.Admission to check
claimant/admission synchronization across arrival orders, send faults, and EOF
disconnects.
"""

from __future__ import annotations

import itertools
import json
import selectors
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "src"))

from memgate import _cgroup, memgated
from memgate._admission import Admission, Job

M = 1 << 20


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

    def register(self, fileobj: Any, events: int, data: Any = None) -> None:
        self.reg[fileobj] = (events, data)

    def modify(self, fileobj: Any, events: int, data: Any = None) -> None:
        self.reg[fileobj] = (events, data)

    def unregister(self, fileobj: Any) -> None:
        if fileobj not in self.reg:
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
    """Exhaustively check Server.serve_once() over orderings, send faults, and EOF (A6)."""
    errors: list[str] = []
    real_read = _cgroup.read_non_reclaimable
    real_kill = _cgroup._kill_cgroup
    real_kv = _cgroup.read_kv
    _cgroup.read_non_reclaimable = lambda _d: 0
    _cgroup._kill_cgroup = lambda _d: None
    _cgroup.read_kv = lambda _p: {"populated": 1}
    surv_scope = _cgroup.Scope.parse("memrun-9-00000009.scope", "/fake")
    assert surv_scope is not None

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
                if perm[0] == 2:
                    adm.surviving[surv_scope] = 20 * M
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
                    sel.register(s, selectors.EVENT_READ, memgated.Client(s_any, 1))
                    socks.append(s)

                sel.ready = list(socks)
                srv.serve_once(0.0)
                checked += 1

                adm_jobs = set(adm.queue) | set(adm.running)
                if set(srv.claimants) != adm_jobs:
                    errors.append(f"A6 CLAIMANTS_DESYNC: perm={perm} modes={modes}")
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
                surviving = list(srv.claimants.items())
                if surviving:
                    sel.ready = [c.sock for _j, c in surviving]
                    srv.serve_once(0.0)
                    if srv.claimants or adm.running or adm.queue:
                        errors.append(f"A6 DISCONNECT_LEAK: perm={perm} modes={modes}")
                        return errors
                    for j, c in surviving:
                        if not c.sock.closed or (
                            j.started is not None and j.scope not in adm.dying
                        ):
                            errors.append(
                                f"A6 DISCONNECT_NOT_DYING: perm={perm} modes={modes}"
                            )
                            return errors
    finally:
        _cgroup.read_non_reclaimable = real_read
        _cgroup._kill_cgroup = real_kill
        _cgroup.read_kv = real_kv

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
    return check_server_lifecycle()


if __name__ == "__main__":
    errs = run_all()
    for e in errs:
        print(e, file=sys.stderr)
    raise SystemExit(1 if errs else 0)
