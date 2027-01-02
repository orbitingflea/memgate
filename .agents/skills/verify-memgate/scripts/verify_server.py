"""Code-coupled formal verification for memgate Server socket lifecycle (A6).

Directly imports memgate.memgated.Server and memgate._admission.Admission to check
claimant/admission synchronization, non-blocking I/O, step-scheduling liveness,
and clean teardown across arrival orders, send faults, and EOF disconnects.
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
        self.written = bytearray()
        self.blocking = True
        self.closed = False

    def fileno(self) -> int:
        return self._fd

    def setblocking(self, flag: bool) -> None:
        self.blocking = flag

    def recv(self, _n: int) -> bytes:
        if not self.recvs:
            return b""
        item = self.recvs.pop(0)
        if isinstance(item, OSError):
            raise item
        return item

    def send(self, data: bytes, _flags: int = 0) -> int:
        if not self.sends:
            self.written.extend(data)
            return len(data)
        item = self.sends.pop(0)
        if isinstance(item, OSError):
            raise item
        n = min(len(data), item)
        self.written.extend(data[:n])
        return n

    def close(self) -> None:
        self.closed = True


class _FakeSelector:
    def __init__(self) -> None:
        self.reg: dict[_FakeSock, tuple[int, Any]] = {}
        self.ready: list[_FakeSock] = []
        self.closed = False

    def get_map(self) -> dict[_FakeSock, Any] | None:
        if self.closed:
            return None
        return {
            s: type("Key", (), {"fileobj": s, "data": data})()
            for s, (_ev, data) in self.reg.items()
        }

    def close(self) -> None:
        self.closed = True
        self.reg.clear()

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


def check_nonblocking_io() -> list[str]:
    """Verify _accept nonblocking/drain and BlockingIOError safety in _read/_write_status."""
    real_peer_cred = memgated.peer_cred
    real_read = _cgroup.read_non_reclaimable
    real_kill = _cgroup._kill_cgroup
    _cgroup.read_non_reclaimable = lambda _d: 0
    _cgroup._kill_cgroup = lambda _d: None
    try:
        pending = [_FakeSock([], []), _FakeSock([], []), _FakeSock([], [])]

        class _AcceptSock(_FakeSock):
            def accept(self) -> tuple[_FakeSock, None]:
                if not pending:
                    raise BlockingIOError()
                return pending.pop(0), None

        creds: list[tuple[int, int] | OSError] = [
            OSError("reset"),
            (10, memgated.UID),
            (11, memgated.UID),
        ]

        def fake_cred(_sock: Any) -> tuple[int, int]:
            item = creds.pop(0)
            if isinstance(item, OSError):
                raise item
            return item

        memgated.peer_cred = fake_cred
        adm = Admission(
            "10M",
            "/fake",
            limits=lambda: (100 * M, 100 * M),
            clock=lambda: 0.0,
            mono_clock=lambda: 0.0,
        )
        srv: Any = memgated.Server.__new__(memgated.Server)
        srv.lsock = _AcceptSock([], [])
        srv.admission = adm
        srv.claimants = {}
        sel = _FakeSelector()
        srv.sel = sel
        sel.register(srv.lsock, selectors.EVENT_READ)

        srv._accept()
        accepted = [s for s, (_ev, data) in sel.reg.items() if data is not None]
        if len(accepted) != 2:
            return [f"A6 ACCEPT_ABORTED: accepted={len(accepted)} want=2"]
        if any(s.blocking for s in accepted):
            return ["A6 ACCEPT_BLOCKING: accepted socket remained blocking"]

        u1, u2 = "memrun-1-00000001.scope", "memrun-2-00000002.scope"
        s_run = _FakeSock(
            [
                json.dumps({"op": "claim", "mem": 60 * M, "unit": u1}).encode() + b"\n",
                BlockingIOError(),
            ],
            [],
        )
        s_wait = _FakeSock(
            [
                json.dumps({"op": "claim", "mem": 60 * M, "unit": u2}).encode() + b"\n",
                BlockingIOError(),
            ],
            [],
        )
        s_pre = _FakeSock([b'{"op":', BlockingIOError(), b' "status"}\n'], [])
        for sock in (s_run, s_wait, s_pre):
            sock_any: Any = sock
            sel.register(sock, selectors.EVENT_READ, memgated.Client(sock_any, 1))

        sel.ready = [s_run, s_wait, s_pre]
        srv.serve_once(0.0)
        sel.ready = [s_run, s_wait, s_pre]
        srv.serve_once(0.0)
        if len(adm.running) != 1 or len(adm.queue) != 1 or adm.dying:
            msg = (
                f"A6 READ_EAGAIN_DROPPED: running={len(adm.running)} "
                f"queue={len(adm.queue)} dying={len(adm.dying)}"
            )
            return [msg]
        if s_pre not in sel.reg or s_pre.closed:
            return ["A6 PRE_REQ_EAGAIN_DROPPED: pre-request client dropped on EAGAIN"]

        s_pre.sends = [BlockingIOError(), 12, BlockingIOError(), 10000]
        sel.ready = [s_pre]
        srv.serve_once(0.0)
        for _ in range(3):
            if s_pre.closed:
                return ["A6 STATUS_EAGAIN_TRUNCATED: dropped before full write"]
            sel.ready = [s_pre]
            srv.serve_once(0.0)
        sel.ready = [s_pre]
        srv.serve_once(0.0)
        if not s_pre.closed:
            return ["A6 STATUS_NOT_CLOSED: status client stayed open after full write"]
        try:
            parsed = json.loads(s_pre.written.decode())
        except ValueError as exc:
            return [f"A6 STATUS_CORRUPT_JSON: {exc}"]
        if len(parsed["running"]) != 1 or len(parsed["queued"]) != 1:
            return [f"A6 STATUS_BAD_CONTENT: {parsed}"]

        for bad_send in (BrokenPipeError(), 0):
            s_err = _FakeSock([], [bad_send])
            s_err_any: Any = s_err
            c_err = memgated.Client(s_err_any, 1, status=b'{"ok":true}\n')
            sel.register(s_err, selectors.EVENT_WRITE, c_err)
            srv._write_status(c_err)
            if not s_err.closed or s_err in sel.reg:
                return [f"A6 STATUS_ERR_NOT_DROPPED: send={bad_send!r}"]
    finally:
        memgated.peer_cred = real_peer_cred
        _cgroup.read_non_reclaimable = real_read
        _cgroup._kill_cgroup = real_kill

    print(
        "[server_nonblocking] checked _accept, _read EAGAIN, "
        "_write_status EAGAIN, errors=0"
    )
    return []


def _client(sock: _FakeSock, pid: int) -> memgated.Client:
    sock_any: Any = sock
    return memgated.Client(sock_any, pid)


def check_server_scheduling_and_close() -> list[str]:
    """Verify step-scheduling non-starvation, surviving prune wake, and Server.close()."""
    real_read = _cgroup.read_non_reclaimable
    real_kill = _cgroup._kill_cgroup
    real_kv = _cgroup.read_kv
    surv_pop = [True]
    _cgroup.read_non_reclaimable = lambda _d: 0
    _cgroup._kill_cgroup = lambda _d: None
    _cgroup.read_kv = lambda _p: {"populated": 1 if surv_pop[0] else 0}
    try:
        now = [10.0]
        adm = Admission(
            "10M",
            "/fake",
            limits=lambda: (100 * M, 100 * M),
            clock=lambda: now[0],
            mono_clock=lambda: now[0],
        )
        surv_scope = _cgroup.Scope.parse("memrun-9-00000009.scope", "/fake")
        assert surv_scope is not None
        adm.surviving[surv_scope] = 60 * M
        steps = 0
        orig_step = adm.step

        def spy_step() -> list[tuple[Job, dict[str, Any]]]:
            nonlocal steps
            steps += 1
            return orig_step()

        adm_any: Any = adm
        adm_any.step = spy_step

        lsock = _FakeSock([], [])
        srv: Any = memgated.Server.__new__(memgated.Server)
        srv.lsock = lsock
        srv.admission = adm
        srv.claimants = {}
        srv._next_step = None
        srv._released = False
        sel = _FakeSelector()
        srv.sel = sel
        sel.register(lsock, selectors.EVENT_READ)

        s1 = _FakeSock(
            [
                json.dumps(
                    {"op": "claim", "mem": 50 * M, "unit": "memrun-1-00000001.scope"}
                ).encode()
                + b"\n"
            ],
            [],
        )
        c1 = _client(s1, 1)
        sel.register(s1, selectors.EVENT_READ, c1)
        sel.ready = [s1]
        srv.serve_once(0.1)
        if c1.buf != b"" or len(adm.queue) != 1:
            return ["A6 CLAIM_BUF_OR_QUEUE: claim buf not cleared or job not queued"]
        if abs(srv._select_timeout() - 0.2) > 1e-9:
            return [f"A6 POLL_SURVIVING_TIMEOUT: got={srv._select_timeout()} want=0.2"]

        steps = 0
        now[0] = 10.1
        if abs(srv._select_timeout() - 0.1) > 1e-9:
            return [f"A6 SELECT_CLAMP: got={srv._select_timeout()} want=0.1"]
        s_st = _FakeSock([b'{"op":"status"}\n'], [])
        sel.register(s_st, selectors.EVENT_READ, _client(s_st, 2))
        sel.ready = [s_st]
        srv.serve_once(0.1)
        sel.ready = [s_st]
        srv.serve_once(0.1)
        if steps != 0 or not s_st.closed:
            return [f"A6 STATUS_SKIP_FAILED: steps={steps} closed={s_st.closed}"]

        now[0] = 10.2
        if srv._select_timeout() != 0.0:
            return [f"A6 DEADLINE_STARVED: timeout={srv._select_timeout()}"]
        s_st2 = _FakeSock([b'{"op":"status"}\n'], [])
        sel.register(s_st2, selectors.EVENT_READ, _client(s_st2, 3))
        sel.ready = [s_st2]
        srv.serve_once(0.1)
        if steps != 1:
            return [f"A6 DEADLINE_NO_STEP: steps={steps} want=1"]

        steps = 0
        surv_pop[0] = False
        now[0] = 10.25
        s_st3 = _FakeSock([b'{"op":"status"}\n'], [])
        sel.register(s_st3, selectors.EVENT_READ, _client(s_st3, 4))
        sel.ready = [s_st3]
        srv.serve_once(0.1)
        if steps != 1 or adm.surviving or len(adm.running) != 1 or adm.queue:
            msg = (
                f"A6 SURVIVING_PRUNE_NO_STEP: steps={steps} "
                f"surv={len(adm.surviving)} run={len(adm.running)} q={len(adm.queue)}"
            )
            return [msg]

        s2 = _FakeSock(
            [
                json.dumps(
                    {"op": "claim", "mem": 60 * M, "unit": "memrun-2-00000002.scope"}
                ).encode()
                + b"\n"
            ],
            [BrokenPipeError()],
        )
        s3 = _FakeSock(
            [
                json.dumps(
                    {"op": "claim", "mem": 30 * M, "unit": "memrun-3-00000003.scope"}
                ).encode()
                + b"\n"
            ],
            [],
        )
        sel.register(s2, selectors.EVENT_READ, _client(s2, 5))
        sel.register(s3, selectors.EVENT_READ, _client(s3, 6))
        sel.ready = [s2, s3]
        srv.serve_once(0.1)
        if srv._select_timeout() != 0.0:
            return [
                f"A6 QUEUED_DROP_NO_IMMEDIATE_STEP: timeout={srv._select_timeout()}"
            ]
        srv.serve_once(0.0)
        if len(adm.running) != 2 or adm.queue:
            return [
                f"A6 QUEUED_DROP_FOLLOWER_STALLED: run={len(adm.running)} q={len(adm.queue)}"
            ]

        srv.close()
        srv.close()
        if not sel.closed or lsock.closed or not s1.closed or not s3.closed:
            msg = (
                f"A6 SERVER_CLOSE: sel={sel.closed} lsock={lsock.closed} "
                f"s1={s1.closed} s3={s3.closed}"
            )
            return [msg]
    finally:
        _cgroup.read_non_reclaimable = real_read
        _cgroup._kill_cgroup = real_kill
        _cgroup.read_kv = real_kv

    print(
        "[server_scheduling] checked _select_timeout, status skip/deadline, "
        "surviving prune wake, queued_dropped re-step, Server.close; errors=0"
    )
    return []


def run_all() -> list[str]:
    errs = check_server_lifecycle()
    if errs:
        return errs
    errs = check_nonblocking_io()
    if errs:
        return errs
    return check_server_scheduling_and_close()


if __name__ == "__main__":
    errs = run_all()
    for e in errs:
        print(e, file=sys.stderr)
    raise SystemExit(1 if errs else 0)
