"""Single-threaded selector event loop and client transport for memgated."""

from __future__ import annotations

import contextlib
import errno
import itertools
import json
import selectors
import socket
import time
from collections.abc import Callable
from typing import Any

from memgate._admission import (
    Budget,
    Client,
    compute_budget,
    decide_head,
    format_status,
    parse_request,
)
from memgate._cgroup import Scope
from memgate.common import SLICE, UID, mem_limits, peer_uid

KILL_WINDOW = 2.0
INIT_TIMEOUT = 5.0
WRITE_TIMEOUT = 5.0
REFUSE_GRACE = 5.0
ACCEPT_BACKOFF = 0.1
MAX_STATUS_PENDING = 64
MAX_STATUS_BYTES = 8 << 20


class Daemon:
    def __init__(
        self,
        reserve: str,
        slice_dir: str = SLICE,
        limits: Callable[[], tuple[int, int]] = mem_limits,
        clock: Callable[[], float] = time.time,
        mono_clock: Callable[[], float] | None = None,
    ) -> None:
        self.reserve, self.slice_dir, self.limits = reserve, slice_dir, limits
        self.clock = clock
        self.mono_clock = (
            mono_clock
            if mono_clock is not None
            else (time.monotonic if clock is time.time else clock)
        )
        self.queue: list[Client] = []
        self.running: dict[int, Client] = {}
        self.dying: dict[str, float] = {}
        self.init_clients: dict[int, Client] = {}
        self.closing_clients: dict[int, Client] = {}
        self.sel = selectors.DefaultSelector()
        self.ids = itertools.count(1)
        self._lsock: socket.socket | None = None
        self._accept_resume: float | None = None

    def budget(self) -> Budget:
        return compute_budget(
            list(self.running.values()),
            list(self.dying),
            self.slice_dir,
            self.reserve,
            self.limits,
        )

    def _set_events(self, c: Client) -> None:
        if c.state == "closed":
            return
        events = selectors.EVENT_WRITE if c.state == "closing" else selectors.EVENT_READ
        if c.out:
            events |= selectors.EVENT_WRITE
        self.sel.modify(c.sock, events, c)

    def _flush(self, c: Client) -> bool:
        while c.out:
            try:
                sent = c.sock.send(c.out, socket.MSG_NOSIGNAL)
            except BlockingIOError:
                break
            except OSError:
                return False
            if sent == 0:
                return False
            del c.out[:sent]
            if c.state == "closing":
                c.close_deadline = self.mono_clock() + WRITE_TIMEOUT
        if c.state == "closing" and not c.out:
            self.disconnect(c, reschedule=False)
            return True
        self._set_events(c)
        return True

    def _refuse(self, c: Client, b: Budget) -> None:
        refused = {
            "event": "refused",
            "max_claim": b.max_claim,
            "reserve": b.reserve,
        }
        if not self.send(c, refused, close=True):
            self.disconnect(c, reschedule=False)

    def schedule(self) -> None:
        while self.queue:
            b = self.budget()
            decision = decide_head(self.queue[0], b, self.mono_clock, REFUSE_GRACE)
            if decision == "wait":
                return
            if decision == "refuse":
                self._refuse(self.queue.pop(0), b)
                continue
            c = self.queue.pop(0)
            admitted_mono = self.mono_clock()
            if self.send(c, {"event": "admitted"}):
                c.state, self.running[c.cid] = "running", c
                c.started_mono = admitted_mono
            else:
                self.disconnect(c, reschedule=False)

    def _send_bytes(self, c: Client, data: bytes, *, close: bool = False) -> bool:
        c.out.extend(data)
        if close:
            c.state = "closing"
            c.close_deadline = self.mono_clock() + WRITE_TIMEOUT
            self.closing_clients[c.cid] = c
        return self._flush(c)

    def send(self, c: Client, msg: dict[str, Any], *, close: bool = False) -> bool:
        return self._send_bytes(c, json.dumps(msg).encode() + b"\n", close=close)

    def _unit_active(self, unit: str) -> bool:
        return (
            unit in self.dying
            or any(x.unit == unit for x in self.queue)
            or any(x.unit == unit for x in self.running.values())
        )

    def reap_dying(self) -> None:
        now = self.mono_clock()
        for unit, deadline in list(self.dying.items()):
            if scope := Scope.parse(unit, self.slice_dir):
                scope.kill()
            if now >= deadline:
                del self.dying[unit]

    def reap_init(self) -> None:
        now = self.mono_clock()
        for c in list(self.init_clients.values()):
            if c.init_deadline is not None and now >= c.init_deadline:
                self.disconnect(c, reschedule=False)

    def reap_closing(self) -> None:
        now = self.mono_clock()
        for c in list(self.closing_clients.values()):
            if c.close_deadline is not None and now >= c.close_deadline:
                self.disconnect(c, reschedule=False)

    def _resume_accept(self) -> None:
        if self._accept_resume is not None and self._lsock is not None:
            self._accept_resume = None
            with contextlib.suppress(KeyError, ValueError):
                self.sel.register(self._lsock, selectors.EVENT_READ)

    def _status_pending(self) -> tuple[int, int]:
        count = 0
        total_bytes = 0
        for x in self.closing_clients.values():
            if x.status_reply:
                count += 1
                total_bytes += len(x.out)
        return count, total_bytes

    def disconnect(self, c: Client, reschedule: bool = True) -> None:
        if c.state == "closed":
            return
        c.state = "closed"
        c.out.clear()
        c.buf = b""
        self.init_clients.pop(c.cid, None)
        self.closing_clients.pop(c.cid, None)
        with contextlib.suppress(KeyError, ValueError):
            self.sel.unregister(c.sock)
        c.sock.close()
        self._resume_accept()
        if c in self.queue:
            self.queue.remove(c)
        if self.running.pop(c.cid, None):
            if scope := Scope.parse(c.unit, self.slice_dir):
                scope.kill()
            self.dying[c.unit] = self.mono_clock() + KILL_WINDOW
        if reschedule:
            self.schedule()

    def on_line(self, c: Client, line: bytes) -> None:
        self.init_clients.pop(c.cid, None)
        c.init_deadline = None
        req = parse_request(line)
        if req is None:
            return self.disconnect(c, reschedule=False)
        if req == "status":
            pending_count, pending_bytes = self._status_pending()
            if pending_count >= MAX_STATUS_PENDING or pending_bytes >= MAX_STATUS_BYTES:
                return self.disconnect(c, reschedule=False)
            payload = format_status(
                self.budget(),
                self.running.values(),
                self.queue,
                self.clock(),
                self.mono_clock(),
            )
            if pending_bytes + len(payload) > MAX_STATUS_BYTES:
                return self.disconnect(c, reschedule=False)
            c.status_reply = True
            if not self._send_bytes(c, payload, close=True):
                self.disconnect(c, reschedule=False)
            return
        if Scope.parse(req.unit, self.slice_dir) is None or self._unit_active(req.unit):
            return self.disconnect(c, reschedule=False)
        b = self.budget()
        if req.mem > max(0, b.mem_total - b.reserve):
            return self._refuse(c, b)
        c.claim, c.unit, c.name = req.mem, req.unit, req.name
        c.queued_mono = self.mono_clock()
        c.state = "queued"
        self.queue.append(c)
        self.schedule()
        queued = {"event": "queued", "position": len(self.queue)}
        if c.state == "queued" and not self.send(c, queued):
            self.disconnect(c)

    def read(self, c: Client) -> None:
        try:
            data = c.sock.recv(4096)
        except BlockingIOError:
            return
        except OSError:
            data = b""
        c.buf += data
        if not data or len(c.buf) > 4096:
            self.disconnect(c)
        elif c.state == "init" and b"\n" in c.buf:
            self.on_line(c, c.buf.split(b"\n")[0])

    def _select_timeout(self, now: float) -> float:
        timeout = 0.05 if self.dying else 1.0
        if self._accept_resume is not None:
            timeout = min(timeout, max(0.01, self._accept_resume - now))
        if self.queue and self.queue[0].unfit_since is not None:
            remaining = self.queue[0].unfit_since + REFUSE_GRACE - now
            timeout = min(timeout, max(0.01, remaining))
        if self.init_clients:
            soonest = min(
                (
                    c.init_deadline
                    for c in self.init_clients.values()
                    if c.init_deadline is not None
                ),
                default=None,
            )
            if soonest is not None:
                timeout = min(timeout, max(0.01, soonest - now))
        return timeout

    def loop(self, lsock: socket.socket) -> None:
        self._lsock = lsock
        self.sel.register(lsock, selectors.EVENT_READ)
        while True:
            now = self.mono_clock()
            if self._accept_resume is not None and now >= self._accept_resume:
                self._resume_accept()
            for key, mask in self.sel.select(self._select_timeout(now)):
                if key.data:
                    c = key.data
                    if mask & selectors.EVENT_WRITE and not self._flush(c):
                        self.disconnect(c, reschedule=c.state != "closing")
                        continue
                    if mask & selectors.EVENT_READ and c.state not in (
                        "closing",
                        "closed",
                    ):
                        self.read(c)
                else:
                    self.accept(lsock)
            if self.init_clients:
                self.reap_init()
            if self.dying:
                self.reap_dying()
            if self.closing_clients:
                self.reap_closing()
            self.schedule()

    def accept(self, lsock: socket.socket) -> None:
        try:
            conn = lsock.accept()[0]
        except OSError as e:
            if e.errno in (errno.EMFILE, errno.ENFILE):
                with contextlib.suppress(KeyError, ValueError):
                    self.sel.unregister(lsock)
                self._accept_resume = self.mono_clock() + ACCEPT_BACKOFF
            return
        try:
            if peer_uid(conn) == UID:
                conn.setblocking(False)
                c = Client(
                    next(self.ids),
                    conn,
                    init_deadline=self.mono_clock() + INIT_TIMEOUT,
                )
                self.sel.register(conn, selectors.EVENT_READ, c)
                self.init_clients[c.cid] = c
                return
        except OSError:
            pass
        conn.close()
