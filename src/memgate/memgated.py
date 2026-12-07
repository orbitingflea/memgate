"""Minimal pure-FIFO memory admission daemon.

Queues memrun clients in FIFO order against live available memory from
/proc/meminfo and optional container-root /sys/fs/cgroup/memory.max.
Does not set slice-level MemoryMax on memgate.slice or recover surviving
scopes across restarts.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import errno
import fcntl
import itertools
import json
import os
import resource
import selectors
import signal
import socket
import stat
import sys
import time
from collections.abc import Callable, Sequence
from typing import Any, Literal, NamedTuple

from memgate._cgroup import Scope
from memgate.common import (
    MIN_CLAIM,
    SLICE,
    UID,
    fail,
    mem_limits,
    parse_reserve,
    peer_uid,
    socket_path,
)


class Budget(NamedTuple):
    mem_total: int
    mem_available: int
    reserve: int
    max_claim: int
    unused_claims: int


@dataclasses.dataclass(eq=False)
class Client:
    cid: int
    sock: socket.socket
    buf: bytes = b""
    out: bytearray = dataclasses.field(default_factory=bytearray)
    status_reply: bool = False
    init_deadline: float | None = None
    close_deadline: float | None = None
    claim: int = 0
    name: str = ""
    unit: str = ""
    state: Literal["init", "queued", "running", "closing", "closed"] = "init"
    queued_mono: float | None = None
    started_mono: float | None = None
    unfit_since: float | None = None

    def info(self, now: float, now_mono: float) -> dict[str, Any]:
        queued_at = (
            None
            if self.queued_mono is None
            else now - max(0.0, now_mono - self.queued_mono)
        )
        started_at = (
            None
            if self.started_mono is None
            else now - max(0.0, now_mono - self.started_mono)
        )
        return {
            "name": self.name,
            "mem": self.claim,
            "unit": self.unit,
            "queued_at": queued_at,
            "started_at": started_at,
        }


KILL_WINDOW = 2.0
INIT_TIMEOUT = 5.0
WRITE_TIMEOUT = 5.0
REFUSE_GRACE = 5.0
ACCEPT_BACKOFF = 0.1
MAX_NOFILE = 65536
MAX_STATUS_PENDING = 64
MAX_STATUS_BYTES = 8 << 20


class BoundSocket:
    def __init__(self, sock: socket.socket, lock_fd: int, path: str) -> None:
        self.sock = sock
        self._lock_fd: int | None = lock_fd
        self.path = path

    def close(self, *, unlink: bool = False) -> None:
        try:
            self.sock.close()
            if unlink:
                with contextlib.suppress(OSError):
                    os.unlink(self.path)
        finally:
            if self._lock_fd is not None:
                fd, self._lock_fd = self._lock_fd, None
                with contextlib.suppress(OSError):
                    os.close(fd)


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
        running = list(self.running.values())
        running_scopes = [Scope.parse(c.unit, self.slice_dir) for c in running]
        dying_scopes = [Scope.parse(u, self.slice_dir) for u in list(self.dying)]
        before_job = [
            s.non_reclaimable(job_only=True) if s else 0 for s in running_scopes
        ]
        before_scope = [s.non_reclaimable() if s else 0 for s in running_scopes]
        dying_before = [s.non_reclaimable() if s else 0 for s in dying_scopes]
        total, avail = self.limits()
        after_job = [
            s.non_reclaimable(job_only=True) if s else 0 for s in running_scopes
        ]
        after_scope = [s.non_reclaimable() if s else 0 for s in running_scopes]
        dying_after = [s.non_reclaimable() if s else 0 for s in dying_scopes]
        unused = sum(
            max(0, c.claim - min(u1, u2))
            for c, u1, u2 in zip(running, before_job, after_job)
        )
        max_used = sum(max(u1, u2) for u1, u2 in zip(before_scope, after_scope)) + sum(
            max(u1, u2) for u1, u2 in zip(dying_before, dying_after)
        )
        try:
            reserve = parse_reserve(self.reserve, total)
        except ValueError:
            reserve = total
        max_claim = min(total, avail + max_used) - reserve
        return Budget(total, avail, reserve, max(0, max_claim), unused)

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
            head = self.queue[0]
            if head.claim > b.max_claim:
                if head.claim <= max(0, b.mem_total - b.reserve):
                    now = self.mono_clock()
                    if head.unfit_since is None:
                        head.unfit_since = now
                        return
                    if now - head.unfit_since < REFUSE_GRACE:
                        return
                self._refuse(self.queue.pop(0), b)
                continue
            head.unfit_since = None
            free = b.mem_available - b.unused_claims - b.reserve
            if head.claim > free:
                return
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
        try:
            msg = json.loads(line)
            op, mem, unit = msg.get("op"), msg.get("mem"), str(msg.get("unit"))
        except (ValueError, AttributeError, RecursionError):
            return self.disconnect(c, reschedule=False)
        if op == "status":
            pending_count, pending_bytes = self._status_pending()
            if pending_count >= MAX_STATUS_PENDING or pending_bytes >= MAX_STATUS_BYTES:
                return self.disconnect(c, reschedule=False)
            now = self.clock()
            now_mono = self.mono_clock()
            reply: dict[str, Any] = self.budget()._asdict()
            reply["now"] = now
            reply["running"] = [r.info(now, now_mono) for r in self.running.values()]
            reply["queued"] = [q.info(now, now_mono) for q in self.queue]
            payload = json.dumps(reply).encode() + b"\n"
            if pending_bytes + len(payload) > MAX_STATUS_BYTES:
                return self.disconnect(c, reschedule=False)
            c.status_reply = True
            if not self._send_bytes(c, payload, close=True):
                self.disconnect(c, reschedule=False)
            return
        if op != "claim" or type(mem) is not int or mem < MIN_CLAIM:
            return self.disconnect(c, reschedule=False)
        if Scope.parse(unit, self.slice_dir) is None or self._unit_active(unit):
            return self.disconnect(c, reschedule=False)
        b = self.budget()
        if mem > max(0, b.mem_total - b.reserve):
            return self._refuse(c, b)
        c.claim, c.unit, c.name = mem, unit, str(msg.get("name") or "")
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


def _raise_nofile() -> None:
    with contextlib.suppress(OSError, ValueError):
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        target = MAX_NOFILE if hard == resource.RLIM_INFINITY else min(hard, MAX_NOFILE)
        if target > soft:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))


def bind(path: str) -> BoundSocket:
    lock_path = f"{path}.lock"
    try:
        lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    except OSError as e:
        fail(1, f"cannot open lock {lock_path}: {e}")
    lsock: socket.socket | None = None
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            fail(1, f"already running on {path}")
        except OSError as e:
            fail(1, f"cannot lock {lock_path}: {e}")
        if os.path.lexists(path):
            if not stat.S_ISSOCK(os.lstat(path).st_mode):
                fail(1, f"{path} exists and is not a socket")
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)
        lsock = socket.socket(socket.AF_UNIX)
        old_umask = os.umask(0o077)
        try:
            lsock.bind(path)
        finally:
            os.umask(old_umask)
        lsock.listen(64)
        lsock.setblocking(False)
        return BoundSocket(lsock, lock_fd, path)
    except BaseException:
        if lsock is not None:
            lsock.close()
        with contextlib.suppress(OSError):
            os.close(lock_fd)
        raise


def main(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="memgated")
    reserve_help = "Memory reserve as percentage or size (default 15%%)"
    parser.add_argument("--reserve", default="15%", help=reserve_help)
    parser.add_argument("--socket")
    a = parser.parse_args(argv)
    path = socket_path(a.socket)
    try:
        parse_reserve(a.reserve, mem_limits()[0])
    except ValueError as e:
        fail(2, e)
    _raise_nofile()
    bound = bind(path)
    print(f"memgated listening on {path}", flush=True)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        Daemon(a.reserve).loop(bound.sock)
    except KeyboardInterrupt:
        pass
    finally:
        bound.close(unlink=True)
    return 0


def entrypoint() -> None:
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    entrypoint()
