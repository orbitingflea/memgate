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
import itertools
import json
import os
import selectors
import signal
import socket
import stat
import sys
import time
from collections.abc import Callable, Sequence
from typing import Any, Literal, NamedTuple

from memgate.common import (
    MIN_CLAIM,
    SLICE,
    UID,
    UNIT_RE,
    fail,
    mem_limits,
    parse_reserve,
    peer_uid,
    read_non_reclaimable,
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
    closing: bool = False
    status_reply: bool = False
    close_deadline: float | None = None
    claim: int = 0
    name: str = ""
    unit: str = ""
    state: Literal["init", "queued", "running", "closed"] = "init"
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
WRITE_TIMEOUT = 5.0
REFUSE_GRACE = 5.0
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
        self.closing_clients: dict[int, Client] = {}
        self.sel = selectors.DefaultSelector()
        self.ids = itertools.count(1)

    def _unit_usage(self, unit: str) -> int:
        try:
            return read_non_reclaimable(f"{self.slice_dir}/{unit}")
        except (OSError, ValueError):
            return 0

    def usage(self, c: Client) -> int:
        return self._unit_usage(c.unit)

    def budget(self) -> Budget:
        running = list(self.running.values())
        dying = list(self.dying)
        before = [self.usage(c) for c in running]
        dying_before = [self._unit_usage(u) for u in dying]
        total, avail = self.limits()
        after = [self.usage(c) for c in running]
        dying_after = [self._unit_usage(u) for u in dying]
        unused = sum(
            max(0, c.claim - min(u1, u2)) for c, u1, u2 in zip(running, before, after)
        )
        max_used = sum(max(u1, u2) for u1, u2 in zip(before, after)) + sum(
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
        events = selectors.EVENT_WRITE if c.closing else selectors.EVENT_READ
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
            if c.closing:
                c.close_deadline = time.monotonic() + WRITE_TIMEOUT
        if c.closing and not c.out:
            self.disconnect(c, reschedule=False)
            return True
        self._set_events(c)
        return True

    def schedule(self) -> None:
        while self.queue:
            b = self.budget()
            head = self.queue[0]
            if not self.running and not self.dying and head.claim > b.max_claim:
                if head.claim <= max(0, b.mem_total - b.reserve):
                    now = self.mono_clock()
                    if head.unfit_since is None:
                        head.unfit_since = now
                        return
                    if now - head.unfit_since < REFUSE_GRACE:
                        return
                c = self.queue.pop(0)
                refused = {
                    "event": "refused",
                    "max_claim": b.max_claim,
                    "reserve": b.reserve,
                }
                if not self.send(c, refused, close=True):
                    self.disconnect(c, reschedule=False)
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

    def send(self, c: Client, msg: dict[str, Any], *, close: bool = False) -> bool:
        c.out.extend(json.dumps(msg).encode() + b"\n")
        if close:
            c.closing = True
            c.close_deadline = time.monotonic() + WRITE_TIMEOUT
            self.closing_clients[c.cid] = c
        return self._flush(c)

    def _unit_active(self, unit: str) -> bool:
        return (
            unit in self.dying
            or any(x.unit == unit for x in self.queue)
            or any(x.unit == unit for x in self.running.values())
        )

    def _kill_unit(self, unit: str) -> None:
        kill = f"{self.slice_dir}/{unit}/cgroup.kill"
        with contextlib.suppress(OSError):
            fd = os.open(kill, os.O_WRONLY | os.O_CREAT, 0o600)
            try:
                os.write(fd, b"1")
            finally:
                os.close(fd)

    def reap_dying(self) -> None:
        now = time.monotonic()
        for unit, deadline in list(self.dying.items()):
            self._kill_unit(unit)
            if now >= deadline:
                del self.dying[unit]

    def reap_closing(self) -> None:
        now = time.monotonic()
        for c in list(self.closing_clients.values()):
            if c.close_deadline is not None and now >= c.close_deadline:
                self.disconnect(c, reschedule=False)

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
        self.closing_clients.pop(c.cid, None)
        with contextlib.suppress(KeyError, ValueError):
            self.sel.unregister(c.sock)
        c.sock.close()
        if c in self.queue:
            self.queue.remove(c)
        if self.running.pop(c.cid, None):
            self._kill_unit(c.unit)
            self.dying[c.unit] = time.monotonic() + KILL_WINDOW
        if reschedule:
            self.schedule()

    def on_line(self, c: Client, line: bytes) -> None:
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
            c.status_reply = True
            if not self.send(c, reply, close=True):
                return self.disconnect(c, reschedule=False)
            if c.state != "closed":
                count, total_bytes = self._status_pending()
                if count > MAX_STATUS_PENDING or total_bytes > MAX_STATUS_BYTES:
                    self.disconnect(c, reschedule=False)
            return
        if op != "claim" or type(mem) is not int or mem < MIN_CLAIM:
            return self.disconnect(c, reschedule=False)
        if not UNIT_RE.fullmatch(unit) or self._unit_active(unit):
            return self.disconnect(c, reschedule=False)
        if mem > (b := self.budget()).max_claim:
            refused = {
                "event": "refused",
                "max_claim": b.max_claim,
                "reserve": b.reserve,
            }
            if not self.send(c, refused, close=True):
                self.disconnect(c, reschedule=False)
            return
        c.claim, c.unit, c.name = mem, unit, str(msg.get("name") or "")
        c.queued_mono = self.mono_clock()
        c.state = "queued"
        self.queue.append(c)
        self.schedule()
        queued = {"event": "queued", "position": len(self.queue)}
        if c.state == "queued" and not c.closing and not self.send(c, queued):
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

    def loop(self, lsock: socket.socket) -> None:
        self.sel.register(lsock, selectors.EVENT_READ)
        while True:
            timeout = 0.05 if self.dying else 1.0
            if self.queue and self.queue[0].unfit_since is not None:
                remaining = self.queue[0].unfit_since + REFUSE_GRACE - self.mono_clock()
                timeout = min(timeout, max(0.01, remaining))
            for key, mask in self.sel.select(timeout):
                if key.data:
                    c = key.data
                    if mask & selectors.EVENT_WRITE and not self._flush(c):
                        self.disconnect(c, reschedule=not c.closing)
                        continue
                    if (
                        mask & selectors.EVENT_READ
                        and c.state != "closed"
                        and not c.closing
                    ):
                        self.read(c)
                else:
                    self.accept(lsock)
            if self.dying:
                self.reap_dying()
            if self.closing_clients:
                self.reap_closing()
            self.schedule()

    def accept(self, lsock: socket.socket) -> None:
        try:
            conn = lsock.accept()[0]
        except OSError:
            return
        try:
            if peer_uid(conn) == UID:
                conn.setblocking(False)
                c = Client(next(self.ids), conn)
                self.sel.register(conn, selectors.EVENT_READ, c)
                return
        except OSError:
            pass
        conn.close()


def bind(path: str) -> socket.socket:
    if os.path.lexists(path):
        if not stat.S_ISSOCK(os.lstat(path).st_mode):
            fail(1, f"{path} exists and is not a socket")
        with socket.socket(socket.AF_UNIX) as probe:
            probe.settimeout(1)
            try:
                probe.connect(path)
            except ConnectionRefusedError:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(path)
            except OSError as e:
                fail(1, f"cannot probe {path}: {e}")
            else:
                fail(1, f"already running on {path}")
    lsock = socket.socket(socket.AF_UNIX)
    old_umask = os.umask(0o077)
    try:
        lsock.bind(path)
    finally:
        os.umask(old_umask)
    lsock.listen(64)
    lsock.setblocking(False)
    return lsock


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
    lsock = bind(path)
    bound_ino = os.lstat(path).st_ino
    print(f"memgated listening on {path}", flush=True)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        Daemon(a.reserve).loop(lsock)
    except KeyboardInterrupt:
        pass
    finally:
        lsock.close()
        with contextlib.suppress(OSError):
            if os.lstat(path).st_ino == bound_ino:
                os.unlink(path)
    return 0


def entrypoint() -> None:
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    entrypoint()
