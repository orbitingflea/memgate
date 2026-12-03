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
    claim: int = 0
    name: str = ""
    unit: str = ""
    state: Literal["init", "queued", "running", "closed"] = "init"
    queued_at: float | None = None
    started_at: float | None = None

    def info(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "mem": self.claim,
            "unit": self.unit,
            "queued_at": self.queued_at,
            "started_at": self.started_at,
        }


KILL_WINDOW = 2.0


class Daemon:
    def __init__(
        self,
        reserve: str,
        slice_dir: str = SLICE,
        limits: Callable[[], tuple[int, int]] = mem_limits,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.reserve, self.slice_dir, self.limits = reserve, slice_dir, limits
        self.clock = clock
        self.queue: list[Client] = []
        self.running: dict[int, Client] = {}
        self.dying: dict[str, float] = {}
        self.sel = selectors.DefaultSelector()
        self.ids = itertools.count(1)

    def usage(self, c: Client) -> int:
        try:
            return read_non_reclaimable(f"{self.slice_dir}/{c.unit}")
        except (OSError, ValueError):
            return 0

    def budget(self) -> Budget:
        total, avail = self.limits()
        jobs = [(c.claim, self.usage(c)) for c in self.running.values()]
        unused = sum(max(0, claim - used) for claim, used in jobs)
        try:
            reserve = parse_reserve(self.reserve, total)
        except ValueError:
            reserve = total
        max_claim = min(total, avail + sum(used for _, used in jobs)) - reserve
        return Budget(total, avail, reserve, max(0, max_claim), unused)

    def schedule(self) -> None:
        while self.queue:
            b = self.budget()
            free = b.mem_available - b.unused_claims - b.reserve
            if self.queue[0].claim > free:
                return
            c = self.queue.pop(0)
            admitted_at = self.clock()
            if self.send(c, {"event": "admitted"}):
                c.state, self.running[c.cid] = "running", c
                c.started_at = admitted_at
            else:
                self.disconnect(c, reschedule=False)

    def send(self, c: Client, msg: dict[str, Any]) -> bool:
        try:
            c.sock.sendall(json.dumps(msg).encode() + b"\n")
            return True
        except OSError:
            return False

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

    def disconnect(self, c: Client, reschedule: bool = True) -> None:
        if c.state == "closed":
            return
        c.state = "closed"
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
            return self.disconnect(c)
        if op == "status":
            reply: dict[str, Any] = self.budget()._asdict()
            reply["now"] = self.clock()
            reply["running"] = [r.info() for r in self.running.values()]
            reply["queued"] = [q.info() for q in self.queue]
            self.send(c, reply)
            return self.disconnect(c)
        if op != "claim" or type(mem) is not int or mem < MIN_CLAIM:
            return self.disconnect(c)
        if not UNIT_RE.fullmatch(unit):
            return self.disconnect(c)
        if mem > (b := self.budget()).max_claim:
            refused = {"event": "refused", "max_claim": b.max_claim}
            self.send(c, {**refused, "reserve": b.reserve})
            return self.disconnect(c)
        c.claim, c.unit, c.name = mem, unit, str(msg.get("name") or "")
        c.queued_at = self.clock()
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

    def loop(self, lsock: socket.socket) -> None:
        self.sel.register(lsock, selectors.EVENT_READ)
        while True:
            timeout = 0.05 if self.dying else 1
            for key, _ in self.sel.select(timeout):
                if key.data:
                    self.read(key.data)
                else:
                    self.accept(lsock)
            if self.dying:
                self.reap_dying()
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
    print(f"memgated listening on {path}", flush=True)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        Daemon(a.reserve).loop(lsock)
    except KeyboardInterrupt:
        pass
    finally:
        lsock.close()
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
    return 0


def entrypoint() -> None:
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    entrypoint()
