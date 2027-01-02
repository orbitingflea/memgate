"""Socket front end of the FIFO memory admission daemon.

Each client holds its connection open for as long as it holds its claim.
Recovers surviving cgroup scopes in memgate.slice on startup; does not set
slice-level MemoryMax on memgate.slice.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import fcntl
import json
import os
import resource
import selectors
import signal
import socket
import sys
from collections.abc import Generator, Sequence
from pathlib import Path
from typing import Any, Self

from memgate._admission import Admission, Job
from memgate._proctree import smaps_rollup_supported
from memgate.common import (
    SLICE,
    UID,
    fail,
    mem_limits,
    parse_reserve,
    peer_cred,
    socket_path,
)

MAX_REQUEST = 4096
BACKLOG = 64


@dataclasses.dataclass(eq=False, slots=True)
class Client:
    sock: socket.socket
    pid: int
    buf: bytes = b""
    status: bytes = b""
    job: Job | None = None


class Server:
    _next_step: float | None = None
    _released: bool = False

    def __init__(self, lsock: socket.socket, admission: Admission) -> None:
        lsock.setblocking(False)
        self.lsock, self.admission = lsock, admission
        self.claimants: dict[Job, Client] = {}
        self._next_step = None
        self._released = False
        self.sel = selectors.DefaultSelector()
        self.sel.register(lsock, selectors.EVENT_READ)

    def close(self) -> None:
        if (mapping := self.sel.get_map()) is not None:
            for key in list(mapping.values()):
                if key.data is not None:
                    key.data.sock.close()
        self.sel.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _poll_timeout(self) -> float:
        if self.admission.dying:
            return 0.05
        if self.admission.surviving and self.admission.queue:
            return 0.2
        return 1.0

    def _select_timeout(self) -> float:
        timeout = self._poll_timeout()
        if self._next_step is not None:
            remaining = self._next_step - self.admission.mono_clock()
            timeout = min(timeout, max(0.0, remaining))
        return timeout

    def serve_forever(self) -> None:
        while True:
            self.serve_once(self._select_timeout())

    def serve_once(self, timeout: float) -> None:
        submitted: list[Job] = []
        self._released = False
        events = self.sel.select(timeout)
        for key, _ in events:
            if key.data is None:
                self._accept()
            elif key.data.status:
                self._write_status(key.data)
            elif job := self._read(key.data):
                submitted.append(job)
        now = self.admission.mono_clock()
        if (
            not events
            or submitted
            or self._released
            or self._next_step is None
            or now >= self._next_step
        ):
            for job, event in self.admission.step():
                client = self.claimants[job]
                if not self._send(client, event) or event["event"] == "refused":
                    self._drop(client)
            queued_dropped = False
            for job in submitted:
                if job in self.admission.queue:
                    position = self.admission.queue.index(job) + 1
                    queued = {"event": "queued", "position": position}
                    if not self._send(self.claimants[job], queued):
                        self._drop(self.claimants[job])
                        queued_dropped = True
            self._next_step = (
                0.0
                if queued_dropped
                else self.admission.mono_clock() + self._poll_timeout()
            )

    def _accept(self) -> None:
        for _ in range(BACKLOG):
            try:
                sock, _ = self.lsock.accept()
            except OSError:
                return
            try:
                pid, uid = peer_cred(sock)
                if uid == UID:
                    sock.setblocking(False)
                    self.sel.register(sock, selectors.EVENT_READ, Client(sock, pid))
                else:
                    sock.close()
            except OSError:
                sock.close()

    def _read(self, client: Client) -> Job | None:
        try:
            data = client.sock.recv(MAX_REQUEST)
        except BlockingIOError:
            return None
        except OSError:
            data = b""
        if client.job:
            if not data:
                self._drop(client)
            return None
        client.buf += data
        line, newline, _ = client.buf.partition(b"\n")
        if data and not newline and len(line) < MAX_REQUEST:
            return None
        if newline and len(line) < MAX_REQUEST:
            with contextlib.suppress(ValueError, AttributeError, RecursionError):
                msg = json.loads(line)
                if msg.get("op") == "claim":
                    name, unit = str(msg.get("name") or ""), str(msg.get("unit"))
                    job = self.admission.submit(name, msg.get("mem"), unit, client.pid)
                    client.job, client.buf, self.claimants[job] = job, b"", client
                    return job
                if msg.get("op") == "status":
                    before = len(self.admission.surviving)
                    status = json.dumps(self.admission.status()) + "\n"
                    if len(self.admission.surviving) < before:
                        self._released = True
                    client.status = status.encode()
                    self.sel.modify(client.sock, selectors.EVENT_WRITE, client)
                    return None
        self._drop(client)
        return None

    def _write_status(self, client: Client) -> None:
        try:
            sent = client.sock.send(client.status, socket.MSG_DONTWAIT)
        except BlockingIOError:
            return
        except OSError:
            self._drop(client)
            return
        if sent <= 0:
            self._drop(client)
            return
        client.status = client.status[sent:]
        if not client.status:
            self._drop(client)

    def _send(self, client: Client, msg: dict[str, Any]) -> bool:
        data = json.dumps(msg).encode() + b"\n"
        try:
            return client.sock.send(data, socket.MSG_DONTWAIT) == len(data)
        except OSError:
            return False

    def _drop(self, client: Client) -> None:
        self.sel.unregister(client.sock)
        client.sock.close()
        if client.job:
            del self.claimants[client.job]
            self.admission.release(client.job)
            self._released = True


@contextlib.contextmanager
def listen(path: str) -> Generator[socket.socket]:
    """Own the socket path, replacing a stale socket, until the block ends."""
    socket_file = Path(path)
    with contextlib.ExitStack() as stack:
        try:
            flags = os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW
            lock = os.open(f"{path}.lock", flags, 0o600)
            stack.callback(os.close, lock)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if socket_file.is_socket() and not socket_file.is_symlink():
                socket_file.unlink()
            lsock = stack.enter_context(socket.socket(socket.AF_UNIX))
            lsock.bind(path)
            stack.callback(socket_file.unlink, missing_ok=True)
            lsock.listen(BACKLOG)
        except BlockingIOError:
            fail(1, f"already running on {path}")
        except OSError as e:
            fail(1, f"cannot listen on {path}: {e}")
        yield lsock


def main(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="memgated")
    reserve_help = "Memory reserve as percentage or size (default 15%%)"
    parser.add_argument("--reserve", default="15%", help=reserve_help)
    parser.add_argument("--socket")
    parser.add_argument(
        "--watchdog",
        action="store_true",
        help="Enforce claims by polling processes instead of systemd and cgroup v2",
    )
    a = parser.parse_args(argv)
    path = socket_path(a.socket)
    try:
        parse_reserve(a.reserve, mem_limits(None if a.watchdog else SLICE)[0])
    except ValueError as e:
        fail(2, e)
    if a.watchdog and not smaps_rollup_supported():
        fail(1, "--watchdog needs /proc/PID/smaps_rollup with Pss_Anon and Pss_Shmem")
    _, max_files = resource.getrlimit(resource.RLIMIT_NOFILE)
    with contextlib.suppress(ValueError, OSError):
        resource.setrlimit(resource.RLIMIT_NOFILE, (max_files, max_files))
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    with (
        contextlib.suppress(KeyboardInterrupt),
        listen(path) as lsock,
        Server(lsock, Admission(a.reserve, SLICE, watchdog=a.watchdog)) as server,
    ):
        print(f"memgated listening on {path}", flush=True)
        server.serve_forever()
    return 0


def entrypoint() -> None:
    sys.exit(main(sys.argv[1:]))


if __name__ == "__main__":
    entrypoint()
