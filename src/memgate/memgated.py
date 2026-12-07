"""Minimal pure-FIFO memory admission daemon CLI and Unix socket binder.

Queues memrun clients in FIFO order against live available memory from
/proc/meminfo and optional container-root /sys/fs/cgroup/memory.max.
Does not set slice-level MemoryMax on memgate.slice or recover surviving
scopes across restarts.
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import os
import resource
import signal
import socket
import stat
import sys
from collections.abc import Sequence

from memgate._daemon import Daemon
from memgate.common import fail, mem_limits, parse_reserve, socket_path

MAX_NOFILE = 65536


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
