"""Client for memgated: reserve memory and run a command in a capped systemd scope."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import secrets
import signal
import socket
import sys
from collections.abc import Generator, Sequence

from memgate._cgroup import in_job
from memgate._launch import launch
from memgate.common import (
    UID,
    fail,
    parse_claim,
    peer_uid,
    socket_path,
    warn,
)


@contextlib.contextmanager
def connect(path: str) -> Generator[socket.socket]:
    with socket.socket(socket.AF_UNIX) as sock:
        try:
            sock.connect(path)
        except OSError as e:
            fail(97, f"daemon unreachable at {path}: {e.strerror}")
        if peer_uid(sock) != UID:
            fail(97, f"daemon at {path} runs as another user")
        yield sock


def parse_fd(spec: str) -> int:
    try:
        fd = int(spec)
        if fd > 2:
            os.fstat(fd)
            return fd
    except (ValueError, OSError, OverflowError):
        pass
    raise argparse.ArgumentTypeError(f"{spec!r} is not an open inherited fd above 2")


def run(
    sock_arg: str | None,
    mem: str,
    name: str,
    quiet: bool,
    argv: Sequence[str],
    *,
    stats_file: str | None = None,
    pass_fds: Sequence[int] = (),
) -> int:
    if not argv:
        fail(2, "missing command after --")
    try:
        claim = parse_claim(mem)
    except ValueError as e:
        fail(2, e)
    if in_job():
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
        os.execv("/bin/sh", ["/bin/sh", "-c", 'exec "$@"', "memrun", *argv])
    unit = f"memrun-{os.getpid()}-{secrets.token_hex(4)}.scope"
    name = name or argv[0]
    msg = {"op": "claim", "mem": claim, "unit": unit, "name": name}
    with connect(socket_path(sock_arg)) as sock:
        try:
            sock.sendall(json.dumps(msg).encode() + b"\n")
            with sock.makefile() as f:
                for event in map(json.loads, f):
                    if event["event"] == "admitted":
                        break
                    if event["event"] == "refused":
                        fail(98, f"refused: max claim is {event['max_claim']}")
                    if not quiet:
                        warn(f"queued at position {event['position']}")
                else:
                    fail(97, "daemon stopped")
        except (OSError, ValueError):
            fail(97, "daemon stopped")
        return launch(claim, unit, argv, stats_file=stats_file, pass_fds=pass_fds)


def status(sock_arg: str | None) -> int:
    reply = ""
    with connect(socket_path(sock_arg)) as sock, contextlib.suppress(OSError):
        sock.sendall(b'{"op": "status"}\n')
        with sock.makefile() as f:
            reply = f.readline().strip()
    if not reply:
        fail(97, "daemon stopped")
    try:
        json.loads(reply)
    except ValueError:
        fail(97, "daemon returned truncated status")
    print(reply)
    return 0


def _dispatch(argv: Sequence[str]) -> tuple[int, bool]:
    parser = argparse.ArgumentParser(prog="memrun")
    parser.add_argument("--socket")
    parser.add_argument("--status", action="store_true")
    parser.add_argument("--mem")
    parser.add_argument("--name", default="")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--stats-file")
    parser.add_argument("--pass-fd", action="append", type=parse_fd, default=[])
    parser.add_argument("argv", nargs=argparse.REMAINDER)
    a = parser.parse_args(argv)
    if a.status:
        if a.mem or a.name or a.quiet or a.stats_file or a.pass_fd or a.argv:
            parser.error("--status cannot be combined with run options or a command")
        return status(a.socket), False
    if not a.mem:
        parser.error("the following arguments are required: --mem")
    cmd = a.argv[1:] if a.argv[:1] == ["--"] else a.argv
    rc = run(
        a.socket,
        a.mem,
        a.name,
        a.quiet,
        cmd,
        stats_file=a.stats_file,
        pass_fds=a.pass_fd,
    )
    return rc, True


def main(argv: Sequence[str]) -> int:
    return _dispatch(argv)[0]


def _flush_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if stream is not None:
            with contextlib.suppress(OSError, ValueError):
                stream.flush()


def entrypoint() -> None:
    try:
        rc, fast_exit = _dispatch(sys.argv[1:])
    except KeyboardInterrupt:
        sys.exit(130)
    if fast_exit:
        _flush_stdio()
        os._exit(rc)
    else:
        sys.exit(rc)


if __name__ == "__main__":
    entrypoint()
