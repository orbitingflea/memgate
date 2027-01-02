"""Client for memgated: reserve memory and run a command in a capped systemd scope."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import signal
import socket
import sys
from collections.abc import Generator, Sequence

from memgate.common import (
    UID,
    fail,
    in_job,
    parse_claim,
    peer_cred,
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
        if peer_cred(sock)[1] != UID:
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
    from memgate._launch import launch

    unit = f"memrun-{os.getpid()}-{os.urandom(4).hex()}.scope"
    name = (name or argv[0])[:256]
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
        if event.get("watchdog"):
            from memgate._watchdog import launch
        return launch(claim, unit, argv, stats_file=stats_file, pass_fds=pass_fds)


STATUS_FORMATS = ("json", "text", "prometheus")


def status(sock_arg: str | None, *, fmt: str = "json") -> int:
    if fmt not in STATUS_FORMATS:
        raise ValueError(f"bad status format {fmt!r}")
    reply = ""
    with connect(socket_path(sock_arg)) as sock, contextlib.suppress(OSError):
        sock.sendall(b'{"op": "status"}\n')
        with sock.makefile() as f:
            reply = f.readline().strip()
    if not reply:
        fail(97, "daemon stopped")
    try:
        data = json.loads(reply)
    except ValueError:
        fail(97, "daemon returned truncated status")
    if fmt == "json":
        output = reply
    else:
        if not isinstance(data, dict):
            fail(97, "daemon returned invalid status")
        from memgate._format import format_prometheus, format_text

        try:
            output = (
                format_prometheus(data) if fmt == "prometheus" else format_text(data)
            )
        except (KeyError, TypeError, ValueError):
            fail(97, "daemon returned invalid status")
    print(output, flush=True)
    return 0


def main(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="memrun",
        description="Reserve memory from memgated and run a capped command.",
    )
    parser.add_argument(
        "--socket",
        help="Daemon Unix socket path (default: $MEMGATED_SOCKET or $XDG_RUNTIME_DIR/memgated.sock)",
    )
    parser.add_argument(
        "--status",
        action="store_true",
        help="Print daemon status and exit",
    )
    parser.add_argument(
        "--format",
        choices=STATUS_FORMATS,
        help="Output format for --status (default: json)",
    )
    parser.add_argument(
        "--mem",
        help="Memory claim for the job, e.g. 512M or 2G (minimum 16M)",
    )
    parser.add_argument(
        "--name",
        default="",
        help="Label for the job in daemon status (default: command name)",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress queue-position notices on stderr",
    )
    parser.add_argument(
        "--stats-file",
        help="Write JSON execution summary (claim, peak, OOM, exit code) to PATH",
    )
    parser.add_argument(
        "--pass-fd",
        action="append",
        type=parse_fd,
        default=[],
        help="Keep inherited file descriptor (> 2) open in the command",
    )
    parser.add_argument("argv", nargs=argparse.REMAINDER)
    a = parser.parse_args(argv)
    if a.status:
        if a.mem or a.name or a.quiet or a.stats_file or a.pass_fd or a.argv:
            parser.error("--status cannot be combined with run options or a command")
        if a.format is None:
            return status(a.socket)
        return status(a.socket, fmt=a.format)
    if a.format is not None:
        parser.error("--format requires --status")
    if not a.mem:
        parser.error("the following arguments are required: --mem")
    cmd = a.argv[1:] if a.argv[:1] == ["--"] else a.argv
    return run(
        a.socket,
        a.mem,
        a.name,
        a.quiet,
        cmd,
        stats_file=a.stats_file,
        pass_fds=a.pass_fd,
    )


def entrypoint() -> None:
    try:
        rc = main(sys.argv[1:])
    except KeyboardInterrupt:
        sys.exit(130)
    os._exit(rc)


if __name__ == "__main__":
    entrypoint()
