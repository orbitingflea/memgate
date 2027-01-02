"""Client for memgated: reserve memory and run a command in a capped systemd scope."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import signal
import socket
import sys
import time
from collections.abc import Generator, Sequence
from typing import Any

from memgate.common import (
    UID,
    fail,
    in_job,
    parse_claim,
    parse_duration,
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


def _claim(
    sock: socket.socket,
    msg: dict[str, object],
    *,
    quiet: bool,
    wait_timeout: float | None,
    wait_spec: str | None,
) -> dict[str, Any]:
    buf = b""
    deadline: float | None = None
    try:
        sock.sendall(json.dumps(msg).encode() + b"\n")
        while True:
            while b"\n" not in buf:
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        fail(124, f"timed out waiting for admission after {wait_spec}")
                    sock.settimeout(min(remaining, 3600.0))
                try:
                    chunk = sock.recv(4096)
                except TimeoutError:
                    continue
                if not chunk:
                    fail(97, "daemon stopped")
                buf += chunk
            line, _, buf = buf.partition(b"\n")
            event = json.loads(line)
            if not isinstance(event, dict) or "event" not in event:
                fail(97, "daemon stopped")
            kind = event["event"]
            if kind == "admitted":
                sock.settimeout(None)
                return event
            if kind == "refused":
                fail(98, f"refused: max claim is {event['max_claim']}")
            if kind == "queued":
                if wait_timeout is not None and deadline is None:
                    deadline = time.monotonic() + wait_timeout
                if not quiet and wait_timeout != 0:
                    warn(f"queued at position {event['position']}")
            else:
                fail(97, "daemon stopped")
    except (OSError, ValueError, KeyError):
        fail(97, "daemon stopped")


def run(
    sock_arg: str | None,
    mem: str,
    name: str | None,
    quiet: bool,
    argv: Sequence[str],
    *,
    stats_file: str | None = None,
    pass_fds: Sequence[int] = (),
    wait_timeout: str | None = None,
    timeout: str | None = None,
) -> int:
    if not argv:
        fail(2, "missing command after --")
    if stats_file == "":
        fail(2, "--stats-file path must not be empty")
    try:
        claim = parse_claim(mem)
        wait_limit = None if wait_timeout is None else parse_duration(wait_timeout)
        run_limit = None if timeout is None else parse_duration(timeout)
        if run_limit is not None and run_limit <= 0:
            raise ValueError(f"timeout {timeout!r} must be positive")
    except ValueError as e:
        fail(2, e)
    if in_job():
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
        os.execv("/bin/sh", ["/bin/sh", "-c", 'exec "$@"', "memrun", *argv])
    from memgate._launch import launch

    unit = f"memrun-{os.getpid()}-{os.urandom(4).hex()}.scope"
    name = (name or argv[0])[:256]
    msg: dict[str, object] = {"op": "claim", "mem": claim, "unit": unit, "name": name}
    wait_spec = None if wait_timeout is None else wait_timeout.strip()
    timeout_spec = None if timeout is None else timeout.strip()
    with connect(socket_path(sock_arg)) as sock:
        event = _claim(
            sock,
            msg,
            quiet=quiet,
            wait_timeout=wait_limit,
            wait_spec=wait_spec,
        )
        if event.get("watchdog"):
            from memgate._watchdog import launch
        return launch(
            claim,
            unit,
            argv,
            stats_file=stats_file,
            pass_fds=pass_fds,
            timeout=run_limit,
            timeout_spec=timeout_spec,
        )


STATUS_FORMATS = ("json", "text", "prometheus")


def status(sock_arg: str | None, *, fmt: str = "json") -> int:
    if fmt not in STATUS_FORMATS:
        raise ValueError(f"bad status format {fmt!r}")
    raw = b""
    with connect(socket_path(sock_arg)) as sock, contextlib.suppress(OSError):
        sock.sendall(b'{"op": "status"}\n')
        with sock.makefile("rb") as f:
            raw = f.readline().strip()
    if not raw:
        fail(97, "daemon stopped")
    try:
        reply = raw.decode("utf-8")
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
    parser.add_argument(
        "--wait-timeout",
        help="Max time to wait in queue before giving up, e.g. 0, 30s, 2m (exit 124)",
    )
    parser.add_argument(
        "--timeout",
        help="Max time to run the command after admission, e.g. 30s, 5m (exit 124)",
    )
    parser.add_argument("argv", nargs=argparse.REMAINDER)
    a = parser.parse_args(argv)
    if a.status:
        if (
            a.mem is not None
            or a.name is not None
            or a.quiet
            or a.stats_file is not None
            or a.pass_fd
            or a.wait_timeout is not None
            or a.timeout is not None
            or a.argv
        ):
            parser.error("--status cannot be combined with run options or a command")
        return status(a.socket, fmt=a.format or "json")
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
        wait_timeout=a.wait_timeout,
        timeout=a.timeout,
    )


def entrypoint() -> None:
    try:
        rc = main(sys.argv[1:])
    except KeyboardInterrupt:
        sys.exit(130)
    os._exit(rc)


if __name__ == "__main__":
    entrypoint()
