from __future__ import annotations

import contextlib
import json
import os
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Generator
from pathlib import Path
from typing import Any

from helpers import SRC, M, running

from memgate import memgated
from memgate._admission import Admission


def _env() -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("MEMRUN_JOB", "MEMRUN_WATCHDOG_PID", "MEMGATED_SOCKET")
    }
    env["PYTHONPATH"] = SRC
    return env


def _status(sock: str) -> dict[str, Any]:
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(5)
        conn.connect(sock)
        conn.sendall(b'{"op": "status"}\n')
        with conn.makefile() as f:
            return json.loads(f.readline())


def _wait_until(done: Callable[[], bool], timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while not done():
        assert time.monotonic() < deadline
        time.sleep(0.02)


@contextlib.contextmanager
def _watchdog_server(tmp_path: Path, limit_mb: int) -> Generator[str]:
    sock = str(tmp_path / "memgated.sock")
    cap = limit_mb * M
    admission = Admission("0%", str(tmp_path), lambda: (cap, cap), watchdog=True)
    stop = threading.Event()
    with memgated.listen(sock) as lsock:
        server = memgated.Server(lsock, admission)

        def serve() -> None:
            while not stop.is_set():
                server.serve_once(0.01)

        thread = threading.Thread(target=serve)
        thread.start()
        try:
            yield sock
        finally:
            stop.set()
            thread.join(timeout=5)
            for key in list(server.sel.get_map().values()):
                if key.data:
                    key.data.sock.close()
            server.sel.close()


def test_wait_timeout_cancels_queued_job_and_unblocks_fifo_follower(
    tmp_path: Path,
) -> None:
    with _watchdog_server(tmp_path, 400) as sock:
        holder_cmd = [
            sys.executable,
            "-m",
            "memgate.memrun",
            "--socket",
            sock,
            "--quiet",
            "--mem",
            "256M",
            "--name",
            "holder",
            "--",
            sys.executable,
            "-c",
            "import time; print('up', flush=True); time.sleep(60)",
        ]
        with running(
            holder_cmd,
            env=_env(),
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as holder:
            assert holder.stdout is not None and holder.stdout.readline() == "up\n"

            no_wait = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "memgate.memrun",
                    "--socket",
                    sock,
                    "--mem",
                    "256M",
                    "--wait-timeout",
                    "0",
                    "--",
                    "true",
                ],
                env=_env(),
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert no_wait.returncode == 124
            assert "timed out waiting for admission after 0" in no_wait.stderr

            blocker_cmd = [
                sys.executable,
                "-m",
                "memgate.memrun",
                "--socket",
                sock,
                "--mem",
                "256M",
                "--name",
                "blocker",
                "--wait-timeout",
                "1.5s",
                "--",
                "true",
            ]
            with running(
                blocker_cmd,
                env=_env(),
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ) as blocker:
                _wait_until(
                    lambda: any(j["name"] == "blocker" for j in _status(sock)["queued"])
                )

                follower = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "memgate.memrun",
                        "--socket",
                        sock,
                        "--mem",
                        "64M",
                        "--name",
                        "follower",
                        "--wait-timeout",
                        "10s",
                        "--",
                        sys.executable,
                        "-c",
                        "print('ran')",
                    ],
                    env=_env(),
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                assert follower.returncode == 0, follower.stderr
                assert follower.stdout == "ran\n"
                assert "queued at position 2" in follower.stderr

                _, blocker_err = blocker.communicate(timeout=10)
                assert blocker.returncode == 124
                assert "queued at position 1" in blocker_err
                assert "timed out waiting for admission after 1.5s" in blocker_err

            after = _status(sock)
            assert after["queued"] == []
            assert after["metrics"]["cancelled"] == 2
            assert after["metrics"]["admitted"] == 2
            assert holder.poll() is None

            holder.terminate()
            holder.wait(timeout=10)


def test_wait_timeout_admits_when_holder_exits_before_deadline(
    tmp_path: Path,
) -> None:
    with _watchdog_server(tmp_path, 400) as sock:
        holder_cmd = [
            sys.executable,
            "-m",
            "memgate.memrun",
            "--socket",
            sock,
            "--quiet",
            "--mem",
            "300M",
            "--name",
            "holder",
            "--",
            sys.executable,
            "-c",
            "import sys; print('up', flush=True); sys.stdin.readline()",
        ]
        with running(
            holder_cmd,
            env=_env(),
            text=True,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as holder:
            assert holder.stdout is not None and holder.stdout.readline() == "up\n"

            waiter_cmd = [
                sys.executable,
                "-m",
                "memgate.memrun",
                "--socket",
                sock,
                "--mem",
                "200M",
                "--name",
                "waiter",
                "--wait-timeout",
                "10s",
                "--",
                sys.executable,
                "-c",
                "print('admitted')",
            ]
            with running(
                waiter_cmd,
                env=_env(),
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ) as waiter:
                _wait_until(
                    lambda: any(j["name"] == "waiter" for j in _status(sock)["queued"])
                )
                assert holder.stdin is not None
                holder.stdin.write("go\n")
                holder.stdin.flush()
                holder.stdin.close()

                out, err = waiter.communicate(timeout=10)
                assert waiter.returncode == 0, err
                assert out == "admitted\n"
                assert "queued at position 1" in err
                assert holder.wait(timeout=10) == 0


def test_wait_timeout_zero_admits_immediately_with_real_daemon(
    tmp_path: Path,
) -> None:
    sock = str(tmp_path / "memgated.sock")
    daemon_cmd = [
        sys.executable,
        "-m",
        "memgate.memgated",
        "--watchdog",
        "--reserve",
        "0%",
        "--socket",
        sock,
    ]
    with running(daemon_cmd, env=_env(), stdout=subprocess.PIPE) as daemon:
        assert daemon.stdout is not None and daemon.stdout.readline()

        res = subprocess.run(
            [
                sys.executable,
                "-m",
                "memgate.memrun",
                "--socket",
                sock,
                "--mem",
                "64M",
                "--wait-timeout",
                "0",
                "--",
                sys.executable,
                "-c",
                "print('ok')",
            ],
            env=_env(),
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert res.returncode == 0, res.stderr
        assert res.stdout == "ok\n"

        daemon.terminate()
        assert daemon.wait(timeout=5) == 0
