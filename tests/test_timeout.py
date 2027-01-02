from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from helpers import clean_env, running, wait_until
from test_e2e import _works
from test_wait_timeout import _status, _watchdog_server

from memgate import _proctree


@pytest.fixture(scope="module", params=["systemd", "watchdog"])
def enforcer(request: pytest.FixtureRequest) -> str:
    if (
        request.param == "systemd"
        and "CI" not in os.environ
        and not _works("systemd-run", "--user", "--scope", "--quiet", "true")
    ):
        pytest.skip("needs a systemd user manager")
    return request.param


@pytest.fixture(scope="module")
def sock(enforcer: str, tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    path = str(tmp_path_factory.mktemp("timeout-e2e") / "s")
    opts = ["--watchdog"] if enforcer == "watchdog" else []
    cmd = [sys.executable, "-m", "memgate.memgated", "--reserve", "0%", *opts]
    with running(
        [*cmd, "--socket", path],
        env=clean_env(),
        stdout=subprocess.PIPE,
    ) as daemon:
        assert daemon.stdout is not None and daemon.stdout.readline()
        yield path
        daemon.terminate()
        assert daemon.wait(timeout=5) == 0


@pytest.mark.parametrize("mode", ["plain", "stats"])
def test_timeout_terminates_polite_and_deaf_descendants(
    sock: str, enforcer: str, mode: str, tmp_path: Path
) -> None:
    stats = tmp_path / "stats.json" if mode == "stats" else None
    ready, deaf_pid, term = (tmp_path / n for n in ("ready", "deaf.pid", "term"))
    deaf_script = (
        'trap "" TERM; '
        'echo $$ > "$1.tmp" && mv "$1.tmp" "$1"; '
        "while :; do sleep 0.05; done"
    )
    script = 'trap \'touch "$1"; exit\' TERM; touch "$2"; while :; do sleep 0.05; done'
    wrapper = 'sh -c "$1" sh "$2" "$3" & ' 'setsid sh -c "$4" sh "$5" & ' "wait"
    stats_opts = ("--stats-file", str(stats)) if stats else ()
    argv = [
        sys.executable,
        "-m",
        "memgate.memrun",
        "--socket",
        sock,
        "--quiet",
        "--mem",
        "64M",
        "--timeout",
        "0.4s",
        *stats_opts,
        "--",
        "sh",
        "-c",
        wrapper,
        "sh",
        script,
        str(term),
        str(ready),
        deaf_script,
        str(deaf_pid),
    ]
    with running(
        argv,
        env=clean_env(),
        text=True,
        start_new_session=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proc:
        wait_until(lambda: ready.exists() and deaf_pid.exists())
        pid = int(deaf_pid.read_text().strip())
        assert pid != proc.pid and os.getsid(pid) == pid
        live = _proctree.processes()
        assert pid in live and not live[pid].zombie
        _, err = proc.communicate(timeout=20)
        assert proc.returncode == 124
        assert "job timed out after 0.4s" in err
        assert term.exists()

    procs = _proctree.processes()
    assert pid not in procs or procs[pid].zombie
    if enforcer == "systemd":
        cmd = ["systemctl", "--user", "list-units", "--all", "--plain", "--no-legend"]
        units = subprocess.check_output([*cmd, f"memrun-{proc.pid}-*"], text=True)
        assert units == ""
    if stats:
        data = json.loads(stats.read_text())
        assert data["returncode"] == 124
        assert data["timed_out"] is True
        assert data["oom_killed"] is False
        assert data["peak_bytes"] > 0


def test_timeout_preserves_command_exit_124_before_deadline(
    sock: str, tmp_path: Path
) -> None:
    stats = tmp_path / "stats.json"
    res = subprocess.run(
        [
            sys.executable,
            "-m",
            "memgate.memrun",
            "--socket",
            sock,
            "--quiet",
            "--mem",
            "64M",
            "--timeout",
            "10s",
            "--stats-file",
            str(stats),
            "--",
            "sh",
            "-c",
            "exit 124",
        ],
        env=clean_env(),
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert res.returncode == 124
    assert "job timed out" not in res.stderr
    data = json.loads(stats.read_text())
    assert data["returncode"] == 124
    assert data["timed_out"] is False
    assert data["oom_killed"] is False


def test_timeout_excludes_queue_wait_time(tmp_path: Path) -> None:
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
            env=clean_env(),
            text=True,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as holder:
            assert holder.stdout is not None and holder.stdout.readline() == "up\n"

            stats = tmp_path / "stats.json"
            waiter_cmd = [
                sys.executable,
                "-m",
                "memgate.memrun",
                "--socket",
                sock,
                "--quiet",
                "--mem",
                "200M",
                "--name",
                "waiter",
                "--wait-timeout",
                "10s",
                "--timeout",
                "0.8s",
                "--stats-file",
                str(stats),
                "--",
                sys.executable,
                "-c",
                "import time; time.sleep(0.15); print('done')",
            ]
            with running(
                waiter_cmd,
                env=clean_env(),
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ) as waiter:
                wait_until(
                    lambda: any(j["name"] == "waiter" for j in _status(sock)["queued"])
                )
                time.sleep(1.0)
                assert holder.stdin is not None
                holder.stdin.write("go\n")
                holder.stdin.flush()
                holder.stdin.close()

                out, err = waiter.communicate(timeout=10)
                assert waiter.returncode == 0, err
                assert out == "done\n"
                assert holder.wait(timeout=10) == 0

            data = json.loads(stats.read_text())
            assert data["returncode"] == 0
            assert data["timed_out"] is False
            assert data["oom_killed"] is False
