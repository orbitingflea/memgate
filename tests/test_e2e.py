from __future__ import annotations

import contextlib
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from helpers import SRC, running

HOG = "import time\nb = bytearray(200 << 20)\n"
HOG += "for i in range(0, len(b), 4096): b[i] = 1\ntime.sleep(60)\n"
Memrun = Callable[..., "subprocess.Popen[str]"]


def _works(*probe: str) -> bool:
    try:
        proc = subprocess.run(probe, check=False, capture_output=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


systemd_only = pytest.mark.parametrize("enforcer", ["systemd"], indirect=True)


def _env() -> dict[str, str]:
    return {**os.environ, "PYTHONPATH": SRC}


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
    path = str(tmp_path_factory.mktemp("e2e") / "s")
    opts = ["--watchdog"] if enforcer == "watchdog" else []
    cmd = [sys.executable, "-m", "memgate.memgated", "--reserve", "0%", *opts]
    with running(
        [*cmd, "--socket", path],
        env=_env(),
        stdout=subprocess.PIPE,
    ) as daemon:
        assert daemon.stdout is not None and daemon.stdout.readline()
        yield path
        daemon.terminate()
        assert daemon.wait(timeout=5) == 0
    assert not os.path.exists(path)


@pytest.fixture
def mode() -> str:
    return "stats"


@pytest.fixture
def stats(mode: str, tmp_path: Path) -> Path | None:
    return tmp_path / "stats.json" if mode == "stats" else None


@pytest.fixture
def memrun(sock: str, stats: Path | None) -> Iterator[Memrun]:
    procs = contextlib.ExitStack()

    def _start(*cmd: object, opts: tuple[str, ...] = (), **kw: Any) -> Any:
        stats_opts = ("--stats-file", str(stats)) if stats else ()
        argv = [sys.executable, "-m", "memgate.memrun", "--socket", sock, "--quiet"]
        argv += ["--mem", "64M", *stats_opts, *opts, "--", *map(str, cmd)]
        defaults: dict[str, Any] = {
            "env": _env(),
            "text": True,
            "start_new_session": True,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
        }
        return procs.enter_context(running(argv, **{**defaults, **kw}))

    with procs:
        yield _start


def _shim(tmp_path: Path, name: str, body: str) -> dict[str, str]:
    shim = tmp_path / "bin" / name
    shim.parent.mkdir()
    shim.write_text(f"#!/bin/sh\n{body}\n")
    shim.chmod(0o755)
    return {**_env(), "PATH": f"{shim.parent}:{os.environ['PATH']}"}


def _wait_for(path: Path) -> None:
    deadline = time.monotonic() + 10
    while not path.exists():
        assert time.monotonic() < deadline, f"{path} never appeared"
        time.sleep(0.01)


def _psi_readable() -> bool:
    try:
        with open("/proc/pressure/memory") as f:
            return bool(f.read())
    except OSError:
        return False


def _assert_cgroup_stats(
    data: dict[str, Any], enforcer: str, *, min_max_events: int = 0
) -> None:
    if enforcer == "systemd":
        assert isinstance(data["memory_max_events"], int)
        assert data["memory_max_events"] >= min_max_events
        if _psi_readable():
            assert isinstance(data["pressure_some_us"], int)
            assert isinstance(data["pressure_full_us"], int)
            assert data["pressure_some_us"] >= 0
            assert data["pressure_full_us"] >= 0
    else:
        assert data["memory_max_events"] is None
        assert data["pressure_some_us"] is None
        assert data["pressure_full_us"] is None


@pytest.mark.parametrize(
    ("mode", "script", "code"),
    [
        ("stats", "exit 125", 125),
        ("plain", "kill -KILL $$", 137),
        ("stats", "kill -KILL $$", 137),
    ],
)
def test_exit_status(
    memrun: Memrun, stats: Path | None, enforcer: str, script: str, code: int
) -> None:
    assert memrun("sh", "-c", script).wait(timeout=20) == code
    if stats:
        data = json.loads(stats.read_text())
        assert data["returncode"] == code and data["oom_killed"] is False
        assert data["claim_bytes"] == 64 << 20 and 0 < data["peak_bytes"] < 32 << 20
        _assert_cgroup_stats(data, enforcer)


@pytest.mark.parametrize("mode", ["plain", "stats"])
def test_oom(memrun: Memrun, stats: Path | None, enforcer: str) -> None:
    script = 'sleep 60 & "$@"; sleep 60'
    proc = memrun("sh", "-c", script, "sh", sys.executable, "-c", HOG)
    _, err = proc.communicate(timeout=20)
    assert proc.returncode == 99 and "retry with a larger --mem" in err
    if stats:
        data = json.loads(stats.read_text())
        assert data["oom_killed"] is True and data["returncode"] == 99
        limit = 64 if enforcer == "systemd" else 256
        assert 60 << 20 < data["peak_bytes"] <= limit << 20
        _assert_cgroup_stats(data, enforcer, min_max_events=1)


@pytest.mark.parametrize("mode", ["plain", "stats"])
def test_background_oom_after_main_exit(
    memrun: Memrun, stats: Path | None, enforcer: str
) -> None:
    script = '(trap "" TERM; sleep 0.02; exec "$@") & exit 0'
    proc = memrun("sh", "-c", script, "sh", sys.executable, "-c", HOG)
    _, err = proc.communicate(timeout=20)
    assert proc.returncode == 99 and "retry with a larger --mem" in err
    if stats:
        data = json.loads(stats.read_text())
        assert data["oom_killed"] is True and data["returncode"] == 99
        limit = 64 if enforcer == "systemd" else 256
        assert 60 << 20 < data["peak_bytes"] <= limit << 20
        _assert_cgroup_stats(data, enforcer, min_max_events=1)


@systemd_only
@pytest.mark.parametrize("mode", ["plain", "stats"])
@pytest.mark.parametrize(
    ("script", "code"),
    [("exit 0", 0), ("sleep 60 >/dev/null 2>&1 & exit 5", 5), ('exec "$@"', 99)],
)
def test_no_unit_left_behind(memrun: Memrun, script: str, code: int) -> None:
    proc = memrun("sh", "-c", script, "sh", sys.executable, "-c", HOG)
    assert proc.wait(timeout=20) == code
    cmd = ["systemctl", "--user", "list-units", "--all", "--plain", "--no-legend"]
    units = subprocess.check_output([*cmd, f"memrun-{proc.pid}-*"], text=True)
    assert units == ""


def test_exec_matches_shell(memrun: Memrun, tmp_path: Path) -> None:
    script = tmp_path / "no-shebang"
    script.write_text("echo ran $1\n")
    assert memrun(script).wait(timeout=20) == 126
    assert memrun("/nonexistent/command").wait(timeout=20) == 127
    script.chmod(0o755)
    assert memrun(script, "x").communicate(timeout=20)[0] == "ran x\n"


@pytest.mark.parametrize("mode", ["plain", "stats"])
def test_sigterm_reaches_descendants_then_kills(
    memrun: Memrun, stats: Path | None, tmp_path: Path
) -> None:
    ready, deaf, term = (tmp_path / name for name in ("ready", "deaf", "term"))
    loop = "while :; do sleep 0.05; done"
    polite = f"trap 'touch {term}; exit' TERM; touch {ready}; {loop}"
    proc = memrun(
        "sh", "-c", f"({polite}) & (trap '' TERM; touch {deaf}; {loop}) & wait"
    )
    _wait_for(ready)
    _wait_for(deaf)
    proc.terminate()
    proc.communicate(timeout=20)
    assert proc.returncode == 143 and term.exists()
    if stats:
        data = json.loads(stats.read_text())
        assert data["returncode"] == 143 and data["peak_bytes"] > 0


def test_sigterm_handler_can_run_commands(memrun: Memrun, tmp_path: Path) -> None:
    ready, saved = tmp_path / "ready", tmp_path / "saved"
    trap = f"trap 'sleep 0.3 && touch {saved}; exit' TERM"
    proc = memrun("sh", "-c", f"{trap}; touch {ready}; read _", stdin=subprocess.PIPE)
    _wait_for(ready)
    proc.terminate()
    assert proc.wait(timeout=20) == 143 and saved.exists()


@pytest.mark.skipif(
    not _works("sudo", "-n", "true"),
    reason="needs passwordless sudo",
)
def test_sigterm_with_another_users_process(
    memrun: Memrun, stats: Path | None, tmp_path: Path
) -> None:
    assert stats is not None
    ready = tmp_path / "ready"
    script = f"touch {ready}; exec sleep 60"
    proc = memrun("sudo", "-n", "sh", "-c", script)
    _wait_for(ready)
    proc.terminate()
    _, err = proc.communicate(timeout=20)
    assert proc.returncode == 143, err
    assert json.loads(stats.read_text())["returncode"] == 143


@pytest.mark.parametrize("mode", ["plain"])
def test_job_dies_with_a_killed_memrun(memrun: Memrun) -> None:
    proc = memrun("sh", "-c", "setsid sleep 60 & echo up; exec sleep 60")
    assert proc.stdout is not None and proc.stdout.readline() == "up\n"
    proc.kill()
    # The output pipe closes once every process of the job is gone.
    proc.communicate(timeout=20)


@pytest.mark.parametrize("mode", ["plain"])
def test_oom_counts_the_whole_job(memrun: Memrun) -> None:
    code = "import time; b = b'x' * (40 << 20); time.sleep(60)"
    script = 'setsid "$@" & "$@"'
    proc = memrun("sh", "-c", script, "sh", sys.executable, "-c", code)
    proc.communicate(timeout=20)
    assert proc.returncode == 99


@pytest.mark.parametrize("mode", ["plain", "stats"])
def test_oom_with_a_closed_stderr(memrun: Memrun, stats: Path | None) -> None:
    r, w = os.pipe()
    os.close(r)
    proc = memrun(sys.executable, "-c", HOG, stderr=w)
    os.close(w)
    proc.communicate(timeout=20)
    assert proc.returncode == 99
    if stats:
        assert json.loads(stats.read_text())["oom_killed"] is True


@pytest.mark.parametrize("mode", ["plain", "stats"])
def test_closed_stdio_preserves_exit_code(sock: str, stats: Path | None) -> None:
    stats_opts = ["--stats-file", str(stats)] if stats else []
    cmd = [
        "/bin/sh",
        "-c",
        'exec "$@" >&- 2>&-',
        "sh",
        sys.executable,
        "-m",
        "memgate.memrun",
        "--socket",
        sock,
        "--quiet",
        "--mem",
        "64M",
        *stats_opts,
        "--",
        "sh",
        "-c",
        "exit 7",
    ]
    with running(cmd, env=_env(), start_new_session=True) as proc:
        assert proc.wait(timeout=20) == 7
    if stats:
        assert json.loads(stats.read_text())["returncode"] == 7


def test_group_sigterm_keeps_stats(
    memrun: Memrun, stats: Path | None, tmp_path: Path
) -> None:
    assert stats is not None
    ready = tmp_path / "ready"
    proc = memrun("sh", "-c", f"touch {ready}; sleep 60")
    _wait_for(ready)
    os.killpg(proc.pid, signal.SIGTERM)
    assert proc.wait(timeout=20) == 143
    assert json.loads(stats.read_text())["peak_bytes"] > 0


@pytest.mark.parametrize("mode", ["plain"])
def test_sigint_is_forwarded(memrun: Memrun, tmp_path: Path) -> None:
    ready = tmp_path / "ready"
    code = (
        "import pathlib, sys, time\n"
        "try:\n"
        "    pathlib.Path(sys.argv[1]).touch(); time.sleep(60)\n"
        "except KeyboardInterrupt:\n"
        "    sys.exit(5)\n"
    )
    proc = memrun(sys.executable, "-c", code, ready)
    _wait_for(ready)
    proc.send_signal(signal.SIGINT)
    assert proc.wait(timeout=20) == 5


def test_leftover_processes_are_killed(memrun: Memrun, tmp_path: Path) -> None:
    ready = tmp_path / "ready"
    script = f"(trap '' TERM; touch {ready}; while :; do sleep 0.1; done) & "
    script += f"while ! [ -e {ready} ]; do sleep 0.01; done; exit 3"
    proc = memrun("setsid", "sh", "-c", script)
    assert proc.communicate(timeout=10)[0] == "" and proc.returncode == 3


@systemd_only
@pytest.mark.parametrize(("sig", "code"), [("TERM", 143), ("INT", 4)])
def test_signal_during_teardown(
    memrun: Memrun, stats: Path | None, tmp_path: Path, sig: str, code: int
) -> None:
    assert stats is not None
    systemctl = shutil.which("systemctl")
    env = _shim(tmp_path, "systemctl", f'kill -{sig} $PPID; exec {systemctl} "$@"')
    assert memrun("sh", "-c", "exit 4", env=env).wait(timeout=20) == code
    assert json.loads(stats.read_text())["returncode"] == code


@systemd_only
@pytest.mark.parametrize(
    ("mode", "shim"),
    [
        ("stats", "exit 1"),
        ("plain", 'while [ "$1" != -- ]; do shift; done; shift; exec "$@"'),
    ],
)
def test_command_never_runs_outside_its_scope(
    memrun: Memrun, stats: Path | None, tmp_path: Path, shim: str
) -> None:
    ran = tmp_path / "ran"
    proc = memrun("touch", ran, env=_shim(tmp_path, "systemd-run", shim))
    assert proc.wait(timeout=20) == 125 and not ran.exists()
    if stats:
        assert not stats.exists()


@pytest.mark.parametrize("mode", ["plain"])
def test_inherited_ignored_sigchld(memrun: Memrun) -> None:
    prev = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    try:
        proc = memrun("sh", "-c", "exit 6", restore_signals=False)
    finally:
        signal.signal(signal.SIGCHLD, prev)
    assert proc.wait(timeout=20) == 6


def test_command_sees_no_extra_children_or_fds(memrun: Memrun) -> None:
    code = (
        "import os\n"
        "try: os.waitpid(-1, os.WNOHANG); print('child')\n"
        "except ChildProcessError: print('none')\n"
        "fds = map(int, os.listdir('/proc/self/fd'))\n"
        "print(sorted(fd for fd in fds if os.path.exists(f'/proc/self/fd/{fd}')))\n"
    )
    r, w = os.pipe()
    with os.fdopen(r), os.fdopen(w, "w"):
        opts = ("--pass-fd", str(r))
        proc = memrun(sys.executable, "-c", code, opts=opts, pass_fds=(r, w))
        out, err = proc.communicate(timeout=20)
        assert out == f"none\n{[0, 1, 2, r]}\n", err


@pytest.mark.parametrize("mode", ["plain", "stats"])
def test_environment_and_nesting(
    memrun: Memrun, stats: Path | None, tmp_path: Path
) -> None:
    env = {k: v for k, v in _env().items() if not k.startswith(("LC_", "LANG"))}
    env["PYTHONCOERCECLOCALE"] = "0"
    names = ("cg", "claim", "unit", "parent", "split")
    env |= {name: "mine" for name in names}
    out, _ = memrun("env", env=env).communicate(timeout=20)
    assert "LC_CTYPE" not in out and "MEMRUN_JOB=memrun-" in out
    assert {f"{name}=mine" for name in names} <= set(out.splitlines())
    script = tmp_path / "no-shebang"
    script.write_text('echo "$MEMRUN_JOB"\n')
    script.chmod(0o755)
    nested = [sys.executable, "-m", "memgate.memrun", "--mem", "4T", "--"]
    inner, err = memrun(*nested, script).communicate(timeout=20)
    assert inner.startswith("memrun-"), err
    if stats:
        inner_stats = tmp_path / "inner.json"
        nested = [*nested[:-1], "--stats-file", str(inner_stats), "--"]
        assert memrun(*nested, "true").wait(timeout=20) == 0
        assert not inner_stats.exists()


@systemd_only
@pytest.mark.parametrize("mode", ["plain", "stats"])
def test_daemon_restart_recovers_running_scope(
    enforcer: str, mode: str, tmp_path: Path
) -> None:
    assert enforcer == "systemd"
    sock1 = str(tmp_path / "s1")
    sock2 = str(tmp_path / "s2")
    ready = tmp_path / "ready"
    release = tmp_path / "release"
    stats = tmp_path / "stats.json" if mode == "stats" else None
    daemon_cmd = [sys.executable, "-m", "memgate.memgated", "--reserve", "0%"]
    with running(
        [*daemon_cmd, "--socket", sock1], env=_env(), stdout=subprocess.PIPE
    ) as d1:
        assert d1.stdout is not None and d1.stdout.readline()
        stats_opts = ("--stats-file", str(stats)) if stats else ()
        script = f"touch {ready}; while ! [ -e {release} ]; do sleep 0.02; done; exit 0"
        run_cmd = [
            sys.executable,
            "-m",
            "memgate.memrun",
            "--socket",
            sock1,
            "--quiet",
            "--mem",
            "64M",
            *stats_opts,
            "--",
            "sh",
            "-c",
            script,
        ]
        with running(run_cmd, env=_env(), start_new_session=True) as job:
            _wait_for(ready)
            d1.terminate()
            assert d1.wait(timeout=10) == 0

            with running(
                [*daemon_cmd, "--socket", sock2], env=_env(), stdout=subprocess.PIPE
            ) as d2:
                assert d2.stdout is not None and d2.stdout.readline()
                out = subprocess.check_output(
                    [
                        sys.executable,
                        "-m",
                        "memgate.memrun",
                        "--socket",
                        sock2,
                        "--status",
                    ],
                    env=_env(),
                    text=True,
                    timeout=10,
                )
                status = json.loads(out)
                prefix = f"memrun-{job.pid}-"
                matches = [
                    s for s in status["surviving"] if s["unit"].startswith(prefix)
                ]
                assert len(matches) == 1 and matches[0]["mem"] == 64 << 20

                release.touch()
                assert job.wait(timeout=20) == 0

                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    out = subprocess.check_output(
                        [
                            sys.executable,
                            "-m",
                            "memgate.memrun",
                            "--socket",
                            sock2,
                            "--status",
                        ],
                        env=_env(),
                        text=True,
                        timeout=10,
                    )
                    surviving = json.loads(out)["surviving"]
                    if not any(s["unit"].startswith(prefix) for s in surviving):
                        break
                    time.sleep(0.05)
                else:
                    pytest.fail("recovered scope was not pruned after job exit")

                d2.terminate()
                assert d2.wait(timeout=10) == 0


@pytest.mark.parametrize("mode", ["plain"])
def test_status_reports_live_used_memory(
    memrun: Memrun, sock: str, tmp_path: Path
) -> None:
    ready, stop = tmp_path / "ready", tmp_path / "stop"
    code = (
        "import pathlib, time\n"
        "b = bytearray(24 << 20)\n"
        "for i in range(0, len(b), 4096): b[i] = 1\n"
        f"pathlib.Path({str(ready)!r}).touch()\n"
        f"while not pathlib.Path({str(stop)!r}).exists(): time.sleep(0.02)\n"
    )
    proc = memrun(sys.executable, "-c", code, opts=("--name", "alloc"))
    try:
        _wait_for(ready)
        cmd = [sys.executable, "-m", "memgate.memrun", "--socket", sock, "--status"]
        raw = subprocess.check_output(cmd, env=_env(), text=True, timeout=10)
        data = json.loads(raw)
        matches = [j for j in data["running"] if j["name"] == "alloc"]
        assert len(matches) == 1
        assert 16 << 20 < matches[0]["used"] <= 64 << 20
        text = subprocess.check_output(
            [*cmd, "--format", "text"], env=_env(), text=True, timeout=10
        )
        assert "/ 64.0 MiB" in text
        prom = subprocess.check_output(
            [*cmd, "--format", "prometheus"], env=_env(), text=True, timeout=10
        )
        metrics = dict(
            line.split()
            for line in prom.splitlines()
            if line and not line.startswith("#")
        )
        assert int(metrics["memgate_memory_claimed_bytes"]) >= 64 << 20
        assert int(metrics["memgate_memory_used_claims_bytes"]) > 16 << 20
    finally:
        stop.touch()
        assert proc.wait(timeout=20) == 0
