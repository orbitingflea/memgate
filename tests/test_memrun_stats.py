from __future__ import annotations

import errno
import json
import os
import signal
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from memgate import _cgroup, _launch

M = 1 << 20

_GUARD_RUNNER = (
    "import importlib.util, sys; "
    "spec = importlib.util.spec_from_file_location('_guard', sys.argv[1]); "
    "assert spec and spec.loader; "
    "mod = importlib.util.module_from_spec(spec); "
    "spec.loader.exec_module(mod); "
    "mod.run(sys.argv[4:], proc_cgroup=sys.argv[2], cgroup_root=sys.argv[3])"
)


def unit(n: int) -> str:
    return f"memrun-{n}-{n:08x}.scope"


def test_launch_stats_file_normal_and_oom(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    signal_start_popen: Callable[..., Any],
) -> None:
    monkeypatch.setattr(_cgroup, "SLICE", str(tmp_path))
    monkeypatch.setattr(subprocess, "Popen", signal_start_popen())

    def fake_systemctl(*args: str) -> str:
        if args[:1] == ("stop",):
            for rel in ("job/memory.peak", "memory.peak"):
                peak = tmp_path / args[1] / rel
                if peak.exists():
                    peak.unlink()
        if args[:1] == ("show",):
            return "oom-kill\n" if args[-1] == unit(12) else "success\n"
        return ""

    monkeypatch.setattr(_launch, "systemctl", fake_systemctl)

    scope1 = tmp_path / unit(11) / "job"
    scope1.mkdir(parents=True)
    (scope1 / "memory.peak").write_text("4194304\n")
    stats1 = tmp_path / "stats-ok.json"
    monkeypatch.setattr(_launch, "wait_child", lambda _p, *_a, **_kw: 0)
    assert _launch.launch(64 * M, unit(11), ["true"], stats_file=str(stats1)) == 0
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == ""
    assert json.loads(stats1.read_text()) == {
        "unit": unit(11),
        "claim_bytes": 64 * M,
        "peak_bytes": 4194304,
        "oom_killed": False,
        "returncode": 0,
    }

    scope2 = tmp_path / unit(12) / "job"
    scope2.mkdir(parents=True)
    (scope2 / "memory.peak").write_text("33554432\n")
    (scope2 / "memory.events").write_text("oom_kill 1\n")
    stats2 = tmp_path / "stats-oom.json"
    monkeypatch.setattr(_launch, "wait_child", lambda _p, *_a, **_kw: -signal.SIGKILL)
    assert _launch.launch(32 * M, unit(12), ["sh"], stats_file=str(stats2)) == 99
    assert json.loads(stats2.read_text()) == {
        "unit": unit(12),
        "claim_bytes": 32 * M,
        "peak_bytes": 33554432,
        "oom_killed": True,
        "returncode": 99,
    }

    class FakeProc:
        def poll(self) -> int:
            return 0

    monkeypatch.setattr(subprocess, "Popen", lambda *_a, **_kw: FakeProc())
    stats3 = tmp_path / "stats-not-started.json"
    monkeypatch.setattr(_launch, "wait_child", lambda _p, *_a, **_kw: 1)
    assert _launch.launch(32 * M, unit(15), ["sh"], stats_file=str(stats3)) == 125
    assert not stats3.exists()


def test_launch_stats_exec_failure_not_started_and_zero_fd_leak(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    slice_dir = tmp_path / "memgate.slice"
    slice_dir.mkdir()
    monkeypatch.setattr(_cgroup, "SLICE", str(slice_dir))
    monkeypatch.setattr(_launch, "systemctl", lambda *_a: "success\n")

    real_popen = subprocess.Popen

    def make_fake_popen(u: str) -> Any:
        scope = slice_dir / u
        scope.mkdir(exist_ok=True)
        proc_cg = tmp_path / f"{u}.cgroup"
        proc_cg.write_text(f"0::/memgate.slice/{u}\n")

        def fake_popen(cmd: Any, **kw: Any) -> subprocess.Popen[bytes]:
            idx = list(cmd).index("--")
            guard_cmd = list(cmd[idx + 1 :])
            assert guard_cmd[:4] == [sys.executable, "-I", "-S", _launch.GUARD_PATH]
            harness_cmd = [
                sys.executable,
                "-I",
                "-S",
                "-c",
                _GUARD_RUNNER,
                _launch.GUARD_PATH,
                str(proc_cg),
                str(tmp_path),
                *guard_cmd[4:],
            ]
            return real_popen(harness_cmd, **kw)

        return fake_popen

    u1 = unit(40)
    monkeypatch.setattr(subprocess, "Popen", make_fake_popen(u1))
    stats1 = tmp_path / "missing-stats.json"
    rc1 = _launch.launch(
        64 * M,
        u1,
        ["/nonexistent/memgate-missing-binary"],
        stats_file=str(stats1),
    )
    assert rc1 == 127
    assert not stats1.exists()

    u2 = unit(41)
    monkeypatch.setattr(subprocess, "Popen", make_fake_popen(u2))
    non_exec = tmp_path / "not-executable"
    non_exec.write_text("plain text\n")
    non_exec.chmod(0o644)
    stats2 = tmp_path / "noexec-stats.json"
    rc2 = _launch.launch(64 * M, u2, [str(non_exec)], stats_file=str(stats2))
    assert rc2 == 126
    assert not stats2.exists()

    u3 = unit(42)
    monkeypatch.setattr(subprocess, "Popen", make_fake_popen(u3))
    stats3 = tmp_path / "started-127-stats.json"
    rc3 = _launch.launch(
        64 * M,
        u3,
        [sys.executable, "-c", "import sys; sys.exit(127)"],
        stats_file=str(stats3),
    )
    assert rc3 == 127
    assert json.loads(stats3.read_text())["returncode"] == 127

    u4 = unit(43)
    monkeypatch.setattr(subprocess, "Popen", make_fake_popen(u4))
    stats4 = tmp_path / "fd-leak-stats.json"
    fd_out = tmp_path / "child-fds.json"
    extra_r, extra_w = os.pipe()
    try:
        fd_probe = (
            "import json, os, sys; "
            "fds = []; "
            "max_fd = int(sys.argv[2]); "
            "\nfor fd in range(max_fd + 1):\n"
            "    try:\n"
            "        os.fstat(fd)\n"
            "    except OSError:\n"
            "        pass\n"
            "    else:\n"
            "        fds.append(fd)\n"
            "open(sys.argv[1], 'w').write(json.dumps(fds))"
        )
        rc4 = _launch.launch(
            64 * M,
            u4,
            [sys.executable, "-c", fd_probe, str(fd_out), str(max(extra_r, 64))],
            stats_file=str(stats4),
            pass_fds=(extra_r,),
        )
        assert rc4 == 0
        assert json.loads(fd_out.read_text()) == [0, 1, 2, extra_r]
        assert json.loads(stats4.read_text())["returncode"] == 0
    finally:
        os.close(extra_r)
        os.close(extra_w)

    u5 = unit(44)
    monkeypatch.setattr(subprocess, "Popen", make_fake_popen(u5))
    stats5 = tmp_path / "empty-argv0-stats.json"
    rc5 = _launch.launch(64 * M, u5, [""], stats_file=str(stats5))
    assert rc5 == 126
    assert not stats5.exists()


def test_launch_stats_ignores_keep_oom_when_job_oom_is_zero(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    signal_start_popen: Callable[..., Any],
) -> None:
    monkeypatch.setattr(_cgroup, "SLICE", str(tmp_path))
    monkeypatch.setattr(subprocess, "Popen", signal_start_popen())
    monkeypatch.setattr(_launch, "wait_child", lambda _p, *_a, **_kw: 0)
    monkeypatch.setattr(_launch, "systemctl", lambda *_a: "success\n")

    u = unit(45)
    scope_dir = tmp_path / u
    job_dir = scope_dir / "job"
    job_dir.mkdir(parents=True)
    (scope_dir / "memory.events").write_text("oom_kill 1\n")
    (job_dir / "memory.events").write_text("oom_kill 0\n")
    (job_dir / "memory.peak").write_text("1048576\n")
    stats = tmp_path / "keep-oom-stats.json"

    rc = _launch.launch(64 * M, u, ["true"], stats_file=str(stats))
    assert rc == 0
    assert json.loads(stats.read_text()) == {
        "unit": u,
        "claim_bytes": 64 * M,
        "peak_bytes": 1048576,
        "oom_killed": False,
        "returncode": 0,
    }


def test_launch_closes_first_pipe_when_second_pipe_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    real_pipe = os.pipe
    opened: list[tuple[int, int]] = []

    def flaky_pipe() -> tuple[int, int]:
        if not opened:
            pair = real_pipe()
            opened.append(pair)
            return pair
        raise OSError(errno.EMFILE, "Too many open files")

    monkeypatch.setattr(os, "pipe", flaky_pipe)
    try:
        with pytest.raises(SystemExit) as exc:
            _launch.launch(
                64 * M,
                unit(46),
                ["true"],
                stats_file=str(tmp_path / "pipe-fail.json"),
            )
        assert exc.value.code == 125
        assert len(opened) == 1
        for fd in opened[0]:
            with pytest.raises(OSError) as fd_exc:
                os.fstat(fd)
            assert fd_exc.value.errno == errno.EBADF
    finally:
        for pair in opened:
            for fd in pair:
                try:
                    os.close(fd)
                except OSError:
                    pass
