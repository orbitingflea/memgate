from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from memgate import memrun

M = 1 << 20


def unit(n: int) -> str:
    return f"memrun-{n}-{n:08x}.scope"


def test_cgroup_memory_peak(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(memrun, "SLICE", str(tmp_path))
    u = unit(10)
    assert memrun.cgroup_memory_peak(u) is None
    scope = tmp_path / u
    scope.mkdir()
    (scope / "memory.peak").write_text("12345678\n")
    assert memrun.cgroup_memory_peak(u) == 12345678
    job = scope / "job"
    job.mkdir()
    (job / "memory.peak").write_text("87654321\n")
    assert memrun.cgroup_memory_peak(u) == 87654321
    (job / "memory.peak").write_text("not-a-number\n")
    assert memrun.cgroup_memory_peak(u) == 12345678
    (scope / "memory.peak").write_text("not-a-number\n")
    assert memrun.cgroup_memory_peak(u) is None


def test_launch_stats_file_normal_and_oom(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    signal_start_popen: Callable[..., Any],
) -> None:
    monkeypatch.setattr(memrun, "SLICE", str(tmp_path))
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

    monkeypatch.setattr(memrun, "systemctl", fake_systemctl)

    scope1 = tmp_path / unit(11) / "job"
    scope1.mkdir(parents=True)
    (scope1 / "memory.peak").write_text("4194304\n")
    stats1 = tmp_path / "stats-ok.json"
    monkeypatch.setattr(memrun, "wait_child", lambda _p, *_a, **_kw: 0)
    assert memrun.launch(64 * M, unit(11), ["true"], stats_file=str(stats1)) == 0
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
    monkeypatch.setattr(memrun, "wait_child", lambda _p, *_a, **_kw: -signal.SIGKILL)
    assert memrun.launch(32 * M, unit(12), ["sh"], stats_file=str(stats2)) == 99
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
    monkeypatch.setattr(memrun, "wait_child", lambda _p, *_a, **_kw: 1)
    assert memrun.launch(32 * M, unit(15), ["sh"], stats_file=str(stats3)) == 125
    assert not stats3.exists()


def test_launch_stats_exec_failure_not_started_and_zero_fd_leak(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    slice_dir = tmp_path / "memgate.slice"
    slice_dir.mkdir()
    monkeypatch.setattr(memrun, "SLICE", str(slice_dir))
    monkeypatch.setattr(memrun, "systemctl", lambda *_a: "success\n")

    real_popen = subprocess.Popen

    def make_fake_popen(u: str) -> Any:
        scope = slice_dir / u
        scope.mkdir(exist_ok=True)
        proc_cg = tmp_path / f"{u}.cgroup"
        proc_cg.write_text(f"0::/memgate.slice/{u}\n")

        def fake_popen(cmd: Any, **kw: Any) -> subprocess.Popen[bytes]:
            idx = list(cmd).index("--")
            guard_cmd = [
                (
                    arg.replace("/proc/self/cgroup", str(proc_cg)).replace(
                        "/sys/fs/cgroup", str(tmp_path)
                    )
                    if isinstance(arg, str)
                    else arg
                )
                for arg in cmd[idx + 1 :]
            ]
            return real_popen(guard_cmd, **kw)

        return fake_popen

    u1 = unit(40)
    monkeypatch.setattr(subprocess, "Popen", make_fake_popen(u1))
    stats1 = tmp_path / "missing-stats.json"
    rc1 = memrun.launch(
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
    rc2 = memrun.launch(64 * M, u2, [str(non_exec)], stats_file=str(stats2))
    assert rc2 == 126
    assert not stats2.exists()

    u3 = unit(42)
    monkeypatch.setattr(subprocess, "Popen", make_fake_popen(u3))
    stats3 = tmp_path / "started-127-stats.json"
    rc3 = memrun.launch(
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
        rc4 = memrun.launch(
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
