from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from memgate import _cgroup, _launch

M = 1 << 20

_DESC_TERM_SCRIPT = (
    "import pathlib, signal, sys, time\n"
    "ready, marker, events = map(pathlib.Path, sys.argv[1:4])\n"
    "def on_term(_s, _f):\n"
    "    marker.write_text('term\\n')\n"
    "    events.write_text('populated 0\\n')\n"
    "    sys.exit(0)\n"
    "signal.signal(signal.SIGTERM, on_term)\n"
    "ready.write_text('1')\n"
    "time.sleep(10)\n"
)

_CHILD_COUNT_SCRIPT = (
    "import pathlib, signal, sys, time\n"
    "ready, count_file = map(pathlib.Path, sys.argv[1:3])\n"
    "hits = [0]\n"
    "def on_term(_s, _f):\n"
    "    hits[0] += 1\n"
    "signal.signal(signal.SIGTERM, on_term)\n"
    "ready.write_text('1')\n"
    "deadline = time.monotonic() + 10\n"
    "while not hits[0] and time.monotonic() < deadline:\n"
    "    time.sleep(0.01)\n"
    "time.sleep(0.05)\n"
    "count_file.write_text(f'{hits[0]}\\n')\n"
    "sys.exit(0)\n"
)

_TERM_MARKER_SCRIPT = (
    "import pathlib, signal, sys, time\n"
    "ready, marker = map(pathlib.Path, sys.argv[1:3])\n"
    "def on_term(_s, _f):\n"
    "    marker.write_text('term\\n')\n"
    "signal.signal(signal.SIGTERM, on_term)\n"
    "ready.write_text('1')\n"
    "time.sleep(10)\n"
)


def unit(n: int) -> str:
    return f"memrun-{n}-{n:08x}.scope"


def test_sigterm_signals_cgroup_descendants_before_kill(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    wait_until: Callable[..., None],
) -> None:
    monkeypatch.setattr(_cgroup, "SLICE", str(tmp_path))
    monkeypatch.setattr(_launch, "TERM_GRACE", 0.5)

    u1 = unit(20)
    scope1 = tmp_path / u1
    scope1.mkdir()
    events1 = scope1 / "cgroup.events"
    kill1 = scope1 / "cgroup.kill"
    events1.write_text("populated 1\n")
    kill1.write_text("")
    d1_ready, d1_marker = tmp_path / "d1.ready", tmp_path / "d1.term"
    c1_ready, c1_count = tmp_path / "c1.ready", tmp_path / "c1.count"
    desc1 = subprocess.Popen(
        [
            sys.executable,
            "-c",
            _DESC_TERM_SCRIPT,
            str(d1_ready),
            str(d1_marker),
            str(events1),
        ],
        start_new_session=True,
    )
    child1 = subprocess.Popen(
        [sys.executable, "-c", _CHILD_COUNT_SCRIPT, str(c1_ready), str(c1_count)]
    )
    try:
        wait_until(d1_ready.exists)
        wait_until(c1_ready.exists)
        (scope1 / "cgroup.procs").write_text(f"{child1.pid}\n{desc1.pid}\n")
        rc = _launch.wait_child(child1, u1, terminated=[True], job_only=False)
        assert rc == -signal.SIGTERM
        assert desc1.wait(timeout=2) == 0
        assert d1_marker.read_text() == "term\n"
        assert c1_count.read_text() == "1\n"
        assert kill1.read_text() == ""
    finally:
        for p in (child1, desc1):
            if p.poll() is None:
                p.kill()
            p.wait()

    u2 = unit(21)
    scope2 = tmp_path / u2
    job2, keep2 = scope2 / "job", scope2 / "keep"
    job2.mkdir(parents=True)
    keep2.mkdir(parents=True)
    events2 = job2 / "cgroup.events"
    kill2 = job2 / "cgroup.kill"
    events2.write_text("populated 1\n")
    kill2.write_text("")
    d2_ready, d2_marker = tmp_path / "d2.ready", tmp_path / "d2.term"
    c2_ready, c2_count = tmp_path / "c2.ready", tmp_path / "c2.count"
    k2_ready, k2_marker = tmp_path / "k2.ready", tmp_path / "k2.term"
    desc2 = subprocess.Popen(
        [
            sys.executable,
            "-c",
            _DESC_TERM_SCRIPT,
            str(d2_ready),
            str(d2_marker),
            str(events2),
        ],
        start_new_session=True,
    )
    child2 = subprocess.Popen(
        [sys.executable, "-c", _CHILD_COUNT_SCRIPT, str(c2_ready), str(c2_count)]
    )
    keeper2 = subprocess.Popen(
        [sys.executable, "-c", _TERM_MARKER_SCRIPT, str(k2_ready), str(k2_marker)],
        start_new_session=True,
    )
    try:
        wait_until(d2_ready.exists)
        wait_until(c2_ready.exists)
        wait_until(k2_ready.exists)
        (job2 / "cgroup.procs").write_text(f"{child2.pid}\n{desc2.pid}\n")
        (keep2 / "cgroup.procs").write_text(f"{keeper2.pid}\n")
        rc = _launch.wait_child(child2, u2, terminated=[True], job_only=True)
        assert rc == -signal.SIGTERM
        assert desc2.wait(timeout=2) == 0
        assert d2_marker.read_text() == "term\n"
        assert c2_count.read_text() == "1\n"
        assert kill2.read_text() == ""
        assert keeper2.poll() is None
        assert not k2_marker.exists()
    finally:
        for p in (child2, desc2, keeper2):
            if p.poll() is None:
                p.kill()
            p.wait()


def test_wait_child_empty_unit_never_targets_slice(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    wait_until: Callable[..., None],
    term_stub_proc: Callable[..., Any],
) -> None:
    monkeypatch.setattr(_cgroup, "SLICE", str(tmp_path))
    slice_events = tmp_path / "cgroup.events"
    slice_kill = tmp_path / "cgroup.kill"
    slice_events.write_text("populated 1\n")
    slice_kill.write_text("")
    (tmp_path / "memory.events").write_text("oom_kill 1\n")
    (tmp_path / "memory.peak").write_text("999\n")

    sib_ready, sib_marker = tmp_path / "sib.ready", tmp_path / "sib.term"
    sibling = subprocess.Popen(
        [sys.executable, "-c", _TERM_MARKER_SCRIPT, str(sib_ready), str(sib_marker)],
        start_new_session=True,
    )
    try:
        wait_until(sib_ready.exists)
        (tmp_path / "cgroup.procs").write_text(f"{sibling.pid}\n")

        monkeypatch.setattr(signal, "sigtimedwait", lambda _s, _t: None)
        monkeypatch.setattr(_launch, "TERM_GRACE", 0.02)
        for job_only in (False, True):
            p: Any = term_stub_proc(exit_on_term=False)
            assert (
                _launch.wait_child(p, terminated=[True], job_only=job_only)
                == -signal.SIGTERM
            )
            assert p.sent == [signal.SIGTERM] and p.killed
            assert slice_kill.read_text() == ""
            assert not sib_marker.exists()

        monkeypatch.setattr(_launch, "TERM_GRACE", 2.0)
        p_fast: Any = term_stub_proc(exit_on_term=True)
        t0 = time.monotonic()
        assert _launch.wait_child(p_fast, terminated=[True]) == -signal.SIGTERM
        assert time.monotonic() - t0 < 0.5
        assert slice_kill.read_text() == ""
        assert not sib_marker.exists()

        for bad in ("", ".", "..", "../other"):
            assert _cgroup.Scope.parse(bad) is None
    finally:
        if sibling.poll() is None:
            sibling.kill()
        sibling.wait()


def test_wait_child_preserves_pending_sigterm_in_finally_drain(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    signal_start_popen: Callable[..., Any],
) -> None:
    class RaceExitProc:
        def __init__(self) -> None:
            self.sent = False

        def poll(self) -> int:
            if not self.sent:
                self.sent = True
                os.kill(os.getpid(), signal.SIGTERM)
            return 0

    monkeypatch.setattr(_cgroup, "SLICE", str(tmp_path))
    monkeypatch.setattr(subprocess, "Popen", signal_start_popen(RaceExitProc))
    monkeypatch.setattr(_launch, "systemctl", lambda *_a: "success\n")

    u = unit(65)
    (tmp_path / u / "job").mkdir(parents=True)
    (tmp_path / u / "job" / "memory.peak").write_text("1048576\n")
    stats = tmp_path / "pending-term.json"

    rc = _launch.launch(64 * M, u, ["true"], stats_file=str(stats))
    assert rc == 143
    assert json.loads(stats.read_text())["returncode"] == 143


def test_wait_child_and_launch_handle_inherited_sigchld_ign(tmp_path: Path) -> None:
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    script = (
        "import signal, subprocess, sys\n"
        "from memgate import _cgroup, _launch\n"
        "signal.signal(signal.SIGCHLD, signal.SIG_IGN)\n"
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(0.05)'])\n"
        "assert _launch.wait_child(p) == 0\n"
        "signal.signal(signal.SIGCHLD, signal.SIG_IGN)\n"
        "_cgroup.SLICE = sys.argv[1]\n"
        "_launch.systemctl = lambda *_a: 'success\\n'\n"
        "real_popen = subprocess.Popen\n"
        "subprocess.Popen = lambda _cmd, **kw: real_popen("
        "[sys.executable, '-c', 'import sys; sys.exit(7)'])\n"
        "assert _launch.launch(64 << 20, 'memrun-66-00000042.scope', ['true']) == 7\n"
    )
    env = {**os.environ, "PYTHONPATH": src_dir}
    res = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path)],
        check=False,
        env=env,
        capture_output=True,
        text=True,
        timeout=3,
    )
    assert res.returncode == 0, res.stderr
