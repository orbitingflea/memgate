from __future__ import annotations

import os
from pathlib import Path

import pytest
from helpers import M, write_stat

from memgate import common


def test_parse_sizes() -> None:
    assert common.parse_claim("1.5g") == 1536 * M
    assert common.parse_claim("32MiB") == common.parse_claim("32mb") == 32 * M
    assert common.parse_claim(str(16 * M + 1)) == 16 * M
    for spec in [
        "15M",
        "20000000ib",
        "-1G",
        "inf",
        "nan",
        "1X",
        "",
        "1e9",
        "9" * 400 + "G",
    ]:
        with pytest.raises(ValueError):
            common.parse_claim(spec)
    assert common.parse_reserve("15%", 1000) == 150
    assert common.parse_reserve(" 15% ", 1000) == 150
    assert common.parse_reserve("1M", 2 * M) == M
    for spec in ["100%", "-1%", "nan%", "inf%", "2M", "x"]:
        with pytest.raises(ValueError):
            common.parse_reserve(spec, 2 * M)
    with pytest.raises(ValueError):
        common.parse_reserve("0%", 0)


def test_parse_duration() -> None:
    assert common.parse_duration("0") == 0.0
    assert common.parse_duration("0s") == 0.0
    assert common.parse_duration("0ms") == 0.0
    assert common.parse_duration("500ms") == pytest.approx(0.5)
    assert common.parse_duration("500MS") == pytest.approx(0.5)
    assert common.parse_duration(".5") == pytest.approx(0.5)
    assert common.parse_duration(" 1.5s ") == pytest.approx(1.5)
    assert common.parse_duration("2m") == pytest.approx(120.0)
    assert common.parse_duration("1.5h") == pytest.approx(5400.0)
    assert common.parse_duration("1d") == pytest.approx(86400.0)
    for spec in [
        "",
        " ",
        ".",
        "1.",
        "-1",
        "-5s",
        "inf",
        "nan",
        "1e3",
        "1e3s",
        "9" * 400 + "d",
        "10x",
        "10sec",
        "10 s",
        "1m30s",
    ]:
        with pytest.raises(ValueError):
            common.parse_duration(spec)


def test_mem_limits_cgroup_cap(tmp_path: Path) -> None:
    total, _ = common.mem_limits(str(tmp_path))
    (tmp_path / "memory.max").write_text(f"{16 * M}\n")
    write_stat(tmp_path, M)
    assert common.mem_limits(str(tmp_path)) == (16 * M, 15 * M)
    (tmp_path / "memory.max").write_text("max\n")
    assert common.mem_limits(str(tmp_path))[0] == total


def test_mem_limits_preserves_cap_when_memory_stat_unreadable(
    tmp_path: Path,
) -> None:
    (tmp_path / "memory.max").write_text("1024\n")
    assert common.mem_limits(str(tmp_path)) == (1024, 0)
    (tmp_path / "memory.stat").write_text("active_anon not-a-number\n")
    assert common.mem_limits(str(tmp_path)) == (1024, 0)


def test_mem_limits_walks_cgroup_ancestors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    meminfo = tmp_path / "meminfo"
    meminfo.write_text(f"MemTotal: {1000 * 1024} kB\nMemAvailable: {900 * 1024} kB\n")
    root = tmp_path / "cgroup"
    self_cg = tmp_path / "self_cgroup"
    monkeypatch.setattr(common, "MEMINFO", str(meminfo))
    monkeypatch.setattr(common, "CGROUP_ROOT", str(root))
    monkeypatch.setattr(common, "SELF_CGROUP", str(self_cg))

    outer = root / "kubepods" / "pod1"
    inner = outer / "ctr1"
    inner.mkdir(parents=True)
    (outer / "memory.max").write_text(f"{200 * M}\n")
    write_stat(outer, 160 * M)
    (inner / "memory.max").write_text(f"{100 * M}\n")
    write_stat(inner, 10 * M)
    self_cg.write_text("12:memory:/ignored\n0::/kubepods/pod1/ctr1\n")
    assert common.mem_limits() == (100 * M, 40 * M)

    user_slice = root / "user.slice" / "user-1000.slice"
    user_slice.mkdir(parents=True)
    (root / "user.slice" / "memory.max").write_text("max\n")
    (user_slice / "memory.max").write_text(f"{256 * M}\n")
    write_stat(user_slice, 100 * M)
    missing_slice = user_slice / "user@1000.service" / "memgate.slice"
    assert common.mem_limits(str(missing_slice)) == (256 * M, 156 * M)

    (outer / "memory.stat").unlink()
    assert common.mem_limits(str(inner)) == (100 * M, 0)

    (root / "memory.max").write_text(f"{150 * M}\n")
    write_stat(root, 20 * M)
    for content in ("0::/\n", "0::/../../escape\n", "12:memory:/v1only\n"):
        self_cg.write_text(content)
        assert common.mem_limits() == (150 * M, 130 * M)
    self_cg.unlink()
    assert common.mem_limits() == (150 * M, 130 * M)

    (root / "memory.max").write_text("-1\n")
    assert common.mem_limits() == (1000 * M, 900 * M)


def test_read_non_reclaimable_parsing_edge_cases(tmp_path: Path) -> None:
    stat = tmp_path / "memory.stat"
    stat.write_text(
        "anon 999\n"
        "anon_thp 888\n"
        "kernel_stack 777\n"
        "pagetables 666\n"
        "inactive_file 555\n"
        "file 444\n"
    )
    assert common.read_non_reclaimable(str(tmp_path)) == 0

    stat.write_text(
        "anon 999\n"
        "active_anon 10\n"
        "inactive_anon 20\n"
        "unevictable 30\n"
        "kernel_stack 777\n"
        "kernel 60\n"
        "slab_reclaimable 15\n"
        "sock 45"
    )
    assert common.read_non_reclaimable(str(tmp_path)) == 150

    stat.write_text("kernel_stack 777\nkernel 42\nslab_reclaimable 100\n")
    assert common.read_non_reclaimable(str(tmp_path)) == 0

    stat.write_text("kernel_stack 777\nkernel 42\n")
    assert common.read_non_reclaimable(str(tmp_path)) == 42

    for bad in (
        "active_anon not-a-number\n",
        "sock 12x\n",
        "slab_reclaimable bad\n",
        "kernel\n",
        "kernel \n",
        "kernel",
    ):
        stat.write_text(bad)
        with pytest.raises(ValueError):
            common.read_non_reclaimable(str(tmp_path))


def test_read_bytes_handles_short_reads_and_closes_fd_on_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    stat = tmp_path / "memory.stat"
    stat.write_text(
        "active_anon 100\nfile 999\nkernel 30\nslab_reclaimable 5\nsock 3\n"
    )
    real_read = os.read
    monkeypatch.setattr(os, "read", lambda fd, n: real_read(fd, min(n, 7)))
    assert common.read_non_reclaimable(str(tmp_path)) == 128

    closed: list[int] = []
    real_close = os.close

    def track_close(fd: int) -> None:
        closed.append(fd)
        real_close(fd)

    def fail_read(fd: int, n: int) -> bytes:
        raise OSError("boom")

    monkeypatch.setattr(os, "read", fail_read)
    monkeypatch.setattr(os, "close", track_close)
    with pytest.raises(OSError, match="boom"):
        common.read_non_reclaimable(str(tmp_path))
    assert len(closed) == 1


def test_mem_limits_meminfo_edge_cases(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    meminfo = tmp_path / "meminfo"
    monkeypatch.setattr(common, "MEMINFO", str(meminfo))
    cg = tmp_path / "cg"
    cg.mkdir()

    meminfo.write_text("MemTotal:       100 kB\nMemFree: 10 kB\nMemAvailable:   60 kB")
    assert common.mem_limits(str(cg)) == (100 * 1024, 60 * 1024)

    for bad in (
        "MemFree: 10 kB\nMemAvailable: 60 kB\n",
        "MemTotal: 100 kB\nMemFree: 10 kB\n",
        "MemTotal: bad kB\nMemAvailable: 60 kB\n",
        "MemTotal:extra 100 kB\nMemAvailable: 60 kB\n",
        "XMemTotal: 100 kB\nMemAvailable: 60 kB\n",
        "MemTotal:\nMemAvailable: 60 kB\n",
    ):
        meminfo.write_text(bad)
        with pytest.raises(ValueError):
            common.mem_limits(str(cg))


def test_find_int_without_trailing_newline() -> None:
    assert common.find_int(b"\nPPid:\t1234", b"\nPPid:") == 1234
    assert common.find_int(b"\nPPid:\t9", b"\nPPid:") == 9
    assert common.find_int(b"\nOther:\t1", b"\nPPid:") is None
    with pytest.raises(ValueError):
        common.find_int(b"\nPPid:", b"\nPPid:")


def test_in_job_accepts_generic_scope(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    u = "worker-42-0123abcd.scope"
    root = tmp_path / "cgroup"
    self_cg = tmp_path / "self_cgroup"
    monkeypatch.setattr(common, "CGROUP_ROOT", str(root))
    monkeypatch.setattr(common, "SELF_CGROUP", str(self_cg))
    monkeypatch.setenv("MEMRUN_JOB", u)

    scope_dir = root / "user.slice" / "memgate.slice" / u
    job_dir = scope_dir / "job"
    job_dir.mkdir(parents=True)
    (scope_dir / "memory.max").write_text(f"{64 * M}\n")
    (job_dir / "memory.max").write_text(f"{64 * M}\n")

    self_cg.write_text(f"0::/user.slice/memgate.slice/{u}\n")
    assert common.in_job()

    self_cg.write_text(f"0::/user.slice/memgate.slice/{u}/job\n")
    assert common.in_job()

    (job_dir / "memory.max").write_text("max\n")
    assert not common.in_job()

    self_cg.write_text(f"0::/../../escape/memgate.slice/{u}\n")
    assert not common.in_job()
