from __future__ import annotations

import io
import os
import random

import pytest
from helpers import unit
from test_rattle_conformance import ENGINE, _run_engine

from memgate import _proctree, _smaps
from memgate._proctree import Process, TaggedJob


def _vma(
    addr: str,
    *,
    rss: int,
    pss: int,
    sc: int = 0,
    sd: int = 0,
    anon: int = 0,
    lazy: int = 0,
) -> bytes:
    return (
        f"{addr} rw-p 00000000 00:00 0\n"
        f"Rss: {rss} kB\n"
        f"Pss: {pss} kB\n"
        f"Shared_Clean: {sc} kB\n"
        f"Shared_Dirty: {sd} kB\n"
        f"Anonymous: {anon} kB\n"
        f"LazyFree: {lazy} kB\n"
    ).encode()


def test_smaps_rollup_lazyfree_bounds(monkeypatch: pytest.MonkeyPatch) -> None:
    cases = [
        (b"Pss_Anon: 90\nPss_Shmem: 10\nAnonymous: 90\nLazyFree: 40\n", 60, 60),
        (
            b"Pss_Anon: 30\nPss_Shmem: 5\nAnonymous: 65\nShared_Clean: 40\nLazyFree: 40\n",
            5,
            30,
        ),
        (
            b"Pss_Anon: 60\nPss_Shmem: 20\nAnonymous: 100\nShared_Clean: 10\nLazyFree: 40\n",
            40,
            50,
        ),
        (
            b"Pss_Anon: 64\nPss_Shmem: 0\nAnonymous: 96\nShared_Clean: 64\nLazyFree: 32\n",
            32,
            64,
        ),
        (
            b"Pss_Anon: 50\nPss_Shmem: 0\nAnonymous: 70\nShared_Clean: 40\nLazyFree: 40\n",
            10,
            30,
        ),
        (b"Pss_Anon: 10\nPss_Shmem: 20\nAnonymous: 10\nLazyFree: 50\n", 20, 20),
        (b"Pss_Anon: 30\nPss_Shmem: 5\nLazyFree: 40\n", 5, 35),
        (b"Pss_Anon: 50\nPss_Shmem: 0\nAnonymous: 20\nLazyFree: 10\n", 40, 40),
    ]
    procs = {1: Process(0, False, 999 * 1024)}
    monkeypatch.setattr(_proctree, "_read_smaps_live_anon", lambda _p: None)
    for rollup, lo_kb, hi_kb in cases:
        monkeypatch.setattr(_proctree, "_read_smaps_rollup", lambda _p, b=rollup: b)
        assert _proctree._pid_non_reclaimable_bounds(1, procs) == (
            lo_kb * 1024,
            hi_kb * 1024,
        )
        assert _proctree.non_reclaimable({1}, procs) == hi_kb * 1024


def test_sample_jobs_returns_lower_bound_for_admission_and_upper_for_scopes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    u1 = unit(1)
    j1 = TaggedJob(u1, 100)
    procs = {100: Process(1, False, 1024), 101: Process(100, False, 70 * 1024)}
    rollup = (
        b"Pss_Anon: 50 kB\nPss_Shmem: 0 kB\n"
        b"Anonymous: 70 kB\nShared_Clean: 40 kB\nLazyFree: 40 kB\n"
    )
    monkeypatch.setattr(os, "listdir", lambda _p: ["100", "101"])
    monkeypatch.setattr(
        _proctree,
        "_read_environ",
        lambda pid: f"MEMRUN_JOB={u1}\0".encode() if pid == "101" else b"",
    )
    monkeypatch.setattr(_proctree, "processes", lambda: procs)
    monkeypatch.setattr(
        _proctree,
        "_read_smaps_rollup",
        lambda pid: rollup if pid == 101 else b"Pss_Anon: 0 kB\nPss_Shmem: 0 kB\n",
    )
    monkeypatch.setattr(_proctree, "_read_smaps_live_anon", lambda _p: None)

    jobs_used, scopes_used = _proctree.sample_jobs([j1], [])
    assert jobs_used == [10 * 1024]
    assert scopes_used == [30 * 1024]
    assert j1.sample_non_reclaimable() == (10 * 1024, 30 * 1024)
    assert j1.non_reclaimable() == 30 * 1024


def test_smaps_per_vma_isolates_clean_file_shared_clean(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rollup = (
        b"Pss_Anon: 65536 kB\nPss_Shmem: 0 kB\n"
        b"Anonymous: 98304 kB\nShared_Clean: 32768 kB\nLazyFree: 32768 kB\n"
    )
    smaps = (
        _vma("1000-2000", rss=32768, pss=16384, sc=32768, anon=0, lazy=0)
        + _vma("2000-3000", rss=65536, pss=32768, sd=65536, anon=65536, lazy=0)
        + _vma("3000-4000", rss=32768, pss=32768, anon=32768, lazy=32768)
    )
    saw, total = _smaps.parse_smaps_live_anon_upper_kb(io.BytesIO(smaps))
    assert saw is True and total == 32769

    procs = {1: Process(0, False, 131072 * 1024), 2: Process(0, False, 131072 * 1024)}
    monkeypatch.setattr(_proctree, "_read_smaps_rollup", lambda _p: rollup)
    monkeypatch.setattr(_proctree, "_read_smaps_live_anon", lambda _p: total)
    assert _proctree._pid_non_reclaimable_bounds(1, procs) == (
        32768 * 1024,
        32769 * 1024,
    )
    assert _proctree.non_reclaimable({1, 2}, procs) == 2 * 32769 * 1024


def test_smaps_per_vma_handles_mixed_anon_and_file_vmas() -> None:
    smaps = (
        _vma("a000-b000", rss=98304, pss=65536, sd=65536, anon=98304, lazy=32768)
        + _vma("b000-c000", rss=57344, pss=40960, sc=32768, anon=24576, lazy=8192)
        + _vma("c000-d000", rss=51200, pss=12800, sc=51200, anon=51200, lazy=51200)
    )
    assert _smaps.parse_smaps_live_anon_upper_kb(io.BytesIO(smaps)) == (
        True,
        32769 + 16384 + 0,
    )
    assert _smaps.parse_smaps_live_anon_upper_kb(io.BytesIO(b"")) == (False, None)
    assert _smaps.parse_smaps_live_anon_upper_kb(
        io.BytesIO(b"1000-2000 rw-p 0 0:0 0\nRss: 4 kB\n")
    ) == (True, None)
    assert _smaps.parse_smaps_live_anon_upper_kb(
        io.BytesIO(b"1000-2000 rw-p 0 0:0 0\nRss: -4 kB\n")
    ) == (True, None)


def test_smaps_bracketing_handles_shmem_transition_exit_and_permission_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    r1 = (
        b"Pss_Anon: 100\nPss_Shmem: 0\nAnonymous: 150\nShared_Clean: 50\nLazyFree: 50\n"
    )
    r2 = b"Pss_Anon: 0\nPss_Shmem: 100\nAnonymous: 0\nShared_Clean: 0\nLazyFree: 0\n"
    procs = {1: Process(0, False, 200 * 1024)}

    rollups = iter([r1, r2])
    monkeypatch.setattr(_proctree, "_read_smaps_rollup", lambda _p: next(rollups))
    monkeypatch.setattr(_proctree, "_read_smaps_live_anon", lambda _p: 0)
    assert _proctree._pid_non_reclaimable_bounds(1, procs) == (50 * 1024, 100 * 1024)

    monkeypatch.setattr(_proctree, "_read_smaps_rollup", lambda _p: r1)

    def gone(_p: int) -> int | None:
        raise FileNotFoundError

    monkeypatch.setattr(_proctree, "_read_smaps_live_anon", gone)
    assert _proctree._pid_non_reclaimable_bounds(1, procs) == (0, 0)

    def denied(_p: int) -> int | None:
        raise PermissionError

    monkeypatch.setattr(_proctree, "_read_smaps_live_anon", denied)
    assert _proctree._pid_non_reclaimable_bounds(1, procs) == (50 * 1024, 100 * 1024)


def test_read_smaps_live_anon_falls_back_to_live_sibling_on_empty_leader(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    vma = _vma("1000-2000", rss=16, pss=16, anon=16, lazy=4)
    streams = {
        "/proc/100/smaps": b"",
        "/proc/100/task/101/smaps": FileNotFoundError(),
        "/proc/100/task/102/smaps": vma,
    }

    def fake_open(path: str, mode: str) -> io.BytesIO:
        assert mode == "rb"
        val = streams[path]
        if isinstance(val, Exception):
            raise val
        return io.BytesIO(val)

    monkeypatch.setattr("builtins.open", fake_open)
    monkeypatch.setattr(_proctree, "_other_tids", lambda _pid: ["101", "102"])
    assert _proctree._read_smaps_live_anon(100) == 12


@pytest.mark.skipif(not ENGINE.is_file(), reason=f"Rattle engine not built at {ENGINE}")
def test_vma_and_bracketed_smaps_matches_rattle() -> None:
    rng = random.Random(20270105)
    vma_cases = [
        (32768, 16384, 32768, 0, 0, 0),
        (65536, 32768, 0, 65536, 65536, 0),
        (32768, 32768, 0, 0, 32768, 32768),
        (98304, 65536, 0, 65536, 98304, 32768),
        (57344, 40960, 32768, 0, 24576, 8192),
        (51200, 12800, 51200, 0, 51200, 51200),
    ]
    for _ in range(80):
        rss = rng.choice([0, 4, 16, 64, 128])
        anon = rng.choice([0, rss, min(rss, rng.randint(0, 128))])
        pss = rng.randint(0, max(rss, 16))
        sc = rng.choice([0, 4, 16, 64])
        sd = rng.choice([0, 4, 16, 64])
        lazy = rng.choice([0, 4, 16, 64, 128])
        vma_cases.append((rss, pss, sc, sd, anon, lazy))

    vma_cmds = [f"VMA {r} {p} {sc} {sd} {a} {lz}" for r, p, sc, sd, a, lz in vma_cases]
    vma_exp = [
        _smaps.vma_live_anon_upper_kb(r, p, sc, sd, a, lz)
        for r, p, sc, sd, a, lz in vma_cases
    ]
    assert [int(line) for line in _run_engine(vma_cmds)] == vma_exp

    br_cmds, br_exp = [], []
    for _ in range(80):
        lo1 = rng.randint(0, 200) * 1024
        hi1 = lo1 + rng.randint(0, 200) * 1024
        sh1 = rng.randint(0, 100)
        smaps_anon = rng.randint(0, 200)
        lo2 = rng.randint(0, 200) * 1024
        hi2 = lo2 + rng.randint(0, 200) * 1024
        sh2 = rng.randint(0, 100)
        br_cmds.append(f"BRACKET {lo1} {hi1} {sh1} {smaps_anon} {lo2} {hi2} {sh2}")
        br_exp.append(
            _smaps.combine_bracketed_bounds(
                (lo1, hi1, sh1), smaps_anon, (lo2, hi2, sh2)
            )
        )
    br_got = [tuple(int(v) for v in line.split()) for line in _run_engine(br_cmds)]
    assert br_got == br_exp
