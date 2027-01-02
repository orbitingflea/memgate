from __future__ import annotations

import os

import pytest
from helpers import unit

from memgate import _proctree
from memgate._proctree import Process, TaggedJob


def test_smaps_lazyfree_bounds_cover_shared_anon_clean_swap_and_shmem(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    vma_shared_live_private_lazy = (
        b"0-1 rw-p 0 0:0 0\nSize: 100 kB\nRss: 100 kB\nPss: 60 kB\nPss_Dirty: 40 kB\n"
        b"Shared_Clean: 0 kB\nPrivate_Clean: 20 kB\nAnonymous: 100 kB\nLazyFree: 20 kB\n"
        b"1-2 r--p 0 0:1 9 /usr/lib/libfoo.so\nSize: 20 kB\nRss: 20 kB\nPss: 10 kB\n"
        b"Pss_Dirty: 0 kB\nShared_Clean: 20 kB\nPrivate_Clean: 0 kB\n"
        b"Anonymous: 0 kB\nLazyFree: 0 kB\n"
        b"2-3 rw-s 0 0:2 8 /memfd:x\nSize: 40 kB\nRss: 40 kB\nPss: 20 kB\n"
        b"Pss_Dirty: 20 kB\nShared_Clean: 0 kB\nPrivate_Clean: 0 kB\n"
        b"Anonymous: 0 kB\nLazyFree: 0 kB\n"
    )
    vma_shared_live_and_lazy = (
        b"0-1 rw-p 0 0:0 0\nSize: 80 kB\nRss: 80 kB\nPss: 40 kB\nPss_Dirty: 20 kB\n"
        b"Shared_Clean: 40 kB\nPrivate_Clean: 0 kB\nAnonymous: 80 kB\nLazyFree: 40 kB\n"
    )
    vma_clean_swapped_in = (
        b"0-1 rw-p 0 0:0 0\nSize: 70 kB\nRss: 70 kB\nPss: 50 kB\nPss_Dirty: 0 kB\n"
        b"Shared_Clean: 40 kB\nPrivate_Clean: 30 kB\nAnonymous: 70 kB\nLazyFree: 40 kB\n"
    )
    vma_mixed_file_and_anon = (
        b"0-1 rw-p 0 0:1 9 /tmp/data.bin\nSize: 128 kB\nRss: 128 kB\nPss: 64 kB\n"
        b"Pss_Dirty: 32 kB\nShared_Clean: 64 kB\nPrivate_Clean: 0 kB\n"
        b"Anonymous: 64 kB\nLazyFree: 0 kB\n"
        b"1-2 rw-p 0 0:0 0\nSize: 32 kB\nRss: 32 kB\nPss: 32 kB\nPss_Dirty: 0 kB\n"
        b"Shared_Clean: 0 kB\nPrivate_Clean: 32 kB\nAnonymous: 32 kB\nLazyFree: 32 kB\n"
    )
    cases = [
        (b"Pss_Anon: 90\nPss_Shmem: 10\nAnonymous: 90\nLazyFree: 40\n", b"", 60, 60),
        (
            b"Pss_Anon: 30\nPss_Shmem: 5\nAnonymous: 65\nShared_Clean: 40\nLazyFree: 40\n",
            b"",
            5,
            30,
        ),
        (
            (
                b"Pss: 90\nPss_Anon: 60\nPss_Shmem: 20\nAnonymous: 100\n"
                b"Shared_Clean: 20\nPrivate_Clean: 20\nLazyFree: 20\n"
            ),
            vma_shared_live_private_lazy,
            60,
            60,
        ),
        (
            (
                b"Pss: 40\nPss_Anon: 40\nPss_Shmem: 0\nAnonymous: 80\n"
                b"Shared_Clean: 40\nPrivate_Clean: 0\nLazyFree: 40\n"
            ),
            vma_shared_live_and_lazy,
            0,
            21,
        ),
        (
            (
                b"Pss: 50\nPss_Anon: 50\nPss_Shmem: 0\nAnonymous: 70\n"
                b"Shared_Clean: 40\nPrivate_Clean: 30\nLazyFree: 40\n"
            ),
            vma_clean_swapped_in,
            10,
            30,
        ),
        (
            (
                b"Pss: 96\nPss_Anon: 64\nPss_Shmem: 0\nAnonymous: 96\n"
                b"Shared_Clean: 64\nPrivate_Clean: 32\nLazyFree: 32\n"
            ),
            vma_mixed_file_and_anon,
            32,
            32,
        ),
        (b"Pss_Anon: 10\nPss_Shmem: 20\nAnonymous: 10\nLazyFree: 50\n", b"", 20, 20),
        (b"Pss_Anon: 30\nPss_Shmem: 5\nLazyFree: 40\n", b"", 5, 35),
    ]
    procs = {1: Process(0, False, 999 * 1024)}
    for rollup, smaps, lo_kb, hi_kb in cases:
        monkeypatch.setattr(_proctree, "_read_smaps_rollup", lambda _p, b=rollup: b)
        monkeypatch.setattr(
            _proctree,
            "_scan_smaps_lazyfree",
            lambda _p, b=smaps: _proctree._parse_smaps_lazyfree(
                b.splitlines(keepends=True)
            ),
        )
        assert _proctree._pid_non_reclaimable_bounds(1, procs) == (
            lo_kb * 1024,
            hi_kb * 1024,
        )
        assert _proctree.non_reclaimable({1}, procs) == hi_kb * 1024


def test_smaps_pss_dirty_truncation_never_accumulates_undercount(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    one_vma = (
        b"0-1 rw-p 0 0:0 0\nSize: 8 kB\nRss: 8 kB\nPss: 1 kB\nPss_Dirty: 0 kB\n"
        b"Shared_Clean: 4 kB\nPrivate_Clean: 0 kB\nAnonymous: 8 kB\nLazyFree: 4 kB\n"
    )
    count = 100
    rollup = (
        f"Pss: {count} kB\nPss_Anon: {count} kB\nPss_Shmem: 0 kB\n"
        f"Anonymous: {count * 8} kB\nShared_Clean: {count * 4} kB\n"
        f"Private_Clean: 0 kB\nLazyFree: {count * 4} kB\n"
    ).encode()
    smaps = one_vma * count
    monkeypatch.setattr(_proctree, "_read_smaps_rollup", lambda _p: rollup)
    monkeypatch.setattr(
        _proctree,
        "_scan_smaps_lazyfree",
        lambda _p: _proctree._parse_smaps_lazyfree(smaps.splitlines(keepends=True)),
    )
    procs = {1: Process(0, False, count * 8 * 1024)}
    lo, hi = _proctree._pid_non_reclaimable_bounds(1, procs)
    assert lo == 0
    assert hi == count * 1024


def test_smaps_sharing_race_with_file_eviction_never_undercounts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rollup_r1 = (
        b"Pss: 40960 kB\nPss_Anon: 30720 kB\nPss_Shmem: 0 kB\n"
        b"Anonymous: 71680 kB\nShared_Clean: 61440 kB\n"
        b"Private_Clean: 0 kB\nLazyFree: 61440 kB\n"
    )
    rollup_r2 = (
        b"Pss: 30720 kB\nPss_Anon: 30720 kB\nPss_Shmem: 0 kB\n"
        b"Anonymous: 71680 kB\nShared_Clean: 61440 kB\n"
        b"Private_Clean: 0 kB\nLazyFree: 61440 kB\n"
    )
    smaps_two_owners = (
        b"0-1 rw-p 0 0:0 0\nSize: 71680 kB\nRss: 71680 kB\nPss: 40960 kB\n"
        b"Pss_Dirty: 10240 kB\nShared_Clean: 61440 kB\nPrivate_Clean: 0 kB\n"
        b"Anonymous: 71680 kB\nLazyFree: 61440 kB\n"
    )
    rollups = iter([rollup_r1, rollup_r2, rollup_r2])
    monkeypatch.setattr(_proctree, "_read_smaps_rollup", lambda _p: next(rollups))
    monkeypatch.setattr(
        _proctree,
        "_scan_smaps_lazyfree",
        lambda _p: _proctree._parse_smaps_lazyfree(
            smaps_two_owners.splitlines(keepends=True)
        ),
    )
    procs = {1: Process(0, False, 71680 * 1024)}
    lo, hi = _proctree._pid_non_reclaimable_bounds(1, procs)
    assert lo == 0
    assert hi == 10240 * 1024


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
    monkeypatch.setattr(_proctree, "_scan_smaps_lazyfree", lambda _pid: None)

    jobs_used, scopes_used = _proctree.sample_jobs([j1], [])
    assert jobs_used == [10 * 1024]
    assert scopes_used == [30 * 1024]
    assert j1.sample_non_reclaimable() == (10 * 1024, 30 * 1024)
    assert j1.non_reclaimable() == 30 * 1024
