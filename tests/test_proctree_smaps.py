from __future__ import annotations

import os

import pytest
from helpers import unit

from memgate import _proctree
from memgate._proctree import Process, TaggedJob


def test_smaps_lazyfree_bounds_cover_shared_anon_clean_swap_and_shmem(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    vma_i01 = (
        b"0-1 rw-p 0 0:0 0\nSize: 100 kB\nPss: 60 kB\nPss_Dirty: 40 kB\n"
        b"Shared_Clean: 0 kB\nPrivate_Clean: 20 kB\nAnonymous: 100 kB\nLazyFree: 20 kB\n"
        b"1-2 r--p 0 0:1 9 /usr/lib/libfoo.so\nSize: 20 kB\nPss: 10 kB\nPss_Dirty: 0 kB\n"
        b"Shared_Clean: 20 kB\nPrivate_Clean: 0 kB\nAnonymous: 0 kB\nLazyFree: 0 kB\n"
        b"2-3 rw-s 0 0:2 8 /memfd:x\nSize: 40 kB\nPss: 20 kB\nPss_Dirty: 20 kB\n"
        b"Shared_Clean: 0 kB\nPrivate_Clean: 0 kB\nAnonymous: 0 kB\nLazyFree: 0 kB\n"
    )
    vma_i02 = (
        b"0-1 rw-p 0 0:0 0\nSize: 80 kB\nPss: 40 kB\nPss_Dirty: 20 kB\n"
        b"Shared_Clean: 40 kB\nPrivate_Clean: 0 kB\nAnonymous: 80 kB\nLazyFree: 40 kB\n"
    )
    vma_i03_swap = (
        b"0-1 rw-p 0 0:0 0\nSize: 70 kB\nPss: 50 kB\nPss_Dirty: 0 kB\n"
        b"Shared_Clean: 40 kB\nPrivate_Clean: 30 kB\nAnonymous: 70 kB\nLazyFree: 40 kB\n"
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
            vma_i01,
            60,
            60,
        ),
        (
            (
                b"Pss: 40\nPss_Anon: 40\nPss_Shmem: 0\nAnonymous: 80\n"
                b"Shared_Clean: 40\nPrivate_Clean: 0\nLazyFree: 40\n"
            ),
            vma_i02,
            0,
            20,
        ),
        (
            (
                b"Pss: 50\nPss_Anon: 50\nPss_Shmem: 0\nAnonymous: 70\n"
                b"Shared_Clean: 40\nPrivate_Clean: 30\nLazyFree: 40\n"
            ),
            vma_i03_swap,
            10,
            30,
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


def test_smaps_peer_exit_race_never_undercounts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rollup_before = (
        b"Pss: 50 kB\nPss_Anon: 50 kB\nPss_Shmem: 0 kB\n"
        b"Anonymous: 70 kB\nShared_Clean: 40 kB\nPrivate_Clean: 0 kB\nLazyFree: 40 kB\n"
    )
    rollup_after = (
        b"Pss: 70 kB\nPss_Anon: 70 kB\nPss_Shmem: 0 kB\n"
        b"Anonymous: 70 kB\nShared_Clean: 0 kB\nPrivate_Clean: 40 kB\nLazyFree: 40 kB\n"
    )
    smaps_after = (
        b"0-1 rw-p 0 0:0 0\nSize: 70 kB\nPss: 70 kB\nPss_Dirty: 30 kB\n"
        b"Shared_Clean: 0 kB\nPrivate_Clean: 40 kB\nAnonymous: 70 kB\nLazyFree: 40 kB\n"
    )
    rollups = iter([rollup_before, rollup_after])
    monkeypatch.setattr(_proctree, "_read_smaps_rollup", lambda _p: next(rollups))
    monkeypatch.setattr(
        _proctree,
        "_scan_smaps_lazyfree",
        lambda _p: _proctree._parse_smaps_lazyfree(
            smaps_after.splitlines(keepends=True)
        ),
    )
    procs = {1: Process(0, False, 70 * 1024)}
    assert _proctree._pid_non_reclaimable_bounds(1, procs) == (30 * 1024, 30 * 1024)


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
