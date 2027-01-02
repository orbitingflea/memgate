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
        b"0-1 rw-p 0 0:0 0\nSize: 100 kB\nPss: 60 kB\n"
        b"Shared_Clean: 0 kB\nAnonymous: 100 kB\nLazyFree: 20 kB\n"
        b"1-2 r--p 0 0:1 9 /usr/lib/libfoo.so\nSize: 20 kB\nPss: 10 kB\n"
        b"Shared_Clean: 20 kB\nAnonymous: 0 kB\nLazyFree: 0 kB\n"
    )
    vma_i03 = (
        b"0-1 rw-p 0 0:0 0\nSize: 70 kB\nPss: 50 kB\n"
        b"Shared_Clean: 40 kB\nAnonymous: 70 kB\nLazyFree: 40 kB\n"
    )
    vma_stale = (
        b"0-1 rw-p 0 0:0 0\nSize: 100 kB\nPss: 60 kB\n"
        b"Shared_Clean: 0 kB\nAnonymous: 100 kB\nLazyFree: 24 kB\n"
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
            b"Pss_Anon: 60\nPss_Shmem: 20\nAnonymous: 100\nShared_Clean: 20\nLazyFree: 20\n",
            vma_i01,
            60,
            60,
        ),
        (
            b"Pss_Anon: 60\nPss_Shmem: 20\nAnonymous: 100\nShared_Clean: 20\nLazyFree: 20\n",
            vma_stale,
            60,
            80,
        ),
        (
            b"Pss_Anon: 50\nPss_Shmem: 0\nAnonymous: 70\nShared_Clean: 40\nLazyFree: 40\n",
            vma_i03,
            10,
            30,
        ),
        (b"Pss_Anon: 10\nPss_Shmem: 20\nAnonymous: 10\nLazyFree: 50\n", b"", 20, 20),
        (b"Pss_Anon: 30\nPss_Shmem: 5\nLazyFree: 40\n", b"", 5, 35),
    ]
    procs = {1: Process(0, False, 999 * 1024)}
    for rollup, smaps, lo_kb, hi_kb in cases:
        monkeypatch.setattr(_proctree, "_read_smaps_rollup", lambda _p, b=rollup: b)
        monkeypatch.setattr(_proctree, "_read_smaps", lambda _p, b=smaps: b)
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
    monkeypatch.setattr(_proctree, "_read_smaps", lambda _pid: b"")

    jobs_used, scopes_used = _proctree.sample_jobs([j1], [])
    assert jobs_used == [10 * 1024]
    assert scopes_used == [30 * 1024]
    assert j1.sample_non_reclaimable() == (10 * 1024, 30 * 1024)
    assert j1.non_reclaimable() == 30 * 1024
