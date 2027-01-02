from __future__ import annotations

import os

import pytest
from helpers import unit

from memgate import _proctree
from memgate._proctree import Process, TaggedJob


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

    jobs_used, scopes_used = _proctree.sample_jobs([j1], [])
    assert jobs_used == [10 * 1024]
    assert scopes_used == [30 * 1024]
    assert j1.sample_non_reclaimable() == (10 * 1024, 30 * 1024)
    assert j1.non_reclaimable() == 30 * 1024
