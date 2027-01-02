"""Find a job's processes and their memory in /proc, without cgroups."""

from __future__ import annotations

import contextlib
import os
import signal
from collections.abc import Collection, Iterable, Mapping
from typing import NamedTuple

from memgate.common import UNIT_RE, find_int, read_bytes


class Process(NamedTuple):
    parent: int
    zombie: bool
    rss: int
    """Anonymous and shared bytes; pages shared by processes count in each."""


def processes() -> dict[int, Process]:
    procs: dict[int, Process] = {}
    for name in os.listdir("/proc"):
        if name.isdigit():
            with contextlib.suppress(OSError):
                buf = read_bytes(f"/proc/{name}/status")
                fields = (b"\nRssAnon:", b"\nRssShmem:")
                rss = sum(find_int(buf, field) or 0 for field in fields) * 1024
                parent = find_int(buf, b"\nPPid:") or 0
                procs[int(name)] = Process(parent, b"\nState:\tZ" in buf, rss)
    return procs


def descendants(roots: Iterable[int], procs: Mapping[int, Process]) -> set[int]:
    """Return every process below roots, without the roots."""
    children: dict[int, list[int]] = {}
    for pid, proc in procs.items():
        children.setdefault(proc.parent, []).append(pid)
    found: set[int] = set()
    pending = [pid for pid in roots if pid > 0]
    while pending:
        new = set(children.get(pending.pop(), ())) - found
        found |= new
        pending += new
    return found


def _parse_smaps_pss(raw: bytes) -> int | None:
    buf = b"\n" + raw + b"\n"
    anon = find_int(buf, b"\nPss_Anon:")
    shmem = find_int(buf, b"\nPss_Shmem:")
    if anon is None or shmem is None:
        return None
    lazy = find_int(buf, b"\nLazyFree:") or 0
    return max(0, anon + shmem - lazy) * 1024


def smaps_rollup_supported() -> bool:
    """Return whether /proc/self/smaps_rollup exposes Pss_Anon and Pss_Shmem."""
    try:
        return _parse_smaps_pss(read_bytes("/proc/self/smaps_rollup")) is not None
    except (OSError, ValueError):
        return False


def non_reclaimable(pids: Collection[int], procs: Mapping[int, Process]) -> int:
    """Sum memory the kernel cannot drop, dividing shared pages among their users."""
    total = 0
    for pid in pids:
        try:
            raw = read_bytes(f"/proc/{pid}/smaps_rollup")
        except (FileNotFoundError, ProcessLookupError):
            continue
        except PermissionError:
            total += procs[pid].rss
            continue
        if not raw:
            continue
        used = _parse_smaps_pss(raw)
        total += procs[pid].rss if used is None else used
    return total


def kill(pids: Iterable[int]) -> None:
    for pid in pids:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.kill(pid, signal.SIGKILL)


class TaggedJob(NamedTuple):
    """A job as the daemon sees it: processes with MEMRUN_JOB=unit and all below them.

    While its memrun runs, everything below that process belongs to the job too.
    """

    unit: str
    memrun: int

    @classmethod
    def parse(cls, unit: str, memrun: int) -> TaggedJob | None:
        return cls(unit, memrun) if UNIT_RE.fullmatch(unit) else None

    def _tagged(self) -> set[int]:
        tag = b"\0MEMRUN_JOB=" + self.unit.encode() + b"\0"
        tagged: set[int] = set()
        for name in os.listdir("/proc"):
            if name.isdigit():
                with contextlib.suppress(OSError):
                    if tag in b"\0" + read_bytes(f"/proc/{name}/environ"):
                        tagged.add(int(name))
        return tagged

    def _measure(self, *roots: int) -> int:
        tagged, procs = self._tagged(), processes()
        job = tagged | descendants({*roots, *tagged}, procs)
        return non_reclaimable(job & procs.keys(), procs)

    def non_reclaimable(self) -> int:
        return self._measure()

    def sample_non_reclaimable(self) -> tuple[int, int]:
        used = self._measure(self.memrun)
        return used, used

    def kill(self) -> None:
        if tagged := self._tagged():
            kill(tagged | descendants(tagged, processes()))
