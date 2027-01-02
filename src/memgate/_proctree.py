"""Find a job's processes and their memory in /proc, without cgroups."""

from __future__ import annotations

import contextlib
import errno
import os
import signal
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from typing import NamedTuple

from memgate.common import UID, UNIT_RE, find_int, read_bytes


class Process(NamedTuple):
    parent: int
    zombie: bool
    rss: int
    """Anonymous and shared bytes; pages shared by processes count in each."""


def _stat_info(pid: int) -> tuple[int, int] | None:
    try:
        buf = read_bytes(f"/proc/{pid}/stat")
    except OSError:
        return None
    end = buf.rfind(b")")
    if end == -1:
        return None
    fields = buf[end + 2 :].split()
    if len(fields) <= 19:
        return None
    try:
        return int(fields[1]), int(fields[19])
    except ValueError:
        return None


def _pidfd_alive(fd: int) -> bool:
    try:
        signal.pidfd_send_signal(fd, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _pidfd_supported() -> bool:
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        return False
    fd: int | None = None
    try:
        fd = os.pidfd_open(os.getpid())
        signal.pidfd_send_signal(fd, 0)
    except OSError as e:
        return not (isinstance(e, PermissionError) or e.errno == errno.ENOSYS)
    finally:
        if fd is not None:
            os.close(fd)
    return True


def _kill_pidfd(fd: int) -> None:
    try:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            signal.pidfd_send_signal(fd, signal.SIGKILL)
    finally:
        os.close(fd)


def _children(procs: Mapping[int, Process]) -> dict[int, list[int]]:
    children: dict[int, list[int]] = {}
    for pid, proc in procs.items():
        if pid > 0:
            children.setdefault(proc.parent, []).append(pid)
    return children


def _other_tids(pid: int | str) -> list[str]:
    pid_s = str(pid)
    return [t for t in os.listdir(f"/proc/{pid_s}/task") if t != pid_s and t.isdigit()]


def _live_task_status(pid: str) -> bytes | None:
    with contextlib.suppress(OSError):
        for tid in _other_tids(pid):
            with contextlib.suppress(OSError):
                buf = read_bytes(f"/proc/{pid}/task/{tid}/status")
                if b"\nState:\tZ" not in buf and b"\nState:\tX" not in buf:
                    return buf
    return None


def _read_smaps_file(pid: int, name: str) -> bytes:
    try:
        return read_bytes(f"/proc/{pid}/{name}")
    except ProcessLookupError:
        try:
            tids = _other_tids(pid)
        except OSError:
            raise ProcessLookupError from None
        for tid in tids:
            with contextlib.suppress(FileNotFoundError, ProcessLookupError):
                if raw := read_bytes(f"/proc/{pid}/task/{tid}/{name}"):
                    return raw
        raise


def _read_smaps_rollup(pid: int) -> bytes:
    return _read_smaps_file(pid, "smaps_rollup")


def _read_smaps(pid: int) -> bytes:
    return _read_smaps_file(pid, "smaps")


def _read_environ(pid: str) -> bytes:
    try:
        raw = read_bytes(f"/proc/{pid}/environ")
        if raw:
            return raw
    except PermissionError:
        if os.stat(f"/proc/{pid}").st_uid != UID:
            raise
    status = read_bytes(f"/proc/{pid}/status")
    if b"\nState:\tZ" not in status or (find_int(status, b"\nThreads:") or 1) <= 1:
        return b""
    for tid in _other_tids(pid):
        with contextlib.suppress(OSError):
            if raw := read_bytes(f"/proc/{pid}/task/{tid}/environ"):
                return raw
    return b""


def processes() -> dict[int, Process]:
    procs: dict[int, Process] = {}
    for name in os.listdir("/proc"):
        if name.isdigit():
            with contextlib.suppress(OSError):
                buf = read_bytes(f"/proc/{name}/status")
                parent = find_int(buf, b"\nPPid:") or 0
                zombie = b"\nState:\tZ" in buf
                if zombie and (find_int(buf, b"\nThreads:") or 1) > 1:
                    task_buf = _live_task_status(name)
                    if task_buf is not None:
                        buf, zombie = task_buf, False
                fields = (b"\nRssAnon:", b"\nRssShmem:")
                rss = sum(find_int(buf, field) or 0 for field in fields) * 1024
                procs[int(name)] = Process(parent, zombie, rss)
    return procs


def _descendants_from_children(
    roots: Iterable[int], children: Mapping[int, list[int]]
) -> set[int]:
    root_set = {pid for pid in roots if pid > 0}
    found: set[int] = set()
    pending = list(root_set)
    while pending:
        new = set(children.get(pending.pop(), ())) - found - root_set
        found |= new
        pending += new
    return found


def descendants(roots: Iterable[int], procs: Mapping[int, Process]) -> set[int]:
    """Return every process below roots, without the roots."""
    return _descendants_from_children(roots, _children(procs))


_TAG_PREFIX = b"\0MEMRUN_JOB="


def _tagged_by_unit(units: Collection[str]) -> dict[str, set[int]]:
    if not units:
        return {}
    targets = {u.encode(): u for u in units}
    found: dict[str, set[int]] = {u: set() for u in units}
    for name in os.listdir("/proc"):
        if name.isdigit():
            with contextlib.suppress(OSError):
                raw = _read_environ(name)
                if not raw:
                    continue
                buf = b"\0" + raw
                pos = 0
                while (i := buf.find(_TAG_PREFIX, pos)) != -1:
                    start = i + len(_TAG_PREFIX)
                    end = buf.find(b"\0", start)
                    if end == -1:
                        break
                    if (unit := targets.get(buf[start:end])) is not None:
                        found[unit].add(int(name))
                    pos = end
    return found


def _parse_smaps_lazyfree(raw: bytes) -> tuple[int, int] | None:
    blocks = (b"\n" + raw + b"\n").split(b"\nSize:")[1:]
    if not blocks:
        return None
    lazy_total = 0
    lazy_pss_lo = 0
    for block in blocks:
        if b"\nLazyFree:" not in block:
            continue
        lazy = find_int(block, b"\nLazyFree:") or 0
        if lazy <= 0:
            continue
        pss = find_int(block, b"\nPss:")
        anon_rss = find_int(block, b"\nAnonymous:")
        shared_clean = find_int(block, b"\nShared_Clean:")
        if pss is None or anon_rss is None or shared_clean is None:
            return None
        lazy_total += lazy
        lazy_pss_lo += min(
            pss, max(0, lazy - max(0, anon_rss - pss), lazy - shared_clean)
        )
    return lazy_total, lazy_pss_lo


def _parse_smaps_pss_bounds(raw: bytes, smaps: bytes = b"") -> tuple[int, int] | None:
    buf = b"\n" + raw + b"\n"
    anon = find_int(buf, b"\nPss_Anon:")
    shmem = find_int(buf, b"\nPss_Shmem:")
    if anon is None or shmem is None:
        return None
    lazy = find_int(buf, b"\nLazyFree:") or 0
    if lazy <= 0:
        exact = max(0, anon + shmem) * 1024
        return exact, exact
    lo_anon = max(0, anon - lazy)
    hi_anon = anon
    if (anon_rss := find_int(buf, b"\nAnonymous:")) is not None:
        hi_anon = min(hi_anon, max(0, anon_rss - lazy))
    if (shared_clean := find_int(buf, b"\nShared_Clean:")) is not None:
        hi_anon = min(hi_anon, max(0, anon - max(0, lazy - shared_clean)))
    if hi_anon > lo_anon and smaps:
        parsed = _parse_smaps_lazyfree(smaps)
        if parsed is not None and parsed[0] == lazy:
            hi_anon = min(hi_anon, max(0, anon - parsed[1]))
    lo = max(0, lo_anon + shmem) * 1024
    hi = max(0, hi_anon + shmem) * 1024
    return min(lo, hi), hi


def _parse_smaps_pss(raw: bytes) -> int | None:
    bounds = _parse_smaps_pss_bounds(raw)
    return None if bounds is None else bounds[1]


def smaps_rollup_supported() -> bool:
    """Return whether /proc/self/smaps_rollup exposes Pss_Anon and Pss_Shmem."""
    try:
        return _parse_smaps_pss(read_bytes("/proc/self/smaps_rollup")) is not None
    except (OSError, ValueError):
        return False


def _job_pids(
    tagged: set[int],
    children: Mapping[int, list[int]],
    procs: Mapping[int, Process],
    *roots: int,
) -> set[int]:
    return (
        tagged | _descendants_from_children({*roots, *tagged}, children)
    ) & procs.keys()


def _pid_non_reclaimable_bounds(
    pid: int, procs: Mapping[int, Process]
) -> tuple[int, int]:
    try:
        raw = _read_smaps_rollup(pid)
    except (FileNotFoundError, ProcessLookupError):
        return 0, 0
    except PermissionError:
        rss = procs[pid].rss
        return rss, rss
    if not raw:
        return 0, 0
    bounds = _parse_smaps_pss_bounds(raw)
    if bounds is None:
        rss = procs[pid].rss
        return rss, rss
    if bounds[0] < bounds[1]:
        try:
            smaps = _read_smaps(pid)
        except OSError:
            smaps = b""
        if smaps:
            refined = _parse_smaps_pss_bounds(raw, smaps)
            if refined is not None:
                return refined
    return bounds


def _pid_non_reclaimable(pid: int, procs: Mapping[int, Process]) -> int:
    return _pid_non_reclaimable_bounds(pid, procs)[1]


def non_reclaimable(pids: Collection[int], procs: Mapping[int, Process]) -> int:
    """Sum memory the kernel cannot drop, dividing shared pages among their users."""
    return sum(_pid_non_reclaimable(pid, procs) for pid in pids)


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

    def _tag(self) -> bytes:
        return b"\0MEMRUN_JOB=" + self.unit.encode() + b"\0"

    def _tagged(self) -> set[int]:
        return _tagged_by_unit((self.unit,))[self.unit]

    def _pin_root(self, pid: int, tag: bytes) -> tuple[int, int] | None:
        try:
            fd = os.pidfd_open(pid)
        except OSError:
            return None
        try:
            raw = _read_environ(str(pid))
            stat = _stat_info(pid)
            if tag in b"\0" + raw and stat is not None and _pidfd_alive(fd):
                return fd, stat[1]
        except OSError:
            pass
        except BaseException:
            os.close(fd)
            raise
        os.close(fd)
        return None

    def _pin_child(
        self, child: int, parent: int, parent_fd: int, parent_start: int
    ) -> tuple[int, int] | None:
        try:
            fd = os.pidfd_open(child)
        except OSError:
            return None
        try:
            stat = _stat_info(child)
            if (
                stat is not None
                and stat[0] == parent
                and stat[1] >= parent_start
                and _pidfd_alive(parent_fd)
            ):
                return fd, stat[1]
        except BaseException:
            os.close(fd)
            raise
        os.close(fd)
        return None

    def _measure_bounds(self, *roots: int) -> tuple[int, int]:
        tagged, procs = self._tagged(), processes()
        pids = _job_pids(tagged, _children(procs), procs, *roots)
        lo = hi = 0
        for pid in pids:
            p_lo, p_hi = _pid_non_reclaimable_bounds(pid, procs)
            lo += p_lo
            hi += p_hi
        return lo, hi

    def non_reclaimable(self) -> int:
        return self._measure_bounds()[1]

    def sample_non_reclaimable(self) -> tuple[int, int]:
        return self._measure_bounds(self.memrun)

    def _kill_pidfd_tree(
        self,
        tagged: set[int],
        children: Mapping[int, list[int]],
    ) -> None:
        tag = self._tag()
        seen: set[int] = set()
        stack: list[tuple[int, int, int, Iterator[int]]] = []
        try:
            for root in tagged:
                if root <= 0 or root in seen:
                    continue
                pinned = self._pin_root(root, tag)
                if pinned is None:
                    continue
                seen.add(root)
                stack.append((root, pinned[0], pinned[1], iter(children.get(root, ()))))
                while stack:
                    parent, parent_fd, parent_start, pending = stack[-1]
                    child = next(pending, None)
                    if child is None:
                        stack.pop()
                        _kill_pidfd(parent_fd)
                        continue
                    if child <= 0 or child in seen:
                        continue
                    pinned_child = self._pin_child(
                        child, parent, parent_fd, parent_start
                    )
                    if pinned_child is None:
                        continue
                    seen.add(child)
                    stack.append(
                        (
                            child,
                            pinned_child[0],
                            pinned_child[1],
                            iter(children.get(child, ())),
                        )
                    )
        finally:
            while stack:
                _, fd, _, _ = stack.pop()
                os.close(fd)

    def kill(self) -> None:
        if not (tagged := self._tagged()):
            return
        children = _children(processes())
        if not _pidfd_supported():
            kill(tagged | _descendants_from_children(tagged, children))
            return
        self._kill_pidfd_tree(tagged, children)


def sample_jobs(
    running: Sequence[TaggedJob], dying: Sequence[TaggedJob]
) -> tuple[list[int], list[int]]:
    """Measure non-reclaimable bytes for running and dying TaggedJobs in one /proc pass."""
    if not running and not dying:
        return [], []
    units = {job.unit for job in running} | {job.unit for job in dying}
    tagged_by_unit = _tagged_by_unit(units)
    procs = processes()
    children = _children(procs)
    pid_cache: dict[int, tuple[int, int]] = {}

    def measure(tagged: set[int], *roots: int) -> tuple[int, int]:
        pids = _job_pids(tagged, children, procs, *roots)
        lo = hi = 0
        for pid in pids:
            if pid not in pid_cache:
                pid_cache[pid] = _pid_non_reclaimable_bounds(pid, procs)
            p_lo, p_hi = pid_cache[pid]
            lo += p_lo
            hi += p_hi
        return lo, hi

    running_bounds = [measure(tagged_by_unit[job.unit], job.memrun) for job in running]
    running_lo = [lo for lo, _ in running_bounds]
    running_hi = [hi for _, hi in running_bounds]
    dying_hi = [measure(tagged_by_unit[job.unit])[1] for job in dying]
    return running_lo, [*running_hi, *dying_hi]


def kill_jobs(jobs: Sequence[TaggedJob]) -> None:
    """Kill all tagged processes and descendants for jobs in one /proc pass."""
    if not jobs:
        return
    tagged_by_unit = _tagged_by_unit({job.unit for job in jobs})
    active = [(job, tagged) for job in jobs if (tagged := tagged_by_unit[job.unit])]
    if not active:
        return
    children = _children(processes())
    if not _pidfd_supported():
        roots: set[int] = set()
        for _, tagged in active:
            roots |= tagged
        kill(roots | _descendants_from_children(roots, children))
        return
    for job, tagged in active:
        job._kill_pidfd_tree(tagged, children)
