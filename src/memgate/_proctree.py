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


def _read_smaps_rollup(pid: int) -> bytes:
    try:
        return read_bytes(f"/proc/{pid}/smaps_rollup")
    except ProcessLookupError:
        try:
            tids = _other_tids(pid)
        except OSError:
            raise ProcessLookupError from None
        for tid in tids:
            with contextlib.suppress(FileNotFoundError, ProcessLookupError):
                if raw := read_bytes(f"/proc/{pid}/task/{tid}/smaps_rollup"):
                    return raw
        raise


def _scan_smaps_lazyfree(
    pid: int,
) -> tuple[int, int, int, int, int, int, int, int] | None:
    def scan(path: str) -> tuple[int, int, int, int, int, int, int, int] | None:
        with open(path, "rb") as f:
            return _parse_smaps_lazyfree(f)

    try:
        return scan(f"/proc/{pid}/smaps")
    except ProcessLookupError:
        try:
            tids = _other_tids(pid)
        except OSError:
            return None
        for tid in tids:
            with contextlib.suppress(OSError, ValueError):
                if (parsed := scan(f"/proc/{pid}/task/{tid}/smaps")) is not None:
                    return parsed
        return None
    except (OSError, ValueError):
        return None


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


class _Rollup(NamedTuple):
    anon: int
    shmem: int
    lazy: int
    anon_rss: int | None
    sc: int | None
    pc: int | None
    sd: int | None
    pd: int | None
    pss: int | None


def _vma_lazy_pss_lo(
    rss: int,
    pss: int,
    anon_rss: int,
    sc: int,
    pc: int,
    sd: int,
    pd: int,
    pss_dirty: int | None,
    lazy: int,
) -> int:
    if lazy <= 0 or anon_rss != rss:
        return 0
    vma_lo = max(0, lazy - max(0, anon_rss - pss), lazy - sc)
    dirty_pss_ub = pd + (sd + 1) // 2
    if pss_dirty is not None:
        dirty_pss_ub = min(dirty_pss_ub, pss_dirty + (1 if pss_dirty < sd + pd else 0))
    clean_live = max(0, sc + pc - lazy)
    vma_lo = max(vma_lo, pss - dirty_pss_ub - clean_live)
    return min(pss, lazy, vma_lo)


def _parse_smaps_lazyfree(
    lines: Iterable[bytes],
) -> tuple[int, int, int, int, int, int, int, int] | None:
    saw_vma = False
    tot_pss = tot_anon_pss = tot_sc = tot_pc = tot_sd = tot_pd = 0
    tot_lazy = lazy_pss_lo = 0
    rss = pss = anon_rss = sc = pc = sd = pd = pss_dirty = None
    lazy = 0

    def finish() -> bool:
        nonlocal tot_pss, tot_anon_pss, tot_sc, tot_pc, tot_sd, tot_pd
        nonlocal tot_lazy, lazy_pss_lo
        if not saw_vma:
            return True
        if (
            rss is None
            or pss is None
            or anon_rss is None
            or sc is None
            or pc is None
            or sd is None
            or pd is None
        ):
            return False
        tot_pss += pss
        if anon_rss == rss:
            tot_anon_pss += pss
        tot_sc += sc
        tot_pc += pc
        tot_sd += sd
        tot_pd += pd
        tot_lazy += lazy
        lazy_pss_lo += _vma_lazy_pss_lo(
            rss, pss, anon_rss, sc, pc, sd, pd, pss_dirty, lazy
        )
        return True

    for line in lines:
        if line.startswith(b"Size:"):
            if not finish():
                return None
            saw_vma = True
            rss = pss = anon_rss = sc = pc = sd = pd = pss_dirty = None
            lazy = 0
        elif not saw_vma:
            continue
        elif line.startswith(b"Rss:"):
            rss = int(line.split()[1])
        elif line.startswith(b"Pss:"):
            pss = int(line.split()[1])
        elif line.startswith(b"Pss_Dirty:"):
            pss_dirty = int(line.split()[1])
        elif line.startswith(b"Shared_Clean:"):
            sc = int(line.split()[1])
        elif line.startswith(b"Private_Clean:"):
            pc = int(line.split()[1])
        elif line.startswith(b"Shared_Dirty:"):
            sd = int(line.split()[1])
        elif line.startswith(b"Private_Dirty:"):
            pd = int(line.split()[1])
        elif line.startswith(b"Anonymous:"):
            anon_rss = int(line.split()[1])
        elif line.startswith(b"LazyFree:"):
            lazy = int(line.split()[1])
    if not saw_vma or not finish():
        return None
    return tot_pss, tot_anon_pss, tot_sc, tot_pc, tot_sd, tot_pd, tot_lazy, lazy_pss_lo


def _parse_rollup(raw: bytes) -> _Rollup | None:
    buf = b"\n" + raw + b"\n"
    anon = find_int(buf, b"\nPss_Anon:")
    shmem = find_int(buf, b"\nPss_Shmem:")
    if anon is None or shmem is None:
        return None
    return _Rollup(
        anon,
        shmem,
        find_int(buf, b"\nLazyFree:") or 0,
        find_int(buf, b"\nAnonymous:"),
        find_int(buf, b"\nShared_Clean:"),
        find_int(buf, b"\nPrivate_Clean:"),
        find_int(buf, b"\nShared_Dirty:"),
        find_int(buf, b"\nPrivate_Dirty:"),
        find_int(buf, b"\nPss:"),
    )


def _rollup_bounds(r: _Rollup, vma_lazy_lo: int | None = None) -> tuple[int, int]:
    if r.lazy <= 0:
        exact = max(0, r.anon + r.shmem) * 1024
        return exact, exact
    lo_anon = max(0, r.anon - r.lazy)
    hi_anon = r.anon
    if r.anon_rss is not None:
        hi_anon = min(hi_anon, max(0, r.anon_rss - r.lazy))
    if r.sc is not None:
        hi_anon = min(hi_anon, max(0, r.anon - max(0, r.lazy - r.sc)))
    if vma_lazy_lo is not None:
        hi_anon = min(hi_anon, max(0, r.anon - vma_lazy_lo))
    hi_anon = max(lo_anon, hi_anon)
    return max(0, lo_anon + r.shmem) * 1024, max(0, hi_anon + r.shmem) * 1024


def _parse_smaps_pss(raw: bytes) -> int | None:
    r = _parse_rollup(raw)
    return None if r is None else _rollup_bounds(r)[1]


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
    def next_rollup() -> _Rollup | None:
        raw = _read_smaps_rollup(pid)
        if not raw:
            raise ProcessLookupError
        return _parse_rollup(raw)

    try:
        r1 = next_rollup()
    except (FileNotFoundError, ProcessLookupError):
        return 0, 0
    except PermissionError:
        rss = procs[pid].rss
        return rss, rss
    if r1 is None:
        rss = procs[pid].rss
        return rss, rss
    for _ in range(2):
        bounds = _rollup_bounds(r1)
        if bounds[0] >= bounds[1]:
            return bounds
        parsed = _scan_smaps_lazyfree(pid)
        if parsed is None:
            return bounds
        try:
            r2 = next_rollup()
        except (FileNotFoundError, ProcessLookupError):
            return 0, 0
        except PermissionError:
            rss = procs[pid].rss
            return rss, rss
        if r2 is None:
            rss = procs[pid].rss
            return rss, rss
        (
            tot_pss,
            tot_anon_pss,
            tot_sc,
            tot_pc,
            tot_sd,
            tot_pd,
            tot_lazy,
            lazy_pss_lo,
        ) = parsed
        if (
            r1.anon == r2.anon
            and tot_lazy == r1.lazy == r2.lazy
            and (r1.sc is None or r2.sc is None or tot_sc == r1.sc == r2.sc)
            and (r1.pc is None or r2.pc is None or tot_pc == r1.pc == r2.pc)
            and (r1.sd is None or r2.sd is None or tot_sd == r1.sd == r2.sd)
            and (r1.pd is None or r2.pd is None or tot_pd == r1.pd == r2.pd)
            and tot_anon_pss <= r2.anon
            and (r1.pss is None or r2.pss is None or tot_pss <= max(r1.pss, r2.pss))
        ):
            return _rollup_bounds(r2, lazy_pss_lo)
        r1 = r2
    return _rollup_bounds(r1)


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
