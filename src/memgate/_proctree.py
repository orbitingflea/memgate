"""Find a job's processes and their memory in /proc, without cgroups."""

from __future__ import annotations

import contextlib
import errno
import os
import signal
import threading
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from typing import NamedTuple

from memgate import _smaps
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
        with contextlib.suppress(PermissionError):
            signal.pidfd_send_signal(fd, 0)
    except ProcessLookupError:
        return False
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


class _ChildrenUnsupported(Exception):
    pass


_SUBTREE_PASSES = 4


def _read_at(dfd: int, rel: str) -> bytes:
    fd = os.open(rel, os.O_RDONLY, dir_fd=dfd)
    try:
        chunks: list[bytes] = []
        while chunk := os.read(fd, 8192):
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _parse_status_buf(
    buf: bytes, live_task: Callable[[], bytes | None]
) -> tuple[Process, bool]:
    parent = find_int(buf, b"\nPPid:") or 0
    leader_zombie = b"\nState:\tZ" in buf
    zombie = leader_zombie
    if zombie and (find_int(buf, b"\nThreads:") or 1) > 1:
        task_buf = live_task()
        if task_buf is not None:
            buf, zombie = task_buf, False
    rss = (
        (find_int(buf, b"\nRssAnon:") or 0) + (find_int(buf, b"\nRssShmem:") or 0)
    ) * 1024
    return Process(parent, zombie, rss), leader_zombie


def _live_task_status_fd(dfd: int, pid: int) -> bytes | None:
    pid_s = str(pid)
    with contextlib.suppress(OSError):
        tfd = os.open("task", os.O_RDONLY | os.O_DIRECTORY, dir_fd=dfd)
        try:
            for tid in os.listdir(tfd):
                if tid != pid_s and tid.isdigit():
                    with contextlib.suppress(OSError):
                        buf = _read_at(tfd, f"{tid}/status")
                        if b"\nState:\tZ" not in buf and b"\nState:\tX" not in buf:
                            return buf
        finally:
            os.close(tfd)
    return None


def _children_supported() -> bool:
    try:
        read_bytes(f"/proc/self/task/{threading.get_native_id()}/children")
    except (FileNotFoundError, PermissionError):
        return False
    return True


def _read_task_children_fd(
    dfd: int, pid: int, *, is_root: bool
) -> tuple[list[int], bool]:
    self_tid = (
        str(threading.get_native_id()) if is_root and pid == os.getpid() else None
    )
    try:
        tfd = os.open("task", os.O_RDONLY | os.O_DIRECTORY, dir_fd=dfd)
    except PermissionError:
        raise _ChildrenUnsupported from None
    except (FileNotFoundError, ProcessLookupError):
        if is_root:
            raise
        return [], True
    try:
        tids = [t for t in os.listdir(tfd) if t.isdigit()]
        kids: list[int] = []
        unstable = not tids
        for tid in tids:
            try:
                raw = _read_at(tfd, f"{tid}/children")
            except PermissionError:
                raise _ChildrenUnsupported from None
            except (FileNotFoundError, ProcessLookupError):
                if tid == self_tid or (is_root and not _children_supported()):
                    raise _ChildrenUnsupported from None
                unstable = True
                continue
            kids.extend(int(tok) for tok in raw.split())
        return kids, unstable
    finally:
        os.close(tfd)


def processes() -> dict[int, Process]:
    procs: dict[int, Process] = {}
    for name in os.listdir("/proc"):
        if name.isdigit():
            with contextlib.suppress(OSError):
                buf = read_bytes(f"/proc/{name}/status")
                procs[int(name)] = _parse_status_buf(
                    buf, lambda n=name: _live_task_status(n)
                )[0]
    return procs


def subtree(root: int) -> dict[int, Process]:
    """Return every descendant of root via /proc task children, or fall back to processes()."""
    if root <= 0:
        return {}
    try:
        try:
            root_fd = os.open(f"/proc/{root}", os.O_RDONLY | os.O_DIRECTORY)
        except PermissionError:
            raise _ChildrenUnsupported from None
        try:
            prev_pids: set[int] | None = None
            for _ in range(_SUBTREE_PASSES):
                found: dict[int, Process] = {}
                accepted = {root}
                root_kids, unstable = _read_task_children_fd(
                    root_fd, root, is_root=True
                )
                pending = list(root_kids)
                while pending:
                    pid = pending.pop()
                    if pid <= 0 or pid in accepted:
                        continue
                    try:
                        dfd = os.open(f"/proc/{pid}", os.O_RDONLY | os.O_DIRECTORY)
                    except PermissionError:
                        raise _ChildrenUnsupported from None
                    except (FileNotFoundError, ProcessLookupError):
                        unstable = True
                        continue
                    try:
                        try:
                            buf = _read_at(dfd, "status")
                        except PermissionError:
                            raise _ChildrenUnsupported from None
                        except (FileNotFoundError, ProcessLookupError):
                            unstable = True
                            continue
                        proc, leader_zombie = _parse_status_buf(
                            buf, lambda fd=dfd, p=pid: _live_task_status_fd(fd, p)
                        )
                        if proc.parent not in accepted:
                            unstable = True
                            continue
                        found[pid] = proc
                        accepted.add(pid)
                        if leader_zombie:
                            unstable = True
                        if not proc.zombie:
                            kids, kid_unstable = _read_task_children_fd(
                                dfd, pid, is_root=False
                            )
                            unstable = unstable or kid_unstable
                            pending.extend(kids)
                    finally:
                        os.close(dfd)
                root_kids_after, root_unstable = _read_task_children_fd(
                    root_fd, root, is_root=True
                )
                grew = root_unstable or not (set(root_kids_after) <= accepted)
                if not grew and (not unstable or set(found) == prev_pids):
                    return found
                prev_pids = set(found)
        finally:
            os.close(root_fd)
    except _ChildrenUnsupported:
        pass
    procs = processes()
    return {pid: procs[pid] for pid in descendants([root], procs)}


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


def _read_smaps_live_anon(pid: int) -> int | None:
    def parse_path(path: str) -> tuple[bool, int | None]:
        with open(path, "rb") as stream:
            return _smaps.parse_smaps_live_anon_upper_kb(stream)

    try:
        saw_vma, total = parse_path(f"/proc/{pid}/smaps")
        if saw_vma:
            return total
    except ProcessLookupError:
        pass
    try:
        tids = _other_tids(pid)
    except OSError:
        raise ProcessLookupError from None
    for tid in tids:
        with contextlib.suppress(FileNotFoundError, ProcessLookupError):
            saw_vma, total = parse_path(f"/proc/{pid}/task/{tid}/smaps")
            if saw_vma:
                return total
    raise ProcessLookupError


def smaps_rollup_supported() -> bool:
    """Return whether /proc/self/smaps_rollup exposes Pss_Anon and Pss_Shmem."""
    try:
        return _smaps.parse_rollup(read_bytes("/proc/self/smaps_rollup")) is not None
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
        return procs[pid].rss, procs[pid].rss
    if not raw:
        return 0, 0
    r1 = _smaps.parse_rollup(raw)
    if r1 is None:
        return procs[pid].rss, procs[pid].rss
    lo1, hi1, _ = r1
    if lo1 == hi1:
        return lo1, hi1
    try:
        hi_anon = _read_smaps_live_anon(pid)
    except (FileNotFoundError, ProcessLookupError):
        return 0, 0
    except PermissionError:
        return lo1, hi1
    if hi_anon is None:
        return lo1, hi1
    try:
        raw2 = _read_smaps_rollup(pid)
    except (FileNotFoundError, ProcessLookupError):
        return 0, 0
    except PermissionError:
        return lo1, hi1
    if not raw2:
        return 0, 0
    r2 = _smaps.parse_rollup(raw2)
    if r2 is None:
        return lo1, hi1
    return _smaps.combine_bracketed_bounds(r1, hi_anon, r2)


def non_reclaimable(pids: Collection[int], procs: Mapping[int, Process]) -> int:
    """Sum memory the kernel cannot drop, dividing shared pages among their users."""
    return sum(_pid_non_reclaimable_bounds(pid, procs)[1] for pid in pids)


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

    def non_reclaimable(self) -> int:
        return sample_jobs((), (self,))[1][0]

    def sample_non_reclaimable(self) -> tuple[int, int]:
        lo, hi = sample_jobs((self,), ())
        return lo[0], hi[0]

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
                if (pinned := self._pin_root(root, tag)) is None:
                    continue
                fd, start = pinned
                seen.add(root)
                stack.append((root, fd, start, iter(children.get(root, ()))))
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
                    child_fd, child_start = pinned_child
                    seen.add(child)
                    stack.append(
                        (child, child_fd, child_start, iter(children.get(child, ())))
                    )
        finally:
            while stack:
                _, fd, _, _ = stack.pop()
                os.close(fd)

    def kill(self) -> None:
        kill_jobs((self,))


def sample_jobs(
    running: Sequence[TaggedJob], dying: Sequence[TaggedJob]
) -> tuple[list[int], list[int]]:
    """Measure non-reclaimable bytes for running and dying TaggedJobs in one /proc pass."""
    if not running and not dying:
        return [], []
    units = {job.unit for job in running} | {job.unit for job in dying}
    tagged_by_unit = _tagged_by_unit(units)
    if not running and not any(tagged_by_unit.values()):
        return [], [0] * len(dying)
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
        roots = {pid for _, tagged in active for pid in tagged}
        kill(roots | _descendants_from_children(roots, children))
        return
    for job, tagged in active:
        job._kill_pidfd_tree(tagged, children)
