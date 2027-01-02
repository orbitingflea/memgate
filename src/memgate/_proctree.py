"""Find a job's processes and their memory in /proc, without cgroups."""

from __future__ import annotations

import contextlib
import errno
import os
import signal
from collections.abc import Collection, Iterable, Iterator, Mapping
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
    except OSError as e:
        if e.errno in (errno.EMFILE, errno.ENFILE):
            raise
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
    try:
        fd = os.pidfd_open(os.getpid())
    except OSError:
        return False
    try:
        signal.pidfd_send_signal(fd, 0)
    except OSError:
        return False
    finally:
        os.close(fd)
    return True


def _open_pidfd(pid: int) -> int | None:
    try:
        return os.pidfd_open(pid)
    except OSError as e:
        if e.errno in (errno.EMFILE, errno.ENFILE):
            raise
        return None


def _kill_pidfd(fd: int) -> None:
    try:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            signal.pidfd_send_signal(fd, signal.SIGKILL)
    finally:
        os.close(fd)


def _children(procs: Mapping[int, Process]) -> dict[int, list[int]]:
    children: dict[int, list[int]] = {}
    for pid, proc in procs.items():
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


def descendants(roots: Iterable[int], procs: Mapping[int, Process]) -> set[int]:
    """Return every process below roots, without the roots."""
    children = _children(procs)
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
            raw = _read_smaps_rollup(pid)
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

    def _tag(self) -> bytes:
        return b"\0MEMRUN_JOB=" + self.unit.encode() + b"\0"

    def _tagged(self) -> set[int]:
        tag = self._tag()
        tagged: set[int] = set()
        for name in os.listdir("/proc"):
            if name.isdigit():
                with contextlib.suppress(OSError):
                    if tag in b"\0" + _read_environ(name):
                        tagged.add(int(name))
        return tagged

    def _pin_root(self, pid: int, tag: bytes) -> tuple[int, int] | None:
        fd = _open_pidfd(pid)
        if fd is None:
            return None
        try:
            raw = _read_environ(str(pid))
            stat = _stat_info(pid)
            if tag in b"\0" + raw and stat is not None and _pidfd_alive(fd):
                return fd, stat[1]
        except OSError as e:
            os.close(fd)
            if e.errno in (errno.EMFILE, errno.ENFILE):
                raise
            return None
        except BaseException:
            os.close(fd)
            raise
        os.close(fd)
        return None

    def _pin_child(
        self, child: int, parent: int, parent_fd: int, parent_start: int
    ) -> tuple[int, int] | None:
        fd = _open_pidfd(child)
        if fd is None:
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
        if not (tagged := self._tagged()):
            return
        if not _pidfd_supported():
            kill(tagged | descendants(tagged, processes()))
            return
        procs = processes()
        children = _children(procs)
        tag = self._tag()
        seen: set[int] = set()
        rejected: set[int] = set()
        stack: list[tuple[int, int, int, Iterator[int]]] = []
        active_child: int | None = None
        try:
            for root in tagged:
                if root <= 0 or root in seen or root in rejected:
                    continue
                pinned = self._pin_root(root, tag)
                if pinned is None:
                    rejected.add(root)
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
                    if child <= 0 or child in seen or child in rejected:
                        continue
                    active_child = child
                    pinned_child = self._pin_child(
                        child, parent, parent_fd, parent_start
                    )
                    active_child = None
                    if pinned_child is None:
                        rejected.add(child)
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
        except OSError:
            fallback_roots: set[int] = set()
            if active_child is not None:
                fallback_roots.add(active_child)
            while stack:
                _, fd, _, pending = stack.pop()
                fallback_roots.update(pending)
                _kill_pidfd(fd)
            blocked = seen | rejected
            fallback_roots = (fallback_roots | tagged) - blocked
            unblocked = {p: proc for p, proc in procs.items() if p not in blocked}
            kill(fallback_roots | descendants(fallback_roots, unblocked))
        finally:
            while stack:
                _, fd, _, _ = stack.pop()
                os.close(fd)
