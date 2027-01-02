"""Linux cgroup v2 and systemd user scope operations for memgate."""

from __future__ import annotations

import contextlib
import errno
import os
import subprocess
from typing import NamedTuple

from memgate.common import UNIT_RE, read_non_reclaimable


def read_kv(path: str) -> dict[str, int]:
    with open(path) as f:
        return {k: int(v) for k, v, *_ in map(str.split, f)}


class MemoryPressure(NamedTuple):
    some_us: int
    full_us: int


def _parse_pressure(text: str) -> MemoryPressure | None:
    totals: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.split()
        if not parts or parts[0] not in ("some", "full"):
            continue
        for token in parts[1:]:
            key, sep, val = token.partition("=")
            if sep and key == "total":
                try:
                    total = int(val)
                except ValueError:
                    return None
                if total < 0:
                    return None
                totals[parts[0]] = total
                break
    if "some" not in totals or "full" not in totals:
        return None
    return MemoryPressure(totals["some"], totals["full"])


class Scope(NamedTuple):
    unit: str
    base: str

    @classmethod
    def parse(cls, unit: str, slice_dir: str) -> Scope | None:
        if not UNIT_RE.fullmatch(unit):
            return None
        return cls(unit, f"{slice_dir}/{unit}")

    def non_reclaimable(self) -> int:
        try:
            return read_non_reclaimable(self.base)
        except (OSError, ValueError):
            return 0

    def sample_non_reclaimable(self) -> tuple[int, int]:
        try:
            job = read_non_reclaimable(f"{self.base}/job")
        except (OSError, ValueError):
            total = self.non_reclaimable()
            return total, total
        return job, self.non_reclaimable()

    @property
    def job(self) -> str:
        job = f"{self.base}/job"
        return job if os.path.isdir(job) else self.base

    def capped_at(self, claim: int) -> bool:
        try:
            with open(f"{self.job}/memory.max") as f:
                return f.read() == f"{claim}\n"
        except OSError:
            return False

    def memory_events(self) -> dict[str, int] | None:
        try:
            return read_kv(f"{self.job}/memory.events")
        except (OSError, ValueError):
            return None

    def memory_peak(self) -> int | None:
        try:
            with open(f"{self.job}/memory.peak") as f:
                return int(f.read())
        except (OSError, ValueError):
            return None

    def memory_pressure(self) -> MemoryPressure | None:
        try:
            with open(f"{self.job}/memory.pressure") as f:
                return _parse_pressure(f.read())
        except OSError:
            return None

    def memory_max(self) -> int | None:
        for cg in (f"{self.base}/job", self.base):
            try:
                with open(f"{cg}/memory.max") as f:
                    val = int(f.read())
            except (OSError, ValueError):
                continue
            if val > 0:
                return val
        return None

    def populated(self) -> bool | None:
        try:
            return read_kv(f"{self.base}/cgroup.events").get("populated", 0) > 0
        except OSError as exc:
            return False if exc.errno in (errno.ENOENT, errno.ENODEV) else None
        except ValueError:
            return None

    def job_populated(self) -> bool:
        try:
            return read_kv(f"{self.job}/cgroup.events").get("populated", 0) > 0
        except (OSError, ValueError):
            return False

    def job_pids(self) -> set[int]:
        pids: set[int] = set()
        for root, _dirs, _files in os.walk(self.job):
            with contextlib.suppress(OSError), open(f"{root}/cgroup.procs") as f:
                pids.update(map(int, f))
        return pids

    def kill_job(self) -> None:
        _kill_cgroup(self.job)

    def kill_keeper(self) -> None:
        _kill_cgroup(f"{self.base}/keep")

    def kill(self) -> None:
        _kill_cgroup(self.base)


def discover_scopes(slice_dir: str) -> dict[Scope, int]:
    """Discover live capped scopes already running in slice_dir."""
    found: dict[Scope, int] = {}
    try:
        with os.scandir(slice_dir) as it:
            entries = sorted(it, key=lambda e: e.name)
    except OSError:
        return found
    for entry in entries:
        try:
            is_dir = entry.is_dir(follow_symlinks=False)
        except OSError:
            continue
        if not is_dir:
            continue
        scope = Scope.parse(entry.name, slice_dir)
        if scope is None or scope.populated() is not True:
            continue
        claim = scope.memory_max()
        if claim is not None:
            found[scope] = claim
    return found


def _kill_cgroup(cg_dir: str) -> None:
    with contextlib.suppress(OSError):
        fd = os.open(f"{cg_dir}/cgroup.kill", os.O_WRONLY)
        try:
            os.write(fd, b"1")
        finally:
            os.close(fd)


SYSTEMCTL_TIMEOUT = 10.0


def systemctl(*args: str) -> str | None:
    cmd = ["systemctl", "--user", *args]
    with contextlib.suppress(OSError, subprocess.TimeoutExpired):
        out = subprocess.run(
            cmd,
            check=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=SYSTEMCTL_TIMEOUT,
        )
        return out.stdout.decode()
    return None
