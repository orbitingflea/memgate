"""Linux cgroup v2 and systemd user scope operations for memgate."""

from __future__ import annotations

import contextlib
import dataclasses
import os
import subprocess

from memgate.common import UNIT_RE, read_kv, read_non_reclaimable


@dataclasses.dataclass(frozen=True, slots=True)
class Scope:
    unit: str
    base: str

    @classmethod
    def parse(cls, unit: str, slice_dir: str) -> Scope | None:
        if not UNIT_RE.fullmatch(unit):
            return None
        return cls(unit, f"{slice_dir}/{unit}")

    def non_reclaimable(self, *, job_only: bool = False) -> int:
        dirs = (f"{self.base}/job", self.base) if job_only else (self.base,)
        for cg_dir in dirs:
            try:
                return read_non_reclaimable(cg_dir)
            except (OSError, ValueError):
                continue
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

    def oom_killed(self) -> bool:
        try:
            return read_kv(f"{self.job}/memory.events").get("oom_kill", 0) > 0
        except (OSError, ValueError):
            return False

    def memory_peak(self) -> int | None:
        try:
            with open(f"{self.job}/memory.peak") as f:
                return int(f.read())
        except (OSError, ValueError):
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


def _kill_cgroup(cg_dir: str) -> None:
    with contextlib.suppress(OSError):
        fd = os.open(f"{cg_dir}/cgroup.kill", os.O_WRONLY)
        try:
            os.write(fd, b"1")
        finally:
            os.close(fd)


def systemctl(*args: str) -> str | None:
    cmd = ["systemctl", "--user", *args]
    with contextlib.suppress(OSError):
        out = subprocess.run(
            cmd, check=False, stdin=subprocess.DEVNULL, capture_output=True
        )
        return out.stdout.decode()
    return None


def in_job() -> bool:
    unit = os.environ.get("MEMRUN_JOB", "")
    if not UNIT_RE.fullmatch(unit):
        return False
    try:
        with open("/proc/self/cgroup") as f:
            rel = next((s[3:].strip() for s in f if s.startswith("0::")), "")
        if not rel.endswith((f"/memgate.slice/{unit}", f"/memgate.slice/{unit}/job")):
            return False
        with open(f"/sys/fs/cgroup{rel}/memory.max") as f:
            return int(f.read()) > 0
    except (OSError, ValueError):
        return False
