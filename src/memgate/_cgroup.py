"""Linux cgroup v2 and systemd user scope operations for memgate."""

from __future__ import annotations

import contextlib
import dataclasses
import os
import signal
import subprocess

from memgate.common import SLICE, UNIT_RE, read_kv, read_non_reclaimable


@dataclasses.dataclass(frozen=True, slots=True)
class Scope:
    unit: str
    base: str

    @classmethod
    def parse(cls, unit: str, slice_dir: str | None = None) -> Scope | None:
        if not UNIT_RE.fullmatch(unit):
            return None
        root = SLICE if slice_dir is None else slice_dir
        return cls(unit, f"{root}/{unit}")

    def non_reclaimable(self, *, job_only: bool = False) -> int:
        dirs = (f"{self.base}/job", self.base) if job_only else (self.base,)
        for cg_dir in dirs:
            try:
                return read_non_reclaimable(cg_dir)
            except (OSError, ValueError):
                continue
        return 0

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

    def terminate_job(self, signaled: set[int]) -> None:
        for root, _dirs, _files in os.walk(self.job):
            try:
                with open(f"{root}/cgroup.procs") as f:
                    pids = {int(line) for line in f} - signaled
            except OSError:
                continue
            signaled |= pids
            for pid in pids:
                with contextlib.suppress(OSError):
                    os.kill(pid, signal.SIGTERM)

    def kill_job(self) -> None:
        _write_existing(f"{self.job}/cgroup.kill", b"1")

    def kill_keeper(self) -> None:
        _write_existing(f"{self.base}/keep/cgroup.kill", b"1")

    def kill(self) -> None:
        _write_existing(f"{self.base}/cgroup.kill", b"1")


def _write_existing(path: str, data: bytes) -> None:
    with contextlib.suppress(OSError):
        fd = os.open(path, os.O_WRONLY)
        try:
            os.write(fd, data)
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
