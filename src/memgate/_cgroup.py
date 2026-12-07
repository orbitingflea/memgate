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

    def oom_killed(self) -> bool:
        for path in (
            f"{self.base}/job/memory.events",
            f"{self.base}/memory.events",
        ):
            try:
                return read_kv(path).get("oom_kill", 0) > 0
            except (OSError, ValueError):
                continue
        return False

    def memory_peak(self) -> int | None:
        for path in (
            f"{self.base}/job/memory.peak",
            f"{self.base}/memory.peak",
        ):
            try:
                with open(path) as f:
                    return int(f.read())
            except (OSError, ValueError):
                continue
        return None

    def populated(self, *, job_only: bool = False) -> bool:
        path = (
            f"{self.base}/job/cgroup.events"
            if job_only
            else f"{self.base}/cgroup.events"
        )
        try:
            return read_kv(path).get("populated", 0) > 0
        except (OSError, ValueError):
            return False

    def term_procs(self, *, job_only: bool, signaled: set[int]) -> None:
        job_dir = f"{self.base}/job"
        use_job = job_only and os.path.isdir(job_dir)
        target = job_dir if use_job else self.base
        self_pid = os.getpid()
        for root, dirs, _files in os.walk(target):
            if job_only and not use_job and root == self.base and "keep" in dirs:
                dirs.remove("keep")
            try:
                with open(f"{root}/cgroup.procs") as f:
                    lines = f.read().splitlines()
            except OSError:
                continue
            for line in lines:
                try:
                    pid = int(line)
                except ValueError:
                    continue
                if pid <= 0 or pid == self_pid or pid in signaled:
                    continue
                signaled.add(pid)
                with contextlib.suppress(OSError):
                    os.kill(pid, signal.SIGTERM)

    def kill(self, *, job_only: bool = False) -> bool:
        paths = (
            (f"{self.base}/job/cgroup.kill", f"{self.base}/cgroup.kill")
            if job_only
            else (f"{self.base}/cgroup.kill",)
        )
        for path in paths:
            try:
                fd = os.open(path, os.O_WRONLY)
                try:
                    os.write(fd, b"1")
                finally:
                    os.close(fd)
                return True
            except OSError:
                continue
        return False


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
