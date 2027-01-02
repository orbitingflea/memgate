"""FIFO memory admission: who may run, who must wait, who can never fit."""

from __future__ import annotations

import dataclasses
import os
import time
from collections.abc import Callable
from typing import Any, NamedTuple, cast

from memgate._cgroup import Scope
from memgate._proctree import TaggedJob, kill_jobs, sample_jobs
from memgate.common import MIN_CLAIM, SLICE, mem_limits, parse_reserve

KILL_WINDOW = 2.0
REFUSE_GRACE = 5.0


class Budget(NamedTuple):
    mem_total: int
    mem_available: int
    reserve: int
    max_claim: int
    unused_claims: int


@dataclasses.dataclass(eq=False, slots=True)
class Job:
    name: str
    mem: int
    scope: Scope | TaggedJob
    queued: float
    started: float | None = None
    unfit_since: float | None = None


@dataclasses.dataclass(slots=True)
class Metrics:
    admitted: int = 0
    refused: int = 0
    released: int = 0
    cancelled: int = 0
    wait_seconds_total: float = 0.0
    max_queue_depth: int = 0


class Admission:
    def __init__(
        self,
        reserve: str,
        slice_dir: str = SLICE,
        limits: Callable[[], tuple[int, int]] | None = None,
        clock: Callable[[], float] = time.time,
        mono_clock: Callable[[], float] = time.monotonic,
        *,
        watchdog: bool = False,
    ) -> None:
        self.reserve, self.slice_dir = reserve, slice_dir
        self.limits: Callable[[], tuple[int, int]] = (
            limits
            if limits is not None
            else (mem_limits if watchdog else lambda: mem_limits(self.slice_dir))
        )
        self.clock, self.mono_clock = clock, mono_clock
        self.watchdog = watchdog
        self._started = self.mono_clock()
        self.metrics = Metrics()
        self.queue: list[Job] = []
        self.running: list[Job] = []
        self.dying: dict[Scope | TaggedJob, float] = {}
        self.surviving: dict[Scope, int] = {}
        self.recover()

    def recover(self) -> None:
        """Discover live capped scopes already running in slice_dir."""
        if self.watchdog:
            return
        try:
            with os.scandir(self.slice_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            return
        for entry in entries:
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                continue
            if not is_dir:
                continue
            scope = Scope.parse(entry.name, self.slice_dir)
            if scope is None or scope.populated() is not True:
                continue
            claim = scope.memory_max()
            if claim is None:
                continue
            self.surviving[scope] = claim

    def _prune_surviving(self) -> None:
        for scope in list(self.surviving):
            if scope.populated() is False:
                del self.surviving[scope]

    def submit(self, name: str, mem: Any, unit: str, client: int) -> Job:
        """Append a claim of process client to the queue; step() decides it."""
        if type(mem) is not int or mem < MIN_CLAIM:
            raise ValueError(f"bad claim {mem!r}")
        scope = (
            TaggedJob.parse(unit, client)
            if self.watchdog
            else Scope.parse(unit, self.slice_dir)
        )
        active = (
            [job.scope for job in self.queue + self.running]
            + list(self.dying)
            + list(self.surviving)
        )
        if scope is None or unit in {other.unit for other in active}:
            raise ValueError(f"bad or active unit {unit!r}")
        job = Job(name, mem, scope, self.mono_clock())
        self.queue.append(job)
        return job

    def release(self, job: Job) -> None:
        """Forget a job whose client left; step() kills its scope if it ran."""
        if job in self.queue:
            self.queue.remove(job)
            self.metrics.cancelled += 1
        elif job in self.running:
            self.running.remove(job)
            self.dying[job.scope] = self.mono_clock() + KILL_WINDOW
            self.metrics.released += 1

    def step(self) -> list[tuple[Job, dict[str, Any]]]:
        """Admit or refuse what can be decided now, in order."""
        now = self.mono_clock()
        dying_items = list(self.dying.items())
        if self.watchdog:
            kill_jobs(cast(list[TaggedJob], [scope for scope, _ in dying_items]))
        else:
            for scope, _ in dying_items:
                scope.kill()
        for scope, deadline in dying_items:
            if now >= deadline:
                del self.dying[scope]
        self._prune_surviving()
        decided: list[tuple[Job, dict[str, Any]]] = []
        admission: dict[str, Any] = {"event": "admitted"}
        if self.watchdog:
            admission["watchdog"] = True
        if not self.queue:
            return decided
        b = self.budget()
        limit = b.mem_total - b.reserve
        refusal = {"event": "refused", "max_claim": b.max_claim, "reserve": b.reserve}
        kept: list[Job] = []
        for job in self.queue:
            if job.mem > limit:
                self.metrics.refused += 1
                decided.append((job, refusal.copy()))
            else:
                kept.append(job)
        self.queue = kept
        unused_claims = b.unused_claims
        consumed = 0
        for head in self.queue:
            if head.mem > b.max_claim:
                if head.unfit_since is None:
                    head.unfit_since = now
                if now - head.unfit_since < REFUSE_GRACE:
                    break
                self.metrics.refused += 1
                decided.append((head, refusal.copy()))
            else:
                head.unfit_since = None
                if head.mem > b.mem_available - unused_claims - b.reserve:
                    break
                head.started = now
                self.running.append(head)
                unused_claims += head.mem
                self.metrics.admitted += 1
                self.metrics.wait_seconds_total += max(0.0, now - head.queued)
                decided.append((head, admission))
            consumed += 1
        del self.queue[:consumed]
        self.metrics.max_queue_depth = max(
            self.metrics.max_queue_depth, len(self.queue)
        )
        return decided

    def _sample_budget(
        self,
    ) -> tuple[Budget, list[tuple[Job, int]], list[tuple[Scope, int, int]]]:
        running_jobs = list(self.running)
        running = [job.scope for job in running_jobs]
        surviving = list(self.surviving.items())
        dying = list(self.dying)

        def sample() -> tuple[list[int], list[int]]:
            if self.watchdog:
                return sample_jobs(
                    cast(list[TaggedJob], running),
                    cast(list[TaggedJob], dying),
                )
            jobs: list[int] = []
            scopes: list[int] = []
            for scope in running:
                job_used, scope_used = scope.sample_non_reclaimable()
                jobs.append(job_used)
                scopes.append(scope_used)
            for scope, _claim in surviving:
                job_used, scope_used = scope.sample_non_reclaimable()
                jobs.append(job_used)
                scopes.append(scope_used)
            for scope in dying:
                scopes.append(scope.non_reclaimable())
            return jobs, scopes

        jobs_before, scopes_before = sample()
        total, avail = self.limits()
        jobs_after, scopes_after = sample()
        claims = [j.mem for j in running_jobs] + [claim for _, claim in surviving]
        used = [min(before, after) for before, after in zip(jobs_before, jobs_after)]
        unused = sum(max(0, claim - u) for claim, u in zip(claims, used))
        occupied_bytes = sum(map(max, scopes_before, scopes_after))
        try:
            reserve = parse_reserve(self.reserve, total)
        except ValueError:
            reserve = total
        max_claim = max(0, min(total, avail + occupied_bytes) - reserve)
        n_running = len(running_jobs)
        running_used = list(zip(running_jobs, used[:n_running]))
        surviving_used = [
            (scope, claim, u) for (scope, claim), u in zip(surviving, used[n_running:])
        ]
        return (
            Budget(total, avail, reserve, max_claim, unused),
            running_used,
            surviving_used,
        )

    def budget(self) -> Budget:
        return self._sample_budget()[0]

    def status(self) -> dict[str, Any]:
        self._prune_surviving()
        now, mono = self.clock(), self.mono_clock()
        b, running_used, surviving_used = self._sample_budget()
        admissible = max(0, b.mem_available - b.unused_claims - b.reserve)

        def info(job: Job, used: int | None = None) -> dict[str, Any]:
            started = job.started
            entry: dict[str, Any] = {
                "name": job.name,
                "mem": job.mem,
                "unit": job.scope.unit,
                "queued_at": now - (mono - job.queued),
                "started_at": None if started is None else now - (mono - started),
            }
            if used is not None:
                entry["used"] = used
            return entry

        return {
            **b._asdict(),
            "admissible": admissible,
            "mode": "watchdog" if self.watchdog else "systemd",
            "dying": len(self.dying),
            "now": now,
            "metrics": {
                "admitted": self.metrics.admitted,
                "refused": self.metrics.refused,
                "released": self.metrics.released,
                "cancelled": self.metrics.cancelled,
                "wait_seconds_total": self.metrics.wait_seconds_total,
                "max_queue_depth": self.metrics.max_queue_depth,
                "uptime_seconds": max(0.0, mono - self._started),
            },
            "running": [info(job, used) for job, used in running_used],
            "queued": [info(job) for job in self.queue],
            "surviving": [
                {"unit": scope.unit, "mem": claim, "used": used}
                for scope, claim, used in surviving_used
            ],
        }
