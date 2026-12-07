"""Daemon domain model, memory budget accounting, and JSON wire protocol."""

from __future__ import annotations

import dataclasses
import json
import socket
from collections.abc import Callable, Iterable, Sequence
from typing import Any, Literal, NamedTuple

from memgate._cgroup import Scope
from memgate.common import MIN_CLAIM, parse_reserve


class Budget(NamedTuple):
    mem_total: int
    mem_available: int
    reserve: int
    max_claim: int
    unused_claims: int


@dataclasses.dataclass(eq=False)
class Client:
    cid: int
    sock: socket.socket
    buf: bytes = b""
    out: bytearray = dataclasses.field(default_factory=bytearray)
    status_reply: bool = False
    init_deadline: float | None = None
    close_deadline: float | None = None
    claim: int = 0
    name: str = ""
    unit: str = ""
    state: Literal["init", "queued", "running", "closing", "closed"] = "init"
    queued_mono: float | None = None
    started_mono: float | None = None
    unfit_since: float | None = None

    def info(self, now: float, now_mono: float) -> dict[str, Any]:
        queued_at = (
            None
            if self.queued_mono is None
            else now - max(0.0, now_mono - self.queued_mono)
        )
        started_at = (
            None
            if self.started_mono is None
            else now - max(0.0, now_mono - self.started_mono)
        )
        return {
            "name": self.name,
            "mem": self.claim,
            "unit": self.unit,
            "queued_at": queued_at,
            "started_at": started_at,
        }


@dataclasses.dataclass(frozen=True, slots=True)
class ClaimRequest:
    mem: int
    unit: str
    name: str


def parse_request(line: bytes) -> Literal["status"] | ClaimRequest | None:
    try:
        msg = json.loads(line)
        op, mem, unit = msg.get("op"), msg.get("mem"), str(msg.get("unit"))
    except (ValueError, AttributeError, RecursionError):
        return None
    if op == "status":
        return "status"
    if op != "claim" or type(mem) is not int or mem < MIN_CLAIM:
        return None
    return ClaimRequest(mem, unit, str(msg.get("name") or ""))


def compute_budget(
    running: Sequence[Client],
    dying: Iterable[str],
    slice_dir: str,
    reserve_spec: str,
    limits: Callable[[], tuple[int, int]],
) -> Budget:
    running_scopes = [Scope.parse(c.unit, slice_dir) for c in running]
    dying_scopes = [Scope.parse(u, slice_dir) for u in dying]
    before_job = [s.non_reclaimable(job_only=True) if s else 0 for s in running_scopes]
    before_scope = [s.non_reclaimable() if s else 0 for s in running_scopes]
    dying_before = [s.non_reclaimable() if s else 0 for s in dying_scopes]
    total, avail = limits()
    after_job = [s.non_reclaimable(job_only=True) if s else 0 for s in running_scopes]
    after_scope = [s.non_reclaimable() if s else 0 for s in running_scopes]
    dying_after = [s.non_reclaimable() if s else 0 for s in dying_scopes]
    unused = sum(
        max(0, c.claim - min(u1, u2))
        for c, u1, u2 in zip(running, before_job, after_job)
    )
    max_used = sum(max(u1, u2) for u1, u2 in zip(before_scope, after_scope)) + sum(
        max(u1, u2) for u1, u2 in zip(dying_before, dying_after)
    )
    try:
        reserve = parse_reserve(reserve_spec, total)
    except ValueError:
        reserve = total
    max_claim = min(total, avail + max_used) - reserve
    return Budget(total, avail, reserve, max(0, max_claim), unused)


def decide_head(
    head: Client,
    b: Budget,
    mono_clock: Callable[[], float],
    refuse_grace: float,
) -> Literal["admit", "wait", "refuse"]:
    if head.claim > b.max_claim:
        if head.claim <= max(0, b.mem_total - b.reserve):
            now = mono_clock()
            if head.unfit_since is None:
                head.unfit_since = now
                return "wait"
            if now - head.unfit_since < refuse_grace:
                return "wait"
        return "refuse"
    head.unfit_since = None
    free = b.mem_available - b.unused_claims - b.reserve
    return "wait" if head.claim > free else "admit"


def format_status(
    b: Budget,
    running: Iterable[Client],
    queue: Sequence[Client],
    now: float,
    now_mono: float,
) -> bytes:
    reply: dict[str, Any] = b._asdict()
    reply["now"] = now
    reply["running"] = [r.info(now, now_mono) for r in running]
    reply["queued"] = [q.info(now, now_mono) for q in queue]
    return json.dumps(reply).encode() + b"\n"
