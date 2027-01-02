"""Human-readable and Prometheus formatters for memgated status payloads."""

from __future__ import annotations

import math
from collections.abc import Mapping
from typing import Any, NamedTuple

_SIZE_UNITS = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")


class _RunningJob(NamedTuple):
    mem: int
    used: int | None
    queued_at: float
    started_at: float
    name: str
    unit: str


class _QueuedJob(NamedTuple):
    mem: int
    queued_at: float
    name: str
    unit: str


class _SurvivingScope(NamedTuple):
    mem: int
    used: int | None
    unit: str


class _Metrics(NamedTuple):
    admitted: int
    refused: int
    released: int
    cancelled: int
    wait_seconds_total: float
    max_queue_depth: int
    uptime_seconds: float


class _Snapshot(NamedTuple):
    total: int
    avail: int
    reserve: int
    max_claim: int
    unused: int
    admissible: int
    now: float
    running: list[_RunningJob]
    queued: list[_QueuedJob]
    surviving: list[_SurvivingScope] | None
    claimed: int
    used_claims: int | None
    mode: str | None
    dying: int | None
    metrics: _Metrics | None


def _nonneg_int(data: Mapping[str, Any], key: str) -> int:
    val = data[key]
    if type(val) is not int:
        raise TypeError(f"expected int for {key}")
    if val < 0:
        raise ValueError(f"expected non-negative int for {key}")
    return val


def _float(data: Mapping[str, Any], key: str) -> float:
    val = data[key]
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise TypeError(f"expected number for {key}")
    num = float(val)
    if not math.isfinite(num):
        raise ValueError(f"non-finite number for {key}")
    return num


def _nonneg_float(data: Mapping[str, Any], key: str) -> float:
    num = _float(data, key)
    if num < 0:
        raise ValueError(f"expected non-negative number for {key}")
    return num


def _jobs(data: Mapping[str, Any], key: str) -> list[Mapping[str, Any]]:
    raw = data[key]
    if not isinstance(raw, list) or not all(isinstance(item, Mapping) for item in raw):
        raise TypeError(f"expected job list for {key}")
    return raw


def _clean_text(value: object) -> str:
    text = str(value)
    if text.isprintable():
        return text.strip()
    return "".join(ch if ch.isprintable() else " " for ch in text).strip()


def _parse_status(data: Mapping[str, Any]) -> _Snapshot:
    total = _nonneg_int(data, "mem_total")
    avail = _nonneg_int(data, "mem_available")
    reserve = _nonneg_int(data, "reserve")
    max_claim = _nonneg_int(data, "max_claim")
    unused = _nonneg_int(data, "unused_claims")
    admissible = (
        _nonneg_int(data, "admissible")
        if "admissible" in data
        else max(0, avail - unused - reserve)
    )
    now = _float(data, "now")

    running = [
        _RunningJob(
            mem=_nonneg_int(job, "mem"),
            used=_nonneg_int(job, "used") if "used" in job else None,
            queued_at=_float(job, "queued_at"),
            started_at=_float(job, "started_at"),
            name=_clean_text(job.get("name", "")) or "-",
            unit=_clean_text(job.get("unit", "")),
        )
        for job in _jobs(data, "running")
    ]
    queued = [
        _QueuedJob(
            mem=_nonneg_int(job, "mem"),
            queued_at=_float(job, "queued_at"),
            name=_clean_text(job.get("name", "")) or "-",
            unit=_clean_text(job.get("unit", "")),
        )
        for job in _jobs(data, "queued")
    ]
    surviving = (
        [
            _SurvivingScope(
                mem=_nonneg_int(job, "mem"),
                used=_nonneg_int(job, "used") if "used" in job else None,
                unit=_clean_text(job.get("unit", "")),
            )
            for job in _jobs(data, "surviving")
        ]
        if "surviving" in data
        else None
    )

    active: list[_RunningJob | _SurvivingScope] = [*running, *(surviving or ())]
    claimed = sum(job.mem for job in active)
    used_vals = [job.used for job in active if job.used is not None]
    used_claims = sum(used_vals) if len(used_vals) == len(active) else None

    mode: str | None = None
    if "mode" in data:
        raw_mode = data["mode"]
        if not isinstance(raw_mode, str):
            raise TypeError("expected string for mode")
        if not _clean_text(raw_mode):
            raise ValueError("expected non-empty string for mode")
        mode = raw_mode

    dying = _nonneg_int(data, "dying") if "dying" in data else None

    metrics: _Metrics | None = None
    if "metrics" in data:
        m = data["metrics"]
        if not isinstance(m, Mapping):
            raise TypeError("expected mapping for metrics")
        metrics = _Metrics(
            admitted=_nonneg_int(m, "admitted"),
            refused=_nonneg_int(m, "refused"),
            released=_nonneg_int(m, "released"),
            cancelled=_nonneg_int(m, "cancelled"),
            wait_seconds_total=_nonneg_float(m, "wait_seconds_total"),
            max_queue_depth=_nonneg_int(m, "max_queue_depth"),
            uptime_seconds=_nonneg_float(m, "uptime_seconds"),
        )

    return _Snapshot(
        total=total,
        avail=avail,
        reserve=reserve,
        max_claim=max_claim,
        unused=unused,
        admissible=admissible,
        now=now,
        running=running,
        queued=queued,
        surviving=surviving,
        claimed=claimed,
        used_claims=used_claims,
        mode=mode,
        dying=dying,
        metrics=metrics,
    )


def _fmt_bytes(value: int) -> str:
    if abs(value) < 1024:
        return f"{value} B"
    sign = "-" if value < 0 else ""
    num = abs(value) / 1024.0
    unit = _SIZE_UNITS[-1]
    for candidate in _SIZE_UNITS[1:-1]:
        if num < 1023.5:
            unit = candidate
            break
        num /= 1024.0
    return f"{sign}{num:.0f} {unit}" if num >= 99.95 else f"{sign}{num:.1f} {unit}"


def _fmt_duration(seconds: float) -> str:
    s = max(0.0, seconds)
    if s < 0.95:
        return "0s" if s < 0.05 else f"{s:.1f}s"
    whole = round(s)
    if whole < 60:
        return f"{whole}s"
    minutes, rem_s = divmod(whole, 60)
    if minutes < 60:
        return f"{minutes}m {rem_s}s" if rem_s else f"{minutes}m"
    hours, rem_m = divmod(minutes, 60)
    if hours < 24:
        return f"{hours}h {rem_m}m" if rem_m else f"{hours}h"
    days, rem_h = divmod(hours, 24)
    return f"{days}d {rem_h}h" if rem_h else f"{days}d"


def _prom_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _prom_float(value: float) -> str:
    formatted = f"{value:.6f}".rstrip("0").rstrip(".")
    return "0" if formatted == "-0" else formatted


def _fmt_job_mem(mem: int, used: int | None) -> str:
    mem_str = _fmt_bytes(mem)
    if used is not None:
        return f"{_fmt_bytes(used):>9} / {mem_str:<9}"
    return f"{mem_str:>9}"


def format_text(data: Mapping[str, Any]) -> str:
    """Format a daemon status payload as a concise human-readable summary."""
    snap = _parse_status(data)

    header_parts: list[str] = []
    if snap.mode is not None:
        header_parts.append(_clean_text(snap.mode))
    if snap.metrics is not None:
        header_parts.append(f"up {_fmt_duration(snap.metrics.uptime_seconds)}")
    header = f"memgate ({', '.join(header_parts)})" if header_parts else "memgate"

    claims_parts: list[str] = []
    if (snap.running or snap.surviving) and snap.used_claims is not None:
        claims_parts.append(
            f"{_fmt_bytes(snap.used_claims)} / {_fmt_bytes(snap.claimed)} used"
        )
    claims_parts.extend(
        (
            f"{_fmt_bytes(snap.unused)} unused",
            f"{len(snap.running)} running",
            f"{len(snap.queued)} queued",
        )
    )
    if snap.dying is not None:
        claims_parts.append(f"{snap.dying} dying")
    if snap.surviving:
        claims_parts.append(f"{len(snap.surviving)} surviving")

    lines = [
        header,
        "memory: "
        + " | ".join(
            (
                f"{_fmt_bytes(snap.total)} total",
                f"{_fmt_bytes(snap.avail)} avail",
                f"{_fmt_bytes(snap.reserve)} reserve",
                f"{_fmt_bytes(snap.admissible)} admissible",
                f"{_fmt_bytes(snap.max_claim)} max_claim",
            )
        ),
        "claims: " + " | ".join(claims_parts),
    ]

    if snap.metrics is not None:
        m = snap.metrics
        lines.append(
            "totals: "
            + " | ".join(
                (
                    f"{m.admitted} admitted",
                    f"{m.released} released",
                    f"{m.refused} refused",
                    f"{m.cancelled} cancelled",
                    f"max queue {m.max_queue_depth}",
                    f"wait {_fmt_duration(m.wait_seconds_total)}",
                )
            )
        )

    if snap.running:
        lines.append("")
        lines.append(f"running ({len(snap.running)}):")
        for job in snap.running:
            mem_col = _fmt_job_mem(job.mem, job.used)
            run_for = _fmt_duration(snap.now - job.started_at)
            waited = _fmt_duration(job.started_at - job.queued_at)
            lines.append(
                f"  {mem_col}  run {run_for:<8}  wait {waited:<8}  {job.name}  ({job.unit})"
            )

    if snap.queued:
        lines.append("")
        lines.append(f"queued ({len(snap.queued)}):")
        for pos, job in enumerate(snap.queued, 1):
            mem = _fmt_bytes(job.mem)
            waited = _fmt_duration(snap.now - job.queued_at)
            lines.append(
                f"  #{pos:<3}  {mem:>9}  wait {waited:<8}  {job.name}  ({job.unit})"
            )

    if snap.surviving:
        lines.append("")
        lines.append(f"surviving ({len(snap.surviving)}):")
        for scope in snap.surviving:
            mem_col = _fmt_job_mem(scope.mem, scope.used)
            lines.append(f"  {mem_col}  ({scope.unit})")

    return "\n".join(lines)


def format_prometheus(data: Mapping[str, Any]) -> str:
    """Format a daemon status payload in Prometheus text exposition format."""
    snap = _parse_status(data)
    lines: list[str] = []

    def add(
        name: str, kind: str, help_text: str, value: int | str, labels: str = ""
    ) -> None:
        lines.extend(
            (
                f"# HELP {name} {help_text}",
                f"# TYPE {name} {kind}",
                f"{name}{labels} {value}",
            )
        )

    if snap.mode is not None:
        add(
            "memgate_info",
            "gauge",
            "Memgate daemon metadata.",
            1,
            f'{{mode="{_prom_escape(snap.mode)}"}}',
        )
    add(
        "memgate_memory_total_bytes",
        "gauge",
        "Total memory visible to memgated in bytes.",
        snap.total,
    )
    add(
        "memgate_memory_available_bytes",
        "gauge",
        "Currently available memory in bytes.",
        snap.avail,
    )
    add(
        "memgate_memory_reserve_bytes",
        "gauge",
        "Configured host memory reserve in bytes.",
        snap.reserve,
    )
    add(
        "memgate_memory_max_claim_bytes",
        "gauge",
        "Maximum claimable memory once running and dying jobs finish in bytes.",
        snap.max_claim,
    )
    add(
        "memgate_memory_unused_claims_bytes",
        "gauge",
        "Unspent memory reserved by running job claims in bytes.",
        snap.unused,
    )
    add(
        "memgate_memory_claimed_bytes",
        "gauge",
        "Total memory claimed by running and surviving jobs in bytes.",
        snap.claimed,
    )
    if snap.used_claims is not None:
        add(
            "memgate_memory_used_claims_bytes",
            "gauge",
            "Non-reclaimable memory currently used by running and surviving jobs in bytes.",
            snap.used_claims,
        )
    add(
        "memgate_memory_admissible_bytes",
        "gauge",
        "Memory immediately available to admit the next job in bytes.",
        snap.admissible,
    )
    add(
        "memgate_jobs_running",
        "gauge",
        "Number of currently running jobs.",
        len(snap.running),
    )
    add(
        "memgate_jobs_queued",
        "gauge",
        "Number of currently queued jobs.",
        len(snap.queued),
    )
    if snap.dying is not None:
        add(
            "memgate_jobs_dying",
            "gauge",
            "Number of released scopes still in their kill window.",
            snap.dying,
        )
    if snap.surviving is not None:
        add(
            "memgate_jobs_surviving",
            "gauge",
            "Number of recovered scopes still running from before daemon start.",
            len(snap.surviving),
        )
    if snap.metrics is not None:
        m = snap.metrics
        add(
            "memgate_jobs_admitted_total",
            "counter",
            "Total number of jobs admitted since daemon start.",
            m.admitted,
        )
        add(
            "memgate_jobs_refused_total",
            "counter",
            "Total number of jobs refused since daemon start.",
            m.refused,
        )
        add(
            "memgate_jobs_released_total",
            "counter",
            "Total number of running jobs released since daemon start.",
            m.released,
        )
        add(
            "memgate_jobs_cancelled_total",
            "counter",
            "Total number of queued jobs cancelled before admission.",
            m.cancelled,
        )
        add(
            "memgate_queue_wait_seconds_total",
            "counter",
            "Total seconds admitted jobs spent waiting in the queue.",
            _prom_float(m.wait_seconds_total),
        )
        add(
            "memgate_queue_depth_max",
            "gauge",
            "Peak number of waiting jobs observed in the queue.",
            m.max_queue_depth,
        )
        add(
            "memgate_uptime_seconds",
            "gauge",
            "Seconds elapsed since daemon start.",
            _prom_float(m.uptime_seconds),
        )

    return "\n".join(lines)
