"""Human-readable and Prometheus formatters for memgated status payloads."""

from __future__ import annotations

import dataclasses
import math
from collections.abc import Mapping
from typing import Any

_SIZE_UNITS = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")


@dataclasses.dataclass(slots=True)
class _Snapshot:
    total: int
    avail: int
    reserve: int
    max_claim: int
    unused: int
    admissible: int
    now: float
    running: list[Mapping[str, Any]]
    queued: list[Mapping[str, Any]]
    surviving: list[Mapping[str, Any]] | None
    claimed: int
    used_claims: int | None
    mode: str | None
    dying: int | None
    metrics: Mapping[str, Any] | None


def _int(data: Mapping[str, Any], key: str) -> int:
    val = data[key]
    if type(val) is not int:
        raise TypeError(f"expected int for {key}")
    return val


def _nonneg_int(data: Mapping[str, Any], key: str) -> int:
    val = _int(data, key)
    if val < 0:
        raise ValueError(f"expected non-negative int for {key}")
    return val


def _active_totals(active: list[Mapping[str, Any]]) -> tuple[int, int | None]:
    claimed = 0
    used_total = 0
    all_have_used = True
    for job in active:
        claimed += _nonneg_int(job, "mem")
        if "used" in job:
            used_total += _nonneg_int(job, "used")
        else:
            all_have_used = False
    return claimed, used_total if all_have_used else None


def _float(data: Mapping[str, Any], key: str) -> float:
    val = data[key]
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise TypeError(f"expected number for {key}")
    num = float(val)
    if not math.isfinite(num):
        raise ValueError(f"non-finite number for {key}")
    return num


def _jobs(data: Mapping[str, Any], key: str) -> list[Mapping[str, Any]]:
    raw = data[key]
    if not isinstance(raw, list) or not all(isinstance(item, Mapping) for item in raw):
        raise TypeError(f"expected job list for {key}")
    return raw


def _parse_status(data: Mapping[str, Any]) -> _Snapshot:
    total = _int(data, "mem_total")
    avail = _int(data, "mem_available")
    reserve = _int(data, "reserve")
    max_claim = _int(data, "max_claim")
    unused = _int(data, "unused_claims")
    admissible = (
        _int(data, "admissible")
        if "admissible" in data
        else max(0, avail - unused - reserve)
    )
    now = _float(data, "now")
    running = _jobs(data, "running")
    queued = _jobs(data, "queued")
    surviving = _jobs(data, "surviving") if "surviving" in data else None
    claimed, used_claims = _active_totals([*running, *(surviving or ())])

    mode: str | None = None
    if "mode" in data:
        raw_mode = data["mode"]
        if not isinstance(raw_mode, str):
            raise TypeError("expected string for mode")
        if not raw_mode:
            raise ValueError("expected non-empty string for mode")
        mode = raw_mode

    dying = _int(data, "dying") if "dying" in data else None

    metrics: Mapping[str, Any] | None = None
    if "metrics" in data:
        raw_metrics = data["metrics"]
        if not isinstance(raw_metrics, Mapping):
            raise TypeError("expected mapping for metrics")
        metrics = raw_metrics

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
    sign = "-" if value < 0 else ""
    if abs(value) < 1024:
        return f"{value} B"
    num = abs(value) / 1024.0
    for unit in _SIZE_UNITS[1:-1]:
        if num < 1023.5:
            return (
                f"{sign}{num:.0f} {unit}" if num >= 99.95 else f"{sign}{num:.1f} {unit}"
            )
        num /= 1024.0
    last = _SIZE_UNITS[-1]
    return f"{sign}{num:.0f} {last}" if num >= 99.95 else f"{sign}{num:.1f} {last}"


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


def _clean_text(value: object) -> str:
    return "".join(ch if ch.isprintable() else " " for ch in str(value)).strip()


def _prom_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _prom_float(value: float) -> str:
    formatted = f"{value:.6f}".rstrip("0").rstrip(".")
    return formatted if formatted and formatted != "-0" else "0"


def _fmt_job_mem(job: Mapping[str, Any]) -> str:
    mem = _fmt_bytes(_nonneg_int(job, "mem"))
    if "used" in job:
        used = _fmt_bytes(_nonneg_int(job, "used"))
        return f"{used:>9} / {mem:<9}"
    return f"{mem:>9}"


def format_text(data: Mapping[str, Any]) -> str:
    """Format a daemon status payload as a concise human-readable summary."""
    snap = _parse_status(data)

    header_parts: list[str] = []
    if snap.mode is not None:
        header_parts.append(_clean_text(snap.mode))
    if snap.metrics is not None:
        header_parts.append(
            f"up {_fmt_duration(_float(snap.metrics, 'uptime_seconds'))}"
        )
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
                    f"{_int(m, 'admitted')} admitted",
                    f"{_int(m, 'released')} released",
                    f"{_int(m, 'refused')} refused",
                    f"{_int(m, 'cancelled')} cancelled",
                    f"max queue {_int(m, 'max_queue_depth')}",
                    f"wait {_fmt_duration(_float(m, 'wait_seconds_total'))}",
                )
            )
        )

    if snap.running:
        lines.append("")
        lines.append(f"running ({len(snap.running)}):")
        for job in snap.running:
            mem_col = _fmt_job_mem(job)
            queued_at = _float(job, "queued_at")
            started_at = _float(job, "started_at")
            run_for = _fmt_duration(snap.now - started_at)
            waited = _fmt_duration(started_at - queued_at)
            name = _clean_text(job.get("name", "")) or "-"
            unit = _clean_text(job.get("unit", ""))
            lines.append(
                f"  {mem_col}  run {run_for:<8}  wait {waited:<8}  {name}  ({unit})"
            )

    if snap.queued:
        lines.append("")
        lines.append(f"queued ({len(snap.queued)}):")
        for pos, job in enumerate(snap.queued, 1):
            mem = _fmt_bytes(_int(job, "mem"))
            waited = _fmt_duration(snap.now - _float(job, "queued_at"))
            name = _clean_text(job.get("name", "")) or "-"
            unit = _clean_text(job.get("unit", ""))
            lines.append(f"  #{pos:<3}  {mem:>9}  wait {waited:<8}  {name}  ({unit})")

    if snap.surviving:
        lines.append("")
        lines.append(f"surviving ({len(snap.surviving)}):")
        for job in snap.surviving:
            mem_col = _fmt_job_mem(job)
            unit = _clean_text(job.get("unit", ""))
            lines.append(f"  {mem_col}  ({unit})")

    return "\n".join(lines)


def format_prometheus(data: Mapping[str, Any]) -> str:
    """Format a daemon status payload in Prometheus text exposition format."""
    snap = _parse_status(data)
    samples: list[tuple[str, str, str, int | str, str]] = []
    if snap.mode is not None:
        samples.append(
            (
                "memgate_info",
                "gauge",
                "Memgate daemon metadata.",
                1,
                f'{{mode="{_prom_escape(snap.mode)}"}}',
            )
        )
    samples.extend(
        (
            (
                "memgate_memory_total_bytes",
                "gauge",
                "Total memory visible to memgated in bytes.",
                snap.total,
                "",
            ),
            (
                "memgate_memory_available_bytes",
                "gauge",
                "Currently available memory in bytes.",
                snap.avail,
                "",
            ),
            (
                "memgate_memory_reserve_bytes",
                "gauge",
                "Configured host memory reserve in bytes.",
                snap.reserve,
                "",
            ),
            (
                "memgate_memory_max_claim_bytes",
                "gauge",
                "Maximum claimable memory once running and dying jobs finish in bytes.",
                snap.max_claim,
                "",
            ),
            (
                "memgate_memory_unused_claims_bytes",
                "gauge",
                "Unspent memory reserved by running job claims in bytes.",
                snap.unused,
                "",
            ),
            (
                "memgate_memory_claimed_bytes",
                "gauge",
                "Total memory claimed by running and surviving jobs in bytes.",
                snap.claimed,
                "",
            ),
        )
    )
    if snap.used_claims is not None:
        samples.append(
            (
                "memgate_memory_used_claims_bytes",
                "gauge",
                "Non-reclaimable memory currently used by running and surviving jobs in bytes.",
                snap.used_claims,
                "",
            )
        )
    samples.extend(
        (
            (
                "memgate_memory_admissible_bytes",
                "gauge",
                "Memory immediately available to admit the next job in bytes.",
                snap.admissible,
                "",
            ),
            (
                "memgate_jobs_running",
                "gauge",
                "Number of currently running jobs.",
                len(snap.running),
                "",
            ),
            (
                "memgate_jobs_queued",
                "gauge",
                "Number of currently queued jobs.",
                len(snap.queued),
                "",
            ),
        )
    )
    if snap.dying is not None:
        samples.append(
            (
                "memgate_jobs_dying",
                "gauge",
                "Number of released scopes still in their kill window.",
                snap.dying,
                "",
            )
        )
    if snap.surviving is not None:
        samples.append(
            (
                "memgate_jobs_surviving",
                "gauge",
                "Number of recovered scopes still running from before daemon start.",
                len(snap.surviving),
                "",
            )
        )
    if snap.metrics is not None:
        m = snap.metrics
        samples.extend(
            (
                (
                    "memgate_jobs_admitted_total",
                    "counter",
                    "Total number of jobs admitted since daemon start.",
                    _int(m, "admitted"),
                    "",
                ),
                (
                    "memgate_jobs_refused_total",
                    "counter",
                    "Total number of jobs refused since daemon start.",
                    _int(m, "refused"),
                    "",
                ),
                (
                    "memgate_jobs_released_total",
                    "counter",
                    "Total number of running jobs released since daemon start.",
                    _int(m, "released"),
                    "",
                ),
                (
                    "memgate_jobs_cancelled_total",
                    "counter",
                    "Total number of queued jobs cancelled before admission.",
                    _int(m, "cancelled"),
                    "",
                ),
                (
                    "memgate_queue_wait_seconds_total",
                    "counter",
                    "Total seconds admitted jobs spent waiting in the queue.",
                    _prom_float(_float(m, "wait_seconds_total")),
                    "",
                ),
                (
                    "memgate_queue_depth_max",
                    "gauge",
                    "Peak number of waiting jobs observed in the queue.",
                    _int(m, "max_queue_depth"),
                    "",
                ),
                (
                    "memgate_uptime_seconds",
                    "gauge",
                    "Seconds elapsed since daemon start.",
                    _prom_float(_float(m, "uptime_seconds")),
                    "",
                ),
            )
        )

    lines: list[str] = []
    for name, kind, help_text, value, labels in samples:
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} {kind}")
        lines.append(f"{name}{labels} {value}")
    return "\n".join(lines)
