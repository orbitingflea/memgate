from __future__ import annotations

from typing import Any

import pytest
from helpers import M, unit

from memgate import _format


def _full_payload() -> dict[str, Any]:
    return {
        "mem_total": 16 * 1024 * M,
        "mem_available": 10 * 1024 * M,
        "reserve": 2 * 1024 * M,
        "max_claim": 12 * 1024 * M,
        "unused_claims": 3 * 1024 * M,
        "admissible": 5 * 1024 * M,
        "mode": "systemd",
        "dying": 1,
        "now": 1000.0,
        "metrics": {
            "admitted": 12,
            "refused": 2,
            "released": 11,
            "cancelled": 1,
            "wait_seconds_total": 125.0,
            "max_queue_depth": 4,
            "uptime_seconds": 3660.0,
        },
        "running": [
            {
                "name": "pytest",
                "mem": 2 * 1024 * M,
                "unit": unit(1),
                "queued_at": 900.0,
                "started_at": 940.0,
            }
        ],
        "queued": [
            {
                "name": "cargo",
                "mem": 512 * M,
                "unit": unit(2),
                "queued_at": 985.0,
                "started_at": None,
            }
        ],
    }


def test_format_text_full_payload() -> None:
    out = _format.format_text(_full_payload())
    lines = out.splitlines()
    assert lines[0] == "memgate (systemd, up 1h 1m)"
    assert (
        lines[1]
        == "memory: 16.0 GiB total | 10.0 GiB avail | 2.0 GiB reserve | 5.0 GiB admissible | 12.0 GiB max_claim"
    )
    assert lines[2] == "claims: 3.0 GiB unused | 1 running | 1 queued | 1 dying"
    assert (
        lines[3]
        == "totals: 12 admitted | 11 released | 2 refused | 1 cancelled | max queue 4 | wait 2m 5s"
    )
    assert "running (1):" in lines
    assert any(
        "2.0 GiB" in line
        and "run 1m" in line
        and "wait 40s" in line
        and f"pytest  ({unit(1)})" in line
        for line in lines
    )
    assert "queued (1):" in lines
    assert any(
        "#1" in line
        and "512 MiB" in line
        and "wait 15s" in line
        and f"cargo  ({unit(2)})" in line
        for line in lines
    )


def test_format_text_legacy_and_idle_payload() -> None:
    legacy = {
        "mem_total": 1000 * M,
        "mem_available": 600 * M,
        "reserve": 100 * M,
        "max_claim": 900 * M,
        "unused_claims": 200 * M,
        "now": 500.0,
        "running": [],
        "queued": [],
    }
    out = _format.format_text(legacy)
    assert out.splitlines() == [
        "memgate",
        "memory: 1000 MiB total | 600 MiB avail | 100 MiB reserve | 300 MiB admissible | 900 MiB max_claim",
        "claims: 200 MiB unused | 0 running | 0 queued",
    ]


def test_format_text_sanitizes_control_chars_and_empty_name() -> None:
    payload = _full_payload()
    payload["running"] = [
        {
            "name": "bad\nline\x1b[31m",
            "mem": 64 * M,
            "unit": unit(1),
            "queued_at": 1000.0,
            "started_at": 1000.0,
        }
    ]
    payload["queued"] = [
        {
            "name": "",
            "mem": 64 * M,
            "unit": unit(2),
            "queued_at": 1000.0,
            "started_at": None,
        }
    ]
    out = _format.format_text(payload)
    assert "\x1b" not in out
    assert "bad line [31m" in out
    assert f"  -  ({unit(2)})" in out


def test_format_prometheus_full_and_legacy_payload() -> None:
    out = _format.format_prometheus(_full_payload())
    lines = set(out.splitlines())
    expected = {
        "# TYPE memgate_info gauge",
        'memgate_info{mode="systemd"} 1',
        f"memgate_memory_total_bytes {16 * 1024 * M}",
        f"memgate_memory_available_bytes {10 * 1024 * M}",
        f"memgate_memory_reserve_bytes {2 * 1024 * M}",
        f"memgate_memory_max_claim_bytes {12 * 1024 * M}",
        f"memgate_memory_unused_claims_bytes {3 * 1024 * M}",
        f"memgate_memory_claimed_bytes {2 * 1024 * M}",
        f"memgate_memory_admissible_bytes {5 * 1024 * M}",
        "memgate_jobs_running 1",
        "memgate_jobs_queued 1",
        "memgate_jobs_dying 1",
        "# TYPE memgate_jobs_admitted_total counter",
        "memgate_jobs_admitted_total 12",
        "memgate_jobs_refused_total 2",
        "memgate_jobs_released_total 11",
        "memgate_jobs_cancelled_total 1",
        "memgate_queue_wait_seconds_total 125",
        "memgate_queue_depth_max 4",
        "memgate_uptime_seconds 3660",
    }
    assert expected <= lines
    assert "memgate_memory_used_claims_bytes" not in out
    assert unit(1) not in out and unit(2) not in out

    legacy = {
        "mem_total": 1000 * M,
        "mem_available": 600 * M,
        "reserve": 100 * M,
        "max_claim": 900 * M,
        "unused_claims": 700 * M,
        "now": 500.0,
        "running": [],
        "queued": [],
    }
    legacy_out = _format.format_prometheus(legacy)
    assert "memgate_memory_admissible_bytes 0" in legacy_out
    assert "memgate_memory_claimed_bytes 0" in legacy_out
    assert "memgate_memory_used_claims_bytes 0" in legacy_out
    assert "memgate_info" not in legacy_out
    assert "memgate_jobs_dying" not in legacy_out
    assert "memgate_jobs_admitted_total" not in legacy_out


def test_format_prometheus_escapes_mode_label() -> None:
    payload = _full_payload()
    payload["mode"] = 'a"b\\c\nd'
    out = _format.format_prometheus(payload)
    assert r'memgate_info{mode="a\"b\\c\nd"} 1' in out


@pytest.mark.parametrize(
    "bad",
    [
        {},
        {"mem_total": True},
        {**_full_payload(), "mem_total": "100"},
        {**_full_payload(), "mem_total": -1},
        {**_full_payload(), "dying": -1},
        {**_full_payload(), "now": float("nan")},
        {**_full_payload(), "now": True},
        {**_full_payload(), "mode": ""},
        {**_full_payload(), "mode": "   "},
        {**_full_payload(), "mode": "\x1b"},
        {**_full_payload(), "mode": 1},
        {**_full_payload(), "metrics": []},
        {**_full_payload(), "metrics": {**_full_payload()["metrics"], "admitted": -1}},
        {
            **_full_payload(),
            "metrics": {**_full_payload()["metrics"], "uptime_seconds": -1.0},
        },
        {**_full_payload(), "running": ["bad"]},
        {**_full_payload(), "running": [{**_full_payload()["running"][0], "mem": -1}]},
        {**_full_payload(), "running": [{**_full_payload()["running"][0], "used": -1}]},
        {
            **_full_payload(),
            "running": [{**_full_payload()["running"][0], "used": True}],
        },
        {
            **_full_payload(),
            "running": [{**_full_payload()["running"][0], "used": "10"}],
        },
        {**_full_payload(), "queued": [{}]},
        {**_full_payload(), "queued": [{**_full_payload()["queued"][0], "mem": -1}]},
        {**_full_payload(), "surviving": ["bad"]},
        {
            **_full_payload(),
            "surviving": [{"unit": unit(9), "mem": 64 * M, "used": -5}],
        },
    ],
)
def test_format_rejects_malformed_payloads(bad: dict[str, Any]) -> None:
    with pytest.raises((KeyError, TypeError, ValueError)):
        _format.format_text(bad)
    with pytest.raises((KeyError, TypeError, ValueError)):
        _format.format_prometheus(bad)


def test_fmt_bytes_and_duration_boundaries() -> None:
    assert _format._fmt_bytes(0) == "0 B"
    assert _format._fmt_bytes(1023) == "1023 B"
    assert _format._fmt_bytes(1024) == "1.0 KiB"
    assert _format._fmt_bytes(1024 * 1024 - 1) == "1.0 MiB"
    assert _format._fmt_bytes(1536 * M) == "1.5 GiB"
    assert _format._fmt_bytes(-512) == "-512 B"
    assert _format._fmt_duration(-5.0) == "0s"
    assert _format._fmt_duration(0.04) == "0s"
    assert _format._fmt_duration(0.35) == "0.3s"
    assert _format._fmt_duration(0.96) == "1s"
    assert _format._fmt_duration(59.6) == "1m"
    assert _format._fmt_duration(125.0) == "2m 5s"
    assert _format._fmt_duration(3600.0) == "1h"
    assert _format._fmt_duration(86400.0) == "1d"
    assert _format._fmt_duration(90000.0) == "1d 1h"


def test_format_surviving_scopes_in_text_and_prometheus() -> None:
    payload = _full_payload()
    payload["surviving"] = [{"unit": unit(9), "mem": 512 * M}]
    text = _format.format_text(payload)
    lines = text.splitlines()
    assert (
        lines[2]
        == "claims: 3.0 GiB unused | 1 running | 1 queued | 1 dying | 1 surviving"
    )
    assert "surviving (1):" in lines
    assert any("512 MiB" in line and f"({unit(9)})" in line for line in lines)

    prom = _format.format_prometheus(payload)
    assert "memgate_jobs_surviving 1" in prom.splitlines()
    assert unit(9) not in prom


def test_format_text_and_prometheus_with_used_memory() -> None:
    payload = _full_payload()
    payload["unused_claims"] = (1536 + 384) * M
    payload["running"] = [
        {
            "name": "pytest",
            "mem": 2 * 1024 * M,
            "used": 512 * M,
            "unit": unit(1),
            "queued_at": 900.0,
            "started_at": 940.0,
        }
    ]
    payload["surviving"] = [{"unit": unit(9), "mem": 512 * M, "used": 128 * M}]

    text = _format.format_text(payload)
    lines = text.splitlines()
    assert (
        lines[2]
        == "claims: 640 MiB / 2.5 GiB used | 1.9 GiB unused | 1 running | 1 queued | 1 dying | 1 surviving"
    )
    assert any(
        "512 MiB / 2.0 GiB" in line
        and "run 1m" in line
        and f"pytest  ({unit(1)})" in line
        for line in lines
    )
    assert any("128 MiB / 512 MiB" in line and f"({unit(9)})" in line for line in lines)

    prom = _format.format_prometheus(payload)
    prom_lines = set(prom.splitlines())
    assert f"memgate_memory_claimed_bytes {(2 * 1024 + 512) * M}" in prom_lines
    assert f"memgate_memory_used_claims_bytes {(512 + 128) * M}" in prom_lines
    assert unit(1) not in prom and unit(9) not in prom

    mixed = _full_payload()
    mixed["surviving"] = [{"unit": unit(9), "mem": 512 * M, "used": 128 * M}]
    mixed_text = _format.format_text(mixed)
    assert mixed_text.splitlines()[2].startswith("claims: 3.0 GiB unused |")
    assert "128 MiB / 512 MiB" in mixed_text
    mixed_prom = _format.format_prometheus(mixed)
    assert f"memgate_memory_claimed_bytes {(2 * 1024 + 512) * M}" in mixed_prom
    assert "memgate_memory_used_claims_bytes" not in mixed_prom


def test_clean_text_printable_fast_path_matches_fallback() -> None:
    samples: list[object] = [
        "",
        "   ",
        "  worker-1  ",
        "a\tb\nc\rd",
        "\x00\x1b[31mred\x1b[0m",
        "line\u2028break\u0085next",
        " café \u00a0 ",
        12345,
        None,
    ]
    for sample in samples:
        expected = "".join(
            ch if ch.isprintable() else " " for ch in str(sample)
        ).strip()
        assert _format._clean_text(sample) == expected
