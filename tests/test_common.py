from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from memgate import common

M = 1 << 20


def test_parse_sizes() -> None:
    assert common.parse_claim("1.5g") == 1536 * M
    assert common.parse_claim("32MiB") == common.parse_claim("32mb") == 32 * M
    assert common.parse_claim(str(16 * M + 1)) == 16 * M
    for spec in ["15M", "-1G", "inf", "nan", "1X", "", "1e9", "9" * 400 + "G"]:
        with pytest.raises(ValueError):
            common.parse_claim(spec)
    assert common.parse_reserve("15%", 1000) == 150
    assert common.parse_reserve("1M", 2 * M) == M
    for spec in ["100%", "-1%", "nan%", "inf%", "2M", "x"]:
        with pytest.raises(ValueError):
            common.parse_reserve(spec, 2 * M)


def test_mem_limits_cgroup_cap(
    tmp_path: Path, write_stat: Callable[[Path, int], None]
) -> None:
    total, _ = common.mem_limits(str(tmp_path))
    (tmp_path / "memory.max").write_text(f"{total // 2}\n")
    write_stat(tmp_path, 1024)
    cap_total, cap_avail = common.mem_limits(str(tmp_path))
    assert cap_total == total // 2 and cap_avail <= total // 2 - 1024
    (tmp_path / "memory.max").write_text("max\n")
    assert common.mem_limits(str(tmp_path))[0] == total


def test_mem_limits_preserves_cap_when_memory_stat_unreadable(
    tmp_path: Path,
) -> None:
    (tmp_path / "memory.max").write_text("1024\n")
    assert common.mem_limits(str(tmp_path)) == (1024, 0)
    (tmp_path / "memory.stat").write_text("anon not-a-number\n")
    assert common.mem_limits(str(tmp_path)) == (1024, 0)
