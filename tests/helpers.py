from __future__ import annotations

from pathlib import Path

from memgate import common

M = 1 << 20
SRC = str(Path(__file__).resolve().parents[1] / "src")


def unit(n: int) -> str:
    return f"memrun-{n}-{n:08x}.scope"


def write_stat(cg: Path, anon: int) -> None:
    cg.mkdir(exist_ok=True)
    stat = {k: 0 for k in common.NONRECLAIM} | {"anon": anon, "file": 9}
    (cg / "memory.stat").write_text("".join(f"{k} {v}\n" for k, v in stat.items()))
