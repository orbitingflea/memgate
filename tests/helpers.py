from __future__ import annotations

import contextlib
import subprocess
from collections.abc import Generator, Sequence
from pathlib import Path
from typing import Any

from memgate import common

M = 1 << 20
SRC = str(Path(__file__).resolve().parents[1] / "src")
STOP_TIMEOUT = 5.0


def unit(n: int) -> str:
    return f"memrun-{n}-{n:08x}.scope"


@contextlib.contextmanager
def running(cmd: Sequence[str], **kw: Any) -> Generator[subprocess.Popen[Any]]:
    """Stop cmd and close its pipes when the block ends."""
    with subprocess.Popen(cmd, **kw) as proc:
        try:
            yield proc
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=STOP_TIMEOUT)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def write_stat(cg: Path, anon: int) -> None:
    cg.mkdir(exist_ok=True)
    stat = {k: 0 for k in common.NONRECLAIM} | {"active_anon": anon, "file": 9}
    (cg / "memory.stat").write_text("".join(f"{k} {v}\n" for k, v in stat.items()))
