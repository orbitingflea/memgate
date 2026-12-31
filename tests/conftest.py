from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _clear_memrun_job(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MEMRUN_JOB", raising=False)
    monkeypatch.delenv("MEMRUN_WATCHDOG_PID", raising=False)
