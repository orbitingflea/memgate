"""Run all formal verification checks for memgate."""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import verify_accounting
import verify_admission
import verify_launch_code
import verify_launch_model
import verify_limits
import verify_server


def main() -> int:
    errors: list[str] = []
    for mod in (
        verify_accounting,
        verify_limits,
        verify_admission,
        verify_server,
        verify_launch_model,
        verify_launch_code,
    ):
        errors.extend(mod.run_all())
    if errors:
        print(f"\nFAIL: {len(errors)} violation(s) found:", file=sys.stderr)
        for err in errors:
            print(err, file=sys.stderr)
        return 1
    print("\nPASS: all memgate formal verification checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
