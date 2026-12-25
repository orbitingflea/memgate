from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAX_FILE_BYTES = 20 * 1024


def test_tracked_files_stay_small() -> None:
    cmd = ["git", "ls-files", "-z", "*.py", "*.yml", "*.md", "*.toml"]
    names = subprocess.check_output(cmd, cwd=ROOT, text=True).split("\0")[:-1]
    files = [ROOT / name for name in names if (ROOT / name).exists()]
    assert files
    large = [str(f) for f in files if f.stat().st_size > MAX_FILE_BYTES]
    assert not large, f"split along responsibilities: {large}"
