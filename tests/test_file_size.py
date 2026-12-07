from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAX_FILE_BYTES = 20 * 1024


def _checked_files() -> list[Path]:
    paths: list[Path] = []
    for pattern in (
        "src/**/*.py",
        "tests/**/*.py",
        ".github/**/*.yml",
        "*.md",
        "*.toml",
    ):
        paths.extend(p for p in ROOT.glob(pattern) if p.is_file())
    return sorted(set(paths))


def test_repo_files_within_size_limit() -> None:
    oversized = [
        (p.relative_to(ROOT), p.stat().st_size)
        for p in _checked_files()
        if p.stat().st_size > MAX_FILE_BYTES
    ]
    details = "\n".join(
        f"  {rel}: {size} bytes (limit {MAX_FILE_BYTES})" for rel, size in oversized
    )
    msg = f"Files exceed 20 KiB; split along logical responsibility seams:\n{details}"
    assert not oversized, msg
