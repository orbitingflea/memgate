"""Parse Linux smaps_rollup and smaps counters into non-reclaimable memory bounds."""

from __future__ import annotations

from collections.abc import Iterable

from memgate.common import find_int

_HEX_START = frozenset(b"0123456789abcdef")


def parse_rollup(raw: bytes) -> tuple[int, int, int] | None:
    """Return (lo_bytes, hi_bytes, shmem_kb) from smaps_rollup, or None if unsupported."""
    buf = b"\n" + raw + b"\n"
    anon = find_int(buf, b"\nPss_Anon:")
    shmem = find_int(buf, b"\nPss_Shmem:")
    if anon is None or shmem is None:
        return None
    lazy = find_int(buf, b"\nLazyFree:") or 0
    if lazy <= 0:
        exact = max(0, anon + shmem) * 1024
        return exact, exact, max(0, shmem)
    lo_anon = max(0, anon - lazy)
    hi_anon = anon
    if (anon_rss := find_int(buf, b"\nAnonymous:")) is not None:
        hi_anon = min(hi_anon, max(0, anon_rss - lazy))
    if (sc := find_int(buf, b"\nShared_Clean:")) is not None:
        hi_anon = min(hi_anon, max(0, anon - max(0, lazy - sc)))
    hi_anon = max(lo_anon, hi_anon)
    return (
        max(0, lo_anon + shmem) * 1024,
        max(0, hi_anon + shmem) * 1024,
        max(0, shmem),
    )


def vma_live_anon_upper_kb(
    rss: int, pss: int, sc: int, sd: int, anon: int, lazy: int
) -> int:
    """Return a sound upper bound in KiB on one VMA's live anonymous PSS."""
    if anon <= 0:
        return 0
    pss_hi = pss + (1 if sc > 0 or sd > 0 else 0)
    bound = max(0, anon - lazy)
    if anon == rss:
        return min(bound, max(0, pss_hi - max(0, lazy - sc)))
    return min(bound, pss_hi)


def _parse_kb(line: bytes) -> int:
    val = int(line.split()[1])
    if val < 0:
        raise ValueError("negative kB")
    return val


def parse_smaps_live_anon_upper_kb(lines: Iterable[bytes]) -> tuple[bool, int | None]:
    """Sum per-VMA live anonymous PSS upper bounds in KiB across a /proc smaps stream."""
    saw_vma = False
    total = 0
    rss: int | None = None
    pss: int | None = None
    sc: int | None = None
    sd: int | None = None
    anon: int | None = None
    lazy = 0

    def flush() -> bool:
        nonlocal total
        if not saw_vma:
            return True
        if rss is None or pss is None or sc is None or sd is None or anon is None:
            return False
        total += vma_live_anon_upper_kb(rss, pss, sc, sd, anon, lazy)
        return True

    try:
        for line in lines:
            if not line:
                continue
            if line[0] in _HEX_START:
                if not flush():
                    return True, None
                saw_vma = True
                rss = pss = sc = sd = anon = None
                lazy = 0
            elif line.startswith(b"Rss:"):
                rss = _parse_kb(line)
            elif line.startswith(b"Pss:"):
                pss = _parse_kb(line)
            elif line.startswith(b"Shared_Clean:"):
                sc = _parse_kb(line)
            elif line.startswith(b"Shared_Dirty:"):
                sd = _parse_kb(line)
            elif line.startswith(b"Anonymous:"):
                anon = _parse_kb(line)
            elif line.startswith(b"LazyFree:"):
                lazy = _parse_kb(line)
    except (IndexError, ValueError):
        return True, None
    if not saw_vma:
        return False, None
    return True, total if flush() else None


def combine_bracketed_bounds(
    r1: tuple[int, int, int], smaps_anon_kb: int, r2: tuple[int, int, int]
) -> tuple[int, int]:
    """Combine pre/post smaps_rollup readings with a per-VMA live anonymous bound."""
    lo1, hi1, shmem1 = r1
    lo2, hi2, shmem2 = r2
    hi_smaps = (smaps_anon_kb + max(shmem1, shmem2)) * 1024
    lo = min(lo1, lo2)
    hi = max(lo2, min(hi_smaps, max(hi1, hi2)))
    return lo, hi
