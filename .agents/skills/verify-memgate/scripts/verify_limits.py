"""Code-coupled formal verification for cgroup limits, parsers, and status accounting.

Directly imports memgate.common (mem_limits, parse_reserve, find_int,
read_non_reclaimable) and memgate._admission.Admission to verify invariants A2
and A4 across nested cgroup v2 caps, parser boundaries, and status per-job used.
"""

from __future__ import annotations

import itertools
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "src"))

from memgate import _cgroup, common
from memgate._admission import Admission, Job
from memgate._cgroup import Scope
from memgate.common import find_int, mem_limits, parse_reserve, read_non_reclaimable

M = 1 << 20


def check_hierarchical_limits() -> list[str]:
    """Verify mem_limits() and Admission.step() across nested cgroup v2 caps (A2, A4)."""
    errors: list[str] = []
    checked = 0
    admits = 0
    refuses = 0
    host_total = 200 * M
    reserve = 10 * M
    real_meminfo = common.MEMINFO
    real_root = common.CGROUP_ROOT
    real_self = common.SELF_CGROUP
    try:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            meminfo = base / "meminfo"
            root = base / "cgroup"
            outer = root / "user.slice" / "user-1000.slice"
            inner = outer / "user@1000.service" / "memgate.slice"
            u1 = "memrun-1-00000001.scope"
            u2 = "memrun-2-00000002.scope"
            job_dir = inner / u1
            job_dir.mkdir(parents=True)
            self_cg = base / "self_cgroup"
            self_cg.write_text(
                "0::/user.slice/user-1000.slice/user@1000.service/memgate.slice\n"
            )
            common.MEMINFO = str(meminfo)
            common.CGROUP_ROOT = str(root)
            common.SELF_CGROUP = str(self_cg)

            for outer_cap, inner_cap in itertools.product(
                (None, 160 * M, 100 * M), (None, 120 * M, 80 * M)
            ):
                for host_ext, outer_ext in itertools.product((0, 40 * M), (0, 30 * M)):
                    for run_used in (0, 20 * M):
                        total_used = host_ext + outer_ext + run_used
                        if total_used > host_total:
                            continue
                        host_avail = host_total - total_used
                        meminfo.write_text(
                            f"MemTotal: {host_total // 1024} kB\n"
                            f"MemAvailable: {host_avail // 1024} kB\n",
                            encoding="utf-8",
                        )
                        if outer_cap is None:
                            (outer / "memory.max").write_text("max\n", encoding="utf-8")
                        else:
                            (outer / "memory.max").write_text(
                                f"{outer_cap}\n", encoding="utf-8"
                            )
                        (outer / "memory.stat").write_text(
                            f"active_anon {outer_ext + run_used}\n", encoding="utf-8"
                        )
                        if inner_cap is None:
                            (inner / "memory.max").write_text("max\n", encoding="utf-8")
                        else:
                            (inner / "memory.max").write_text(
                                f"{inner_cap}\n", encoding="utf-8"
                            )
                        (inner / "memory.stat").write_text(
                            f"active_anon {run_used}\n", encoding="utf-8"
                        )
                        (job_dir / "memory.stat").write_text(
                            f"active_anon {run_used}\n", encoding="utf-8"
                        )

                        eff_total = min(
                            v
                            for v in (host_total, outer_cap, inner_cap)
                            if v is not None
                        )
                        eff_avail_bounds = [host_avail]
                        if outer_cap is not None:
                            eff_avail_bounds.append(
                                max(0, outer_cap - outer_ext - run_used)
                            )
                        if inner_cap is not None:
                            eff_avail_bounds.append(max(0, inner_cap - run_used))
                        eff_avail = min(eff_avail_bounds)
                        got = mem_limits(str(inner))
                        got_self = mem_limits()
                        if got != (eff_total, eff_avail) or got_self != got:
                            msg = (
                                "A2/A4 HIERARCHICAL_LIMITS_MISMATCH: "
                                f"got={got} self={got_self} "
                                f"expected={(eff_total, eff_avail)}"
                            )
                            return [msg]

                        for cand_claim in (16 * M, 40 * M, 80 * M, 120 * M):
                            adm = Admission(
                                "10M",
                                str(inner),
                                clock=lambda: 100.0,
                                mono_clock=lambda: 100.0,
                            )
                            s1 = Scope.parse(u1, str(inner))
                            s2 = Scope.parse(u2, str(inner))
                            assert s1 and s2
                            adm.running.append(Job("r1", 40 * M, s1, 0.0, started=0.0))
                            adm.queue.append(
                                Job("c", cand_claim, s2, 90.0, unfit_since=90.0)
                            )
                            decided = adm.step()
                            checked += 1
                            if decided:
                                ev = decided[0][1]["event"]
                                if ev == "admitted":
                                    admits += 1
                                    if (
                                        40 * M
                                        + cand_claim
                                        + host_ext
                                        + outer_ext
                                        + reserve
                                        > host_total
                                    ):
                                        return ["A2 HIERARCHICAL_HOST_OVER_ADMIT"]
                                    if (
                                        outer_cap is not None
                                        and 40 * M + cand_claim + outer_ext + reserve
                                        > outer_cap
                                    ):
                                        return ["A2 HIERARCHICAL_OUTER_OVER_ADMIT"]
                                    if (
                                        inner_cap is not None
                                        and 40 * M + cand_claim + reserve > inner_cap
                                    ):
                                        return ["A2 HIERARCHICAL_INNER_OVER_ADMIT"]
                                elif ev == "refused":
                                    refuses += 1
                                    fits_host = (
                                        cand_claim + host_ext + outer_ext + reserve
                                        <= host_total
                                    )
                                    fits_outer = (
                                        outer_cap is None
                                        or cand_claim + outer_ext + reserve <= outer_cap
                                    )
                                    fits_inner = (
                                        inner_cap is None
                                        or cand_claim + reserve <= inner_cap
                                    )
                                    if fits_host and fits_outer and fits_inner:
                                        return ["A4 HIERARCHICAL_FALSE_REFUSAL"]
    finally:
        common.MEMINFO = real_meminfo
        common.CGROUP_ROOT = real_root
        common.SELF_CGROUP = real_self

    if admits == 0 or refuses == 0:
        return [f"A2/A4 HIERARCHICAL_VACUOUS: admits={admits} refuses={refuses}"]
    print(
        f"[hierarchical] checked {checked} nested cgroup cases "
        f"(admits={admits}, refuses={refuses}), errors=0"
    )
    return errors


def check_parsers_and_status_accounting() -> list[str]:
    """Verify parse_reserve, find_int EOF/prefix, non-reclaimable clamp, and status used."""
    if parse_reserve(" 10% ", 100 * M) != 10 * M or parse_reserve("0%", 100 * M) != 0:
        return ["A2 PARSE_RESERVE_VALID_MISMATCH"]
    for spec, tot in (
        ("100%", 100 * M),
        ("0%", 0),
        ("100M", 100 * M),
        ("-1%", 100 * M),
    ):
        try:
            parse_reserve(spec, tot)
            return [f"A2 PARSE_RESERVE_ACCEPTED_BAD: spec={spec!r} total={tot}"]
        except ValueError:
            pass

    buf = b"\nactive_anon_extra 999\nactive_anon 42"
    got_int = find_int(buf, b"\nactive_anon")
    if got_int != 42:
        return [f"A2 FIND_INT_EOF_OR_PREFIX: got={got_int}"]

    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "memory.stat").write_text(
            f"kernel {10 * M}\nslab_reclaimable {30 * M}\n", encoding="utf-8"
        )
        if read_non_reclaimable(tmp) != 0:
            return ["A2 READ_NON_RECLAIMABLE_NEGATIVE"]

    real_read = _cgroup.read_non_reclaimable
    real_kv = _cgroup.read_kv
    _cgroup.read_kv = lambda _p: {"populated": 1}
    mem_map = {
        "/fake/memrun-1-00000001.scope/job": 12 * M,
        "/fake/memrun-1-00000001.scope": 20 * M,
        "/fake/memrun-2-00000002.scope": 10 * M,
    }

    def fake_read(cg_dir: str) -> int:
        if cg_dir in mem_map:
            return mem_map[cg_dir]
        raise FileNotFoundError(cg_dir)

    _cgroup.read_non_reclaimable = fake_read
    try:
        adm = Admission(
            "10M",
            "/fake",
            limits=lambda: (100 * M, 60 * M),
            clock=lambda: 50.0,
            mono_clock=lambda: 50.0,
        )
        s1 = Scope.parse("memrun-1-00000001.scope", "/fake")
        s2 = Scope.parse("memrun-2-00000002.scope", "/fake")
        s3 = Scope.parse("memrun-3-00000003.scope", "/fake")
        assert s1 and s2 and s3
        adm.running.append(Job("r1", 40 * M, s1, 0.0, started=0.0))
        adm.surviving[s2] = 30 * M
        adm.queue.append(Job("q1", 20 * M, s3, 40.0))
        st = adm.status()
        if st["running"][0]["used"] != 12 * M or st["surviving"][0]["used"] != 10 * M:
            return [f"A2 STATUS_USED_MISMATCH: {st}"]
        if "used" in st["queued"][0]:
            return ["A2 STATUS_QUEUED_HAS_USED"]
        want_unused = (40 * M - 12 * M) + (30 * M - 10 * M)
        if st["unused_claims"] != want_unused or st["max_claim"] != 80 * M:
            return [f"A2 STATUS_BUDGET_MISMATCH: {st}"]
        if st["admissible"] != max(0, 60 * M - want_unused - 10 * M):
            return [f"A2 STATUS_ADMISSIBLE_MISMATCH: {st}"]

        tight = Admission("50M", "/fake", limits=lambda: (40 * M, 40 * M))
        if tight.budget().reserve != 40 * M:
            return ["A2 RESERVE_FALLBACK_NOT_FAIL_CLOSED"]
    finally:
        _cgroup.read_non_reclaimable = real_read
        _cgroup.read_kv = real_kv

    print(
        "[accounting_status] checked parse_reserve, find_int, clamp, "
        "status per-job used & reserve fallback; errors=0"
    )
    return []


def run_all() -> list[str]:
    errors: list[str] = []
    errors.extend(check_hierarchical_limits())
    errors.extend(check_parsers_and_status_accounting())
    return errors


if __name__ == "__main__":
    errs = run_all()
    for e in errs:
        print(e, file=sys.stderr)
    raise SystemExit(1 if errs else 0)
