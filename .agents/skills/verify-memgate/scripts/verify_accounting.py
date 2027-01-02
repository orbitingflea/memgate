"""Code-coupled formal verification for non-reclaimable accounting and bracketing.

Directly imports memgate.common.read_non_reclaimable and memgate._admission.Admission
to verify invariants A2 and A4 over exhaustive memory.stat vectors and monotone
bracketing trajectories.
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
from memgate.common import mem_limits, read_non_reclaimable

M = 1 << 20


def check_non_reclaimable_accounting() -> list[str]:
    """Verify read_non_reclaimable() matches non-MemAvailable kernel memory (A2, A4)."""
    errors: list[str] = []
    checked = 0
    with tempfile.TemporaryDirectory() as tmp:
        stat_path = Path(tmp) / "memory.stat"
        for active_anon, inactive_anon, lazyfree in itertools.product(
            (0, 100 * M), (0, 50 * M), (0, 200 * M)
        ):
            for unevictable, sock in itertools.product((0, 64 * M), (0, 32 * M)):
                for kern_unreclaim, slab_reclaim, clean_file in itertools.product(
                    (0, 16 * M), (0, 16 * M), (0, 128 * M)
                ):
                    anon = active_anon + inactive_anon + lazyfree
                    kernel = kern_unreclaim + slab_reclaim
                    inactive_file = clean_file + lazyfree
                    expected = (
                        active_anon
                        + inactive_anon
                        + unevictable
                        + kern_unreclaim
                        + sock
                    )
                    lines = [
                        f"anon {anon}",
                        f"file {clean_file + unevictable}",
                        f"active_anon {active_anon}",
                        f"inactive_anon {inactive_anon}",
                        "active_file 0",
                        f"inactive_file {inactive_file}",
                        f"unevictable {unevictable}",
                        f"kernel {kernel}",
                        f"slab_reclaimable {slab_reclaim}",
                        f"slab_unreclaimable {kern_unreclaim}",
                        f"sock {sock}",
                    ]
                    stat_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
                    got = read_non_reclaimable(tmp)
                    checked += 1
                    if got != expected:
                        errors.append(
                            "A2/A4 ACCOUNTING_MISMATCH: "
                            f"got={got // M}M expected={expected // M}M "
                            f"(active_anon={active_anon // M}M "
                            f"inactive_anon={inactive_anon // M}M "
                            f"lazyfree={lazyfree // M}M "
                            f"unevictable={unevictable // M}M "
                            f"kern_unreclaim={kern_unreclaim // M}M "
                            f"slab_reclaim={slab_reclaim // M}M "
                            f"sock={sock // M}M)"
                        )
                        return errors
    print(f"[accounting] checked {checked} memory.stat vectors, errors=0")
    return errors


def check_bracketing_exhaustive() -> list[str]:
    """Exhaustively check monotone bracketing trajectories against Admission.step()."""
    errors: list[str] = []
    total = 120 * M
    reserve = 10 * M
    real_read = _cgroup.read_non_reclaimable
    real_kill = _cgroup._kill_cgroup
    real_kv = _cgroup.read_kv

    levels = (0, 20 * M, 40 * M)
    monotone = [
        (b, m, a)
        for b, m, a in itertools.product(levels, repeat=3)
        if (b <= m <= a) or (b >= m >= a)
    ]
    checked = 0
    admits = 0
    refuses = 0
    phase = 0
    current_job: dict[str, tuple[int, int]] = {}
    current_scope: dict[str, tuple[int, int]] = {}

    def fake_read(cg_dir: str) -> int:
        if cg_dir.endswith("/job"):
            base = cg_dir[:-4]
            if base in current_job:
                return current_job[base][phase]
            raise FileNotFoundError(cg_dir)
        return current_scope.get(cg_dir, (0, 0))[phase]

    _cgroup.read_non_reclaimable = fake_read
    _cgroup._kill_cgroup = lambda _d: None
    _cgroup.read_kv = lambda _p: {"populated": 1}

    try:
        for r1 in monotone:
            for r2 in monotone:
                for dy in ((0, 0, 0), (20 * M, 10 * M, 0), (20 * M, 20 * M, 20 * M)):
                    for ext_mid in (0, 20 * M, 40 * M):
                        keep = 8 * M
                        used_mid = r1[1] + (r2[1] + keep) + dy[1] + ext_mid
                        if used_mid > total:
                            continue
                        avail_mid = total - used_mid
                        u1 = "memrun-1-00000001.scope"
                        u2 = "memrun-2-00000002.scope"
                        u3 = "memrun-3-00000003.scope"
                        u4 = "memrun-4-00000004.scope"
                        current_job.clear()
                        current_scope.clear()
                        current_scope[f"/fake/{u1}"] = (r1[0], r1[2])
                        current_job[f"/fake/{u2}"] = (r2[0], r2[2])
                        current_scope[f"/fake/{u2}"] = (r2[0] + keep, r2[2] + keep)
                        current_scope[f"/fake/{u3}"] = (dy[0], dy[2])

                        for cand_claim in (16 * M, 20 * M, 24 * M, 40 * M, 80 * M):
                            for r2_surviving in (False, True):
                                phase = 0

                                def limits_cb(a: int = avail_mid) -> tuple[int, int]:
                                    nonlocal phase
                                    phase = 1
                                    return total, a

                                adm = Admission(
                                    "10M",
                                    "/fake",
                                    limits=limits_cb,
                                    clock=lambda: 100.0,
                                    mono_clock=lambda: 100.0,
                                )
                                s1 = Scope.parse(u1, "/fake")
                                s2 = Scope.parse(u2, "/fake")
                                s3 = Scope.parse(u3, "/fake")
                                s4 = Scope.parse(u4, "/fake")
                                assert s1 and s2 and s3 and s4
                                adm.running.append(
                                    Job("r1", 40 * M, s1, 0.0, started=0.0)
                                )
                                if r2_surviving:
                                    adm.surviving[s2] = 40 * M
                                else:
                                    adm.running.append(
                                        Job("r2", 40 * M, s2, 0.0, started=0.0)
                                    )
                                adm.dying[s3] = 102.0
                                cand = Job("c", cand_claim, s4, 90.0, unfit_since=90.0)
                                adm.queue.append(cand)
                                decided = adm.step()
                                checked += 1
                                if decided:
                                    ev = decided[0][1]["event"]
                                    if ev == "admitted":
                                        admits += 1
                                        committed = (
                                            40 * M
                                            + 40 * M
                                            + cand_claim
                                            + keep
                                            + ext_mid
                                            + dy[1]
                                            + reserve
                                        )
                                        if committed > total:
                                            errors.append(
                                                "A2 BRACKETING_OVER_ADMIT: "
                                                f"r1={r1} r2={r2} surv={r2_surviving} "
                                                f"dy={dy} ext={ext_mid // M}M "
                                                f"cand={cand_claim // M}M "
                                                f"committed={committed // M}M"
                                            )
                                            return errors
                                    elif ev == "refused":
                                        refuses += 1
                                        if cand_claim + ext_mid + reserve <= total:
                                            errors.append(
                                                "A4 BRACKETING_FALSE_REFUSE: "
                                                f"r1={r1} r2={r2} surv={r2_surviving} "
                                                f"dy={dy} ext={ext_mid // M}M "
                                                f"cand={cand_claim // M}M"
                                            )
                                            return errors
    finally:
        _cgroup.read_non_reclaimable = real_read
        _cgroup._kill_cgroup = real_kill
        _cgroup.read_kv = real_kv

    if admits == 0 or refuses == 0:
        return [f"A2/A4 BRACKETING_VACUOUS: admits={admits} refuses={refuses}"]
    print(
        f"[bracketing] checked {checked} monotone trajectories "
        f"(admits={admits}, refuses={refuses}), errors=0"
    )
    return errors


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


def run_all() -> list[str]:
    errors: list[str] = []
    errors.extend(check_non_reclaimable_accounting())
    errors.extend(check_bracketing_exhaustive())
    errors.extend(check_hierarchical_limits())
    return errors


if __name__ == "__main__":
    errs = run_all()
    for e in errs:
        print(e, file=sys.stderr)
    raise SystemExit(1 if errs else 0)
