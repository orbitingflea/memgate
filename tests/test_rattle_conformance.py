"""Differential conformance tests between Python memgate and the verified Rattle engine."""

from __future__ import annotations

import json
import random
import resource
import signal
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from helpers import M, unit, write_stat

from memgate import _launch, _proctree, _watchdog
from memgate._admission import REFUSE_GRACE, Admission, Job
from memgate._cgroup import Scope
from memgate._proctree import Process

ROOT = Path(__file__).resolve().parents[1]
ENGINE = ROOT / "bazel-bin" / "rattle" / "memgate_engine" / "memgate_engine"

pytestmark = pytest.mark.skipif(
    not ENGINE.is_file(),
    reason=f"verified Rattle engine not built at {ENGINE}",
)


def _run_engine(lines: list[str]) -> list[str]:
    proc = subprocess.run(
        [str(ENGINE)],
        input="\n".join(lines) + "\n",
        text=True,
        capture_output=True,
        check=True,
        timeout=30,
    )
    return proc.stdout.splitlines()


def test_proctree_descendants_matches_rattle_on_random_and_cyclic_graphs() -> None:
    rng = random.Random(20270102)
    cmds: list[str] = []
    expected: list[set[int]] = []

    # Adversarial cyclic & non-positive root cases
    adversarial: list[tuple[list[int], dict[int, Process]]] = [
        (
            [5],
            {
                5: Process(6, False, 10),
                6: Process(5, False, 20),
                7: Process(6, False, 30),
            },
        ),
        ([5], {5: Process(5, False, 10), 6: Process(5, False, 20)}),
        ([0], {1: Process(0, False, 10), 2: Process(1, False, 20)}),
        (
            [5, 6],
            {
                5: Process(1, False, 10),
                6: Process(5, False, 20),
                7: Process(6, False, 30),
            },
        ),
        (
            [1, 2],
            {
                1: Process(2, False, 10),
                2: Process(1, False, 20),
                3: Process(2, False, 30),
            },
        ),
        (
            [-1, 0, 5],
            {
                -2: Process(5, False, 10),
                0: Process(5, False, 10),
                5: Process(6, False, 10),
                6: Process(5, False, 20),
            },
        ),
        ([-3, 0], {1: Process(-3, False, 10), 2: Process(0, False, 20)}),
    ]
    for roots, procs in adversarial:
        root_s = " ".join(str(r) for r in roots)
        proc_s = " ".join(
            f"{pid}:{p.parent}:{0 if p.zombie else 1}:{p.rss}"
            for pid, p in procs.items()
        )
        cmds.append(f"DESC {root_s} | {proc_s}")
        expected.append(_proctree.descendants(roots, procs))

    for _ in range(150):
        n = rng.randint(1, 16)
        pids = list(range(1, n + 1))
        procs = {
            pid: Process(rng.randint(0, n), rng.random() < 0.2, rng.randint(0, 1000))
            for pid in pids
        }
        k = rng.randint(1, 3)
        roots = [rng.randint(0, n + 2) for _ in range(k)]
        root_s = " ".join(str(r) for r in roots)
        proc_s = " ".join(
            f"{pid}:{p.parent}:{0 if p.zombie else 1}:{p.rss}"
            for pid, p in procs.items()
        )
        cmds.append(f"DESC {root_s} | {proc_s}")
        expected.append(_proctree.descendants(roots, procs))

    outputs = _run_engine(cmds)
    assert len(outputs) == len(expected)
    for idx, (out, exp) in enumerate(zip(outputs, expected, strict=True)):
        got = set() if out == "EMPTY" else {int(x) for x in out.split()}
        assert got == exp, f"case {idx}: {cmds[idx]!r} -> rattle={got} python={exp}"


def test_proctree_smaps_pss_matches_rattle(monkeypatch: pytest.MonkeyPatch) -> None:
    cases = [
        (4096, None, None, None, None, None, 0),
        (4096, 10, None, 10, 0, None, 0),
        (4096, None, 10, 10, 0, None, 0),
        (4096, 10, 20, 10, 0, None, 5),
        (4096, 30, 5, 65, 40, None, 40),
        (4096, 60, 20, 100, 20, 20, 20),
        (4096, 50, 0, 70, 40, 20, 40),
        (4096, 10, 20, 10, 0, None, 50),
        (4096, 30, 5, None, None, None, 40),
        (0, 0, 0, 0, 0, None, 0),
    ]
    cmds, expected = [], []
    fields = ("Pss_Anon", "Pss_Shmem", "Anonymous", "Shared_Clean")
    for rss, anon, shmem, anon_rss, sc, vma_lo, lazy in cases:
        opts = (anon, shmem, anon_rss, sc)
        lines = ["0-1 ---p 0 0:0 0 [rollup]"] + [
            f"{k}: {v} kB" for k, v in zip(fields, opts) if v is not None
        ]
        if lazy:
            lines.append(f"LazyFree: {lazy} kB")
        payload = ("\n".join(lines) + "\n").encode()
        smaps = (
            (
                f"0-1 rw-p 0 0:0 0\nSize: {lazy}\nPss: {vma_lo}\n"
                f"Shared_Clean: {lazy - vma_lo}\nAnonymous: {lazy}\nLazyFree: {lazy}\n"
            ).encode()
            if vma_lo is not None
            else b""
        )
        monkeypatch.setattr(_proctree, "_read_smaps_rollup", lambda _p, b=payload: b)
        monkeypatch.setattr(_proctree, "_read_smaps", lambda _p, b=smaps: b)
        expected.append(_proctree.non_reclaimable({1}, {1: Process(0, False, rss)}))
        toks = " ".join("-" if v is None else str(v) for v in (*opts, vma_lo))
        cmds.append(f"PSS {rss} {toks} {lazy}")

    assert [int(x) for x in _run_engine(cmds)] == expected


class _FakeProc:
    pid = 1

    def poll(self) -> int:
        return 0

    def kill(self) -> None:
        return None

    def wait(self) -> int:
        return 0


def test_watchdog_state_machine_matches_rattle(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    rng = random.Random(20270103)
    cmds: list[str] = []
    expected: list[tuple[int, bool, bool, int, bool, str]] = []

    monkeypatch.setattr(
        _watchdog.ctypes,
        "CDLL",
        lambda *_a, **_kw: SimpleNamespace(prctl=lambda *_args: 0),
    )
    monkeypatch.setattr(_watchdog, "start", lambda *_a, **_kw: _FakeProc())
    monkeypatch.setattr(_watchdog, "drain", lambda *_a, **_kw: None)
    monkeypatch.setattr(_watchdog, "warn", lambda _msg: None)
    monkeypatch.setattr(_watchdog.Tree, "_watch", lambda _self: None)

    for case_i in range(120):
        claim = rng.choice([100, 500, 1000]) * 1024
        leader_rc = rng.choice([-15, -9, -2, 0, 1, 2, 125, 127])
        sigterm = rng.choice([False, True])
        has_stats = rng.choice([False, True])
        rusage = rng.choice([0, 200, 1000, 2500]) * 1024
        n_events = rng.randint(0, 6)

        events: list[tuple[str, int, int]] = []
        ev_tokens: list[str] = []
        for _ in range(n_events):
            if rng.random() < 0.25:
                events.append(("E", 0, 0))
                ev_tokens.append("E")
            else:
                rss = rng.choice([0, 200, 500, 800, 1200, 2000]) * 1024
                pss = rng.randint(0, rss)
                events.append(("P", rss, pss))
                ev_tokens.append(f"P:{rss}:{pss}")

        captured: list[_watchdog.Tree] = []
        py_actions: list[str] = []
        kills: list[int] = [0]
        signals_sent: list[int] = [0]

        monkeypatch.setattr(
            _watchdog.Tree,
            "_kill_all",
            lambda _self, k=kills: k.__setitem__(0, k[0] + 1),
        )
        monkeypatch.setattr(
            signal,
            "pthread_kill",
            lambda _tid, _sig, s=signals_sent: s.__setitem__(0, s[0] + 1),
        )

        def _fake_wait(
            _proc: Any,
            tree: _watchdog.Tree,
            ev_list: list[tuple[str, int, int]] = events,
            rc: int = leader_rc,
            box: list[_watchdog.Tree] = captured,
            acts: list[str] = py_actions,
            k_ctr: list[int] = kills,
            s_ctr: list[int] = signals_sent,
        ) -> int:
            box.append(tree)
            for kind, rss_v, pss_v in ev_list:
                before_k, before_s = k_ctr[0], s_ctr[0]
                if kind == "E":
                    tree._fail(OSError("injected"))
                    assert k_ctr[0] == before_k + 1
                    assert s_ctr[0] == before_s + 1
                    acts.append("E")
                else:
                    polled = [False]
                    live = {2: Process(1, False, rss_v)}

                    def _poll_live(
                        m: dict[int, Process] = live, p: list[bool] = polled
                    ) -> dict[int, Process]:
                        p[0] = True
                        return m

                    monkeypatch.setattr(tree, "_live", _poll_live)
                    monkeypatch.setattr(
                        _proctree, "non_reclaimable", lambda _a, _b, v=pss_v: v
                    )
                    tree.enforce()
                    if not polled[0]:
                        assert k_ctr[0] == before_k
                        acts.append("N")
                    elif k_ctr[0] == before_k + 1:
                        acts.append("K")
                    else:
                        assert k_ctr[0] == before_k
                        acts.append("C")
            monkeypatch.setattr(tree, "_live", dict)
            return rc

        monkeypatch.setattr(_watchdog, "wait", _fake_wait)
        monkeypatch.setattr(
            resource,
            "getrusage",
            lambda _who, ru=rusage: SimpleNamespace(ru_maxrss=ru // 1024),
        )
        monkeypatch.setattr(
            signal,
            "sigpending",
            lambda s=sigterm: {signal.SIGTERM} if s else set(),
        )

        stats_path = tmp_path / f"stats-{case_i}.json"
        if stats_path.exists():
            stats_path.unlink()
        exit_code = _watchdog.launch(
            claim,
            unit(case_i),
            ["true"],
            stats_file=str(stats_path) if has_stats else None,
        )
        assert len(captured) == 1
        tree = captured[0]
        wrote = stats_path.exists()
        if wrote:
            data = json.loads(stats_path.read_text())
            assert data["returncode"] == exit_code
            stats_oom = bool(data["oom_killed"])
            stats_peak = int(data["peak_bytes"])
        else:
            stats_oom = tree.oom_killed
            stats_peak = tree.peak

        action_str = ",".join(py_actions) if py_actions else "-"
        expected.append(
            (exit_code, wrote, stats_oom, stats_peak, tree.failed, action_str)
        )
        cmds.append(
            f"WATCHDOG {claim} {leader_rc} {int(sigterm)} {int(has_stats)} {rusage} | {' '.join(ev_tokens)}"
        )

    outputs = _run_engine(cmds)
    assert len(outputs) == len(expected)
    for idx, (out, exp) in enumerate(zip(outputs, expected, strict=True)):
        parts = out.split()
        got = (
            int(parts[0]),
            parts[1] == "1",
            parts[2] == "1",
            int(parts[3]),
            parts[4] == "1",
            parts[5],
        )
        assert got == exp, f"case {idx}: {cmds[idx]!r} -> rattle={got} python={exp}"


def test_cgroup_exit_resolution_matches_rattle(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cmds: list[str] = []
    expected: list[tuple[int, bool, bool, int]] = []
    monkeypatch.setattr(_launch, "start", lambda *_a, **_kw: _FakeProc())
    monkeypatch.setattr(_launch, "drain", lambda *_a, **_kw: None)

    idx = 0
    for started in (False, True):
        for leader_rc in (-15, -9, -2, 0, 1, 125):
            for oom in (False, True):
                for sigterm in (False, True):
                    for has_stats in (False, True):
                        idx += 1
                        peak = 64 * M if (started and has_stats) else 0
                        stats_path = tmp_path / f"cg-{idx}.json"
                        if stats_path.exists():
                            stats_path.unlink()

                        class _FakeScope:
                            def __init__(
                                self,
                                _u: str,
                                _p: str,
                                *,
                                s: bool = started,
                                o: bool = oom,
                                pk: int = peak,
                            ) -> None:
                                self._started = s
                                self._oom = o
                                self._peak = pk

                            def capped_at(self, _claim: int) -> bool:
                                return self._started

                            def memory_events(self) -> dict[str, int]:
                                return {"oom_kill": 1 if self._oom else 0}

                            def memory_peak(self) -> int:
                                return self._peak

                            def memory_pressure(self) -> None:
                                return None

                            def kill_keeper(self) -> None:
                                return None

                        monkeypatch.setattr(_launch, "Scope", _FakeScope)
                        monkeypatch.setattr(
                            _launch, "wait", lambda _p, _s, rc=leader_rc: rc
                        )
                        monkeypatch.setattr(
                            _launch, "_retire", lambda _u, *, exited, o=oom: o
                        )
                        monkeypatch.setattr(
                            signal,
                            "sigpending",
                            lambda s=sigterm: {signal.SIGTERM} if s else set(),
                        )
                        exit_code = _launch.launch(
                            64 * M,
                            unit(idx),
                            ["true"],
                            stats_file=str(stats_path) if has_stats else None,
                        )
                        wrote = stats_path.exists()
                        if wrote:
                            data = json.loads(stats_path.read_text())
                            assert data["returncode"] == exit_code
                            assert data["oom_killed"] is oom
                            assert data["peak_bytes"] == peak
                        expected.append((exit_code, wrote, oom, peak))
                        cmds.append(
                            f"CGROUP_EXIT {int(started)} {leader_rc} {int(oom)} {int(sigterm)} {int(has_stats)} {peak}"
                        )

    outputs = _run_engine(cmds)
    assert len(outputs) == len(expected)
    for i, (out, exp) in enumerate(zip(outputs, expected, strict=True)):
        p = out.split()
        got = (int(p[0]), p[1] == "1", p[2] == "1", int(p[3]))
        assert got == exp, f"case {i}: {cmds[i]!r} -> rattle={got} python={exp}"


def _run_admission_case(rng: random.Random, case_dir: Path) -> tuple[
    str,
    tuple[tuple[int, int, int], list[tuple[int, str]], list[tuple[int, int | None]]],
]:
    total = rng.choice([200, 500, 1000]) * M
    avail = rng.randint(0, total // M) * M
    reserve_mb = rng.choice([0, 50, 100, 250])
    reserve = reserve_mb * M
    now_s = float(rng.randint(10, 50))
    now_ms = int(now_s * 1000)
    grace_ms = int(REFUSE_GRACE * 1000)

    n_active = rng.randint(0, 3)
    n_dying = rng.randint(0, 2)
    n_queue = rng.randint(1, 5)

    active_samples: list[tuple[int, int, int, int, int]] = []
    dying_samples: list[tuple[int, int]] = []
    active_scopes: list[Path] = []
    dying_scopes: list[Path] = []

    def set_phase(phase: int) -> None:
        for sc, (_cl, jb, ja, sb, sa) in zip(
            active_scopes, active_samples, strict=True
        ):
            write_stat(sc, sb if phase == 0 else sa)
            write_stat(sc / "job", jb if phase == 0 else ja)
        for sc, (sb, sa) in zip(dying_scopes, dying_samples, strict=True):
            write_stat(sc, sb if phase == 0 else sa)

    def limits_fn() -> tuple[int, int]:
        set_phase(1)
        return total, avail

    adm = Admission(
        f"{reserve_mb}M",
        str(case_dir),
        limits=limits_fn,
        clock=lambda: now_s,
        mono_clock=lambda: now_s,
    )

    for i in range(n_active):
        claim = rng.choice([32, 64, 128, 256]) * M
        jb = rng.randint(0, claim // M) * M
        ja = rng.randint(0, claim // M) * M
        sb = jb + rng.choice([0, 8]) * M
        sa = ja + rng.choice([0, 8]) * M
        active_samples.append((claim, jb, ja, sb, sa))
        u = unit(100 + i)
        sc = case_dir / u
        sc.mkdir()
        (sc / "job").mkdir()
        active_scopes.append(sc)
        adm.running.append(_make_running_job(f"r{i}", claim, Scope(u, str(sc)), now_s))

    for i in range(n_dying):
        sb = rng.choice([0, 32, 64, 128]) * M
        sa = rng.choice([0, 32, 64, 128]) * M
        dying_samples.append((sb, sa))
        u = unit(200 + i)
        sc = case_dir / u
        sc.mkdir()
        dying_scopes.append(sc)
        adm.dying[Scope(u, str(sc))] = now_s + 10.0

    queue_spec: list[tuple[int, int, int, int | None]] = []
    id_by_name: dict[str, int] = {}
    for i in range(n_queue):
        jid = i + 1
        mem = rng.choice([16, 64, 128, 256, 512, 950]) * M
        unfit_ms: int | None = None
        if i == 0 and rng.random() < 0.5:
            unfit_ms = now_ms - rng.choice([0, 2000, 5000, 7000])
        queue_spec.append((jid, mem, 0, unfit_ms))
        name = f"q{jid}"
        id_by_name[name] = jid
        job = adm.submit(name, mem, unit(300 + jid), jid)
        job.unfit_since = None if unfit_ms is None else unfit_ms / 1000.0

    set_phase(0)
    b = adm.budget()
    set_phase(0)
    decisions = adm.step()

    eff_reserve = min(total, reserve)
    limit = total - eff_reserve
    py_admissible = max(0, b.mem_available - b.unused_claims - b.reserve)
    py_dec: list[tuple[int, str]] = []
    for job, ev in decisions:
        jid = id_by_name[job.name]
        if ev["event"] == "admitted":
            py_dec.append((jid, "A"))
        elif job.mem > limit:
            py_dec.append((jid, "RI"))
        else:
            py_dec.append((jid, "RU"))
    py_rem: list[tuple[int, int | None]] = [
        (
            id_by_name[j.name],
            None if j.unfit_since is None else round(j.unfit_since * 1000),
        )
        for j in adm.queue
    ]
    act_s = " ".join(f"{c}:{jb}:{ja}:{sb}:{sa}" for c, jb, ja, sb, sa in active_samples)
    dye_s = " ".join(f"{sb}:{sa}" for sb, sa in dying_samples)
    q_s = " ".join(
        f"{jid}:{mem}:{qms}:{'-' if u is None else u}"
        for jid, mem, qms, u in queue_spec
    )
    cmd = f"ADMIT {now_ms} {grace_ms} {total} {avail} {reserve} | {act_s} | {dye_s} | {q_s}"
    return cmd, ((b.max_claim, b.unused_claims, py_admissible), py_dec, py_rem)


def test_admission_budget_and_fifo_step_matches_rattle(tmp_path: Path) -> None:
    rng = random.Random(20270104)
    cmds: list[str] = []
    expected: list[
        tuple[tuple[int, int, int], list[tuple[int, str]], list[tuple[int, int | None]]]
    ] = []

    for case_i in range(80):
        case_dir = tmp_path / f"adm-{case_i}"
        case_dir.mkdir()
        cmd, exp = _run_admission_case(rng, case_dir)
        cmds.append(cmd)
        expected.append(exp)

    outputs = _run_engine(cmds)
    assert len(outputs) == len(expected)
    for idx, (out, exp) in enumerate(zip(outputs, expected, strict=True)):
        sec = [s.strip() for s in out.split("|")]
        b_parts = sec[0].split()
        got_budget = (int(b_parts[1]), int(b_parts[2]), int(b_parts[3]))
        d_raw = sec[1].removeprefix("DEC").strip()
        got_dec = (
            []
            if d_raw == "-"
            else [(int(t.split(":")[0]), t.split(":")[1]) for t in d_raw.split()]
        )
        r_raw = sec[2].removeprefix("REM").strip()
        got_rem = (
            []
            if r_raw == "-"
            else [
                (
                    int(t.split(":")[0]),
                    None if t.split(":")[1] == "-" else int(t.split(":")[1]),
                )
                for t in r_raw.split()
            ]
        )
        assert (
            got_budget,
            got_dec,
            got_rem,
        ) == exp, f"case {idx}: {cmds[idx]!r}\n  rattle={(got_budget, got_dec, got_rem)}\n  python={exp}"


def _make_running_job(name: str, mem: int, scope: Scope, now: float) -> Job:
    return Job(name=name, mem=mem, scope=scope, queued=now, started=now)
