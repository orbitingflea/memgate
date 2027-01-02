---
name: verify-memgate
description: "Formally verify memgate's admission budgeting, non-reclaimable memory accounting, daemon socket lifecycle, and cgroup v2 launch/teardown OOM invariants. Use whenever editing src/memgate/_admission.py, src/memgate/common.py, src/memgate/memgated.py, src/memgate/_cgroup.py, or src/memgate/_launch.py."
---

# Verify memgate Invariants

Run bounded explicit-state formal verification against `memgate`'s stateful admission, accounting, server, and scope-launch code before shipping changes to any covered file.

## Run

```bash
python3 .agents/skills/verify-memgate/scripts/verify_all.py
```

Run a single suite while iterating:

```bash
python3 .agents/skills/verify-memgate/scripts/verify_accounting.py
python3 .agents/skills/verify-memgate/scripts/verify_limits.py
python3 .agents/skills/verify-memgate/scripts/verify_admission.py
python3 .agents/skills/verify-memgate/scripts/verify_server.py
python3 .agents/skills/verify-memgate/scripts/verify_launch_model.py
python3 .agents/skills/verify-memgate/scripts/verify_launch_code.py
```

Tool choice: pure Python 3.11+ standard library (the same runtime `memgate` requires, with zero external dependencies). The admission and server checks run explicit-state BFS directly against the real Python classes (`Admission`, `Server`, `read_non_reclaimable`) so code drift cannot hide behind a separate model. The launch check combines an explicit-state BFS of the `_launch.py` + `GUARD` + `_cgroup.py` protocol with code-coupled assertions against the real functions.

## Coverage and sync commit

`sync_commit`: `a504532c4290ae3a9ccf10889124cab7bd091dbb`

| Check | Covered files and symbols |
|---|---|
| `verify_accounting.py` | `src/memgate/common.py`: `read_non_reclaimable`, `NONRECLAIM`; `src/memgate/_cgroup.py`: `Scope.non_reclaimable`, `Scope.sample_non_reclaimable`; `src/memgate/_admission.py`: `Admission.budget`, `Admission.step` |
| `verify_limits.py` | `src/memgate/common.py`: `mem_limits`, `parse_reserve`, `find_int`, `read_non_reclaimable`; `src/memgate/_admission.py`: `Admission._sample_budget`, `Admission.budget`, `Admission.step`, `Admission.status` |
| `verify_admission.py` | `src/memgate/_admission.py`: `Admission.submit`, `Admission.release`, `Admission.step`, `Admission.recover`, `KILL_WINDOW`, `REFUSE_GRACE`; `src/memgate/_cgroup.py`: `Scope.populated`, `Scope.memory_max`, `discover_scopes` |
| `verify_server.py` | `src/memgate/memgated.py`: `Server.serve_once`, `Server._accept`, `Server._read`, `Server._write_status`, `Server._send`, `Server._drop`, `Server._poll_timeout`, `Server._select_timeout`, `Server.close` |
| `verify_launch_model.py` | `src/memgate/_launch.py`: `GUARD`, `start`, `_terminate`, `wait`, `drain`, `finish`, `_retire`, `launch`, `DRAIN_GRACE`, `TERM_GRACE`, `KILL_WAIT`; `src/memgate/_cgroup.py`: `Scope`, `systemctl` |
| `verify_launch_code.py` | Direct code-coupled checks on `src/memgate/_launch.py` (`GUARD`, `start`, `_terminate`, `wait`, `drain`, `finish`, `_retire`, `launch`) and `src/memgate/_cgroup.py` (`Scope.memory_events`, `Scope.memory_pressure`, `MemoryPressure`, `systemctl`, `SYSTEMCTL_TIMEOUT`) |

Before trusting a pass, check whether covered files changed after `sync_commit`:

```bash
git diff --stat a504532c4290ae3a9ccf10889124cab7bd091dbb -- \
  src/memgate/common.py src/memgate/_admission.py src/memgate/memgated.py \
  src/memgate/_cgroup.py src/memgate/_launch.py
```

## Properties verified

### Admission, accounting, and daemon (`verify_accounting.py`, `verify_limits.py`, `verify_admission.py`, `verify_server.py`)

- **A1 (Disjoint unique scopes):** A scope unit belongs to at most one of `queue`, `running`, `dying`, or `surviving`, and duplicate active units are rejected.
  - *Harm if broken:* Two jobs share one cgroup limit or one job's teardown kills another job's scope.
- **A2 (Reserve safety under bracketing):** Every admitted batch keeps `sum(running claims) + sum(surviving claims) + ext + dying_held + reserve <= total` across both host and nested ancestor cgroup v2 `memory.max` limits, `read_non_reclaimable()` matches non-`MemAvailable` kernel memory (excluding `MADV_FREE` lazy-freed pages and `slab_reclaimable`, including `unevictable` and `sock`), and `status()` per-job `used` memory stays consistent with `unused_claims`.
  - *Harm if broken:* The daemon over-admits jobs into the host reserve, triggering system OOM kills.
- **A3 (Strict FIFO among fit-possible claims):** Claims above `total - reserve` are refused immediately; all other decisions happen in exact queue order with no head-of-line jumping.
  - *Harm if broken:* Large jobs starve indefinitely behind smaller arrivals.
- **A4 (No false refusal):** A claim with `claim + ext + reserve <= total` is never refused while running or dying jobs hold memory.
  - *Harm if broken:* Valid jobs fail with exit 98 instead of waiting for running jobs to finish.
- **A5 (Progress and dying sweep):** Every dying scope receives `scope.kill()` on each `step()`, no non-head job keeps a stale `unfit_since`, and a waiting head eventually admits or refuses as jobs release and time advances.
  - *Harm if broken:* Deadlocked queue or leaked dying scopes that hold memory forever.
- **A6 (Server claimant consistency):** Across all arrival orders, non-blocking `BlockingIOError` retries, and send failures (`BrokenPipeError`, partial write), `set(server.claimants) == set(queue) | set(running)`, no socket is double-unregistered, an admitted job whose reply fails moves to `dying`, status-only turns do not starve `_select_timeout()` / `_next_step` deadlines or surviving-scope/queued-drop wakes, and `Server.close()` closes client sockets without closing `lsock`.
  - *Harm if broken:* Phantom running jobs hold claims forever after their client disconnects.

### Scope launch and teardown (`verify_launch_model.py`, `verify_launch_code.py`)

- **L1 (No uncapped execution):** `argv` runs only after the scope (or `job/` sub-cgroup in stats mode) has `memory.max == claim` verified by `GUARD`.
  - *Harm if broken:* A job runs without its memory cap and can exhaust host RAM.
- **L2 (No missed OOM):** Any OOM in the leader or a leftover background child returns exit code `99` in both modes, and in stats mode writes `oom_killed: true` and `returncode: 99`.
  - *Harm if broken:* OOM failures look like exit 0, corrupting callers that retry on 99.
- **L3 (Clean teardown):** When `launch()` returns, no leader, background child, or keeper process remains in the scope, the unit is retired in systemd, and a hung `systemctl` does not hang or crash teardown.
  - *Harm if broken:* Orphaned processes keep consuming memory or failed units accumulate in systemd.
- **L4 (Consistent stats output):** In `--stats-file` mode, when the job started, the stats file records `returncode` equal to the returned exit status, `memory_max_events` and `pressure_*_us` counters when present, and a non-stale `peak_bytes >= true_peak`; an unstarted job writes no stats file and preserves external signal exit codes instead of rewriting them to `125`.
  - *Harm if broken:* Callers record underestimated peak memory or misclassify external kills as guard failures.
- **L5 (SIGTERM status):** A `SIGTERM` arriving before the final `sigpending()` check produces exit code `143` unless an OOM occurred (OOM takes precedence with `99`).
  - *Harm if broken:* Cancelled jobs appear to succeed or fail with the wrong exit code.
- **L6 (Timeout status):** A `--timeout` expiration terminates the job tree and produces exit code `124` (with `timed_out: true` in stats mode when started) unless an OOM (`99`) or `SIGTERM` (`143`) occurred; non-timeout exits record `timed_out: false`.
  - *Harm if broken:* Timed-out jobs leak processes or report wrong status, or OOM/SIGTERM is masked by a timeout.

## Bounds and assumptions

- **Admission bounds:** 3 concurrent jobs (`normal_3jobs`, `with_impossible`) and 2 jobs + 1 surviving scope (`with_surviving`), real-directory surviving-scope recovery, discrete memory levels, 2 running scopes + 1 dying scope for exhaustive bracketing trajectories, 288 nested cgroup limit cases, and 3 clients x 3 send outcomes plus non-blocking I/O and step-scheduling checks for `Server`.
- **Admission assumptions:**
  - Linux 5.18+ cgroup v2 `memory.stat` includes the `kernel` counter.
  - `ext` is non-reclaimable memory held outside tracked `running | dying` scopes; `read_non_reclaimable()` matches non-`MemAvailable` memory within kernel rstat/watermark lag.
  - Within one `budget()` call, each scope's non-reclaimable memory is monotone (a free-then-reallocate trough during one `budget()` call is an accepted sampling bound, observed under 1 MiB on Linux 6.8).
  - A `--stats-file` scope between `mkdir` and `+memory` temporarily credits up to `KEEP_CAP` (8 MiB) of helper memory to the job via `sample_non_reclaimable()` fallback.
  - Dying scopes release their memory within `KILL_WINDOW` (2.0 s); unkillable tasks past 2 s become part of `ext`.
  - Surviving cgroup scopes in `memgate.slice` are recovered across `memgated` restarts from their `memory.max` limits and pruned once unpopulated; watchdog mode does not recover surviving jobs because `/proc` does not store claim sizes.
- **Launch bounds:** 1 leader process, 1 background descendant (polite or ignoring `SIGTERM`), 1 keeper process, plain and stats modes, and discrete peak levels.
- **Launch assumptions:**
  - Absent an external `systemctl stop` or kill of `keep/`, the keeper stays alive under `KEEP_CAP` until `kill_keeper()`.
  - The stats file's parent directory is writable (otherwise `_write_stats` warns and skips writing JSON).
  - Killed tasks exit within `KILL_WAIT` (2.0 s) and systemd's stop timeouts (very large leftovers above ~45 GiB can outlast 2 s + 2 s).
  - `L5` applies to `SIGTERM` arriving before the final `sigpending()` check.

## What this check does not cover

- Real Linux kernel cgroup v2 rstat batching, real `MemAvailable` watermarks, and real systemd D-Bus timing (covered by `tests/test_e2e.py`).
- `src/memgate/memrun.py` CLI parsing, `src/memgate/_format.py` status formatting, nested `MEMRUN_JOB` inheritance, and `memgated.listen()` socket lock files.
- Watchdog mode: `src/memgate/_watchdog.py` and `src/memgate/_proctree.py` (covered by `tests/test_e2e.py`, `tests/test_proctree.py`, `tests/test_watchdog.py`, and optional `rattle/` conformance tests).

## Interpreting failures

1. **Failure in `verify_accounting.py`, `verify_limits.py`, `verify_admission.py`, `verify_server.py`, or `verify_launch_code.py`:** The check executed real `memgate` code. Replay the printed trace against the named function. Treat it as a real bug unless an intentional contract change altered the expected behavior.
2. **Failure in `verify_launch_model.py`:** Replay every step of the printed trace against `src/memgate/_launch.py` and `src/memgate/_cgroup.py`.
   - If every step can occur in the real code, it is a real bug. Fix the code, not the property.
   - If a step is impossible in the real code, the model drifted from `_launch.py`. Update the model from the code and rerun.
3. Never weaken a property or add a convenient assumption to make a failing check pass.

## Updating after an intentional change

1. Diff the covered files from `sync_commit` to `HEAD`.
2. Update the model or code-coupled harness directly from the new code so one indivisible code step remains one step in the check. Only change a property if the code's documented promise changed on purpose.
3. Run `python3 .agents/skills/verify-memgate/scripts/verify_all.py`.
4. Prove the updated check can still fail: introduce a small scratch break (such as removing a guard or swapping a bound), confirm `verify_all.py` catches it, then revert the scratch break and confirm `verify_all.py` passes cleanly.
5. Update `sync_commit` in this file ONLY after confirming the checks match the code at that commit.

To catch up after changes that skipped this skill, diff covered files from `sync_commit` to `HEAD`, update the checks from the code, prove each updated check can still fail on a scratch break, and advance `sync_commit`.
