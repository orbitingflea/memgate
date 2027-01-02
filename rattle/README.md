# Verified Rattle Core for `memgate`

`rattle/` formalizes and proves `memgate`'s process-tree tracking, watchdog enforcement, and memory-admission state machines in Rattle and AnTT with zero axioms and zero unproved modules.

## Crates

- `rattle/memgate_core/` (`rattle_library` + `rattle_test`): `#[total]` verified implementations and AnTT proofs for `proctree`, `watchdog`, and `admission`.
- `rattle/memgate_engine/` (`rattle_binary` + `rattle_test`): verified x86-64 Linux CLI wrapping `memgate_core` over stdin/stdout for differential conformance testing against Python `memgate` (`tests/test_rattle_conformance.py`).

## Proved rules

- `proctree`: `descendants` returns only strictly positive, duplicate-free PIDs strictly excluding all roots (even under cyclic `/proc` snapshots), is sound (`Reachable`), fixed-point closed/complete (`IsClosed` + `closed_implies_complete`), and terminates on arbitrary graphs. `is_live_process` promotes multithreaded zombie leaders with live threads. `parse_smaps_pss_bytes`, `parse_smaps_pss_lower_bytes`, `vma_live_anon_upper_kb`, `bracketed_smaps_lower_bytes`, `bracketed_smaps_upper_bytes`, and `effective_non_reclaimable` require both `Pss_Anon` and `Pss_Shmem` (or fall back to RSS), prove the lower bound for admission (`smaps_lower-sound`), prove single-read `smaps_rollup` `LazyFree` bounds (`smaps_lower-le-adj`, `smaps_adj_anon-sound`, `smaps_adj_anon-le-pss`, `smaps_adj_anon-exact-unshared`), prove per-VMA `smaps` live-anonymous bounds isolating clean file mappings (`vma_live_anon_upper-zero-file`, `vma_live_anon_upper-sound-pure`, `vma_live_anon_upper-sound-mixed`, `vma_live_anon_upper-exact-private`), prove bracketed rollup + `smaps` combination ordering and soundness (`bracketed_smaps-lower-le-upper`, `bracketed_smaps-upper-le-max-rollup`, `bracketed_smaps-upper-sound`), and guard `* 1024` against overflow.
- `watchdog`: `WatchdogState` maintains `claim > 0` and `oom_killed => peak > claim` across all methods. `enforce_poll` is a no-op once failed or stopped, uses the RSS fast path when `rss_sum <= claim`, and keeps `peak` and `oom_killed` monotone. `on_error` fails closed; `on_stop` caps `ru_maxrss` at `claim`; `resolve_exit`, `resolve_finish`, and `resolve_cgroup_exit` prove precedence (`oom -> 99`, `failed_without_oom -> 125`, `sigterm -> 143`, `timed_out -> 124`, signal exit `128 - rc`, unstarted signal and timeout preservation).
- `admission`: `compute_budget` proves unbounded AnTT theorems `bracketing_reserve_safety` (arbitrary `n` active scopes) and `bracketing_no_false_refusal` (arbitrary `n` active and `m` dying scopes, including `u64::MAX` saturation). `step_queue` proves conservation, immediate refusal of impossible claims, `sum_admitted <= admissible`, `decisions_sound`, head `unfit_since_ms` clearing, and `exact_fifo_decisions` (exact `(id, mem, is_refused_impossible)` ordering of all decisions and remaining jobs against the input queue). `sweep_dying` and `MetricsState` prove deadline partitioning and job-count conservation.

## Internal implementation duties

- Python `memgate` (`_proctree.py`, `_watchdog.py`, `_admission.py`, `_launch.py`) remains the runtime implementation and must stay aligned with `memgate_core`. Running `pytest tests/test_rattle_conformance.py` after building `memgate_engine` differentially checks `descendants`, `smaps_rollup` PSS, watchdog enforcement/exit traces, cgroup exit resolution, and admission budget/FIFO stepping against Python (`is_live_process`, `sweep_dying`, and `MetricsState` are covered by `memgate_core_test` and Python unit tests).
- Callers must supply truthful `/proc` and cgroup v2 readings, deliver poll ticks and stop/error events, enforce returned kill/exit decisions, and avoid mutating `WatchdogState` fields directly outside the state transitions.

## External assumptions

- Monotonic clocks for admission wait/grace deadlines and watchdog polling.
- Within a single `compute_budget` call, each active or dying scope's non-reclaimable memory is bracketed between its pre- and post-`MemAvailable` samples (no unobserved free-then-reallocate trough).
- Memory accounting and bracketing inequalities at the `MemAvailable` sample point:
  - `bracketing_reserve_safety` assumes each active scope's job memory is lower-bounded by `min(job_before, job_after)` (`JobsBracketed`), `mem_available + ext + sum(active_mid) + dying_mid <= mem_total`, and `sum_unused_exact(active) <= u64::MAX`.
  - `bracketing_no_false_refusal` assumes each active and dying scope's memory is upper-bounded by `max(scope_before, scope_after)` (`ScopesBracketed`, `DyingBracketed`) and `mem_total <= mem_available + ext + sum(active_mid) + sum(dying_mid)`.
- Linux kernel `/proc` and cgroup v2 counters report process memory and liveness faithfully within standard kernel rstat/watermark lag.

## Verification

`rattle/setup.sh` clones and bootstraps `https://github.com/anthropics/rattle` at pinned commit `3237c1496bb7566637d2bacf51c67d8c984d4e56` into `third_party/rattle`, and `rattle/pin.bzl` verifies `.git/HEAD` (or its ref) equals that commit plus the SHA-256 checksums of `MODULE.bazel`, `bazel/rules.bzl`, and `build/rattle` (watching those files for changes).

Prerequisites on x86-64 Linux (AVX2):

- **Bootstrapping from a clean checkout**: `git`, `gcc`, `rustup` (for upstream Rattle's Cargo/musl bootstrap; 32 GiB RAM), and Bazel 9:

```bash
./rattle/setup.sh
bazel test --jobs=2 //...
bazel build --jobs=2 //rattle/memgate_engine:memgate_engine
PYTHONPATH=src pytest -q tests/test_rattle_conformance.py
```

- **With an existing prebuilt Rattle checkout at commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`**: `git`, `gcc`, and Bazel 9 — skip `./rattle/setup.sh` and pass `--override_module=rattle="$RATTLE_REPO/rattle"` to `bazel` (`rattle/pin.bzl` still verifies the checkout's commit and `build/rattle` checksum).
