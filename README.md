# memgate

`memgate` is a FIFO memory admission daemon (`memgated`) and runner (`memrun`) for Linux 5.19+ cgroup v2 with `systemd --user` 254 or newer. [Watchdog mode](#watchdog-mode) runs without either, for example in a container. It requires Python 3.11 or newer and has no third-party runtime dependencies.

> **Research prototype.** This project is an early research prototype. Its CLI flags, socket protocol, and exit codes may change without notice. We do not promise backward compatibility or active support.

## How it works

1. `memgated` listens on a same-user Unix socket (`$XDG_RUNTIME_DIR/memgated.sock` by default) and queues claims in FIFO order.
2. A claim is admitted when live `MemAvailable` minus running unspent claims stays at or above the configured reserve (15% of total memory by default). Claims larger than the machine can ever fit are refused immediately (exit 98), and a queued head that cannot fit due to external memory use is also refused with exit 98 after a short grace period.
3. `memrun` holds the socket open while running the command inside a `systemd-run --user --scope` under `memgate.slice` with swap disabled. If the client disconnects, `memgated` writes `1` to `cgroup.kill`. If `memgated` restarts, it recovers live scopes already running in `memgate.slice` from their cgroup `memory.max` limits so surviving jobs remain budgeted until they exit, and lists them under `surviving` in `--status`.

`memrun` has two modes. In both, the command can use at most the claimed memory, and exceeding it kills the whole job and returns exit 99.

- **Plain:** the command runs directly in the scope, which has `MemoryMax` set to the claim and `OOMPolicy=kill`.
- **`--stats-file PATH`:** the command runs in a `job` child cgroup with `memory.max` set to the claim and `memory.oom.group` enabled. A small helper in a sibling `keep` cgroup keeps the scope alive until `memrun` has read the stats, so the scope uses `OOMPolicy=continue` and a `MemoryMax` of the claim plus 8 MiB. `memrun` then writes the unit, claim, peak memory, `memory.max` event count (`memory_max_events`), memory pressure stall totals (`pressure_some_us`, `pressure_full_us`), OOM result (`oom_killed`), timeout result (`timed_out`), and exit status to `PATH` as JSON (cgroup-only fields are `null` when unavailable, such as in watchdog mode or when PSI is disabled). The file is not written if the limit could not be set up. If the limit was set but the command could not be executed, the file reports exit status 126 or 127.

`--wait-timeout DURATION` bounds time spent waiting in the queue before admission (exit 124), and `--timeout DURATION` bounds command execution time after admission (terminates the job tree and returns exit 124, with OOM and `SIGTERM` taking precedence).

Inside a running job, a nested `memrun` runs its command directly under the outer limit: it makes no new claim and ignores `--stats-file` and `--timeout`.

## Watchdog mode

`memgated --watchdog` needs neither `systemd` nor a writable cgroup v2 hierarchy, only a kernel whose `/proc/PID/smaps_rollup` reports `Pss_Anon` and `Pss_Shmem`. Admission, `memrun` options, and exit codes stay the same, but `memrun` enforces the claim itself: every 0.25 seconds it adds up the memory of all processes the command started, and kills them all with exit 99 if they exceed the claim.

This is weaker than a cgroup limit:

- A job can overshoot its claim between two checks. Keep `--reserve` large enough to absorb that. Running claims and the reserve always fit in total memory at admission, so `--reserve 12G` on a 50 GiB machine also keeps all jobs together near 38 GiB.
- Page cache, kernel memory, swapped memory, and shared memory that no process has mapped are not counted.
- Processes whose `/proc/PID/smaps_rollup` is unreadable (such as those running as another user or marked non-dumpable) fall back to `RssAnon + RssShmem`, which counts shared pages in full for each process.
- The peak memory in the stats file is an estimate from these checks.
- If `memrun` itself is killed, `memgated` finds the job by the `MEMRUN_JOB` environment variable, so processes that cleared their environment can survive.
- Surviving jobs are not recovered across `memgated` restarts because `/proc` does not store claim sizes.

The mode is never chosen automatically: without `--watchdog`, a machine without a working `systemd --user` refuses to run the command.

## Install and usage

```bash
pip install .
memgated --reserve 15%
memrun --mem 2G -- pytest -q
memrun --status
memrun --status --format text
memrun --status --format prometheus
```

## License

This project is licensed under the [Apache License 2.0](LICENSE).
