Review against these repository invariants:

- Runtime code must stay Python 3.11+ standard library only (`dependencies = []` in `pyproject.toml`) with no persistent state on disk.
- Keep `memgated` a pure-FIFO Unix-socket admission daemon without daemon child spawning, file-descriptor passing, fixed global budgets, or small-job bypasses.
- Compute admission budgets from live `MemAvailable` minus running unspent claims using `memory.stat` non-reclaimable keys (`anon`, `shmem`, `slab_unreclaimable`, `kernel_stack`, `pagetables`), never `memory.current`, and refuse claims above `min(total, avail + running_used) - reserve`.
- Enforce memory caps in `memrun` via `systemd-run --user --scope` on Linux cgroup v2 with `MemoryMax`, `MemorySwapMax=0`, `OOMPolicy=kill`, and the pre-exec cgroup guard, never `rlimits`.
- Preserve `SO_PEERCRED` same-UID verification on both daemon and client and `cgroup.kill` cleanup on client disconnect.
- Keep the implementation minimal and direct; never include private host paths, personal usernames, or host-specific config in this repository.
