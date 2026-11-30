# memgate

`memgate` is a FIFO memory admission daemon (`memgated`) and runner (`memrun`) for Linux cgroup v2 with `systemd --user` 254 or newer. It requires Python 3.11 or newer and has no third-party runtime dependencies.

> **Research prototype.** This project is an early research prototype. Its CLI flags, socket protocol, and exit codes may change without notice. We do not promise backward compatibility or active support.

## How it works

1. `memgated` listens on a same-user Unix socket (`$XDG_RUNTIME_DIR/memgated.sock` by default) and queues claims in FIFO order.
2. A claim is admitted when live `MemAvailable` minus running unspent claims stays at or above the configured reserve (15% of total memory by default). Claims larger than the machine can ever fit are refused immediately (exit 98).
3. `memrun` holds the socket open while running the command inside a `systemd-run --user --scope` under `memgate.slice` with `MemoryMax` set to the claim, swap disabled, and `OOMPolicy=kill` (OOM returns exit 99). If the client disconnects, `memgated` writes `1` to `cgroup.kill`.

## Install and usage

```bash
pip install .
memgated --reserve 15%
memrun --mem 2G -- pytest -q
memrun --status
```

## License

This project is licensed under the [Apache License 2.0](LICENSE).
