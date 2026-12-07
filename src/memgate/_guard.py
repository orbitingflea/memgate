"""Standalone stats-mode scope guard invoked under python -I -S."""

from __future__ import annotations

import errno
import os
import signal
import sys


def _err(msg: str) -> None:
    try:
        os.write(2, f"memrun-guard: {msg}\n".encode("utf-8", "replace"))
    except OSError:
        pass


def _die(msg: str) -> None:
    _err(msg)
    os._exit(125)


def _write_text(path: str, text: str) -> None:
    with open(path, "w") as f:
        f.write(text)


def _write_optional_text(path: str, text: str) -> None:
    try:
        fd = os.open(path, os.O_WRONLY | os.O_TRUNC)
    except FileNotFoundError:
        return
    with os.fdopen(fd, "w") as f:
        f.write(text)


def _start_keeper(cg: str, keep_r: int, start_w: int, pass_fds: list[int]) -> None:
    try:
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, signal.SIG_IGN)
        _write_text(f"{cg}/keep/cgroup.procs", f"{os.getpid()}\n")
        if keep_r != 0:
            os.dup2(keep_r, 0)
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, 1)
        os.dup2(devnull, 2)
        if devnull > 2:
            os.close(devnull)
        for fd in {keep_r, start_w, *pass_fds}:
            if fd > 2:
                try:
                    os.close(fd)
                except OSError:
                    pass
        if os.fork() == 0:
            os.execv("/bin/sh", ["/bin/sh", "-c", "read -r _"])
            os._exit(1)
        os._exit(0)
    finally:
        os._exit(1)


def run(
    args: list[str],
    *,
    proc_cgroup: str = "/proc/self/cgroup",
    cgroup_root: str = "/sys/fs/cgroup",
) -> None:
    claim, unit, ppid, keep_cap, keep_r_s, start_w_s, fds_s, *argv = args
    if not argv:
        _die("missing command")
        return
    keep_r, start_w = int(keep_r_s), int(start_w_s)
    pass_fds = [int(x) for x in fds_s.split()]
    step = "read /proc/self/cgroup"
    try:
        with open(proc_cgroup) as f:
            rel = next((s[3:].strip() for s in f if s.startswith("0::")), "")
        cg = f"{cgroup_root}{rel}"
        if not cg.endswith(f"/memgate.slice/{unit}"):
            _die(f"expected scope {unit}")
            return
        if str(os.getppid()) != ppid:
            _die("parent memrun exited")
            return
        step = "mkdir sub-cgroups"
        os.mkdir(f"{cg}/job")
        os.mkdir(f"{cg}/keep")
        for path, val, step in (
            (f"{cg}/job/cgroup.procs", f"{os.getpid()}\n", "enter job cgroup"),
            (f"{cg}/cgroup.subtree_control", "+memory\n", "enable memory subtree"),
            (f"{cg}/job/memory.max", f"{claim}\n", "set job memory.max"),
            (f"{cg}/job/memory.oom.group", "1\n", "set job memory.oom.group"),
            (f"{cg}/keep/memory.max", f"{keep_cap}\n", "set keep memory.max"),
        ):
            _write_text(path, val)
        step = "set job memory.swap.max"
        _write_optional_text(f"{cg}/job/memory.swap.max", "0\n")
        step = "verify job memory.max"
        with open(f"{cg}/job/memory.max") as f:
            if f.read().strip() != claim:
                _die(f"job memory.max != {claim}")
                return
        step = "start scope keeper"
        pid = os.fork()
    except OSError:
        _die(f"{step} failed")
        return
    if pid == 0:
        _start_keeper(cg, keep_r, start_w, pass_fds)
    _, st = os.waitpid(pid, 0)
    if not os.WIFEXITED(st) or os.WEXITSTATUS(st) != 0:
        _die("start scope keeper failed")
        return
    os.close(keep_r)
    os.set_inheritable(start_w, False)
    try:
        os.write(start_w, b"1")
    except OSError:
        _die("signal start failed")
        return
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    if hasattr(signal, "SIGXFSZ"):
        signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
    try:
        os.execvp(argv[0], argv)
    except (OSError, ValueError) as e:
        signal.signal(signal.SIGPIPE, signal.SIG_IGN)
        try:
            os.write(start_w, b"0")
        except OSError:
            pass
        os.close(start_w)
        msg = e.strerror if isinstance(e, OSError) and e.strerror else str(e)
        _err(f"{argv[0]}: {msg}")
        code = 127 if isinstance(e, OSError) and e.errno == errno.ENOENT else 126
        os._exit(code)


if __name__ == "__main__":
    run(sys.argv[1:])
