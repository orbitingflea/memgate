from __future__ import annotations

import subprocess
from collections.abc import Callable

import pytest

STATUS = ("--status",)
RUN = ("--mem", "64M")
CMD = ("--", "true")


@pytest.mark.parametrize(
    ("args", "code"),
    [
        (("--help",), 0),
        (STATUS, 97),
        ((*RUN, *CMD), 97),
        ((*RUN, "--pass-fd", "0", *CMD), 2),
        ((*RUN, "--pass-fd", "-1", *CMD), 2),
        ((*RUN, "--pass-fd", "abc", *CMD), 2),
        ((*RUN, "--pass-fd", "987654", *CMD), 2),
        ((*RUN, "--pass-fd", str(1 << 40), *CMD), 2),
        (("--mem", "1M", *CMD), 2),
        (RUN, 2),
        (CMD, 2),
        ((*STATUS, "--pass-fd", "4"), 2),
        ((*STATUS, "--stats-file", "s"), 2),
        ((*STATUS, *CMD), 2),
    ],
)
def test_exit_codes_without_daemon(
    run_cli: Callable[..., subprocess.CompletedProcess[str]],
    args: tuple[str, ...],
    code: int,
) -> None:
    proc = run_cli("memgate.memrun", "--socket", "/nonexistent/s", *args)
    assert proc.returncode == code, proc.stderr


@pytest.mark.parametrize("args", [STATUS, (*RUN, *CMD)])
def test_socket_must_be_configured(
    run_cli: Callable[..., subprocess.CompletedProcess[str]], args: tuple[str, ...]
) -> None:
    assert run_cli("memgate.memrun", *args, strip_socket_env=True).returncode == 2
