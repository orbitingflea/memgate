from __future__ import annotations

import os

import pytest

from memgate import memrun

STATUS = ("--status",)
RUN = ("--mem", "64M")
CMD = ("--", "true")


@pytest.mark.parametrize(
    ("args", "code"),
    [
        (STATUS, 97),
        ((*RUN, *CMD), 97),
        ((*RUN, "--pass-fd", "2", *CMD), 2),
        ((*RUN, "--pass-fd", "abc", *CMD), 2),
        ((*RUN, "--pass-fd", "987654", *CMD), 2),
        ((*RUN, "--pass-fd", str(1 << 40), *CMD), 2),
        (("--mem", "1M", *CMD), 2),
        (RUN, 2),
        (CMD, 2),
        ((*STATUS, "--stats-file", "s"), 2),
        ((*STATUS, "--name", "n"), 2),
        ((*STATUS, "--quiet"), 2),
        ((*STATUS, *CMD), 2),
    ],
)
def test_exit_codes_without_daemon(
    args: tuple[str, ...],
    code: int,
) -> None:
    with pytest.raises(SystemExit) as exc:
        memrun.main(["--socket", "/nonexistent/s", *args])
    assert exc.value.code == code


def test_status_rejects_open_pass_fd(capsys: pytest.CaptureFixture[str]) -> None:
    r, w = os.pipe()
    try:
        with pytest.raises(SystemExit) as exc:
            memrun.main(["--socket", "/nonexistent/s", *STATUS, "--pass-fd", str(r)])
    finally:
        os.close(r)
        os.close(w)
    assert exc.value.code == 2 and "cannot be combined" in capsys.readouterr().err


@pytest.mark.parametrize("args", [STATUS, (*RUN, *CMD)])
def test_socket_must_be_configured(
    monkeypatch: pytest.MonkeyPatch, args: tuple[str, ...]
) -> None:
    monkeypatch.delenv("MEMGATED_SOCKET", raising=False)
    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    with pytest.raises(SystemExit) as exc:
        memrun.main(args)
    assert exc.value.code == 2
