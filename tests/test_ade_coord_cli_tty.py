"""Regression tests for bin/ade-coord pre-stdin command validation and fail-closed TTY handling."""
from __future__ import annotations

import json
import os
from pathlib import Path
import pty
import subprocess
import sys

REPO = Path(__file__).resolve().parents[1]
ADE_COORD_BIN = REPO / "bin" / "ade-coord"
sys.path.insert(0, str(REPO / "bin"))

import ade_coord  # noqa: E402


def _run_on_open_pty(args: list[str], *, env: dict[str, str] | None = None, timeout: float = 5.0):
    """Run bin/ade-coord with stdin attached to a real open PTY (no EOF sent)."""
    master_fd, slave_fd = pty.openpty()
    try:
        proc = subprocess.run(
            [sys.executable, str(ADE_COORD_BIN), *args],
            stdin=slave_fd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            timeout=timeout,
            check=False,
        )
        return proc
    finally:
        os.close(slave_fd)
        os.close(master_fd)


def test_unknown_two_arg_command_fails_fast_on_open_pty():
    """`ade-coord status --json` must not hang on TTY stdin waiting for EOF."""
    proc = _run_on_open_pty(["status", "--json"])
    assert proc.returncode == 1
    body = json.loads(proc.stdout)
    assert body["ok"] is False
    assert body["error"]["code"] == "INVALID_COMMAND"
    assert "hint" in body["error"]


def test_json_requiring_command_fails_fast_on_open_pty():
    """Valid commands that require stdin JSON must fail closed instead of blocking on a TTY."""
    proc = _run_on_open_pty(["role", "get"])
    assert proc.returncode == 1
    body = json.loads(proc.stdout)
    assert body["ok"] is False
    assert body["error"]["code"] == "STDIN_JSON_REQUIRED"
    assert "hint" in body["error"]


def test_no_stdin_default_command_does_not_block_on_open_pty(tmp_path):
    """`ade-coord daemon stats` defaults to {} on TTY stdin without hanging."""
    env = {
        k: v for k, v in os.environ.items()
        if k not in {"ADE_COORD_CONFIG", "ADE_COORD_ENROLLMENT_MARKER"}
    }
    env["HOME"] = str(tmp_path)
    proc = _run_on_open_pty(["daemon", "stats"], env=env)
    assert proc.returncode == 0
    body = json.loads(proc.stdout)
    assert body["ok"] is True
    assert body["result"] == {"running": False, "enrolled": False}


def test_cli_commands_covers_all_special_dispatch_and_no_stdin_defaults():
    """Every no-stdin default command and CLI-only command is admitted by CLI_COMMANDS."""
    assert ade_coord.NO_STDIN_DEFAULT_COMMANDS <= ade_coord.CLI_COMMANDS
    assert ade_coord.CLI_ONLY_COMMANDS <= ade_coord.CLI_COMMANDS
    assert ade_coord.CALL_COMMANDS <= ade_coord.CLI_COMMANDS
    assert "status --json" not in ade_coord.CLI_COMMANDS
