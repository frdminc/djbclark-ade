#!/usr/bin/env python3
"""PreToolUse Bash wrapper around `rtk hook claude`; failures never block a command.

rtk rewrites commands (`git status` -> `rtk git status`) through `updatedInput`.
Inside a worktree-isolated sub-agent (Agent tool `isolation: "worktree"`, cwd under
`.claude/worktrees/`), Claude Code's isolation guard cannot verify the rewritten
command and refuses it, so plain `git`, `gitleaks git` and `rg` with globs all
failed there (2026-10-12, plektra broker-fix agent). There the command runs as
written; everywhere else rtk rewrites it as before.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

sys.dont_write_bytecode = True

WORKTREE_MARK = "/.claude/worktrees/"


def _with_gate_fixes(event: dict, raw: str) -> str:
    """`raw` with the command already corrected the way bash_habits_gate.py corrects it (rule 1 bare `sed` -> `gsed`, rule 3 a
    GNU-only option on a BSD tool -> its `g` twin, rule 6 bare `open` -> bin/open-clean), when the gate would rewrite it. Both
    hooks return `updatedInput` for the same call and Claude Code keeps only one (the last to finish), so this one must carry
    the gate's fixes too, or an rtk rewrite of the same command would put the BSD tool or bare `open` back (adversary, PR 1291
    round 1). The gate's own `rewrite_command` decides, so this never yields a command the gate would deny or a different
    one. Any problem leaves `raw` as it was."""
    try:
        if not isinstance(event, dict):
            return raw
        tool_input = event.get("tool_input")
        if not isinstance(tool_input, dict):
            return raw
        command = tool_input.get("command")
        if os.environ.get("BASH_HABITS_GATE_OFF") or event.get("tool_name") != "Bash" or not isinstance(command, str):
            return raw
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "bash_habits_gate", os.path.join(os.path.dirname(os.path.realpath(__file__)), "bash_habits_gate.py"))
        if spec is None or spec.loader is None:
            return raw
        gate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gate)
        fixed = gate.rewrite_command(command)
        if not fixed:
            return raw
        return json.dumps(dict(event, tool_input=dict(tool_input, command=fixed)))
    except Exception:  # noqa: BLE001 - a hook helper that fails leaves the command as it was
        return raw


def main() -> int:
    try:
        raw = sys.stdin.read()
    except (OSError, ValueError):
        return 0
    try:
        event = json.loads(raw)
    except (ValueError, RecursionError):
        return 0
    if not isinstance(event, dict):
        return 0
    cwd = event.get("cwd")
    cwd_str = cwd if isinstance(cwd, str) else ""
    if WORKTREE_MARK in cwd_str + "/":
        return 0
    raw = _with_gate_fixes(event, raw)
    try:
        done = subprocess.run(
            ["rtk", "hook", "claude"],
            input=raw,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        return 0
    sys.stdout.write(done.stdout)
    sys.stderr.write(done.stderr)
    return done.returncode


if __name__ == "__main__":
    sys.exit(main())
