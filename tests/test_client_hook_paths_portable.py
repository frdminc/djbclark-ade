"""Committed client hook wiring stays portable and gated (2026-12-20, PR #1779).

1. `.cursor/hooks.json` once ran its graft helper by an absolute `/Users/...` path that graft wrote. That broke
   on every other machine and ran the primary checkout's helper inside a worktree. Cursor runs project hooks from
   the project root, so a relative `.cursor/hooks/...` path is correct, and this test keeps a regeneration from
   bringing the absolute path back.
2. Trail's `.trail/` hook script is committed but not wired. As shipped, it imports Trail from the project's own
   files, the path #827 closed behind `ADE_GRAFT_ALLOW_PROJECT_HOOKS`. Any client config that wires `.trail/`
   must therefore point at a script that carries that gate.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
CLIENT_CONFIGS = [
    ".claude/settings.json",
    ".codex/hooks.json",
    ".cursor/hooks.json",
    ".cursor/mcp.json",
    ".mcp.json",
    "opencode.json",
]
ABSOLUTE_HOME = re.compile(r"/(?:Users|home)/[^/\s\"']+/")


def _commands(node: object):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "command" and isinstance(value, str):
                yield value
            else:
                yield from _commands(value)
    elif isinstance(node, list):
        for item in node:
            yield from _commands(item)


def test_cursor_hook_commands_have_no_absolute_home_path() -> None:
    data = json.loads((REPO / ".cursor" / "hooks.json").read_text(encoding="utf-8"))
    commands = list(_commands(data))
    assert commands, "expected hook commands in .cursor/hooks.json"
    offenders = [c for c in commands if ABSOLUTE_HOME.search(c)]
    assert offenders == []


def test_trail_hook_is_wired_only_with_the_project_hook_gate() -> None:
    wired = [name for name in CLIENT_CONFIGS
             if (REPO / name).is_file() and ".trail/" in (REPO / name).read_text(encoding="utf-8")]
    if not wired:
        return
    scripts = sorted((REPO / ".trail").glob("*.cjs"))
    gated = [s for s in scripts if "ADE_GRAFT_ALLOW_PROJECT_HOOKS" in s.read_text(encoding="utf-8")]
    assert gated, f"{wired} wire .trail/ but no committed .trail script carries the #827 gate"
