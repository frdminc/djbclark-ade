#!/usr/bin/env python3
"""UserPromptSubmit hook: warn a woken predecessor that it has already handed off.

When `ade-self-session handoff` spawns a successor and `finish` later stalls or blocks
(or before `finish` archives the predecessor), an operator approval or peer message can
wake the predecessor tab. Because Claude Code surfaces `UserPromptSubmit` stdout directly
to the model as a system reminder before any tool call runs, this hook reads
`$ADE_SELF_SESSION_STATE/handoff-$PASEO_AGENT_ID.json` (O(1), no subprocess, no network)
and immediately warns the predecessor not to run host writes, deploys, or edits without
coordinating with its successor or getting explicit operator confirmation.

Always exits 0 and swallows unexpected errors: a hook bug must never block a prompt.
"""
# ruff: noqa: BLE001
from __future__ import annotations

import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

MAX_RECORD_BYTES = 256 * 1024
MAX_TOKEN_CHARS = 128
ACTIVE_HANDOFF_STATUSES = frozenset({
    "awaiting-ack",
    "ack-pending-turn",
    "acknowledged",
    "archive-unknown",
    "archived",
})
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_CTRL_OR_LINEBREAK_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]+")


def _sanitize_token(raw: Any) -> str:
    if not isinstance(raw, str):
        return "?"
    cleaned = " ".join(_CTRL_OR_LINEBREAK_RE.sub(" ", raw).split())
    if not cleaned:
        return "?"
    return cleaned[:MAX_TOKEN_CHARS].rstrip() or "?"


def _sanitize_display_path(path: Path) -> str:
    return _CTRL_OR_LINEBREAK_RE.sub(" ", str(path))


def _state_dir(env: dict[str, str]) -> Path | None:
    raw_val = env.get("ADE_SELF_SESSION_STATE")
    if isinstance(raw_val, str):
        if "\x00" in raw_val:
            return None
        raw = raw_val.strip()
    else:
        raw = ""
    try:
        expanded = Path(raw).expanduser() if raw else (Path.home() / ".local/state/djbclark-ade/self-session")
        # Refuse only a symlinked leaf state directory (not ancestor symlinks such as /var -> /private/var).
        if "\x00" in str(expanded) or expanded.is_symlink():
            return None
        return expanded
    except (OSError, RuntimeError, ValueError):
        return None


def _paseo_home(env: dict[str, str]) -> str | None:
    raw_val = env.get("PASEO_HOME")
    if isinstance(raw_val, str):
        if "\x00" in raw_val:
            return None
        raw = raw_val.strip()
    else:
        raw = ""
    try:
        p = Path(raw) if raw else (Path.home() / ".paseo")
        resolved = p.expanduser().resolve()
    except (OSError, RuntimeError, ValueError):
        return None
    resolved_str = str(resolved)
    return None if "\x00" in resolved_str else resolved_str


def _read_regular_json(path: Path) -> dict[str, Any] | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(path), flags)
    except (OSError, ValueError):
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > MAX_RECORD_BYTES:
            return None
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, MAX_RECORD_BYTES + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_RECORD_BYTES:
                return None
        data = json.loads(b"".join(chunks).decode("utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError, RecursionError):
        return None
    finally:
        os.close(fd)


def build_warning(env: dict[str, str]) -> str | None:
    my_id = (env.get("PASEO_AGENT_ID") or "").strip()
    if not my_id or not UUID_RE.fullmatch(my_id):
        return None
    state_dir = _state_dir(env)
    if state_dir is None:
        return None
    rec_path = state_dir / f"handoff-{my_id}.json"
    record = _read_regular_json(rec_path)
    if not record:
        return None
    if record.get("kind") != "handoff" or record.get("predecessor") != my_id:
        return None
    raw_status = record.get("status")
    if not isinstance(raw_status, str):
        return None
    status = raw_status.strip()
    if status not in ACTIVE_HANDOFF_STATUSES:
        return None
    raw_successor = record.get("successor")
    if not isinstance(raw_successor, str):
        return None
    successor = raw_successor.strip()
    if not successor or successor == my_id or not UUID_RE.fullmatch(successor):
        return None
    raw_home = record.get("home")
    if raw_home is not None and not isinstance(raw_home, str):
        return None
    rec_home = (raw_home or "").strip()
    if rec_home:
        if "\x00" in rec_home:
            return None
        paseo_home = _paseo_home(env)
        if paseo_home is None:
            return None
        try:
            rec_home_norm = str(Path(rec_home).expanduser().resolve())
        except (OSError, RuntimeError, ValueError):
            return None
        if rec_home_norm != paseo_home:
            return None
    token = _sanitize_token(record.get("token"))
    rec_path_display = _sanitize_display_path(rec_path)
    my_short = my_id[:7]
    succ_short = successor[:7]
    return (
        f"[handed-off-predecessor-guard] STOP — THIS SESSION {my_short} ({my_id}) HAS ALREADY HANDED OFF "
        f"TO SUCCESSOR {succ_short} ({successor}) (status={status}, token={token}, record={rec_path_display}).\n"
        f"Do NOT start new project edits, commits, deploys, or host writes without first checking with "
        f"successor {succ_short} ({successor}) or receiving explicit operator confirmation to override the handoff. "
        f"If you were woken by an operator approval meant for the active lead, tell the operator this is the "
        f"handed-off predecessor tab and relay/coordinate with {succ_short} ({successor}) rather than duplicating work."
    )


def _write_warning(msg: str) -> None:
    if sys.stdout is None:
        return
    safe_bytes = f"{msg}\n".encode("utf-8", "replace")
    safe_line = safe_bytes.decode("utf-8")
    try:
        try:
            sys.stdout.write(safe_line)
            sys.stdout.flush()
        except UnicodeEncodeError:
            buf = getattr(sys.stdout, "buffer", None)
            if buf is not None:
                buf.write(safe_bytes)
                buf.flush()
            else:
                encoding = getattr(sys.stdout, "encoding", None) or "ascii"
                sys.stdout.write(safe_line.encode(encoding, "replace").decode(encoding, "replace"))
                sys.stdout.flush()
    except (OSError, ValueError):
        pass


def main() -> int:
    try:
        # Drain hook stdin in its own guard so bad UTF-8 or a closed stream cannot suppress the warning.
        try:
            if sys.stdin is not None and not sys.stdin.isatty():
                sys.stdin.read(65536)
        except (OSError, ValueError):
            pass
        msg = build_warning(dict(os.environ))
        if msg:
            _write_warning(msg)
    except Exception:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
