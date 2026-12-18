#!/usr/bin/env python3
"""PostToolUse hook: surface aged local Class 0/1/2/3 ADE doorbell {inbox} items on non-steerable providers/phases.

Enforces docs/messaging-architecture.md (2026-12-10 /steps):
- Fast-path silent exit 0 (<1 ms, zero daemon traffic) when PASEO_AGENT_ID is unset or the
  doorbell directory has no unacknowledged request folders.
- Fails closed silently (exit 0, no output) on any daemon error, PendingPermissions != [],
  unexpired/invalid ade.nosteer_until, ade.kind=external-review, steerable providers (unless
  ADE_DOORBELL_HOOK_ALL=1), or non-local transports.
- Emits metadata-only {inbox} advisory via PostToolUse additionalContext without interpolating
  untrusted prompt bodies.
"""
from __future__ import annotations

import json
import os
import sys
import uuid
from pathlib import Path

sys.dont_write_bytecode = True

_BIN_DIR = str(Path(__file__).resolve().parents[2] / "bin")
if _BIN_DIR not in sys.path:
    sys.path.insert(0, _BIN_DIR)


def _canonical_uuid(raw: str | None) -> str | None:
    if not raw:
        return None
    try:
        if str(uuid.UUID(raw)) == raw:
            return raw
    except ValueError:
        return None
    return None


def _has_unacked_candidate(base: Path) -> bool:
    """Fast local check avoiding any daemon WebSocket traffic when the inbox has nothing pending."""
    if not base.is_dir() or base.is_symlink():
        return False
    try:
        with os.scandir(base) as it:
            for entry in it:
                if _canonical_uuid(entry.name) is None:
                    continue
                if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                    continue
                if not os.path.lexists(os.path.join(entry.path, "ack.json")):
                    return True
    except OSError:
        return False
    return False


def _resolve_state_dir(raw: str) -> Path:
    """Resolve ancestor symlinks without dereferencing a symlinked leaf directory."""
    expanded = Path(raw).expanduser()
    if expanded.name in ("", ".", ".."):
        return expanded.resolve()
    return expanded.parent.resolve() / expanded.name


def run_hook(stdin_text: str | None = None, *, ws_factory=None) -> dict | None:
    """Evaluate PostToolUse stdin and return hookSpecificOutput dict or None."""
    if stdin_text is not None:
        try:
            data = json.loads(stdin_text)
        except Exception:  # noqa: BLE001 - unreadable hook stdin is a silent no-op
            return None
        if not isinstance(data, dict):
            return None
        # Sub-agent tool calls share the parent's PASEO_AGENT_ID and carry a truthy agent_id;
        # never deliver or mark parent {inbox} items on a sub-agent event.
        if data.get("agent_id"):
            return None
        event_name = data.get("hook_event_name")
        if event_name is not None and event_name != "PostToolUse":
            return None
    caller = _canonical_uuid(os.environ.get("PASEO_AGENT_ID"))
    if caller is None:
        return None
    raw_dir = os.environ.get("ADE_DOORBELL_STATE_DIR") or str(Path.home() / ".local/state/djbclark-ade/doorbell")
    base = _resolve_state_dir(raw_dir)
    if not _has_unacked_candidate(base):
        return None

    import ade_doorbell as bell  # noqa: PLC0415 - lazy import keeps idle fast-path minimal

    only_non_steerable = os.environ.get("ADE_DOORBELL_HOOK_ALL") != "1"
    factory = ws_factory or bell.local_ws
    try:
        with factory() as ws:
            result = bell.check_inbox(
                base,
                ws,
                caller,
                mark_surfaced=True,
                only_non_steerable=only_non_steerable,
            )
    except Exception:  # noqa: BLE001 - hook fails closed silently; never breaks a tool call
        return None

    context = bell.format_inbox_context(result)
    if not context:
        return None
    return {
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": context,
        }
    }


def main() -> int:
    try:
        stdin_text = sys.stdin.read()
    except Exception:  # noqa: BLE001 - unreadable stdin is a silent no-op
        return 0
    payload = run_hook(stdin_text)
    if payload is not None:
        print(json.dumps(payload))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
