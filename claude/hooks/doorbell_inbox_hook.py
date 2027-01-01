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


def _canonical_uuid(raw: object) -> str | None:
    if not isinstance(raw, str) or len(raw) != 36:
        return None
    if not raw.isascii() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return None
    try:
        if str(uuid.UUID(raw)) == raw:
            return raw
    except ValueError:
        return None
    return None


def _has_unacked_candidate(base: Path | None) -> bool:
    """Fast local check avoiding any daemon WebSocket traffic when the inbox has nothing pending."""
    if base is None:
        return False
    try:
        if base.is_symlink() or not base.is_dir():
            return False
        with os.scandir(base) as it:
            for entry in it:
                if _canonical_uuid(entry.name) is None:
                    continue
                if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                    continue
                if not os.path.lexists(os.path.join(entry.path, "ack.json")):
                    return True
    except (OSError, ValueError):
        return False
    return False


def _resolve_state_dir(raw: object) -> Path | None:
    """Resolve ancestor symlinks without dereferencing a symlinked leaf directory."""
    if not isinstance(raw, str) or "\x00" in raw:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    try:
        expanded = Path(cleaned).expanduser()
        if expanded.name in ("", ".", ".."):
            return expanded.resolve()
        return expanded.parent.resolve() / expanded.name
    except (OSError, RuntimeError, ValueError):
        return None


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
    env_dir = os.environ.get("ADE_DOORBELL_STATE_DIR")
    if env_dir is not None:
        raw_dir = env_dir.strip()
        if not raw_dir:
            return None
    else:
        try:
            raw_dir = str(Path.home() / ".local/state/djbclark-ade/doorbell")
        except (OSError, RuntimeError, ValueError):
            return None
    base = _resolve_state_dir(raw_dir)
    if base is None or not _has_unacked_candidate(base):
        return None

    try:
        import ade_doorbell as bell  # noqa: PLC0415 - lazy import keeps idle fast-path minimal

        only_non_steerable = os.environ.get("ADE_DOORBELL_HOOK_ALL") != "1"
        factory = ws_factory or bell.local_ws
        with factory() as ws:
            result = bell.check_inbox(
                base,
                ws,
                caller,
                mark_surfaced=True,
                only_non_steerable=only_non_steerable,
            )
        context = bell.format_inbox_context(result)
    except Exception:  # noqa: BLE001 - hook fails closed silently; never breaks a tool call
        return None

    if not isinstance(context, str) or not context:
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
    except Exception:  # noqa: BLE001 - unreadable/closed stdin is a silent no-op
        return 0
    try:
        payload = run_hook(stdin_text)
    except Exception:  # noqa: BLE001 - hook fails closed silently; never breaks a tool call
        return 0
    if payload is not None:
        try:
            serialized = json.dumps(payload, ensure_ascii=True)
            sys.stdout.write(serialized + "\n")
            sys.stdout.flush()
        except BrokenPipeError:
            return 0
        except Exception:  # noqa: BLE001 - closed/unwritable stdout or serialization failure exits cleanly
            return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
