"""A Herdr pane as the lead of Paseo workers (2026-12-05).

A session that runs in a Herdr pane has no `$PASEO_AGENT_ID`, so `route_agent.py plan` had no lead id to put in a dispatch
line and `ade-worker-run --lead` refused every non-UUID. The way in is the pane's Paseo binding (`herdr-pi` /
`herdr-generic`, label `ade.herdr-terminal=<terminal_id>`): a real Paseo agent that can receive `paseo send` replies, which
`bin/xmsg herdr-bind` reuses or creates idempotently. `--lead herdr` (also `none`, or the pane id itself, e.g. `w3H:p2D`)
means "the Herdr pane I run in": `resolve_lead` turns it into that binding's agent id before anything else looks at the lead.

Pure helpers plus one subprocess call to `bin/xmsg herdr-bind`; nothing here talks to Paseo itself.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any

HERDR_PANE_ENV = "HERDR_PANE_ID"
XMSG_ENV = "ADE_XMSG_BIN"  # tests (and an unusual install) point this at another binder
LEAD_TOKENS = frozenset({"herdr", "none"})
PANE_RE = re.compile(r"[A-Za-z0-9]+:p[A-Za-z0-9]+")
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
BIND_TIMEOUT_S = 90
_MAX_STDOUT_BYTES = 1 * 1024 * 1024


def _clean_text(value: object) -> str:
    cleaned = "".join(" " if ord(c) < 32 or ord(c) == 127 else c for c in str(value))
    return " ".join(cleaned.split())


def _normalize_env(env: object) -> Mapping[str, str]:
    if env is None:
        return os.environ
    if not isinstance(env, Mapping):
        raise ValueError("env must be a mapping")
    return env


def _env_str(env: Mapping[str, Any], key: str) -> str:
    val = env.get(key)
    return val.strip() if isinstance(val, str) else ""


def is_herdr_lead(value: str | None) -> bool:
    """True for the spellings that mean "the Herdr pane I run in" (`herdr`, `none`) or a Herdr pane id."""
    if not isinstance(value, str):
        return False
    v = value.strip()
    return v.lower() in LEAD_TOKENS or bool(PANE_RE.fullmatch(v))


def pane_for(value: str, env: Mapping[str, str] | None = None, on_behalf: bool = False) -> str:
    """The pane id behind a Herdr lead spelling; raises ValueError when there is none to use."""
    if not isinstance(value, str):
        raise ValueError("lead value must be a string")
    env = _normalize_env(env)
    v = value.strip()
    if PANE_RE.fullmatch(v):
        own = _env_str(env, HERDR_PANE_ENV)
        if own != v and not on_behalf:
            raise ValueError(f"--lead {_clean_text(v)} is not this session's Herdr pane ({_clean_text(own) or 'unset'}): a wrong pane would label and archive "
                             "workers for another lead. Pass --on-behalf-of-lead if that is intended")
        return v
    pane = _env_str(env, HERDR_PANE_ENV)
    if not pane or not PANE_RE.fullmatch(pane):
        raise ValueError(f"--lead {_clean_text(value)} means the Herdr pane this session runs in, but ${HERDR_PANE_ENV} is not set "
                         "(pass your own full Paseo agent id, or run from a Herdr pane)")
    return pane


def xmsg_bin(env: Mapping[str, str] | None = None) -> str:
    env = _normalize_env(env)
    raw = env.get(XMSG_ENV)
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return str(Path(__file__).resolve().parent / "xmsg")
    if not isinstance(raw, str) or any(ord(c) < 32 or ord(c) == 127 for c in raw) or raw.strip().startswith("-"):
        raise ValueError("invalid XMSG_BIN path")
    return raw.strip()


def resolve_lead(value: str, env: Mapping[str, str] | None = None, on_behalf: bool = False) -> str:
    """A full agent id passes through. A Herdr spelling becomes the Paseo agent bound to that pane: the caller's own
    `$PASEO_AGENT_ID` when set (Paseo mode wins), else `xmsg herdr-bind --pane <pane> --json` (reuses a live binding, creates
    one when the pane runs a detected agent). Raises ValueError with the reason on any failure; never guesses."""
    if not isinstance(value, str):
        raise ValueError("lead value must be a string")
    env = _normalize_env(env)
    v = value.strip()
    if UUID_RE.fullmatch(v) or not is_herdr_lead(v):
        return v
    caller = _env_str(env, "PASEO_AGENT_ID")
    own_pane = _env_str(env, HERDR_PANE_ENV)
    if UUID_RE.fullmatch(caller) and (v.lower() in LEAD_TOKENS or (v == own_pane and PANE_RE.fullmatch(v))):
        # A Paseo agent that happens to run in a Herdr pane is itself the lead; its own pane is no other binding. This holds with
        # on_behalf (--on-behalf-of-lead) too: that flag means "I deliberately name a lead other than myself", and the caller's
        # own pane id names no other lead, so it still resolves to the caller. Only a DIFFERENT pane id (which needs the flag)
        # is bound via xmsg herdr-bind.
        return caller
    pane = pane_for(v, env, on_behalf)
    sub_env = {k: val for k, val in env.items() if isinstance(k, str) and isinstance(val, str) and "\x00" not in k and "\x00" not in val}
    try:
        proc = subprocess.run([xmsg_bin(env), "herdr-bind", "--pane", pane, "--json"], stdin=subprocess.DEVNULL,
                              capture_output=True, encoding="utf-8", errors="replace", timeout=BIND_TIMEOUT_S, check=False,
                              env=sub_env)
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        raise ValueError(f"cannot bind Herdr pane {pane} to a Paseo agent: {_clean_text(exc)}") from None
    if proc.returncode != 0:
        detail = _clean_text(proc.stderr or proc.stdout or "")[:300]
        raise ValueError(f"xmsg herdr-bind for Herdr pane {pane} exited {proc.returncode}" + (f": {detail}" if detail else ""))
    stdout = proc.stdout or ""
    if not isinstance(stdout, str):
        raise ValueError(f"xmsg herdr-bind for Herdr pane {pane} printed non-JSON output")
    if len(stdout) > _MAX_STDOUT_BYTES or len(stdout.encode("utf-8")) > _MAX_STDOUT_BYTES:
        raise ValueError(f"xmsg herdr-bind for Herdr pane {pane} printed oversized output")
    try:
        info = json.loads(stdout)
    except (ValueError, RecursionError):
        raise ValueError(f"xmsg herdr-bind for Herdr pane {pane} printed non-JSON output") from None
    raw_id = info.get("agentId") if isinstance(info, dict) else None
    agent_id = raw_id.strip() if isinstance(raw_id, str) else ""
    if not UUID_RE.fullmatch(agent_id):
        raise ValueError(f"xmsg herdr-bind for Herdr pane {pane} returned no agent id")
    return agent_id
