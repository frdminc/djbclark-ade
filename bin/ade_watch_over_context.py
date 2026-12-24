"""ade_watch_over_context: standing-watcher over-context detector (issue #1842 item 3).

Runs on the standing watcher's existing periodic cycle (`bin/ade-agent-sweep`, no new daemon)
or on demand (`bin/ade-watch-over-context [--dry-run] [--json]`).

Reads every live Paseo agent's real context occupancy across all reachable hosts, building on
`bin/context-watch` and `bin/ade_lifecycle.py` (including PR #1848's `antigravity_context_sample`,
`cursor-cli` cumulative-usage rejection, and `over-ceiling:<provider>` handling):
- Thresholds live in `config/ade.toml [watch.over_context]` (`wall_pct`, `max_valid_pct`,
  `reset_pct`, `delivery_class`, `max_queue_wait_s`).
- Never acts on an `unknown` reading, a `cumulative-usage` reading, or any reading strictly
  over `max_valid_pct` (100%): reports those as measurement problems once per agent.
- Acts on valid readings at or above `wall_pct` (default 88%) or a measured overflow by role:
  * Top-level lead or standing watcher: sends one queued message asking it to run `/self-handoff`
    (or compact if mid-transaction) using the soft-steer aged-message rules in
    `docs/messaging-architecture.md` (never Class 0 interrupt).
  * Dispatched worker (`ade.lead` label): notifies its live lead (following succession) with
    the worker id, context usage, and suggested action (split work or re-task a fresh worker
    with a handoff note); workers never hand themselves off (dispatch footer rule 15).
- Never kills, interrupts, cancels, archives, or answers a permission/question card.
- Persists dedupe state (`state.json`, 0600 atomic) and one audit line per action (`audit.jsonl`).
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import importlib.machinery
import importlib.util
import json
import math
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import tomllib
from typing import Any, Callable, Mapping, Sequence

_BIN = Path(__file__).resolve().parent
if str(_BIN) not in sys.path:
    sys.path.insert(0, str(_BIN))

import ade_lead_of as lead_of  # noqa: E402
import ade_lead_succession as succ  # noqa: E402
import ade_lifecycle as lifecycle  # noqa: E402
import ade_paseo_fleet as paseo_fleet  # noqa: E402
from ade_send_origin import origin_env_for_argv  # noqa: E402

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2

DEFAULT_WALL_PCT = 88.0
DEFAULT_MAX_VALID_PCT = 100.0
DEFAULT_RESET_PCT = 80.0
DEFAULT_DELIVERY_CLASS = 2
DEFAULT_MAX_QUEUE_WAIT_S = 240
DEFAULT_TIMEOUT_S = 20.0
DEFAULT_STATE_DIR = Path.home() / ".local" / "state" / "djbclark-ade" / "watch-over-context"
STATE_ENV = "ADE_WATCH_OVER_CONTEXT_STATE"
CONFIG_PATH = _BIN.parent / "config" / "ade.toml"
LOCAL_CONFIG_PATH = Path.home() / ".config" / "djbclark-ade" / "local.toml"
CONTEXT_WATCH_PATH = _BIN / "context-watch"
MAX_STATE_BYTES = 2 * 1024 * 1024
MAX_AUDIT_BYTES = 4 * 1024 * 1024
UUID_RE = succ.UUID_RE
LOCAL_HOST = "local"

_OVERFLOW_PATTERNS = (
    re.compile(r"context[_ ]length[_ ]exceeded", re.IGNORECASE),
    re.compile(r"maximum context length", re.IGNORECASE),
    re.compile(r"prompt is too long", re.IGNORECASE),
    re.compile(r"context window exceeded", re.IGNORECASE),
    re.compile(r"exceeds? (?:the )?(?:model(?:'s)? )?context (?:window|limit)", re.IGNORECASE),
    re.compile(r"token limit exceeded", re.IGNORECASE),
)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_CUMULATIVE_APIS = frozenset({"cursor-cli"})

_ctx_watch_mod: Any = None


def _utc_now(now: datetime | None = None) -> datetime:
    dt = now if now is not None else datetime.now(timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _utc_iso(now: datetime | None = None) -> str:
    return _utc_now(now).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean_text(value: object, limit: int = 120) -> str:
    text = "" if value is None else str(value)
    one = " ".join(_CONTROL_RE.sub(" ", text).split())
    if len(one) <= limit:
        return one
    return one[: max(0, limit - 3)] + "..."


def _finite_number(val: object) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    f = float(val)
    return f if math.isfinite(f) else None


def _parse_utc_iso(raw: object) -> datetime | None:
    if not isinstance(raw, str) or "T" not in raw:
        return None
    text = raw.strip()
    norm = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        dt = datetime.fromisoformat(norm)
    except ValueError:
        return None
    if dt.tzinfo is None or dt.utcoffset() is None:
        return None
    return dt.astimezone(timezone.utc)


@dataclass(frozen=True)
class OverContextConfig:
    wall_pct: float = DEFAULT_WALL_PCT
    max_valid_pct: float = DEFAULT_MAX_VALID_PCT
    reset_pct: float = DEFAULT_RESET_PCT
    delivery_class: int = DEFAULT_DELIVERY_CLASS
    max_queue_wait_s: int = DEFAULT_MAX_QUEUE_WAIT_S


def load_config(
    config_path: Path | None = None,
    local_config_path: Path | None = None,
    *,
    include_local: bool = True,
) -> OverContextConfig:
    """Load `[watch.over_context]` thresholds from config/ade.toml (with optional local overlay)."""
    cfg_path = config_path if config_path is not None else CONFIG_PATH
    section: dict[str, Any] = {}
    if cfg_path.is_file():
        with cfg_path.open("rb") as fh:
            raw = tomllib.load(fh)
        watch = raw.get("watch")
        if isinstance(watch, dict) and isinstance(watch.get("over_context"), dict):
            section.update(watch["over_context"])
    if include_local:
        lpath = local_config_path if local_config_path is not None else LOCAL_CONFIG_PATH
        if lpath.is_file():
            with lpath.open("rb") as fh:
                lraw = tomllib.load(fh)
            lwatch = lraw.get("watch")
            if isinstance(lwatch, dict) and isinstance(lwatch.get("over_context"), dict):
                section.update(lwatch["over_context"])

    wall_pct = _finite_number(section.get("wall_pct", DEFAULT_WALL_PCT))
    max_valid_pct = _finite_number(section.get("max_valid_pct", DEFAULT_MAX_VALID_PCT))
    reset_pct = _finite_number(section.get("reset_pct", DEFAULT_RESET_PCT))
    delivery_class = section.get("delivery_class", DEFAULT_DELIVERY_CLASS)
    max_queue_wait_s = section.get("max_queue_wait_s", DEFAULT_MAX_QUEUE_WAIT_S)

    if wall_pct is None or not (0.0 < wall_pct <= 100.0):
        raise ValueError(f"watch.over_context.wall_pct must be in (0, 100], got {section.get('wall_pct')!r}")
    if max_valid_pct is None or not (wall_pct <= max_valid_pct <= 100.0):
        raise ValueError(
            f"watch.over_context.max_valid_pct must be in [{wall_pct}, 100], got {section.get('max_valid_pct')!r}"
        )
    if reset_pct is None or not (0.0 <= reset_pct <= wall_pct):
        raise ValueError(
            f"watch.over_context.reset_pct must be in [0, {wall_pct}], got {section.get('reset_pct')!r}"
        )
    if isinstance(delivery_class, bool) or not isinstance(delivery_class, int) or delivery_class not in (1, 2, 3):
        raise ValueError(f"watch.over_context.delivery_class must be 1, 2, or 3, got {delivery_class!r}")
    if isinstance(max_queue_wait_s, bool) or not isinstance(max_queue_wait_s, int) or max_queue_wait_s < 0:
        raise ValueError(f"watch.over_context.max_queue_wait_s must be an int >= 0, got {max_queue_wait_s!r}")

    return OverContextConfig(
        wall_pct=wall_pct,
        max_valid_pct=max_valid_pct,
        reset_pct=reset_pct,
        delivery_class=delivery_class,
        max_queue_wait_s=max_queue_wait_s,
    )


@dataclass(frozen=True)
class ContextReading:
    host: str
    agent_id: str
    agent_name: str
    provider: str
    status: str
    tokens: int | None
    ceiling: int | None
    pct: float | None
    headroom: int | None = None
    size: str = "unknown"
    reason: str | None = None
    measured_overflow: bool = False
    cumulative: bool = False
    nudge_band: str | None = None
    labels: Mapping[str, str] = field(default_factory=dict)
    agent_status: str = ""
    cwd: str = ""
    workspace_id: str = ""
    server_id: str | None = None
    is_local: bool = True
    pending_permissions: int = 0
    parent_agent_id: str | None = None

    @property
    def key(self) -> str:
        return f"{self.host}|{self.agent_id}"


@dataclass(frozen=True)
class Classification:
    verdict: str  # "ok" | "over_context" | "measurement_problem" | "compacted"
    problem_kind: str | None = None  # "unknown" | "cumulative-usage" | "over-100pct"
    trigger: str | None = None  # "wall-pct" | "measured-overflow"
    detail: str = ""


def classify_reading(reading: ContextReading, cfg: OverContextConfig) -> Classification:
    """Classify one agent's context reading under fail-closed measurement guards.

    Order of precedence (fail closed):
    1. Compacted session -> compacted (healthy post-compaction state, clears crossings).
    2. Cumulative usage (`cumulative=True`, `status='cumulative-usage'`, or `reason` starting
       with `cumulative-usage`) -> measurement_problem (NEVER act).
    3. Over-100% / over-ceiling (`status='over-ceiling'`, `reason` starting with `over-ceiling`,
       `pct > max_valid_pct`, or `tokens > ceiling`) -> measurement_problem (NEVER act).
    4. Unknown / unreadable / missing ceiling (`size='unknown'`, `status != 'ok'`, `tokens is None`,
       `ceiling is None` or `<= 0`, or computed `pct is None`) -> measurement_problem (NEVER act).
    5. Measured overflow (`measured_overflow=True`) or `pct >= wall_pct` -> over_context.
    6. Otherwise -> ok.
    """
    status = (reading.status or "").strip().lower()
    reason = (reading.reason or "").strip()

    if status == "compacted":
        return Classification(verdict="compacted", detail="session recently compacted")

    if (
        reading.cumulative
        or status == "cumulative-usage"
        or reason.startswith("cumulative-usage")
    ):
        return Classification(
            verdict="measurement_problem",
            problem_kind="cumulative-usage",
            detail=reason or "cumulative-usage",
        )

    eff_pct = _finite_number(reading.pct)
    if (
        eff_pct is None
        and isinstance(reading.tokens, int)
        and not isinstance(reading.tokens, bool)
        and isinstance(reading.ceiling, int)
        and not isinstance(reading.ceiling, bool)
        and reading.ceiling > 0
    ):
        eff_pct = round(100.0 * reading.tokens / reading.ceiling, 1)

    if (
        status == "over-ceiling"
        or reason.startswith("over-ceiling")
        or (eff_pct is not None and eff_pct > cfg.max_valid_pct)
        or (
            isinstance(reading.tokens, int)
            and not isinstance(reading.tokens, bool)
            and isinstance(reading.ceiling, int)
            and not isinstance(reading.ceiling, bool)
            and reading.ceiling > 0
            and reading.tokens > reading.ceiling
        )
    ):
        shown = f"{eff_pct:.1f}%" if eff_pct is not None else (reason or "over-ceiling")
        return Classification(
            verdict="measurement_problem",
            problem_kind="over-100pct",
            detail=reason or f"reading exceeds {cfg.max_valid_pct:g}% ({shown})",
        )

    if (
        status != "ok"
        or reading.size == "unknown"
        or not isinstance(reading.tokens, int)
        or isinstance(reading.tokens, bool)
        or reading.tokens < 0
        or not isinstance(reading.ceiling, int)
        or isinstance(reading.ceiling, bool)
        or reading.ceiling <= 0
        or eff_pct is None
    ):
        return Classification(
            verdict="measurement_problem",
            problem_kind="unknown",
            detail=reason or (f"{status}:{reading.provider.partition('/')[0]}" if status else "unknown"),
        )

    if reading.measured_overflow:
        return Classification(
            verdict="over_context",
            trigger="measured-overflow",
            detail=f"measured overflow at {eff_pct:.1f}% ({reading.tokens}/{reading.ceiling})",
        )

    if eff_pct >= cfg.wall_pct:
        return Classification(
            verdict="over_context",
            trigger="wall-pct",
            detail=f"{eff_pct:.1f}% >= {cfg.wall_pct:g}% wall ({reading.tokens}/{reading.ceiling})",
        )

    return Classification(
        verdict="ok",
        detail=f"{eff_pct:.1f}% < {cfg.wall_pct:g}% wall ({reading.tokens}/{reading.ceiling})",
    )


def agent_role(reading: ContextReading) -> str:
    """Classify agent as 'worker' (has ade.lead / WORKER box / parentAgentId) or 'top_level'."""
    labels = reading.labels or {}
    if labels.get("ade.lead"):
        return "worker"
    box = str(labels.get("ade.box") or "").strip().upper()
    if box == "WORKER" or reading.parent_agent_id:
        return "worker"
    return "top_level"


def _load_context_watch():
    global _ctx_watch_mod
    if _ctx_watch_mod is None:
        loader = importlib.machinery.SourceFileLoader("ade_context_watch_cli", str(CONTEXT_WATCH_PATH))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _ctx_watch_mod = mod
    return _ctx_watch_mod


def _extract_labels(agent: Mapping[str, Any]) -> dict[str, str]:
    raw = agent.get("labels") if isinstance(agent.get("labels"), Mapping) else agent.get("Labels")
    if not isinstance(raw, Mapping):
        return {}
    return {str(k): str(v) for k, v in raw.items() if isinstance(k, str) and isinstance(v, str)}


def _has_measured_overflow(agent: Mapping[str, Any]) -> bool:
    for key in ("lastError", "error", "attentionReason"):
        val = agent.get(key)
        if isinstance(val, str) and val and any(pat.search(val) for pat in _OVERFLOW_PATTERNS):
            return True
    return False


def _pending_perm_count(agent: Mapping[str, Any]) -> int:
    perms = agent.get("pendingPermissions")
    if perms is None:
        perms = agent.get("PendingPermissions")
    if isinstance(perms, list):
        return len(perms)
    if isinstance(perms, int) and not isinstance(perms, bool) and perms >= 0:
        return perms
    return 0


def _pi_transcript_is_cumulative(transcript_path: str | None) -> bool:
    """Defensive check for cursor-cli cumulative assistant records before PR #1848 merges."""
    if not transcript_path:
        return False
    try:
        with open(transcript_path, "rb") as fh:
            size = fh.seek(0, os.SEEK_END)
            fh.seek(max(0, size - 256 * 1024))
            lines = fh.read().splitlines()
    except OSError:
        return False
    for raw in reversed(lines):
        if not raw.strip():
            continue
        try:
            row = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(row, dict) or row.get("type") != "message":
            continue
        msg = row.get("message")
        if not isinstance(msg, dict) or msg.get("role") != "assistant":
            continue
        if msg.get("stopReason") in ("aborted", "error"):
            continue
        api = msg.get("api")
        return isinstance(api, str) and api in _CUMULATIVE_APIS
    return False


def _provider_string(agent: Mapping[str, Any]) -> str:
    prov = agent.get("provider")
    model = agent.get("model")
    if not isinstance(prov, str) or not prov.strip():
        return "unknown"
    prov = prov.strip()
    if "/" in prov:
        return prov
    if isinstance(model, str) and model.strip():
        return f"{prov}/{model.strip()}"
    return prov


def _is_live_agent(agent: Mapping[str, Any]) -> bool:
    if agent.get("archivedAt") or agent.get("archived") is True or agent.get("Archived") is True:
        return False
    status = str(agent.get("status") or agent.get("Status") or "").strip().lower()
    return status not in ("closed", "archived")


def _paseo_provider_models(provider: str, *, paseo: str = "paseo", host_args: Sequence[str] = ()) -> list[dict[str, Any]] | None:
    try:
        proc = subprocess.run(
            [paseo, *host_args, "provider", "models", provider, "--json"],
            capture_output=True, text=True, timeout=10, check=False, stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        return None
    return [m for m in data if isinstance(m, dict)] if isinstance(data, list) else None


def read_agent_context(
    agent: Mapping[str, Any],
    *,
    host: str,
    is_local: bool,
    paseo_home: Path,
    settings: Mapping[str, Any] | None = None,
    nudge_state: Mapping[str, Any] | None = None,
    provider_models_cache: dict[str, list[dict[str, Any]] | None] | None = None,
    paseo: str = "paseo",
) -> ContextReading:
    """Measure one live Paseo agent's real context occupancy on a local or remote host."""
    aid = str(agent.get("id") or agent.get("Id") or "")
    title = _clean_text(agent.get("title") or agent.get("name") or agent.get("Name") or "", 80)
    provider = _provider_string(agent)
    provider_kind, _, model = provider.partition("/")
    labels = _extract_labels(agent)
    agent_status = str(agent.get("status") or agent.get("Status") or "").strip().lower()
    cwd = str(agent.get("cwd") or agent.get("Cwd") or "")
    workspace_id = str(agent.get("workspaceId") or agent.get("WorkspaceId") or "")
    server_id = agent.get("serverId") if isinstance(agent.get("serverId"), str) else None
    pending_perms = _pending_perm_count(agent)
    parent_id = (
        agent.get("parentAgentId")
        or agent.get("ParentAgentId")
        or labels.get("paseo.parent-agent-id")
    )
    parent_id = str(parent_id) if isinstance(parent_id, str) and parent_id else None
    overflow = _has_measured_overflow(agent)

    common = dict(
        host=host,
        agent_id=aid,
        agent_name=title,
        provider=provider,
        labels=labels,
        agent_status=agent_status,
        cwd=cwd,
        workspace_id=workspace_id,
        server_id=server_id,
        is_local=is_local,
        pending_permissions=pending_perms,
        parent_agent_id=parent_id,
        measured_overflow=overflow,
    )

    cw = _load_context_watch()
    eff_settings = settings if settings is not None else cw.read_settings()

    if is_local:
        if provider_kind.startswith("claude"):
            state = cw.agent_state(aid)
            session = cw.session_of(state)
            row = cw.base_row(aid, title, state.get("cwd") or cwd, session, "paseo", provider)
            if session is None:
                row["status"] = "no-session"
            cw.measure(row, cw.find_transcript(session) if session else None, eff_settings, model, nudge_state)
            cw.describe_size(row)
            return ContextReading(
                **common,
                status=str(row.get("status") or "unknown"),
                tokens=row.get("tokens"),
                ceiling=row.get("ceiling"),
                pct=row.get("pct"),
                headroom=row.get("headroom"),
                size=str(row.get("size") or "unknown"),
                reason=row.get("reason"),
                nudge_band=row.get("nudge_band"),
            )

        if provider_kind == "pi":
            cli_agent = {**dict(agent), "provider": provider}
            sample = lifecycle.pi_context_sample(cli_agent, paseo_home)
            status = str(sample.get("status") or "unknown")
            reason = sample.get("reason")
            tokens = sample.get("tokens")
            ceiling = sample.get("ceiling")
            cumulative = status == "cumulative-usage" or (isinstance(reason, str) and reason.startswith("cumulative-usage"))
            if not cumulative and status == "ok" and model.startswith("cursor/") and _pi_transcript_is_cumulative(sample.get("transcript")):
                cumulative = True
                status = "cumulative-usage"
                reason = "cumulative-usage:cursor-cli"
                tokens = None
            pct: float | None = None
            headroom: int | None = None
            if status == "ok" and isinstance(tokens, int) and isinstance(ceiling, int) and ceiling > 0:
                if tokens > ceiling:
                    status = "over-ceiling"
                    reason = "over-ceiling:pi"
                    tokens = None
                else:
                    pct = round(100.0 * tokens / ceiling, 1)
                    headroom = ceiling - tokens
            elif status == "ok" and ceiling is None:
                reason = "unknown-ceiling:pi"
            elif status != "ok" and not reason:
                reason = f"{status}:pi"
            return ContextReading(
                **common,
                status=status,
                tokens=tokens,
                ceiling=ceiling,
                pct=pct,
                headroom=headroom,
                size="known" if tokens is not None and ceiling is not None and status == "ok" else "unknown",
                reason=reason,
                cumulative=cumulative,
            )

        if provider_kind == "antigravity":
            cache = provider_models_cache if provider_models_cache is not None else {}
            if "antigravity" not in cache:
                cache["antigravity"] = _paseo_provider_models("antigravity", paseo=paseo)
            if hasattr(lifecycle, "antigravity_context_sample"):
                cli_agent = {**dict(agent), "provider": provider}
                sample = lifecycle.antigravity_context_sample(
                    cli_agent, paseo_home, provider_models=cache["antigravity"],
                )
                status = str(sample.get("status") or "unknown")
                tokens = sample.get("tokens")
                ceiling = sample.get("ceiling")
                reason = sample.get("reason")
            else:
                tokens, ceiling = lifecycle.probe_non_claude_context(
                    agent, provider="antigravity", model=model, agent_id=aid, paseo_home=paseo_home,
                )
                status = "ok" if tokens is not None else "no-usage"
                reason = None if status == "ok" else "no-usage:antigravity"
            pct = None
            headroom = None
            if status == "ok" and isinstance(tokens, int) and isinstance(ceiling, int) and ceiling > 0:
                if tokens > ceiling:
                    status = "over-ceiling"
                    reason = "over-ceiling:antigravity"
                    tokens = None
                else:
                    pct = round(100.0 * tokens / ceiling, 1)
                    headroom = ceiling - tokens
            elif status == "ok" and ceiling is None:
                reason = "unknown-ceiling:antigravity"
            elif status != "ok" and not reason:
                reason = f"{status}:antigravity"
            return ContextReading(
                **common,
                status=status,
                tokens=tokens,
                ceiling=ceiling,
                pct=pct,
                headroom=headroom,
                size="known" if tokens is not None and ceiling is not None and status == "ok" else "unknown",
                reason=reason,
            )

        if provider_kind == "codex":
            tokens, ceiling = lifecycle.probe_non_claude_context(
                agent, provider="codex", model=model, agent_id=aid, paseo_home=paseo_home,
            )
            if isinstance(tokens, int) and isinstance(ceiling, int) and ceiling > 0:
                if tokens > ceiling:
                    return ContextReading(
                        **common, status="over-ceiling", tokens=None, ceiling=ceiling, pct=None,
                        size="unknown", reason="over-ceiling:codex",
                    )
                return ContextReading(
                    **common, status="ok", tokens=tokens, ceiling=ceiling,
                    pct=round(100.0 * tokens / ceiling, 1), headroom=ceiling - tokens,
                    size="known", reason=None,
                )
            reason = "unknown-ceiling:codex" if tokens is not None and ceiling is None else "no-usage:codex"
            return ContextReading(
                **common, status="no-usage" if tokens is None else "ok", tokens=tokens,
                ceiling=ceiling, pct=None, size="unknown", reason=reason,
            )

    # Remote reachable host (or non-transcript local provider fallback using live Paseo lastUsage).
    if provider_kind == "pi":
        if model.startswith("cursor/"):
            return ContextReading(
                **common, status="cumulative-usage", tokens=None, ceiling=None, pct=None,
                size="unknown", reason="cumulative-usage:cursor-cli", cumulative=True,
            )
        return ContextReading(
            **common, status="unknown", tokens=None, ceiling=None, pct=None,
            size="unknown", reason="remote-transcript-unavailable:pi",
        )

    usage = agent.get("lastUsage") if isinstance(agent.get("lastUsage"), Mapping) else agent.get("LastUsage")
    usage = usage if isinstance(usage, Mapping) else {}
    used = usage.get("contextWindowUsedTokens", usage.get("ContextWindowUsedTokens"))
    maximum = usage.get("contextWindowMaxTokens", usage.get("ContextWindowMaxTokens"))
    used_int = used if isinstance(used, int) and not isinstance(used, bool) and used > 0 else None
    max_int = maximum if isinstance(maximum, int) and not isinstance(maximum, bool) and maximum > 0 else None

    if provider_kind.startswith("claude") and used_int is not None:
        paseo_win = cw.paseo_meter_window(model)
        if used_int > paseo_win:
            return ContextReading(
                **common, status="over-ceiling", tokens=None, ceiling=paseo_win, pct=None,
                size="unknown", reason="over-ceiling:claude",
            )
        limit = cw.ceiling(eff_settings, model)
        pct = round(100.0 * used_int / limit, 1)
        return ContextReading(
            **common, status="ok", tokens=used_int, ceiling=limit, pct=pct,
            headroom=limit - used_int, size="known", reason=None,
            nudge_band=cw.nudge_band(used_int, limit),
        )

    if provider_kind == "antigravity" and used_int is not None:
        if hasattr(lifecycle, "_antigravity_model_ceiling"):
            limit = lifecycle._antigravity_model_ceiling(model, agent) or max_int
        else:
            limit = lifecycle.NON_CLAUDE_CONTEXT_WINDOWS.get("antigravity") or max_int
        if isinstance(limit, int) and limit > 0:
            if used_int > limit:
                return ContextReading(
                    **common, status="over-ceiling", tokens=None, ceiling=limit, pct=None,
                    size="unknown", reason="over-ceiling:antigravity",
                )
            return ContextReading(
                **common, status="ok", tokens=used_int, ceiling=limit,
                pct=round(100.0 * used_int / limit, 1), headroom=limit - used_int,
                size="known", reason=None,
            )

    if used_int is not None and max_int is not None:
        if used_int > max_int:
            return ContextReading(
                **common, status="over-ceiling", tokens=None, ceiling=max_int, pct=None,
                size="unknown", reason=f"over-ceiling:{provider_kind}",
            )
        return ContextReading(
            **common, status="ok", tokens=used_int, ceiling=max_int,
            pct=round(100.0 * used_int / max_int, 1), headroom=max_int - used_int,
            size="known", reason=None,
        )

    return ContextReading(
        **common,
        status="no-usage" if not is_local or provider_kind in ("codex", "antigravity", "claude") else "unsupported-provider",
        tokens=None,
        ceiling=max_int,
        pct=None,
        size="unknown",
        reason=f"{'no-usage' if used_int is None else 'unknown-ceiling'}:{provider_kind}",
    )


def _local_host_label() -> str:
    override = (os.environ.get("ADE_LOCAL_HOST") or "").strip()
    if override:
        return override.split(".", 1)[0].lower()
    try:
        return socket.gethostname().split(".", 1)[0].lower() or LOCAL_HOST
    except OSError:
        return LOCAL_HOST


def collect_live_readings(
    *,
    paseo: str = "paseo",
    paseo_home: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[list[ContextReading], list[str], list[str], dict[str, str]]:
    """Collect live agent context readings across every reachable Paseo host.

    Returns `(readings, reachable_hosts, unavailable_hosts, host_selectors)` where
    `host_selectors` maps host label -> `--host` selector (or `""` for local).
    """
    e = os.environ if env is None else env
    phome = paseo_home or Path(e.get("PASEO_HOME") or Path.home() / ".paseo")
    cw = _load_context_watch()
    settings = cw.read_settings()
    nudge_state = cw.load_nudge_state()
    provider_models_cache: dict[str, list[dict[str, Any]] | None] = {}
    local_label = _local_host_label()

    readings: list[ContextReading] = []
    reachable: list[str] = []
    unavailable: list[str] = []
    host_selectors: dict[str, str] = {local_label: ""}

    try:
        with paseo_fleet.Fleet() as fleet:
            local_srv = fleet.local_server
            local_label = fleet.host_name(local_srv) or local_label
            host_selectors[local_label] = ""
            reachable.append(local_label)
            server_order = [local_srv, *fleet.hosts.keys()]
            for srv in server_order:
                is_local = srv == local_srv
                hlabel = local_label if is_local else (fleet.host_name(srv) or srv)
                if not is_local:
                    host_row = fleet.hosts.get(srv) or {}
                    td = host_row.get("targetDescription")
                    host_selectors[hlabel] = td.strip() if isinstance(td, str) and td.strip() else srv
                    if host_row.get("status") in {"offline", "error", "connecting"}:
                        unavailable.append(hlabel)
                        continue
                try:
                    with fleet.connect(srv) as ws:
                        agents = ws.fetch_agents(include_background=True, include_archived=False)
                except Exception:  # noqa: BLE001 - unreachable host never blocks reachable hosts
                    if not is_local:
                        unavailable.append(hlabel)
                    continue
                if not is_local:
                    reachable.append(hlabel)
                for agent in agents:
                    if not isinstance(agent, Mapping) or not _is_live_agent(agent):
                        continue
                    aid = agent.get("id")
                    if not isinstance(aid, str) or not UUID_RE.fullmatch(aid):
                        continue
                    readings.append(read_agent_context(
                        {**dict(agent), "serverId": srv},
                        host=hlabel,
                        is_local=is_local,
                        paseo_home=phome,
                        settings=settings,
                        nudge_state=nudge_state if is_local else None,
                        provider_models_cache=provider_models_cache,
                        paseo=paseo,
                    ))
            return readings, reachable, unavailable, host_selectors
    except Exception:  # noqa: BLE001 - fall back to local CLI when WebSocket is unavailable
        pass

    # Fallback: local CLI only.
    agents_list, why = cw.paseo_agents()
    if agents_list is None:
        unavailable.append(local_label)
        return [], [], unavailable, host_selectors
    reachable.append(local_label)
    for agent in agents_list:
        if not isinstance(agent, Mapping) or not _is_live_agent(agent):
            continue
        aid = agent.get("id")
        if not isinstance(aid, str) or not UUID_RE.fullmatch(aid):
            continue
        readings.append(read_agent_context(
            agent,
            host=local_label,
            is_local=True,
            paseo_home=phome,
            settings=settings,
            nudge_state=nudge_state,
            provider_models_cache=provider_models_cache,
            paseo=paseo,
        ))
    return readings, reachable, unavailable, host_selectors


# ---------------------------------------------------------------- state & audit


def default_state_dir(env: Mapping[str, str] | None = None) -> Path:
    e = os.environ if env is None else env
    override = (e.get(STATE_ENV) or "").strip()
    return Path(override) if override else DEFAULT_STATE_DIR


def _read_private_json(path: Path) -> dict[str, Any]:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return {}
    except OSError:
        return {}
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or (st.st_mode & 0o022):
            return {}
        raw = os.read(fd, MAX_STATE_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > MAX_STATE_BYTES:
        return {}
    try:
        data = json.loads(raw.decode("utf-8"))
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _write_atomic_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        raise OSError(f"refusing to overwrite symlink {path}")
    raw = (json.dumps(dict(payload), indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def append_audit_line(audit_path: Path, record: Mapping[str, Any]) -> None:
    """Append one compact JSONL audit line under flock (`0600`, `O_NOFOLLOW`)."""
    audit_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if audit_path.is_symlink():
        raise OSError(f"refusing symlink audit path {audit_path}")
    line = (json.dumps(dict(record), sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    lock_path = audit_path.parent / f".{audit_path.name}.lock"
    lfd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.fchmod(lfd, 0o600)
        fcntl.flock(lfd, fcntl.LOCK_EX)
        try:
            fd = os.open(audit_path, os.O_CREAT | os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise OSError(f"audit path is not a regular file: {audit_path}")
                os.fchmod(fd, 0o600)
                os.write(fd, line)
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            fcntl.flock(lfd, fcntl.LOCK_UN)
    finally:
        os.close(lfd)


# ---------------------------------------------------------------- delivery


def _soft_steer_params(reading: ContextReading, cfg: OverContextConfig, now: datetime) -> tuple[int, str]:
    """Compute `(delivery_class, max_queue_wait)` honoring `docs/messaging-architecture.md` guards.

    Never returns Class 0 immediate steer. Downgrades to strictly queue-only (Class 3, `inf`) when
    a pending card, unexpired/malformed `ade.nosteer_until` lease, or `external-review` label exists.
    """
    if reading.pending_permissions > 0:
        return 3, "inf"
    labels = reading.labels or {}
    if labels.get("ade.kind") == "external-review":
        return 3, "inf"
    if "ade.nosteer_until" in labels:
        until = _parse_utc_iso(labels["ade.nosteer_until"])
        if until is None or until > now:
            return 3, "inf"
    return cfg.delivery_class, str(cfg.max_queue_wait_s)


def _format_usage(reading: ContextReading) -> str:
    if reading.tokens is not None and reading.ceiling is not None and reading.pct is not None:
        return f"{reading.tokens // 1000}k/{reading.ceiling // 1000}k ({reading.pct:.1f}%)"
    if reading.pct is not None:
        return f"{reading.pct:.1f}%"
    return "measured overflow"


def build_lead_handoff_message(reading: ContextReading, cfg: OverContextConfig, cls: Classification) -> str:
    usage = _format_usage(reading)
    short = reading.agent_id[:8]
    return (
        f"watch-over-context: agent {short} ({reading.agent_id}) on {reading.host} "
        f"[{reading.provider}] reached {usage} ({cls.detail}; wall threshold {cfg.wall_pct:g}%). "
        "Please run `/self-handoff` at the next safe checkpoint (or compact with "
        "`bin/ade-self-session compact` / `/compact` if you are mid-transaction with unquiesced writes in flight)."
    )


def build_worker_lead_message(reading: ContextReading, cfg: OverContextConfig, cls: Classification) -> str:
    usage = _format_usage(reading)
    short = reading.agent_id[:8]
    slice_name = reading.labels.get("slice") or reading.agent_name or short
    return (
        f"watch-over-context: dispatched worker {short} ({reading.agent_id}, {_clean_text(slice_name, 60)}) "
        f"on {reading.host} [{reading.provider}] reached {usage} ({cls.detail}; wall threshold {cfg.wall_pct:g}%). "
        "Workers must not hand themselves off (dispatch footer rule 15). "
        "Suggested action: split the remaining work, or re-task a fresh worker with a handoff note."
    )


def default_paseo_sender(
    *,
    target_id: str,
    host_selector: str,
    is_local: bool,
    message: str,
    delivery_class: int,
    max_queue_wait: str,
    paseo: str = "paseo",
    env: Mapping[str, str] | None = None,
) -> tuple[bool, str]:
    """Queue one message via `paseo send --behavior queue` under aged soft-steer rules."""
    host_args = ["--host", host_selector] if host_selector and not is_local else []
    argv = [
        paseo,
        *host_args,
        "send",
        "--json",
        "--no-wait",
        "--behavior",
        "queue",
        "--delivery-class",
        str(delivery_class),
        "--max-queue-wait",
        max_queue_wait,
    ]
    if is_local:
        argv.extend(["--origin-transport", "local"])
    argv.extend(["--", target_id, message])
    send_env = origin_env_for_argv("ade:watch-over-context", argv, dict(os.environ if env is None else env))
    try:
        proc = subprocess.run(
            argv, capture_output=True, text=True, timeout=DEFAULT_TIMEOUT_S,
            check=False, stdin=subprocess.DEVNULL, env=send_env,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"{type(exc).__name__}: {exc}"
    if proc.returncode not in (0, 5):
        return False, f"paseo send exited {proc.returncode}: {_clean_text(proc.stderr or proc.stdout, 160)}"
    try:
        payload = json.loads(proc.stdout)
    except ValueError:
        payload = None
    if isinstance(payload, dict) and payload.get("status") in ("queued", "sent", "completed"):
        return True, str(payload.get("status"))
    if proc.returncode == 0:
        return True, "queued"
    return False, f"unconfirmed send response: {_clean_text(proc.stdout or proc.stderr, 160)}"


def default_problem_notifier(
    text: str,
    *,
    hermes_ping: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[bool, str]:
    """Notify the operator/watcher once via `hermes-ping`."""
    bin_path = hermes_ping or Path(shutil.which("hermes-ping") or (Path.home() / ".local" / "bin" / "hermes-ping"))
    if not bin_path.exists():
        return False, f"hermes-ping not found at {bin_path}"
    try:
        proc = subprocess.run(
            [str(bin_path), text],
            capture_output=True, text=True, timeout=DEFAULT_TIMEOUT_S,
            check=False, stdin=subprocess.DEVNULL, env=dict(os.environ if env is None else env),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"{type(exc).__name__}: {exc}"
    if proc.returncode == 0:
        return True, "hermes-ping"
    return False, f"hermes-ping exited {proc.returncode}: {_clean_text(proc.stderr or proc.stdout, 160)}"


def _is_healthy_recipient(reading: ContextReading | None) -> bool:
    return reading is not None and reading.agent_status not in ("closed", "error", "archived")


def _resolve_worker_lead(
    reading: ContextReading,
    live_by_id: Mapping[str, ContextReading],
    *,
    state_dir: Path | None = None,
    paseo_home: Path | None = None,
) -> tuple[str | None, ContextReading | None]:
    """Resolve a dispatched worker's live owning lead (following succession; never an archived or errored lead)."""
    raw_lead = reading.labels.get("ade.lead") or reading.parent_agent_id
    if isinstance(raw_lead, str) and UUID_RE.fullmatch(raw_lead):
        resolved = raw_lead
        try:
            resolved = succ.effective_lead(raw_lead, state_dir, paseo_home)
        except succ.SuccessionError:
            resolved = raw_lead
        for cand_id in (resolved, raw_lead):
            target = live_by_id.get(cand_id)
            if _is_healthy_recipient(target):
                assert target is not None
                return target.agent_id, target
    # Fallback: repo-keyed lead if present and healthy in the live snapshot.
    repo = reading.labels.get("ade.repo")
    if isinstance(repo, str) and repo:
        rec = lead_of.read_repo_lead(repo, state_dir=state_dir, home=paseo_home)
        if rec and isinstance(rec.get("lead"), str):
            cand = rec["lead"]
            try:
                cand = succ.effective_lead(cand, state_dir, paseo_home)
            except succ.SuccessionError:
                pass
            target = live_by_id.get(cand)
            if _is_healthy_recipient(target):
                assert target is not None
                return target.agent_id, target
    return None, None


# ---------------------------------------------------------------- scan engine


def run_over_context_scan(
    readings: Sequence[ContextReading],
    *,
    cfg: OverContextConfig | None = None,
    reachable_hosts: Sequence[str] | None = None,
    unavailable_hosts: Sequence[str] = (),
    host_selectors: Mapping[str, str] | None = None,
    state_dir: Path | None = None,
    dry_run: bool = False,
    now: datetime | None = None,
    sender: Callable[..., tuple[bool, str]] | None = None,
    notifier: Callable[[str], tuple[bool, str]] | None = None,
    paseo: str = "paseo",
    paseo_home: Path | None = None,
    self_session_state_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Evaluate readings, apply role-based actions with dedupe, and write one audit line per action."""
    eff_cfg = cfg if cfg is not None else load_config()
    stamp = _utc_now(now)
    stamp_iso = _utc_iso(stamp)
    sdir = state_dir if state_dir is not None else default_state_dir(env)
    state_path = sdir / "state.json"
    audit_path = sdir / "audit.jsonl"
    send_fn = sender or default_paseo_sender
    notify_fn = notifier or (lambda text: default_problem_notifier(text, env=env))
    selectors = dict(host_selectors or {})

    raw_state = _read_private_json(state_path)
    crossings: dict[str, dict[str, Any]] = {
        k: dict(v) for k, v in (raw_state.get("crossings") or {}).items()
        if isinstance(k, str) and isinstance(v, dict)
    }
    problems_seen: dict[str, dict[str, Any]] = {
        k: dict(v) for k, v in (raw_state.get("measurement_problems") or {}).items()
        if isinstance(k, str) and isinstance(v, dict)
    }

    live_by_id = {r.agent_id: r for r in readings}
    live_keys = {r.key for r in readings}
    reachable_set = set(reachable_hosts) if reachable_hosts is not None else {r.host for r in readings}

    # Prune entries for agents that are no longer live on hosts we actually reached this cycle.
    for store in (crossings, problems_seen):
        for key in list(store):
            host = key.partition("|")[0]
            if host in reachable_set and key not in live_keys:
                store.pop(key, None)

    actions: list[dict[str, Any]] = []
    new_problems: list[tuple[ContextReading, Classification]] = []
    errors = 0

    for reading in sorted(readings, key=lambda r: (r.host, r.agent_id)):
        cls = classify_reading(reading, eff_cfg)
        role = agent_role(reading)

        if cls.verdict == "compacted":
            crossings.pop(reading.key, None)
            continue

        if cls.verdict == "ok":
            problems_seen.pop(reading.key, None)
            if reading.pct is not None and reading.pct < eff_cfg.reset_pct:
                crossings.pop(reading.key, None)
            continue

        if cls.verdict == "measurement_problem":
            prev = problems_seen.get(reading.key)
            if prev and prev.get("kind") == cls.problem_kind:
                actions.append({
                    "ts": stamp_iso,
                    "host": reading.host,
                    "agent_id": reading.agent_id,
                    "role": role,
                    "provider": reading.provider,
                    "tokens": reading.tokens,
                    "ceiling": reading.ceiling,
                    "pct": reading.pct,
                    "status": reading.status,
                    "reason": cls.detail,
                    "problem_kind": cls.problem_kind,
                    "action": "deduped_measurement_problem",
                    "target": None,
                    "result": "skipped",
                })
                continue
            new_problems.append((reading, cls))
            continue

        # verdict == "over_context"
        problems_seen.pop(reading.key, None)
        existing = crossings.get(reading.key)
        if existing and existing.get("active") is True:
            actions.append({
                "ts": stamp_iso,
                "host": reading.host,
                "agent_id": reading.agent_id,
                "role": role,
                "provider": reading.provider,
                "tokens": reading.tokens,
                "ceiling": reading.ceiling,
                "pct": reading.pct,
                "status": reading.status,
                "reason": cls.detail,
                "action": "deduped_over_context",
                "target": existing.get("target"),
                "result": "skipped",
            })
            continue

        if role == "worker":
            target_id, target_reading = _resolve_worker_lead(
                reading, live_by_id, state_dir=self_session_state_dir, paseo_home=paseo_home,
            )
            msg = build_worker_lead_message(reading, eff_cfg, cls)
            if target_id is None or target_reading is None:
                # No live lead to notify: escalate via hermes-ping without touching the worker.
                worker_repo = reading.labels.get("ade.repo") or lead_of._clean_cwd_repo(reading.cwd)
                ensure_hint = (
                    f" Open a fresh lead with `{lead_of.ensure_command(worker_repo, cwd=reading.cwd or None)}`."
                    if worker_repo else ""
                )
                ping_msg = f"{msg} (owning lead not live).{ensure_hint}"
                rec = {
                    "ts": stamp_iso,
                    "host": reading.host,
                    "agent_id": reading.agent_id,
                    "role": role,
                    "provider": reading.provider,
                    "tokens": reading.tokens,
                    "ceiling": reading.ceiling,
                    "pct": reading.pct,
                    "status": reading.status,
                    "reason": cls.detail,
                    "action": "notify_worker_lead_missing_ping",
                    "target": "hermes-ping",
                    "delivery_class": None,
                    "max_queue_wait_s": None,
                    "message": ping_msg,
                }
                if dry_run:
                    rec["result"] = "dry-run"
                    actions.append(rec)
                else:
                    ok, detail = notify_fn(ping_msg)
                    rec["result"] = detail if ok else f"failed: {detail}"
                    actions.append(rec)
                    append_audit_line(audit_path, rec)
                    if ok:
                        crossings[reading.key] = {
                            "active": True,
                            "threshold_pct": eff_cfg.wall_pct,
                            "first_notified_at": stamp_iso,
                            "pct": reading.pct,
                            "role": role,
                            "action": rec["action"],
                            "target": "hermes-ping",
                        }
                    else:
                        errors += 1
                continue

            d_class, wait_str = _soft_steer_params(target_reading, eff_cfg, stamp)
            rec = {
                "ts": stamp_iso,
                "host": reading.host,
                "agent_id": reading.agent_id,
                "role": role,
                "provider": reading.provider,
                "tokens": reading.tokens,
                "ceiling": reading.ceiling,
                "pct": reading.pct,
                "status": reading.status,
                "reason": cls.detail,
                "action": "notify_worker_lead",
                "target": target_id,
                "target_host": target_reading.host,
                "delivery_class": d_class,
                "max_queue_wait_s": wait_str,
                "message": msg,
            }
            if dry_run:
                rec["result"] = "dry-run"
                actions.append(rec)
            else:
                ok, detail = send_fn(
                    target_id=target_id,
                    host_selector=selectors.get(target_reading.host, ""),
                    is_local=target_reading.is_local,
                    message=msg,
                    delivery_class=d_class,
                    max_queue_wait=wait_str,
                    paseo=paseo,
                    env=env,
                )
                rec["result"] = detail if ok else f"failed: {detail}"
                actions.append(rec)
                append_audit_line(audit_path, rec)
                if ok:
                    crossings[reading.key] = {
                        "active": True,
                        "threshold_pct": eff_cfg.wall_pct,
                        "first_notified_at": stamp_iso,
                        "pct": reading.pct,
                        "role": role,
                        "action": rec["action"],
                        "target": target_id,
                    }
                else:
                    errors += 1
        else:
            d_class, wait_str = _soft_steer_params(reading, eff_cfg, stamp)
            msg = build_lead_handoff_message(reading, eff_cfg, cls)
            rec = {
                "ts": stamp_iso,
                "host": reading.host,
                "agent_id": reading.agent_id,
                "role": role,
                "provider": reading.provider,
                "tokens": reading.tokens,
                "ceiling": reading.ceiling,
                "pct": reading.pct,
                "status": reading.status,
                "reason": cls.detail,
                "action": "notify_lead_handoff",
                "target": reading.agent_id,
                "target_host": reading.host,
                "delivery_class": d_class,
                "max_queue_wait_s": wait_str,
                "message": msg,
            }
            if dry_run:
                rec["result"] = "dry-run"
                actions.append(rec)
            else:
                ok, detail = send_fn(
                    target_id=reading.agent_id,
                    host_selector=selectors.get(reading.host, ""),
                    is_local=reading.is_local,
                    message=msg,
                    delivery_class=d_class,
                    max_queue_wait=wait_str,
                    paseo=paseo,
                    env=env,
                )
                rec["result"] = detail if ok else f"failed: {detail}"
                actions.append(rec)
                append_audit_line(audit_path, rec)
                if ok:
                    crossings[reading.key] = {
                        "active": True,
                        "threshold_pct": eff_cfg.wall_pct,
                        "first_notified_at": stamp_iso,
                        "pct": reading.pct,
                        "role": role,
                        "action": rec["action"],
                        "target": reading.agent_id,
                    }
                else:
                    errors += 1

    # Report new measurement problems once per agent (batched notice + one audit line per agent).
    if new_problems:
        summary_parts = [
            f"{r.agent_id[:8]}@{r.host} [{r.provider}] {c.problem_kind} ({c.detail})"
            for r, c in new_problems[:10]
        ]
        more = f" (+{len(new_problems) - 10} more)" if len(new_problems) > 10 else ""
        notice_text = (
            f"watch-over-context: {len(new_problems)} context measurement problem(s) "
            f"(not acted on): {'; '.join(summary_parts)}{more}"
        )
        notify_ok = True
        notify_detail = "dry-run"
        if not dry_run:
            notify_ok, notify_detail = notify_fn(notice_text)
            if not notify_ok:
                errors += 1
        for reading, cls in new_problems:
            rec = {
                "ts": stamp_iso,
                "host": reading.host,
                "agent_id": reading.agent_id,
                "role": agent_role(reading),
                "provider": reading.provider,
                "tokens": reading.tokens,
                "ceiling": reading.ceiling,
                "pct": reading.pct,
                "status": reading.status,
                "reason": cls.detail,
                "problem_kind": cls.problem_kind,
                "action": "report_measurement_problem",
                "target": "watcher-report",
                "result": notify_detail if notify_ok else f"failed: {notify_detail}",
            }
            actions.append(rec)
            if not dry_run:
                append_audit_line(audit_path, rec)
                if notify_ok:
                    problems_seen[reading.key] = {
                        "kind": cls.problem_kind,
                        "reason": cls.detail,
                        "reported_at": stamp_iso,
                    }

    if not dry_run:
        _write_atomic_json(
            state_path,
            {
                "schema_version": 1,
                "updated_at": stamp_iso,
                "crossings": crossings,
                "measurement_problems": problems_seen,
            },
        )

    return {
        "schema_version": 1,
        "checked_at": stamp_iso,
        "dry_run": dry_run,
        "config": {
            "wall_pct": eff_cfg.wall_pct,
            "max_valid_pct": eff_cfg.max_valid_pct,
            "reset_pct": eff_cfg.reset_pct,
            "delivery_class": eff_cfg.delivery_class,
            "max_queue_wait_s": eff_cfg.max_queue_wait_s,
        },
        "reachable_hosts": sorted(reachable_set),
        "unavailable_hosts": sorted(set(unavailable_hosts)),
        "agents_checked": len(readings),
        "actions": actions,
        "errors": errors,
    }


def _format_human(report: Mapping[str, Any]) -> str:
    lines = [
        f"watch-over-context: checked {report['agents_checked']} live agent(s) on "
        f"{', '.join(report['reachable_hosts']) or 'no hosts'}"
        + (f" (unavailable: {', '.join(report['unavailable_hosts'])})" if report["unavailable_hosts"] else "")
        + (" [dry-run]" if report["dry_run"] else "")
    ]
    for act in report["actions"]:
        lines.append(
            f"  {act['action']} {act['agent_id'][:8]}@{act['host']} ({act['role']}, {act['provider']}): "
            f"{act['reason']} -> {act['target']} [{act['result']}]"
        )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ade-watch-over-context",
        description="Detect live Paseo agents significantly over context across reachable hosts and act by role.",
    )
    parser.add_argument("--dry-run", action="store_true", help="evaluate without sending messages or writing state/audit")
    parser.add_argument("--json", action="store_true", help="emit structured JSON on stdout")
    parser.add_argument("--config", type=Path, default=None, help="override config/ade.toml path")
    parser.add_argument("--state-dir", type=Path, default=None, help="override dedupe/audit state directory")
    parser.add_argument("--paseo", default="paseo", help="paseo CLI executable")
    args = parser.parse_args(argv)

    try:
        cfg = load_config(config_path=args.config, include_local=args.config is None)
    except (OSError, ValueError) as exc:
        print(f"ade-watch-over-context: invalid config: {exc}", file=sys.stderr)
        return EXIT_USAGE

    readings, reachable, unavailable, selectors = collect_live_readings(paseo=args.paseo)
    if not reachable:
        print("ade-watch-over-context: no Paseo host reachable", file=sys.stderr)
        return EXIT_ERROR

    try:
        report = run_over_context_scan(
            readings,
            cfg=cfg,
            reachable_hosts=reachable,
            unavailable_hosts=unavailable,
            host_selectors=selectors,
            state_dir=args.state_dir,
            dry_run=args.dry_run,
            paseo=args.paseo,
        )
    except OSError as exc:
        print(f"ade-watch-over-context: state/audit write failed: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(_format_human(report))
    return EXIT_ERROR if report["errors"] else EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
