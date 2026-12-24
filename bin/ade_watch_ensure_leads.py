"""ade_watch_ensure_leads: always keep a live LEAD open for every repo with live work.

Runs on the standing watcher's existing periodic cycle (`bin/ade-agent-sweep`, no new daemon)
or on demand (`bin/ade-watch-ensure-leads [--dry-run] [--json]`).

For every repo with live work and no live LEAD:
- "Live work" means live (non-archived, non-closed, non-error) Paseo agents for that repo
  (`ade.repo` label or workspace cwd), such as workers whose `ade.lead` points at an archived,
  closed, errored, or missing agent, or WORKER/OTHER boxes with no lead.
- "No live LEAD" means no non-archived agent labelled as that repo's lead with a healthy status
  across reachable hosts. Checks the succession and handoff ledger first: a lead mid-handoff
  counts as live.
- Opens the new lead the way self-handoff successors start: top-level (stripped agent/workspace
  env), inside the repo's existing `LEAD <repo>` window (or a new workspace renamed to `LEAD <repo>`),
  with tab name starting with `LEAD <repo>`.
- Routes using the lead/judgment routing policy (`bin/route_agent.py` via `ade_lifecycle.evaluate_handoff_route`).
- Briefs the new lead to adopt the orphaned workers, read their reports, and tell the orphaned
  workers its new lead agent ID.
- Never opens a second lead for a repo (per-repo lock + live-rival/handoff/enrolled checks),
  never takes over another host's Dann agents, and never opens a lead when routing has no
  eligible pool (notifies with `hermes-ping` instead, deduped).
- Provides `--dry-run`, disk dedupe (`state.json`), and one JSONL audit line per action (`audit.jsonl`).
"""
from __future__ import annotations

import argparse
import contextlib
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tomllib
from typing import Any, Callable, Mapping, Sequence

_BIN = Path(__file__).resolve().parent
if str(_BIN) not in sys.path:
    sys.path.insert(0, str(_BIN))

import ade_lead_of as lead_of  # noqa: E402
import ade_lead_succession as succ  # noqa: E402
import ade_lifecycle as lifecycle  # noqa: E402
import ade_paseo_fleet as paseo_fleet  # noqa: E402
from ade_watch_over_context import (  # noqa: E402
    _clean_text,
    _read_private_json,
    _utc_iso,
    _utc_now,
    _write_atomic_json,
    append_audit_line,
)
import ade_ws_names as ws_names  # noqa: E402
import paseo_yolo  # noqa: E402

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2

DEFAULT_NOTIFY_COOLDOWN_S = 3600
DEFAULT_OPEN_GRACE_S = 600
DEFAULT_DANN_HOSTS = ("dann",)
DEFAULT_DANN_REPOS = ("techno-euphora",)
DEFAULT_STATE_DIR = Path.home() / ".local" / "state" / "djbclark-ade" / "watch-ensure-leads"
STATE_ENV = "ADE_WATCH_ENSURE_LEADS_STATE"
CONFIG_PATH = _BIN.parent / "config" / "ade.toml"
LOCAL_CONFIG_PATH = Path.home() / ".config" / "djbclark-ade" / "local.toml"
UUID_RE = succ.UUID_RE
ACTIVE_HANDOFF_STATUSES = frozenset({"starting", "awaiting-ack", "acknowledged", "archive-unknown"})
HEALTHY_STATUSES = frozenset({"idle", "running", "initializing"})
NON_REPO_NAMES = frozenset({"src", "home", "tmp", "var", "etc", "opt", "usr", "Users"})
MID_HANDOFF_MAX_AGE_S = 3600.0
LOCAL_HOST = "local"


@dataclass(frozen=True)
class EnsureLeadsConfig:
    notify_cooldown_s: int = DEFAULT_NOTIFY_COOLDOWN_S
    open_grace_s: int = DEFAULT_OPEN_GRACE_S
    dann_hosts: tuple[str, ...] = DEFAULT_DANN_HOSTS
    dann_repos: tuple[str, ...] = DEFAULT_DANN_REPOS


def load_config(
    config_path: Path | None = None,
    local_config_path: Path | None = None,
    *,
    include_local: bool = True,
) -> EnsureLeadsConfig:
    cfg_path = config_path if config_path is not None else CONFIG_PATH
    section: dict[str, Any] = {}
    if cfg_path.is_file():
        with cfg_path.open("rb") as fh:
            raw = tomllib.load(fh)
        watch = raw.get("watch")
        if isinstance(watch, dict) and isinstance(watch.get("ensure_leads"), dict):
            section.update(watch["ensure_leads"])
    if include_local:
        lpath = local_config_path if local_config_path is not None else LOCAL_CONFIG_PATH
        if lpath.is_file():
            with lpath.open("rb") as fh:
                lraw = tomllib.load(fh)
            lwatch = lraw.get("watch")
            if isinstance(lwatch, dict) and isinstance(lwatch.get("ensure_leads"), dict):
                section.update(lwatch["ensure_leads"])

    cooldown = section.get("notify_cooldown_s", DEFAULT_NOTIFY_COOLDOWN_S)
    grace = section.get("open_grace_s", DEFAULT_OPEN_GRACE_S)
    dann_hosts = section.get("dann_hosts", list(DEFAULT_DANN_HOSTS))
    dann_repos = section.get("dann_repos", list(DEFAULT_DANN_REPOS))

    if isinstance(cooldown, bool) or not isinstance(cooldown, int) or cooldown < 0:
        raise ValueError(f"watch.ensure_leads.notify_cooldown_s must be int >= 0, got {cooldown!r}")
    if isinstance(grace, bool) or not isinstance(grace, int) or grace < 0:
        raise ValueError(f"watch.ensure_leads.open_grace_s must be int >= 0, got {grace!r}")
    if not isinstance(dann_hosts, list) or not all(isinstance(h, str) and h.strip() for h in dann_hosts):
        raise ValueError(f"watch.ensure_leads.dann_hosts must be a list of non-empty strings, got {dann_hosts!r}")
    if not isinstance(dann_repos, list) or not all(isinstance(r, str) and r.strip() for r in dann_repos):
        raise ValueError(f"watch.ensure_leads.dann_repos must be a list of non-empty strings, got {dann_repos!r}")

    return EnsureLeadsConfig(
        notify_cooldown_s=cooldown,
        open_grace_s=grace,
        dann_hosts=tuple(h.strip().lower() for h in dann_hosts),
        dann_repos=tuple(r.strip().lower() for r in dann_repos),
    )


def default_state_dir(env: Mapping[str, str] | None = None) -> Path:
    e = os.environ if env is None else env
    override = (e.get(STATE_ENV) or "").strip()
    return Path(override) if override else DEFAULT_STATE_DIR


def _local_host_label(env: Mapping[str, str] | None = None) -> str:
    e = os.environ if env is None else env
    override = (e.get("ADE_LOCAL_HOST") or "").strip()
    if override:
        return override.split(".", 1)[0].lower()
    try:
        return socket.gethostname().split(".", 1)[0].lower() or LOCAL_HOST
    except OSError:
        return LOCAL_HOST


def _extract_labels(row: Mapping[str, Any]) -> dict[str, str]:
    raw = row.get("labels") if isinstance(row.get("labels"), Mapping) else row.get("Labels")
    if not isinstance(raw, Mapping):
        return {}
    return {str(k): str(v) for k, v in raw.items() if isinstance(k, str) and isinstance(v, str)}


def _agent_status(row: Mapping[str, Any]) -> str:
    if lead_of._is_archived_row(row):
        return "archived"
    return str(row.get("status") or row.get("Status") or "").strip().lower()


def _is_healthy_status(status: str) -> bool:
    return status in HEALTHY_STATUSES


def _is_watcher_agent(row: Mapping[str, Any]) -> bool:
    labels = _extract_labels(row)
    role = labels.get("ade.role")
    if ws_names.is_watcher_role(role):
        return True
    title = str(row.get("title") or row.get("name") or row.get("Name") or "").strip()
    if title == ws_names.WATCH_NAME or title.startswith(f"{ws_names.WATCH_NAME} "):
        return True
    return False


def _repo_for_agent(
    row: Mapping[str, Any],
    *,
    ws_by_key: Mapping[tuple[str | None, str], Mapping[str, Any]],
    reg_windows: Mapping[str, Mapping[str, Any]],
    is_local: bool,
) -> str | None:
    labels = _extract_labels(row)
    labelled = labels.get("ade.repo")
    if isinstance(labelled, str) and lead_of.REPO_RE.fullmatch(labelled) and labelled not in NON_REPO_NAMES:
        return labelled

    ws_id = row.get("workspaceId") if isinstance(row.get("workspaceId"), str) else row.get("WorkspaceId")
    srv = row.get("serverId") if isinstance(row.get("serverId"), str) else None
    if is_local and isinstance(ws_id, str) and ws_id in reg_windows:
        reg_repo = reg_windows[ws_id].get("repo")
        if isinstance(reg_repo, str) and lead_of.REPO_RE.fullmatch(reg_repo) and reg_repo not in NON_REPO_NAMES:
            return reg_repo

    cwd = row.get("cwd") if isinstance(row.get("cwd"), str) else row.get("Cwd")
    from_cwd = lead_of._clean_cwd_repo(cwd)
    if from_cwd and from_cwd not in NON_REPO_NAMES:
        return from_cwd

    if isinstance(ws_id, str):
        ws_row = ws_by_key.get((srv, ws_id)) or (ws_by_key.get((None, ws_id)) if is_local else None)
        if isinstance(ws_row, Mapping):
            ws_name = ws_row.get("name") or ws_row.get("title")
            parsed = ws_names.parse(ws_name) if isinstance(ws_name, str) else None
            if parsed and parsed.repo not in NON_REPO_NAMES:
                return parsed.repo
    return None


def _box_for_agent(
    row: Mapping[str, Any],
    *,
    ws_by_key: Mapping[tuple[str | None, str], Mapping[str, Any]],
    reg_windows: Mapping[str, Mapping[str, Any]],
    is_local: bool,
) -> str:
    labels = _extract_labels(row)
    raw_box = str(labels.get("ade.box") or "").strip().upper()
    if raw_box in ws_names.BOX_OF:
        return ws_names.BOX_OF[raw_box]
    ws_id = row.get("workspaceId") if isinstance(row.get("workspaceId"), str) else row.get("WorkspaceId")
    srv = row.get("serverId") if isinstance(row.get("serverId"), str) else None
    if is_local and isinstance(ws_id, str) and ws_id in reg_windows:
        reg_box = str(reg_windows[ws_id].get("box") or "").strip().upper()
        if reg_box in ws_names.BOX_OF:
            return ws_names.BOX_OF[reg_box]
    if isinstance(ws_id, str):
        ws_row = ws_by_key.get((srv, ws_id)) or (ws_by_key.get((None, ws_id)) if is_local else None)
        if isinstance(ws_row, Mapping):
            ws_name = ws_row.get("name") or ws_row.get("title")
            parsed = ws_names.parse(ws_name) if isinstance(ws_name, str) else None
            if parsed:
                return parsed.box
    return ""


def is_remote_dann_agent(
    row: Mapping[str, Any],
    *,
    host: str,
    local_host: str,
    repo: str | None,
    cfg: EnsureLeadsConfig,
) -> bool:
    """True if this agent belongs to Dann on another host and must never be taken over."""
    norm_host = host.strip().lower()
    norm_local = local_host.strip().lower()
    is_remote = norm_host != norm_local
    if is_remote and norm_host in cfg.dann_hosts:
        return True
    if is_remote and repo and repo.lower() in cfg.dann_repos:
        return True
    labels = _extract_labels(row)
    role = (labels.get("ade.role") or "").strip().lower()
    if is_remote and any(role.startswith(r) or role.endswith(r) for r in cfg.dann_repos):
        return True
    return False


def _is_labelled_lead(row: Mapping[str, Any], repo: str, box: str) -> bool:
    """True when a non-worker agent is labelled as `repo`'s lead."""
    if lead_of._is_worker_row(row):
        return False
    if box in ("WORKER", "OTHER"):
        return False
    labels = _extract_labels(row)
    if labels.get("ade.box") == "LEAD" or box == "LEAD":
        return True
    role = labels.get("ade.role") or ""
    if lifecycle.is_lead_role(role):
        return True
    if labels.get("ade.coord.role") == f"lead_{repo}":
        return True
    if labels.get("ade.chain"):
        return True
    title = str(row.get("title") or row.get("name") or row.get("Name") or "").strip()
    if title == f"LEAD {repo}" or title.startswith(f"LEAD {repo} "):
        return True
    return False


def _parse_iso_ts(val: object) -> float | None:
    if not isinstance(val, str) or not val.strip():
        return None
    try:
        dt = datetime.fromisoformat(val.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _handoff_record_is_mid_handoff(
    rec: Mapping[str, Any],
    *,
    repo: str,
    dead_lead_ids: set[str],
    live_healthy_ids: set[str],
    dead_ids: set[str],
    home: Path,
    now_ts: float,
) -> tuple[bool, str | None]:
    """Return `(is_active_handoff, detail)` if a self-session handoff record proves `repo` is mid-handoff."""
    if rec.get("kind") != "handoff":
        return False, None
    status = rec.get("status")
    if status not in ACTIVE_HANDOFF_STATUSES:
        return False, None
    raw_home = rec.get("home")
    if isinstance(raw_home, str) and os.path.isabs(raw_home):
        with contextlib.suppress(OSError, ValueError):
            if Path(raw_home).resolve() != home.resolve():
                return False, None

    pred = rec.get("predecessor")
    succ_id = rec.get("successor")

    # Does this handoff record belong to `repo`?
    matches_repo = False
    if rec.get("repo_lead") == repo:
        matches_repo = True
    identity = rec.get("identity")
    if isinstance(identity, Mapping):
        id_labels = identity.get("labels")
        if isinstance(id_labels, Mapping) and id_labels.get("ade.repo") == repo:
            matches_repo = True
        title = identity.get("title")
        if isinstance(title, str) and (title == f"LEAD {repo}" or title.startswith(f"LEAD {repo} ")):
            matches_repo = True
    if not matches_repo and isinstance(pred, str) and pred in dead_lead_ids:
        matches_repo = True
    if not matches_repo and isinstance(rec.get("cwd"), str):
        if lead_of._clean_cwd_repo(rec["cwd"]) == repo:
            matches_repo = True
    if not matches_repo:
        return False, None

    # If the successor is already known to be live and healthy, definitely mid-handoff / live.
    if isinstance(succ_id, str) and succ_id in live_healthy_ids:
        return True, f"handoff successor {succ_id[:7]} is live ({status})"

    # If the successor is explicitly confirmed archived/closed/error, this handoff is not active.
    if isinstance(succ_id, str) and succ_id in dead_ids:
        return False, None

    # For starting/awaiting-ack/acknowledged/archive-unknown, verify freshness so ancient abandoned
    # files cannot permanently suppress opening a lead.
    stamp = (
        _parse_iso_ts(rec.get("acknowledged_at"))
        or _parse_iso_ts(rec.get("updated_at"))
        or _parse_iso_ts(rec.get("created_at"))
    )
    if stamp is not None and (now_ts - stamp) > MID_HANDOFF_MAX_AGE_S:
        return False, None

    if status == "archive-unknown":
        native_err = rec.get("native_error")
        if isinstance(native_err, Mapping):
            code = native_err.get("code")
            if code and code not in succ.ACK_WAIT_CODES:
                return False, None

    label = succ_id[:7] if isinstance(succ_id, str) and succ_id else (pred[:7] if isinstance(pred, str) else "?")
    return True, f"lead mid-handoff ({status}, {label})"


def has_lead_mid_handoff(
    repo: str,
    *,
    dead_lead_ids: set[str],
    live_healthy_ids: set[str],
    dead_ids: set[str],
    state_dir: Path,
    home: Path,
    now_ts: float,
) -> tuple[bool, str | None]:
    """Scan `handoff-*.json` in `state_dir` for any active in-progress handoff covering `repo`."""
    try:
        names = sorted(p.name for p in state_dir.iterdir() if succ.RECORD_RE.fullmatch(p.name))
    except OSError:
        return False, None
    for name in names:
        rec = succ._read_record(state_dir / name)
        if not isinstance(rec, dict):
            continue
        active, detail = _handoff_record_is_mid_handoff(
            rec,
            repo=repo,
            dead_lead_ids=dead_lead_ids,
            live_healthy_ids=live_healthy_ids,
            dead_ids=dead_ids,
            home=home,
            now_ts=now_ts,
        )
        if active:
            return True, detail
    return False, None


def _discover_worker_reports(
    workers: Sequence[Mapping[str, Any]],
    *,
    home: Path | None = None,
) -> dict[str, list[str]]:
    """Best-effort discovery of report paths for orphaned workers (from no-report receipts or agent-reports dir)."""
    h = home or Path.home()
    found: dict[str, list[str]] = {}
    receipts_dir = h / ".local" / "state" / "djbclark-ade" / "no-report"
    by_agent: dict[str, str] = {}
    if receipts_dir.is_dir():
        with contextlib.suppress(OSError):
            for entry in sorted(receipts_dir.iterdir()):
                if not entry.name.endswith(".json") or entry.is_symlink():
                    continue
                data = _read_private_json(entry)
                aid = data.get("agent_id") or data.get("worker_id")
                rpath = data.get("report_path") or data.get("report")
                if isinstance(aid, str) and isinstance(rpath, str) and rpath:
                    by_agent[aid] = rpath

    for w in workers:
        aid = str(w.get("id") or "")
        labels = _extract_labels(w)
        paths: list[str] = []
        if aid in by_agent:
            paths.append(by_agent[aid])
        old_lead = labels.get("ade.lead")
        slice_name = labels.get("slice")
        if isinstance(old_lead, str) and UUID_RE.fullmatch(old_lead):
            rep_dir = h / ".local" / "state" / "agent-reports" / old_lead
            if isinstance(slice_name, str) and slice_name:
                cand = rep_dir / f"{slice_name}-report.md"
                if cand.is_file() and str(cand) not in paths:
                    paths.append(str(cand))
            elif rep_dir.is_dir() and str(rep_dir) not in paths:
                paths.append(str(rep_dir))
        if paths:
            found[aid] = paths
    return found


def build_orphan_adoption_brief(
    repo: str,
    cwd: str,
    *,
    orphaned_workers: Sequence[Mapping[str, Any]],
    dead_leads: Sequence[tuple[str, str]],
    worker_reports: Mapping[str, Sequence[str]],
) -> str:
    """Build the startup brief for an auto-opened `LEAD <repo>` session."""
    dead_desc = (
        ", ".join(f"{lid[:7]} ({lid}, {st})" for lid, st in dead_leads)
        if dead_leads
        else "none live on record"
    )
    worker_lines: list[str] = []
    for w in orphaned_workers:
        wid = str(w.get("id") or "")
        wname = _clean_text(w.get("title") or w.get("name") or "", 60)
        wstatus = _agent_status(w)
        wlabels = _extract_labels(w)
        wslice = wlabels.get("slice") or ""
        wcwd = _clean_text(w.get("cwd") or "", 100)
        reps = worker_reports.get(wid) or []
        rep_note = f" | reports: {', '.join(reps)}" if reps else ""
        slice_note = f" | slice: {wslice}" if wslice else ""
        worker_lines.append(
            f"- {wid[:8]} ({wid}) [{wstatus}] {wname}{slice_note} | cwd: {wcwd}{rep_note}"
        )
    workers_block = "\n".join(worker_lines) if worker_lines else "- (inspect `paseo ls -g --json` for live repo agents)"

    return (
        f"You are the new top-level `LEAD {repo}` for repository `{repo}` (primary checkout: {cwd}), "
        f"opened automatically by the standing watcher because `{repo}` has live work and no live LEAD "
        f"(previous lead state: {dead_desc}).\n\n"
        "Required startup steps:\n"
        f"1. Read `{cwd}/AGENTS.md`, the Tier 1 session log (`/baton`), and the repo's queue.\n"
        "2. Adopt the orphaned live workers below and read their reports (and `.done` markers / launch receipts):\n"
        f"{workers_block}\n"
        "3. Tell every orphaned worker your new lead agent ID (`$PASEO_AGENT_ID`) immediately via queued Paseo messages, "
        "for example:\n"
        "   `paseo send --json --no-wait --behavior queue -- <worker-id> "
        f"\"LEAD $PASEO_AGENT_ID took over for {repo}; send updates and completion notices to $PASEO_AGENT_ID.\"`\n"
        f"4. Keep your window named `LEAD {repo}` and tab starting with `LEAD {repo}`. "
        "Make code edits only in claimed worktrees, never in the shared primary checkout.\n"
        "5. Never message, resume, or un-archive any dead/archived predecessor lead.\n"
    )


def find_existing_lead_workspace(
    repo: str,
    local_workspaces: Sequence[Mapping[str, Any]],
    reg_windows: Mapping[str, Mapping[str, Any]],
) -> str | None:
    """Return an existing non-archived local `LEAD <repo>` workspace id, else None."""
    live_ids: dict[str, Mapping[str, Any]] = {}
    for ws in local_workspaces:
        if not isinstance(ws, Mapping):
            continue
        if ws.get("archivedAt") or ws.get("archived") is True:
            continue
        wid = ws.get("workspaceId") or ws.get("id")
        if isinstance(wid, str) and wid:
            live_ids[wid] = ws

    # Authoritative window registry first (operator ruling 2026-11-25).
    for wid, entry in sorted(reg_windows.items()):
        if wid in live_ids and entry.get("box") == "LEAD" and entry.get("repo") == repo:
            return wid

    # Fallback: live workspace display name matching `LEAD <repo>`.
    for wid in sorted(live_ids):
        ws = live_ids[wid]
        name = ws.get("name") or ws.get("title")
        parsed = ws_names.parse(name) if isinstance(name, str) else None
        if parsed and parsed.box == "LEAD" and parsed.repo == repo:
            return wid
    return None


def _default_mode_verifier(provider: str, _model: str) -> dict[str, Any] | None:
    """Verify unattended mode for a routed lead provider without inventing modes."""
    pid = paseo_yolo.provider_id(provider)
    if pid.lower() in paseo_yolo.RETIRED_PROVIDERS:
        return None
    yolo = paseo_yolo.yolo_mode(pid)
    if yolo:
        return {"provider": pid, "mode_id": yolo, "source": "yolo_mode"}
    if pid == "pi":
        return {"provider": "pi", "mode_id": None, "source": "modeless-pi"}
    return None


def route_new_lead(
    repo: str,
    cwd: str,
    *,
    lead_hint: str,
    route_planner: Callable[[str, list[str]], dict[str, Any] | None] | None = None,
    mode_verifier: Callable[[str, str], dict[str, Any] | None] | None = None,
    quota_snapshot: Mapping[str, Any] | None = None,
    runner: Callable[..., Any] | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Route a new repo lead using `bin/route_agent.py` judgment policy."""
    return lifecycle.evaluate_handoff_route(
        "complex_code",
        cwd=cwd,
        lead_id=lead_hint or lead_of.NIL_UUID,
        role=f"lead_{repo}",
        require_judgment=True,
        route_planner=route_planner,
        mode_verifier=mode_verifier or _default_mode_verifier,
        quota_snapshot=quota_snapshot,
        runner=runner,
        env=env,
    )


def default_lead_launcher(
    repo: str,
    *,
    cwd: str,
    selected_route: Mapping[str, Any],
    brief: str,
    lead_workspace_id: str | None,
    predecessor: str | None,
    paseo: str = "paseo",
    env: Mapping[str, str] | None = None,
    runner: Callable[..., Any] = subprocess.run,
) -> tuple[str, str | None]:
    """Launch a top-level `LEAD <repo>` agent the way self-handoff successors start.

    Returns `(new_agent_id, workspace_id)`.
    """
    provider = str(selected_route["provider"])
    model = str(selected_route["model"])
    thinking = selected_route.get("thinking")
    mode_plan = selected_route.get("mode_plan") if isinstance(selected_route.get("mode_plan"), Mapping) else {}
    mode_id = mode_plan.get("mode_id") or paseo_yolo.yolo_mode(provider)

    argv = [paseo, "run"]
    if lead_workspace_id:
        argv.extend(["--workspace", lead_workspace_id])
    else:
        argv.extend(["--new-workspace", "local", "--cwd", cwd])

    argv.extend(["--provider", f"{provider}/{model}"])
    if isinstance(thinking, str) and thinking:
        argv.extend(["--thinking", thinking])
    if isinstance(mode_id, str) and mode_id:
        argv.extend(["--mode", mode_id])

    argv.extend([
        "--title", f"LEAD {repo}",
        "--label", f"ade.repo={repo}",
        "--label", "ade.box=LEAD",
        "--label", "ade.kind=judgment",
        "--label", f"ade.role=lead_{repo}",
        "--label", "ade.auto_lead=watch",
    ])
    if predecessor and UUID_RE.fullmatch(predecessor):
        argv.extend(["--label", f"ade.predecessor={predecessor}"])
    argv.extend(["--no-wait", "--json", "--", brief])

    launch_env = lead_of._launch_env(env)
    proc = runner(argv, env=launch_env, capture_output=True, text=True, timeout=300, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"paseo run failed (rc {proc.returncode}): {_clean_text(proc.stderr or proc.stdout, 240)}"
        )
    try:
        payload = json.loads(proc.stdout)
    except ValueError as exc:
        raise RuntimeError(f"paseo run returned non-JSON: {exc}") from None
    agent_id = payload.get("agentId") if isinstance(payload, dict) else None
    ws_id = payload.get("workspaceId") if isinstance(payload, dict) else None
    if not isinstance(agent_id, str) or not UUID_RE.fullmatch(agent_id):
        raise RuntimeError("paseo run exited 0 without a valid agentId")

    # If a new workspace was created (no existing LEAD <repo> window), rename it best-effort.
    if not lead_workspace_id and isinstance(ws_id, str) and ws_id:
        with contextlib.suppress(Exception):
            runner(
                [paseo, "workspace", "rename", ws_id, f"LEAD {repo}"],
                env=launch_env, capture_output=True, text=True, timeout=30, check=False,
            )
    return agent_id, (ws_id if isinstance(ws_id, str) and ws_id else lead_workspace_id)


def default_hermes_ping(
    text: str,
    *,
    hermes_ping: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[bool, str]:
    bin_path = hermes_ping or Path(shutil.which("hermes-ping") or (Path.home() / ".local" / "bin" / "hermes-ping"))
    if not bin_path.exists():
        return False, f"hermes-ping not found at {bin_path}"
    try:
        proc = subprocess.run(
            [str(bin_path), text],
            capture_output=True, text=True, timeout=20,
            check=False, stdin=subprocess.DEVNULL, env=dict(os.environ if env is None else env),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"{type(exc).__name__}: {exc}"
    if proc.returncode == 0:
        return True, "hermes-ping"
    return False, f"hermes-ping exited {proc.returncode}: {_clean_text(proc.stderr or proc.stdout, 160)}"


def collect_fleet_snapshot(
    *,
    paseo: str = "paseo",
    env: Mapping[str, str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str, str | None, list[str], list[str]]:
    """Collect `(agents, workspaces, local_host, local_server_id, reachable_hosts, unavailable_hosts)`."""
    local_host = _local_host_label(env)
    try:
        with paseo_fleet.Fleet() as fleet:
            local_srv = fleet.local_server
            local_host = fleet.host_name(local_srv) or local_host
            agents: list[dict[str, Any]] = []
            workspaces: list[dict[str, Any]] = []
            reachable: list[str] = [local_host]
            unavailable: list[str] = []
            for srv in [local_srv, *fleet.hosts.keys()]:
                is_local = srv == local_srv
                hlabel = local_host if is_local else (fleet.host_name(srv) or srv)
                if not is_local and fleet.hosts.get(srv, {}).get("status") in {"offline", "error", "connecting"}:
                    unavailable.append(hlabel)
                    continue
                try:
                    with fleet.connect(srv) as ws:
                        for a in ws.fetch_agents(include_background=True, include_archived=False):
                            if isinstance(a, dict):
                                agents.append({**a, "serverId": srv, "_host": hlabel, "_local": is_local})
                        for w in ws.fetch_workspaces(include_background=True):
                            if isinstance(w, dict):
                                workspaces.append({
                                    **w,
                                    "workspaceId": w.get("workspaceId") or w.get("id"),
                                    "serverId": srv,
                                    "_host": hlabel,
                                    "_local": is_local,
                                })
                except Exception:  # noqa: BLE001
                    if not is_local:
                        unavailable.append(hlabel)
                    continue
                if not is_local:
                    reachable.append(hlabel)
            return agents, workspaces, local_host, local_srv, reachable, unavailable
    except Exception:  # noqa: BLE001
        pass

    # Fallback: local CLI.
    list_agents = lead_of.paseo_list_agents_fn(paseo, env=env)
    list_ws = lead_of.paseo_list_workspaces_fn(paseo, env=env)
    try:
        raw_agents = list_agents()
    except Exception:  # noqa: BLE001
        return [], [], local_host, None, [], [local_host]
    try:
        raw_ws = list_ws()
    except Exception:  # noqa: BLE001
        raw_ws = []
    agents = [{**a, "_host": local_host, "_local": True} for a in raw_agents if isinstance(a, dict)]
    workspaces = [
        {**w, "workspaceId": w.get("workspaceId") or w.get("id"), "_host": local_host, "_local": True}
        for w in raw_ws if isinstance(w, dict)
    ]
    return agents, workspaces, local_host, None, [local_host], []


def _resolve_repo_cwd(
    repo: str,
    workers: Sequence[Mapping[str, Any]],
    rec: Mapping[str, Any] | None,
    env: Mapping[str, str],
) -> str | None:
    home = env.get("HOME") or str(Path.home())
    candidates: list[str] = [str(Path(home) / "src" / repo)]
    for w in workers:
        wcwd = w.get("cwd")
        if isinstance(wcwd, str) and wcwd.strip():
            expanded = os.path.expanduser(wcwd.strip())
            if os.path.isabs(expanded):
                candidates.append(ws_names.primary_checkout_of(expanded))
                candidates.append(expanded)
    if rec and isinstance(rec.get("cwd"), str) and rec["cwd"]:
        candidates.append(ws_names.primary_checkout_of(rec["cwd"]))
        candidates.append(rec["cwd"])
    for cand in candidates:
        if os.path.isabs(cand) and os.path.isdir(cand):
            return os.path.realpath(cand)
    return None


def _default_inspect_from_rows(rows: Sequence[Mapping[str, Any]]) -> Callable[[str], dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}
    for row in rows:
        aid = row.get("id") or row.get("Id")
        if isinstance(aid, str) and aid:
            archived = lead_of._is_archived_row(row)
            by_id[aid] = {
                "Id": aid,
                "Archived": archived,
                "Status": _agent_status(row),
                "Name": row.get("title") or row.get("name") or row.get("Name") or "",
                "Cwd": row.get("cwd") or row.get("Cwd") or "",
                "Labels": _extract_labels(row),
            }

    def inspect(ident: str) -> dict[str, Any]:
        if ident in by_id:
            return by_id[ident]
        raise LookupError(ident)

    return inspect


def _make_adapted_launch(
    launch_fn: Callable[..., tuple[str, str | None]],
    sel: Mapping[str, Any] | None,
    ws_id: str | None,
    ws_box: list[str | None],
) -> Callable[..., str]:
    """Adapt `watch-ensure-leads`'s `launch_fn` callback to `ade_lead_of.ensure_repo_lead`'s `launch` signature."""
    def _adapted_launch(
        r: str,
        *,
        cwd: str,
        flags: list[str],
        brief: str,
        predecessor: str | None,
        paseo: str = "paseo",
        env: Mapping[str, str] | None = None,
    ) -> str:
        _ = (paseo, env)
        sel_route: Mapping[str, Any] = sel or {
            "provider": lead_of._flags_provider(flags) or "",
            "model": next((f.partition("/")[2] for i, f in enumerate(flags) if i > 0 and flags[i - 1] == "--provider"), ""),
            "thinking": next((f for i, f in enumerate(flags) if i > 0 and flags[i - 1] == "--thinking"), None),
            "mode_plan": {"mode_id": next((f for i, f in enumerate(flags) if i > 0 and flags[i - 1] == "--mode"), None)},
        }
        aid, uws = launch_fn(
            r,
            cwd=cwd,
            selected_route=sel_route,
            brief=brief,
            lead_workspace_id=ws_id,
            predecessor=predecessor,
        )
        ws_box[0] = uws
        return aid

    return _adapted_launch


def _flags_from_selected_route(selected: Mapping[str, Any]) -> list[str]:
    """Convert an `ade_lifecycle.evaluate_handoff_route` selection into `paseo run` flags for `ensure_repo_lead`."""
    provider = str(selected["provider"])
    model = str(selected["model"])
    thinking = selected.get("thinking")
    mode_plan = selected.get("mode_plan") if isinstance(selected.get("mode_plan"), Mapping) else {}
    mode_id = mode_plan.get("mode_id") or paseo_yolo.yolo_mode(provider)
    flags = ["--provider", f"{provider}/{model}"]
    if isinstance(thinking, str) and thinking:
        flags.extend(["--thinking", thinking])
    if isinstance(mode_id, str) and mode_id:
        flags.extend(["--mode", mode_id])
    flags.extend(["--label", "ade.kind=judgment", "--no-wait"])
    return flags


def _make_snapshot_owner_inspect(
    agents: Sequence[Mapping[str, Any]],
    *,
    local_server_id: str | None,
    reachable_hosts: Sequence[str],
    unavailable_hosts: Sequence[str],
    local_inspect: Callable[[str], dict[str, Any]],
    paseo: str = "paseo",
    env: Mapping[str, str] | None = None,
) -> Callable[[str, str | None], dict[str, Any]]:
    """Inspect an enrolled owner against the already-collected multi-host snapshot, falling back to live Paseo inspect."""
    by_server_and_id: dict[tuple[str | None, str], dict[str, Any]] = {}
    by_id: dict[str, dict[str, Any]] = {}
    reachable_servers: set[str] = set()
    if local_server_id:
        reachable_servers.add(local_server_id)
    for row in agents:
        if not isinstance(row, Mapping):
            continue
        aid = row.get("id") or row.get("Id")
        if not isinstance(aid, str) or not aid:
            continue
        srv = row.get("serverId") if isinstance(row.get("serverId"), str) else None
        if srv:
            reachable_servers.add(srv)
        info = {
            "Id": aid,
            "Archived": lead_of._is_archived_row(row),
            "Status": _agent_status(row),
            "Name": row.get("title") or row.get("name") or row.get("Name") or "",
            "Cwd": row.get("cwd") or row.get("Cwd") or "",
            "Labels": _extract_labels(row),
        }
        by_server_and_id[(srv, aid)] = info
        by_id[aid] = info

    unavail_lower = {h.strip().lower() for h in unavailable_hosts}
    live_fallback = lead_of._make_owner_inspect(local_inspect, local_server_id, paseo=paseo, env=env)

    def inspect_owner(agent_id: str, server_id: str | None) -> dict[str, Any]:
        if (server_id, agent_id) in by_server_and_id:
            return by_server_and_id[(server_id, agent_id)]
        if server_id is None or (local_server_id is not None and server_id == local_server_id):
            return local_inspect(agent_id)
        if server_id.strip().lower() in unavail_lower:
            raise OSError(f"owner host {server_id} is unavailable")
        if server_id in reachable_servers:
            # We already fetched all non-archived agents from this reachable server; confirm archived vs gone live.
            return live_fallback(agent_id, server_id)
        return live_fallback(agent_id, server_id)

    return inspect_owner


def run_ensure_leads_scan(
    agents: Sequence[Mapping[str, Any]],
    workspaces: Sequence[Mapping[str, Any]] = (),
    *,
    cfg: EnsureLeadsConfig | None = None,
    local_host: str | None = None,
    local_server_id: str | None = None,
    reachable_hosts: Sequence[str] | None = None,
    unavailable_hosts: Sequence[str] = (),
    state_dir: Path | None = None,
    self_session_state_dir: Path | None = None,
    repo_leads_dir: Path | None = None,
    ws_state_dir: Path | None = None,
    paseo_home: Path | None = None,
    dry_run: bool = False,
    now: datetime | None = None,
    inspect_fn: Callable[[str], dict[str, Any]] | None = None,
    owner_inspect_fn: Callable[[str, str | None], dict[str, Any]] | None = None,
    coord_takeover_fn: Callable[..., list[dict[str, Any]]] | None = None,
    enrolled_hold_fn: Callable[..., str | None] | None = None,
    route_fn: Callable[..., dict[str, Any]] | None = None,
    launch_fn: Callable[..., tuple[str, str | None]] | None = None,
    ping_fn: Callable[[str], tuple[bool, str]] | None = None,
    host_resolver: Callable[[Mapping[str, str]], str | None] | None = None,
    paseo: str = "paseo",
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Scan repos with live work and open a `LEAD <repo>` via `ade_lead_of.ensure_repo_lead` wherever no live lead exists."""
    e = dict(os.environ if env is None else env)
    eff_cfg = cfg if cfg is not None else load_config()
    stamp = _utc_now(now)
    stamp_ts = stamp.timestamp()
    stamp_iso = _utc_iso(stamp)
    lhost = (local_host or _local_host_label(e)).strip().lower()
    sdir = state_dir if state_dir is not None else default_state_dir(e)
    ss_dir = self_session_state_dir if self_session_state_dir is not None else succ.default_state_dir(e)
    phome = paseo_home if paseo_home is not None else succ.default_home(e)
    rdir = repo_leads_dir if repo_leads_dir is not None else lead_of.default_repo_leads_dir(ss_dir, e)
    state_path = sdir / "state.json"
    audit_path = sdir / "audit.jsonl"

    inspect = inspect_fn or _default_inspect_from_rows(agents)
    eff_local_sid = local_server_id or lead_of._resolve_local_server_id(e, phome)
    eff_owner_inspect = owner_inspect_fn or _make_snapshot_owner_inspect(
        agents,
        local_server_id=eff_local_sid,
        reachable_hosts=reachable_hosts or [lhost],
        unavailable_hosts=unavailable_hosts,
        local_inspect=inspect,
        paseo=paseo,
        env=e,
    )
    pinger = ping_fn or (lambda text: default_hermes_ping(text, env=e))
    eff_host_resolver = host_resolver or (lambda _env: lhost)

    reg_windows: dict[str, dict[str, Any]] = {}
    with contextlib.suppress(Exception):
        loaded = ws_names.all_registered_windows(ws_state_dir)
        if isinstance(loaded, dict):
            reg_windows = loaded

    ws_by_key: dict[tuple[str | None, str], Mapping[str, Any]] = {}
    local_workspaces: list[Mapping[str, Any]] = []
    for ws in workspaces:
        if not isinstance(ws, Mapping):
            continue
        wid = ws.get("workspaceId") or ws.get("id")
        srv = ws.get("serverId") if isinstance(ws.get("serverId"), str) else None
        is_loc = bool(ws.get("_local", str(ws.get("_host") or lhost).strip().lower() == lhost))
        if isinstance(wid, str) and wid:
            ws_by_key[(srv, wid)] = ws
            if is_loc:
                ws_by_key[(None, wid)] = ws
                local_workspaces.append(ws)

    # Index all agents by ID and group live work + live leads by repo.
    all_by_id: dict[str, Mapping[str, Any]] = {}
    live_healthy_ids: set[str] = set()
    dead_ids: set[str] = set()
    repo_live_work: dict[str, list[Mapping[str, Any]]] = {}
    repo_live_leads: dict[str, list[str]] = {}
    repo_dead_leads: dict[str, list[tuple[str, str]]] = {}
    repo_dann_remote: set[str] = set()

    for row in agents:
        if not isinstance(row, Mapping):
            continue
        aid = row.get("id") or row.get("Id")
        if not isinstance(aid, str) or not UUID_RE.fullmatch(aid):
            continue
        all_by_id[aid] = row
        status = _agent_status(row)
        if _is_healthy_status(status):
            live_healthy_ids.add(aid)
        elif status in ("archived", "closed", "error"):
            dead_ids.add(aid)

    for row in agents:
        if not isinstance(row, Mapping) or _is_watcher_agent(row):
            continue
        aid = row.get("id") or row.get("Id")
        if not isinstance(aid, str) or not UUID_RE.fullmatch(aid):
            continue
        host = str(row.get("_host") or row.get("host") or lhost).strip().lower()
        is_loc = bool(row.get("_local", host == lhost))
        repo = _repo_for_agent(row, ws_by_key=ws_by_key, reg_windows=reg_windows, is_local=is_loc)
        if not repo:
            continue

        if is_remote_dann_agent(row, host=host, local_host=lhost, repo=repo, cfg=eff_cfg):
            repo_dann_remote.add(repo)
            continue

        status = _agent_status(row)
        box = _box_for_agent(row, ws_by_key=ws_by_key, reg_windows=reg_windows, is_local=is_loc)
        is_worker = lead_of._is_worker_row(row) or box == "WORKER"
        is_other = box == "OTHER"

        if status == "archived":
            continue

        if _is_healthy_status(status):
            if _is_labelled_lead(row, repo, box):
                repo_live_leads.setdefault(repo, []).append(aid)
            elif not is_worker and not is_other:
                # Top-level healthy non-worker agent in the repo also counts as live rival/lead.
                repo_live_leads.setdefault(repo, []).append(aid)
            else:
                repo_live_work.setdefault(repo, []).append(row)
        elif status in ("closed", "error") and _is_labelled_lead(row, repo, box):
            repo_dead_leads.setdefault(repo, []).append((aid, status))

    raw_state = _read_private_json(state_path)
    opened_state: dict[str, dict[str, Any]] = {
        k: dict(v) for k, v in (raw_state.get("opened") or {}).items()
        if isinstance(k, str) and isinstance(v, dict)
    }
    pinged_state: dict[str, dict[str, Any]] = {
        k: dict(v) for k, v in (raw_state.get("pinged") or {}).items()
        if isinstance(k, str) and isinstance(v, dict)
    }

    non_dann_unavail = [h for h in unavailable_hosts if h.strip().lower() not in eff_cfg.dann_hosts]
    actions: list[dict[str, Any]] = []
    errors = 0

    for repo in sorted(repo_live_work):
        workers = repo_live_work[repo]

        # 1. Dann boundary: never take over another host's Dann repo.
        if repo in repo_dann_remote:
            actions.append({
                "ts": stamp_iso, "repo": repo, "action": "skip_dann_remote",
                "reason": "repo has remote Dann agents; global watcher must not take over",
                "workers": [str(w.get("id")) for w in workers], "result": "skipped",
            })
            continue
        if repo.lower() in eff_cfg.dann_repos and lhost not in eff_cfg.dann_hosts:
            if any(h.strip().lower() in eff_cfg.dann_hosts for h in (reachable_hosts or ())) or any(
                h.strip().lower() in eff_cfg.dann_hosts for h in unavailable_hosts
            ):
                actions.append({
                    "ts": stamp_iso, "repo": repo, "action": "skip_dann_remote",
                    "reason": "Dann repo managed by Dann host",
                    "workers": [str(w.get("id")) for w in workers], "result": "skipped",
                })
                continue

        # 2. Live LEAD already exists on any reachable host.
        if repo_live_leads.get(repo):
            opened_state.pop(repo, None)
            pinged_state.pop(repo, None)
            continue

        # Collect dead lead IDs referenced by workers, dead lead tabs, or repo-lead record.
        dead_leads: list[tuple[str, str]] = list(repo_dead_leads.get(repo, ()))
        dead_lead_id_set: set[str] = {lid for lid, _ in dead_leads}
        worker_pointed_live = False

        for w in workers:
            wlead = _extract_labels(w).get("ade.lead")
            if isinstance(wlead, str) and UUID_RE.fullmatch(wlead):
                eff_wlead = wlead
                with contextlib.suppress(succ.SuccessionError):
                    eff_wlead = succ.effective_lead(wlead, ss_dir, phome)
                if eff_wlead in live_healthy_ids:
                    worker_pointed_live = True
                    break
                if eff_wlead not in dead_lead_id_set:
                    st, _ = lead_of.probe_state(inspect, eff_wlead)
                    if st == "live":
                        worker_pointed_live = True
                        break
                    dead_leads.append((eff_wlead, st))
                    dead_lead_id_set.add(eff_wlead)
        if worker_pointed_live:
            opened_state.pop(repo, None)
            pinged_state.pop(repo, None)
            continue

        rec = lead_of.read_repo_lead(repo, repo_leads_dir=rdir, state_dir=ss_dir, home=phome, env=e)
        recorded_id = rec["lead"] if rec and isinstance(rec.get("lead"), str) else None
        resolved_recorded = recorded_id
        if recorded_id:
            try:
                resolved_recorded = succ.effective_lead(recorded_id, ss_dir, phome)
            except succ.SuccessionError as exc:
                actions.append({
                    "ts": stamp_iso, "repo": repo, "action": "skip_succession_error",
                    "reason": str(exc), "result": "skipped",
                })
                continue
            if resolved_recorded in live_healthy_ids:
                opened_state.pop(repo, None)
                pinged_state.pop(repo, None)
                continue
            st, _ = lead_of.probe_state(inspect, resolved_recorded)
            if st == "live":
                opened_state.pop(repo, None)
                pinged_state.pop(repo, None)
                continue
            if st == "unknown":
                actions.append({
                    "ts": stamp_iso, "repo": repo, "action": "skip_lead_state_unknown",
                    "reason": f"cannot verify recorded lead {resolved_recorded[:7]}", "result": "skipped",
                })
                continue
            if resolved_recorded not in dead_lead_id_set:
                dead_leads.append((resolved_recorded, st))
                dead_lead_id_set.add(resolved_recorded)
            # Walk handoff successors of the recorded lead (any status, any age).
            problem, _ = lead_of.walk_handoff_successors(
                recorded_id, resolved_recorded, inspect=inspect, state_dir=ss_dir, home=phome,
            )
            if problem is not None:
                actions.append({
                    "ts": stamp_iso, "repo": repo, "action": "skip_mid_handoff",
                    "reason": str(problem.get("reason") or "handoff successor live or unverifiable"),
                    "result": "skipped",
                })
                continue

        # 3. Check handoff ledger directly: a lead mid-handoff counts as live.
        mid_handoff, mid_detail = has_lead_mid_handoff(
            repo,
            dead_lead_ids=dead_lead_id_set,
            live_healthy_ids=live_healthy_ids,
            dead_ids=dead_ids,
            state_dir=ss_dir,
            home=phome,
            now_ts=stamp_ts,
        )
        if mid_handoff:
            actions.append({
                "ts": stamp_iso, "repo": repo, "action": "skip_mid_handoff",
                "reason": mid_detail or "lead mid-handoff", "result": "skipped",
            })
            continue

        # 4. Check enrolled coordination authority (live owner check on owner's host; stale archived/gone owners do not block).
        primary_dead = dead_leads[0][0] if dead_leads else None
        primary_dead_state = dead_leads[0][1] if dead_leads else "none"
        try:
            if enrolled_hold_fn is not None:
                hold_why = enrolled_hold_fn(primary_dead, primary_dead_state, repo, inspect,
                                            extra_ids=tuple(dead_lead_id_set))
            else:
                hold_why = lead_of.enrolled_hold(
                    primary_dead,
                    primary_dead_state,
                    repo,
                    inspect,
                    extra_ids=tuple(dead_lead_id_set),
                    owner_inspect=eff_owner_inspect,
                    local_server_id=eff_local_sid,
                )
        except Exception as exc:  # noqa: BLE001
            actions.append({
                "ts": stamp_iso, "repo": repo, "action": "skip_authority_unreadable",
                "reason": f"coordination authority unreadable: {type(exc).__name__}", "result": "skipped",
            })
            continue
        if hold_why:
            actions.append({
                "ts": stamp_iso, "repo": repo, "action": "skip_enrolled_hold",
                "reason": hold_why, "result": "skipped",
            })
            continue

        # 5. If another non-Dann host is unreachable and this repo has a recorded lead not proven
        # dead here (gone), fail closed so we never open a duplicate across a host blip.
        if non_dann_unavail and primary_dead_state == "gone":
            actions.append({
                "ts": stamp_iso, "repo": repo, "action": "skip_host_unreachable",
                "reason": f"recorded lead absent locally while hosts unreachable: {', '.join(sorted(non_dann_unavail))}",
                "result": "skipped",
            })
            continue

        # 6. Dedupe grace window for a lead we just opened while it initializes.
        prev_open = opened_state.get(repo)
        if prev_open:
            opened_ts = _parse_iso_ts(prev_open.get("opened_at"))
            if opened_ts is not None and (stamp_ts - opened_ts) < eff_cfg.open_grace_s:
                actions.append({
                    "ts": stamp_iso, "repo": repo, "action": "deduped_recently_opened",
                    "lead": prev_open.get("lead"),
                    "reason": f"lead {str(prev_open.get('lead') or '')[:7]} opened within {eff_cfg.open_grace_s}s grace",
                    "result": "skipped",
                })
                continue

        # 7. Resolve primary checkout.
        repo_cwd = _resolve_repo_cwd(repo, workers, rec, e)
        if not repo_cwd:
            reason = f"no checkout directory found for {repo}"
            prev_ping = pinged_state.get(repo)
            prev_ts = _parse_iso_ts(prev_ping.get("pinged_at")) if prev_ping else None
            if prev_ping and prev_ping.get("kind") == "no_checkout" and prev_ts is not None and (stamp_ts - prev_ts) < eff_cfg.notify_cooldown_s:
                actions.append({
                    "ts": stamp_iso, "repo": repo, "action": "deduped_ping",
                    "reason": reason, "result": "skipped",
                })
                continue
            ensure_cmd = lead_of.ensure_command(repo)
            msg = (
                f"watch-ensure-leads: {repo} has {len(workers)} live worker(s) with no live LEAD, "
                f"but {reason}. Pass a checkout with `{ensure_cmd} --cwd DIR`."
            )
            rec_act = {
                "ts": stamp_iso, "repo": repo, "action": "no_checkout_ping",
                "reason": reason, "workers": [str(w.get("id")) for w in workers],
                "target": "hermes-ping", "ensure_command": f"{ensure_cmd} --cwd DIR",
            }
            if dry_run:
                rec_act["result"] = "dry-run"
                actions.append(rec_act)
            else:
                ok, detail = pinger(msg)
                rec_act["result"] = detail if ok else f"failed: {detail}"
                actions.append(rec_act)
                append_audit_line(audit_path, rec_act)
                if ok:
                    pinged_state[repo] = {"kind": "no_checkout", "reason": reason, "pinged_at": stamp_iso}
                else:
                    errors += 1
            continue

        # 8. Optional judgment router check (when explicitly supplied); otherwise delegate planning to universal `ade-lead-of ensure`.
        selected: Mapping[str, Any] | None = None
        custom_plan_fn: Callable[..., list[str]] | None = None
        if route_fn is not None:
            lead_hint = primary_dead or e.get("PASEO_AGENT_ID") or lead_of.NIL_UUID
            route_eval = route_fn(repo, repo_cwd, lead_hint)
            selected = route_eval.get("selected") if isinstance(route_eval, Mapping) and route_eval.get("eligible") else None
            if not isinstance(selected, Mapping):
                route_reason = str((route_eval or {}).get("reason") or "no-eligible-pool")
                prev_ping = pinged_state.get(repo)
                prev_ts = _parse_iso_ts(prev_ping.get("pinged_at")) if prev_ping else None
                if (
                    prev_ping
                    and prev_ping.get("kind") == "no_eligible_pool"
                    and prev_ts is not None
                    and (stamp_ts - prev_ts) < eff_cfg.notify_cooldown_s
                ):
                    actions.append({
                        "ts": stamp_iso, "repo": repo, "action": "deduped_no_eligible_pool_ping",
                        "reason": route_reason, "result": "skipped",
                    })
                    continue
                ensure_cmd = lead_of.ensure_command(repo, cwd=repo_cwd)
                msg = (
                    f"watch-ensure-leads: {repo} has {len(workers)} live worker(s) with no live LEAD, "
                    f"but judgment routing found no eligible pool ({route_reason}). No lead opened. "
                    f"Open manually when ready: `{ensure_cmd}`."
                )
                rec_act = {
                    "ts": stamp_iso, "repo": repo, "action": "no_eligible_pool_ping",
                    "reason": route_reason, "workers": [str(w.get("id")) for w in workers],
                    "target": "hermes-ping", "ensure_command": ensure_cmd,
                }
                if dry_run:
                    rec_act["result"] = "dry-run"
                    actions.append(rec_act)
                else:
                    ok, detail = pinger(msg)
                    rec_act["result"] = detail if ok else f"failed: {detail}"
                    actions.append(rec_act)
                    append_audit_line(audit_path, rec_act)
                    if ok:
                        pinged_state[repo] = {"kind": "no_eligible_pool", "reason": route_reason, "pinged_at": stamp_iso}
                    else:
                        errors += 1
                continue
            routed_flags = _flags_from_selected_route(selected)
            custom_plan_fn = lambda _r, *, cwd, lead_hint, env=None, _f=routed_flags: list(_f)  # noqa: E731

        lead_ws_id = find_existing_lead_workspace(repo, local_workspaces, reg_windows)
        worker_reports = _discover_worker_reports(workers, home=Path(e["HOME"]) if e.get("HOME") else None)
        brief = build_orphan_adoption_brief(
            repo, repo_cwd,
            orphaned_workers=workers,
            dead_leads=dead_leads,
            worker_reports=worker_reports,
        )

        # Ensure `ensure_repo_lead`'s rival check sees workspace-inferred WORKER/OTHER boxes accurately.
        worker_ids = {str(w.get("id")) for w in workers}
        ensure_agents: list[dict[str, Any]] = []
        for row in agents:
            if not isinstance(row, Mapping):
                continue
            aid = str(row.get("id") or row.get("Id") or "")
            if aid in worker_ids:
                lbls = dict(_extract_labels(row))
                if not lbls.get("ade.box") or lbls.get("ade.box") == "LEAD":
                    lbls["ade.box"] = "WORKER"
                ensure_agents.append({**dict(row), "labels": lbls})
            else:
                ensure_agents.append(dict(row))

        used_ws_box: list[str | None] = [lead_ws_id]
        adapted_launch = (
            _make_adapted_launch(launch_fn, selected, lead_ws_id, used_ws_box)
            if launch_fn is not None
            else None
        )

        # 9. Delegate locking, stale-enrollment takeover, launching, and repo-lead recording to `ade_lead_of.ensure_repo_lead`.
        rec_act: dict[str, Any] = {
            "ts": stamp_iso,
            "repo": repo,
            "action": "open_lead",
            "cwd": repo_cwd,
            "workspace_id": lead_ws_id,
            "tab_title": f"LEAD {repo}",
            "predecessor": primary_dead,
            "workers": [str(w.get("id")) for w in workers],
        }
        try:
            ens_res = lead_of.ensure_repo_lead(
                repo,
                inspect=inspect,
                list_agents=lambda _a=ensure_agents: _a,
                list_workspaces=lambda: [dict(w) for w in workspaces if isinstance(w, Mapping)],
                plan=custom_plan_fn,
                launch=adapted_launch,
                cwd=repo_cwd,
                dry_run=dry_run,
                lock_timeout=60.0,
                paseo=paseo,
                state_dir=ss_dir,
                repo_leads_dir=rdir,
                home=phome,
                ws_state_dir=ws_state_dir,
                env=e,
                host_resolver=eff_host_resolver,
                workspace_id=lead_ws_id,
                tab_title=f"LEAD {repo}",
                brief_builder=lambda _r, _w, _pred, _st, _b=brief: _b,
                owner_inspect=eff_owner_inspect,
                coord_takeover=coord_takeover_fn,
                enrolled_hold_fn=enrolled_hold_fn,
            )
        except Exception as exc:  # noqa: BLE001
            rec_act["action"] = "open_lead_failed"
            rec_act["ensure_command"] = lead_of.ensure_command(repo, cwd=repo_cwd)
            rec_act["result"] = f"failed: {_clean_text(exc, 200)}"
            actions.append(rec_act)
            if not dry_run:
                append_audit_line(audit_path, rec_act)
            errors += 1
            continue

        ens_status = ens_res.get("status")
        if ens_status in ("live", "candidate", "enrolled", "in_progress"):
            actions.append({
                "ts": stamp_iso,
                "repo": repo,
                "action": f"skip_{ens_status}",
                "lead": ens_res.get("lead"),
                "reason": ens_res.get("message") or ens_status,
                "result": "skipped",
            })
            continue

        choice = ens_res.get("launch_choice") if isinstance(ens_res.get("launch_choice"), Mapping) else {}
        flags = ens_res.get("flags") if isinstance(ens_res.get("flags"), list) else []
        rec_act["flags"] = flags
        rec_act["launch_choice"] = dict(choice)
        rec_act["provider"] = (selected.get("provider") if selected else None) or choice.get("provider") or lead_of._flags_provider(flags)
        rec_act["model"] = (selected.get("model") if selected else None) or choice.get("model")
        rec_act["thinking"] = (selected.get("thinking") if selected else None) or choice.get("thinking")
        if selected and selected.get("service"):
            rec_act["service"] = selected.get("service")
        if ens_res.get("stale_enrollments"):
            rec_act["stale_enrollments"] = ens_res["stale_enrollments"]
        if ens_res.get("coord_takeover") is not None:
            rec_act["coord_takeover"] = ens_res["coord_takeover"]

        if dry_run:
            rec_act["result"] = "dry-run"
            rec_act["brief"] = brief
            actions.append(rec_act)
            continue

        new_id = ens_res.get("lead")
        rec_act["lead"] = new_id
        rec_act["workspace_id"] = used_ws_box[0]
        rec_act["result"] = "opened"
        actions.append(rec_act)
        append_audit_line(audit_path, rec_act)
        opened_state[repo] = {"lead": new_id, "opened_at": stamp_iso, "workspace_id": used_ws_box[0]}
        pinged_state.pop(repo, None)

    if not dry_run:
        _write_atomic_json(
            state_path,
            {
                "schema_version": 1,
                "updated_at": stamp_iso,
                "opened": opened_state,
                "pinged": pinged_state,
            },
        )

    return {
        "schema_version": 1,
        "checked_at": stamp_iso,
        "dry_run": dry_run,
        "local_host": lhost,
        "reachable_hosts": sorted(set(reachable_hosts or [lhost])),
        "unavailable_hosts": sorted(set(unavailable_hosts)),
        "repos_with_live_work": sorted(repo_live_work),
        "actions": actions,
        "errors": errors,
    }


def _format_human(report: Mapping[str, Any]) -> str:
    lines = [
        f"watch-ensure-leads: scanned {len(report['repos_with_live_work'])} repo(s) with live work "
        f"on {', '.join(report['reachable_hosts'])}"
        + (" [dry-run]" if report["dry_run"] else "")
    ]
    for act in report["actions"]:
        extra = f" lead={str(act['lead'])[:8]}" if act.get("lead") else ""
        route = f" via {act['provider']}/{act['model']}" if act.get("provider") and act.get("model") else ""
        reason = f" ({act['reason']})" if act.get("reason") else ""
        lines.append(f"  {act['action']} {act['repo']}{extra}{route}{reason} [{act['result']}]")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ade-watch-ensure-leads",
        description="Ensure every repo with live work has a live LEAD (opening one routed via route_agent.py if absent).",
    )
    parser.add_argument("--dry-run", action="store_true", help="evaluate and route without launching, pinging, or writing state")
    parser.add_argument("--json", action="store_true", help="emit structured JSON on stdout")
    parser.add_argument("--config", type=Path, default=None, help="override config/ade.toml path")
    parser.add_argument("--state-dir", type=Path, default=None, help="override dedupe/audit state directory")
    parser.add_argument("--paseo", default="paseo", help="paseo CLI executable")
    args = parser.parse_args(argv)

    try:
        cfg = load_config(config_path=args.config, include_local=args.config is None)
    except (OSError, ValueError) as exc:
        print(f"ade-watch-ensure-leads: invalid config: {exc}", file=sys.stderr)
        return EXIT_USAGE

    agents, workspaces, local_host, local_srv, reachable, unavailable = collect_fleet_snapshot(paseo=args.paseo)
    if not reachable:
        print("ade-watch-ensure-leads: no Paseo host reachable", file=sys.stderr)
        return EXIT_ERROR

    try:
        report = run_ensure_leads_scan(
            agents,
            workspaces,
            cfg=cfg,
            local_host=local_host,
            local_server_id=local_srv,
            reachable_hosts=reachable,
            unavailable_hosts=unavailable,
            state_dir=args.state_dir,
            dry_run=args.dry_run,
            paseo=args.paseo,
        )
    except OSError as exc:
        print(f"ade-watch-ensure-leads: state/audit write failed: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(_format_human(report))
    return EXIT_ERROR if report["errors"] else EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
