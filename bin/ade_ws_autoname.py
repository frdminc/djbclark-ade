#!/usr/bin/env python3
"""Choose the default title for the first agent's Paseo window.

The plugin supplies cwd, first-agent and background status, the raw title and
its source, and the agent's labels. Repository windows need no topic text.
A watcher in the home directory uses WATCH all and requests pinning.
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import ade_ws_names as names  # noqa: E402

PLACEMENT_KINDS = {"lead": "LEAD", "main": "LEAD", "worker": "WORKER", "workers": "WORKER", "other": "OTHER", "user": "OTHER"}


def skip(reason: str, retry: bool = False) -> dict:
    """`retry` true = a later event may succeed (the agent has no title yet); false = this window will never be named from here."""
    return {"action": "skip", "reason": reason, "retry": retry}


def kind_for(agent: dict) -> str:
    """Decide LEAD/WORKER/OTHER strictly from structured agent metadata (never from display titles).

    Priority: `ade.box` label -> `ade.placement` label -> `parentAgentId` or `ade.lead` label -> LEAD.
    """
    labels = agent.get("labels") if isinstance(agent.get("labels"), dict) else {}
    raw_box = str(labels.get("ade.box") or "").strip().upper()
    if raw_box in names.BOX_OF:
        return names.BOX_OF[raw_box]
    placement = PLACEMENT_KINDS.get(str(labels.get("ade.placement") or "").strip().lower())
    if placement:
        return placement
    if agent.get("parentAgentId") or str(labels.get("ade.lead") or "").strip():
        return "WORKER"
    return "LEAD"


def repo_for_agent(agent: dict, cwd: str) -> str:
    """Prefer structured `ade.repo` label when valid, else inspect git/cwd via `ade_ws_names.repo_of`."""
    labels = agent.get("labels") if isinstance(agent.get("labels"), dict) else {}
    raw_repo = labels.get("ade.repo")
    if isinstance(raw_repo, str) and names.REPO_RE.fullmatch(raw_repo.strip()):
        return raw_repo.strip()
    return names.repo_of(cwd)


def decide(info: dict) -> dict:
    if not isinstance(info, dict):
        return skip("input is not an object")
    if info.get("background"):
        return skip("background window or agent")
    cwd = info.get("cwd")
    if not isinstance(cwd, str) or not cwd.strip():
        return skip("no cwd")
    agent = info.get("agent") if isinstance(info.get("agent"), dict) else {}
    labels = agent.get("labels") if isinstance(agent.get("labels"), dict) else {}
    at_home = names.is_home(cwd)
    title = agent.get("title")
    watch = names.is_watcher_role(labels.get("ade.role")) or names.is_watch_tab(title)
    if info.get("tabOnly") is True:
        if watch or at_home or not names.is_lead_tab(labels, parent=agent.get("parentAgentId")):
            return skip("tab is not a structured repository lead")
        tab = names.lead_tab_name(title, repo=repo_for_agent(agent, cwd))
        return {"action": "rename-tab", "name": tab} if tab != title else skip("lead tab already matches")
    if info.get("firstAgent") is not True:
        return skip("not the window's first agent", retry=True)
    if watch and not at_home:
        return skip("watcher workspace must use the home directory")
    if at_home and not watch:
        return skip("home is reserved for watcher and operator workspaces")
    window_title = info.get("windowTitle")
    if window_title is not None and not isinstance(window_title, str):
        return skip("windowTitle is neither null nor a string")
    if info.get("titleSource") == "user" or (window_title and window_title.strip()):
        decision = skip("window already has a title (named on purpose)")
        if watch:
            decision["pin"] = True
        return decision
    if watch:
        return {"action": "rename", "name": names.WATCH_NAME, "kind": "WATCH", "pin": True}
    if labels.get("slice") and labels.get("ade.lead"):
        return skip("a bin/ade-worker-run launch (slice + ade.lead labels): it names its own window")
    repo = repo_for_agent(agent, cwd)
    kind = kind_for(agent)
    try:
        name = names.build(kind, repo)
    except ValueError as e:
        return skip(str(e))
    return {"action": "rename", "name": name, "kind": kind, "repo": repo}


def main() -> int:
    try:
        info = json.load(sys.stdin)
    except (OSError, ValueError) as e:
        print(f"ade_ws_autoname: unreadable input: {e}", file=sys.stderr)
        return 2
    json.dump(decide(info), sys.stdout, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
