"""Reconcile ADE-owned Paseo agent profiles through the local daemon."""
from __future__ import annotations

import fcntl
import json
import os
import tomllib
from pathlib import Path
from typing import Any

from ade_paseo_client import (
    MAX_CONFIG_BYTES,
    DaemonError,
    PaseoClient,
    _read_bounded_regular,
    resolve_paseo_home,
)

FIELDS = {"id", "name", "provider", "model", "modeId", "thinkingOptionId", "notes"}


class ProfilesError(ValueError):
    """The provisioning request could not be verified."""


def profile_rows(rows: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(rows, list):
        raise ProfilesError("unexpected agentProfiles shape")
    result = {}
    for row in rows:
        ident = row.get("id") if isinstance(row, dict) else None
        if not isinstance(ident, str) or not ident or ident in result:
            raise ProfilesError("agentProfiles contains a missing or duplicate ID")
        result[ident] = row
    return result


def shared_profiles(root: Path) -> dict[str, dict[str, Any]]:
    try:
        document = tomllib.loads((root / "config/paseo-profiles.toml").read_text())
    except (OSError, ValueError) as exc:
        raise ProfilesError("cannot read shared profile definitions") from exc
    rows = profile_rows(document.get("profile"))
    if not rows:
        raise ProfilesError("no managed profiles are declared")
    for ident, row in rows.items():
        if not ident.startswith("ade-advisor-") or row.keys() != FIELDS or not all(
            isinstance(value, str) and value.strip() for value in row.values()
        ):
            raise ProfilesError("invalid managed advisor profile definition")
    return rows


def supported_profiles(mcp, managed):
    available = {}
    skipped = {}
    providers = {row["id"]: row for row in mcp.list_providers()}
    catalogs = {}
    for ident, row in managed.items():
        provider = row["provider"]
        summary = providers.get(provider)
        if not summary or summary.get("enabled") is not True or summary.get("status") not in {"available", "ready"}:
            skipped[ident] = "provider unavailable"
            continue
        if provider not in catalogs:
            catalogs[provider] = {model["id"]: model for model in mcp.list_models(provider)}
        model = catalogs[provider].get(row["model"])
        if model is None:
            skipped[ident] = "model unavailable"
            continue
        if row["thinkingOptionId"] not in {option["id"] for option in (model.get("thinkingOptions") or [])}:
            skipped[ident] = "thinking option unavailable"
            continue
        details = mcp.call_tool(
            "inspect_provider",
            {"provider": provider, "cwd": str(Path.cwd()),
             "settings": {key: row[key] for key in ("model", "modeId", "thinkingOptionId")}},
        )
        if details.get("provider") != provider or details.get("selectedModel") != row["model"]:
            raise ProfilesError("provider inspection did not confirm the requested model")
        if details.get("enabled") is not True:
            skipped[ident] = "provider unavailable"
            continue
        if row["modeId"] not in {mode["id"] for mode in (details.get("modes") or [])}:
            skipped[ident] = "mode unavailable"
            continue
        available[ident] = row
    return available, skipped


def live_profiles(mcp):
    return profile_rows(mcp.call_tool("list_profiles").get("profiles"))


def normalized(rows):
    # Older list_profiles schemas materialize absent optional settings as null.
    return {
        ident: {key: value for key, value in row.items() if value is not None}
        for ident, row in rows.items()
    }


def persisted_profiles(home: Path):
    try:
        path = home / "config.json"
        path.lstat()
        raw = _read_bounded_regular(path, MAX_CONFIG_BYTES)
        if raw is None:
            raise ProfilesError("Paseo config is unreadable or is not a bounded regular file")
        config = json.loads(raw)
        return profile_rows(config.get("daemon", {}).get("agentProfiles", []))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, AttributeError) as exc:
        raise ProfilesError("cannot verify persisted Paseo profiles") from exc


def reconcile(root: Path, *, apply: bool = False, home: Path | None = None) -> dict[str, Any]:
    home = resolve_paseo_home(home).resolve()
    # Discover the target belonging to this home, not a generic ADE endpoint override.
    client = PaseoClient(paseo_home=home, env={**os.environ, "ADE_PASEO_URL": ""}, timeout=30)
    managed = shared_profiles(root)
    mcp = client.mcp
    before = persisted_profiles(home)
    live_before = live_profiles(mcp)
    if normalized(live_before) != normalized(before):
        raise ProfilesError("live and persisted profiles differ")
    available, skipped = supported_profiles(mcp, managed)
    target = {**before, **available}
    result = {
        "changed": target != before,
        "managed": list(available),
        "skipped": skipped,
        "verified": True,
    }
    if not apply:
        return {"action": "preview", **result}
    if not result["changed"]:
        return {"action": "unchanged", **result}

    # Serialize ADE provisioners; the daemon patch owns atomic config persistence.
    fd = os.open(home / ".ade-agent-profiles.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ProfilesError("another ADE profile provision is running") from exc
        if persisted_profiles(home) != before or live_profiles(mcp) != live_before:
            raise ProfilesError("profiles changed during reconciliation; retry after verifying current config")
        with client._ws() as ws:
            response, _ = ws.rpc(
                {"type": "set_daemon_config_request", "config": {"agentProfiles": list(target.values())}},
                expected_type="set_daemon_config_response",
            )
        if normalized(profile_rows(response.get("config", {}).get("agentProfiles"))) != normalized(target):
            raise ProfilesError("daemon did not confirm the requested profile patch")
        if normalized(live_profiles(mcp)) != normalized(target) or persisted_profiles(home) != target:
            raise ProfilesError("profile patch was not confirmed in live and persisted readback")
    return {"action": "applied", **result}


def provision(root: Path, *, apply: bool = False, home: Path | None = None) -> dict[str, Any]:
    try:
        return reconcile(root, apply=apply, home=home)
    except (DaemonError, OSError, TypeError, KeyError) as exc:
        # Daemon errors or profile values may contain host-local config.
        raise ProfilesError("local Paseo profile catalog or configuration RPC failed") from exc
