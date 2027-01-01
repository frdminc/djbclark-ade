"""Reconcile ADE-owned Paseo agent profiles through the local daemon."""
from __future__ import annotations

import fcntl
import json
import os
import stat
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
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


class ProfilesError(ValueError):
    """The provisioning request could not be verified."""


def _has_control_chars(text: str) -> bool:
    return any(ord(c) < 32 or 0x7F <= ord(c) <= 0x9F for c in text)


def _unique_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_nonfinite(token: str) -> Any:
    raise ValueError("non-finite JSON number")


def _coerce_dir_path(value: object, label: str) -> Path:
    if isinstance(value, (bytes, bytearray, bool)):
        raise ProfilesError(f"invalid {label} path")
    try:
        raw = os.fspath(value)
    except (TypeError, ValueError) as exc:
        raise ProfilesError(f"invalid {label} path") from exc
    if not isinstance(raw, str) or not raw.strip() or _has_control_chars(raw):
        raise ProfilesError(f"invalid {label} path")
    if raw.lstrip().startswith("~") and not raw.startswith("~"):
        raise ProfilesError(f"invalid {label} path")
    if raw == "~" or raw.startswith("~/"):
        env_home = os.environ.get("HOME")
        if not env_home or not env_home.strip():
            raise ProfilesError(f"invalid {label} path")
    try:
        expanded = Path(raw).expanduser()
    except (RuntimeError, ValueError, OSError) as exc:
        raise ProfilesError(f"invalid {label} path") from exc
    expanded_text = str(expanded)
    if not expanded_text.strip() or _has_control_chars(expanded_text) or expanded_text.startswith("~"):
        raise ProfilesError(f"invalid {label} path")
    return expanded


def _id_rows(rows: Any, label: str, *, require_nonempty: bool = True) -> dict[str, dict[str, Any]]:
    if not isinstance(rows, list):
        raise ProfilesError(f"unexpected {label} shape")
    result: dict[str, dict[str, Any]] = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ProfilesError(f"unexpected {label} shape")
        ident = row.get("id")
        if not isinstance(ident, str):
            raise ProfilesError(f"unexpected {label} shape")
        if require_nonempty and not ident.strip():
            raise ProfilesError(f"unexpected {label} shape")
        if ident in result:
            raise ProfilesError(f"duplicate {label} id")
        result[ident] = row
    return result


def profile_rows(rows: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(rows, list):
        raise ProfilesError("unexpected agentProfiles shape")
    result = {}
    for row in rows:
        ident = row.get("id") if isinstance(row, dict) else None
        if (
            not isinstance(ident, str)
            or not ident.strip()
            or _has_control_chars(ident)
            or ident in result
        ):
            raise ProfilesError("agentProfiles contains a missing, invalid, or duplicate ID")
        result[ident] = row
    return result


def shared_profiles(root: Path) -> dict[str, dict[str, Any]]:
    root = _coerce_dir_path(root, "root")
    try:
        raw = _read_bounded_regular(root / "config/paseo-profiles.toml", MAX_CONFIG_BYTES)
        if raw is None:
            raise ProfilesError("cannot read shared profile definitions")
        document = tomllib.loads(raw.decode("utf-8"))
    except ProfilesError:
        raise
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        raise ProfilesError("cannot read shared profile definitions") from exc
    if not isinstance(document, dict):
        raise ProfilesError("cannot read shared profile definitions")
    rows = profile_rows(document.get("profile"))
    if not rows:
        raise ProfilesError("no managed profiles are declared")
    for ident, row in rows.items():
        if not ident.startswith("ade-advisor-") or row.keys() != FIELDS or not all(
            isinstance(value, str) and value.strip() and not _has_control_chars(value)
            for value in row.values()
        ):
            raise ProfilesError("invalid managed advisor profile definition")
    return rows


def supported_profiles(mcp, managed):
    available = {}
    skipped = {}
    providers = _id_rows(mcp.list_providers(), "providers", require_nonempty=True)
    catalogs = {}
    for ident, row in managed.items():
        provider = row["provider"]
        summary = providers.get(provider)
        if not summary or summary.get("enabled") is not True or summary.get("status") not in {"available", "ready"}:
            skipped[ident] = "provider unavailable"
            continue
        if provider not in catalogs:
            catalogs[provider] = _id_rows(mcp.list_models(provider), "models", require_nonempty=True)
        model = catalogs[provider].get(row["model"])
        if model is None:
            skipped[ident] = "model unavailable"
            continue
        raw_thinking = model.get("thinkingOptions")
        thinking_ids = (
            set(_id_rows(raw_thinking, "thinkingOptions", require_nonempty=False))
            if raw_thinking is not None
            else set()
        )
        if row["thinkingOptionId"] not in thinking_ids:
            skipped[ident] = "thinking option unavailable"
            continue
        try:
            cwd = str(Path.cwd())
        except OSError as exc:
            raise ProfilesError("cannot determine current working directory") from exc
        details = mcp.call_tool(
            "inspect_provider",
            {"provider": provider, "cwd": cwd,
             "settings": {key: row[key] for key in ("model", "modeId", "thinkingOptionId")}},
        )
        if not isinstance(details, dict):
            raise ProfilesError("unexpected inspect_provider shape")
        if details.get("provider") != provider or details.get("selectedModel") != row["model"]:
            raise ProfilesError("provider inspection did not confirm the requested model")
        if details.get("enabled") is not True:
            skipped[ident] = "provider unavailable"
            continue
        raw_modes = details.get("modes")
        mode_ids = (
            set(_id_rows(raw_modes, "modes", require_nonempty=False))
            if raw_modes is not None
            else set()
        )
        if row["modeId"] not in mode_ids:
            skipped[ident] = "mode unavailable"
            continue
        available[ident] = row
    return available, skipped


def live_profiles(mcp):
    payload = mcp.call_tool("list_profiles")
    if not isinstance(payload, dict):
        raise ProfilesError("unexpected list_profiles shape")
    return profile_rows(payload.get("profiles"))


def normalized(rows):
    # Older list_profiles schemas materialize absent optional settings as null.
    return {
        ident: {key: value for key, value in row.items() if value is not None}
        for ident, row in rows.items()
    }


def persisted_profiles(home: Path):
    home = _coerce_dir_path(home, "home")
    try:
        path = home / "config.json"
        try:
            path.lstat()
        except FileNotFoundError:
            return {}
        raw = _read_bounded_regular(path, MAX_CONFIG_BYTES)
        if raw is None:
            raise ProfilesError("Paseo config is unreadable or is not a bounded regular file")
        config = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_json_pairs,
            parse_constant=_reject_nonfinite,
        )
        if not isinstance(config, dict):
            raise ProfilesError("cannot verify persisted Paseo profiles")
        daemon = config.get("daemon")
        if daemon is None:
            daemon = {}
        elif not isinstance(daemon, dict):
            raise ProfilesError("cannot verify persisted Paseo profiles")
        return profile_rows(daemon.get("agentProfiles", []))
    except ProfilesError:
        raise
    except (OSError, UnicodeError, ValueError, TypeError, AttributeError, RecursionError) as exc:
        raise ProfilesError("cannot verify persisted Paseo profiles") from exc


def reconcile(root: Path, *, apply: bool = False, home: Path | None = None) -> dict[str, Any]:
    root = _coerce_dir_path(root, "root")
    if home is not None:
        home_arg = _coerce_dir_path(home, "home")
    elif "PASEO_HOME" in os.environ:
        home_arg = _coerce_dir_path(os.environ["PASEO_HOME"], "home")
    else:
        if "HOME" in os.environ and not os.environ["HOME"].strip():
            raise ProfilesError("invalid home path")
        home_arg = None
    try:
        home = _coerce_dir_path(resolve_paseo_home(home_arg).resolve(), "home")
    except ProfilesError:
        raise
    except (OSError, RuntimeError, ValueError) as exc:
        raise ProfilesError("cannot resolve Paseo home directory") from exc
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
    fd = os.open(
        home / ".ade-agent-profiles.lock",
        os.O_CREAT | os.O_RDWR | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK,
        0o600,
    )
    fd_owned = True
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ProfilesError("profile lock path is not a regular file")
        os.fchmod(fd, 0o600)
        lock = os.fdopen(fd, "wb")
        fd_owned = False
        locked = False
        with lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
            except BlockingIOError as exc:
                raise ProfilesError("another ADE profile provision is running") from exc
            try:
                if persisted_profiles(home) != before or live_profiles(mcp) != live_before:
                    raise ProfilesError("profiles changed during reconciliation; retry after verifying current config")
                with client._ws() as ws:
                    response, _ = ws.rpc(
                        {"type": "set_daemon_config_request", "config": {"agentProfiles": list(target.values())}},
                        expected_type="set_daemon_config_response",
                    )
                if not isinstance(response, dict) or not isinstance(response.get("config"), dict):
                    raise ProfilesError("daemon did not confirm the requested profile patch")
                if normalized(profile_rows(response["config"].get("agentProfiles"))) != normalized(target):
                    raise ProfilesError("daemon did not confirm the requested profile patch")
                if normalized(live_profiles(mcp)) != normalized(target) or persisted_profiles(home) != target:
                    raise ProfilesError("profile patch was not confirmed in live and persisted readback")
            finally:
                if locked:
                    try:
                        fcntl.flock(lock, fcntl.LOCK_UN)
                    except OSError:
                        pass
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
    return {"action": "applied", **result}


def provision(root: Path, *, apply: bool = False, home: Path | None = None) -> dict[str, Any]:
    try:
        return reconcile(root, apply=apply, home=home)
    except ProfilesError:
        raise
    except (DaemonError, OSError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        # Daemon errors or profile values may contain host-local config.
        raise ProfilesError("local Paseo profile catalog or configuration RPC failed") from exc
