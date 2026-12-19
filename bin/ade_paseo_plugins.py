"""Audit and reconcile the fleet's Paseo plugin policy."""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import posixpath
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import tomllib
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

NAME = re.compile(r"[a-z0-9][a-z0-9._-]*")
OWNED_URL = re.compile(r"https://github\.com/frdminc/[a-z0-9][a-z0-9._-]*", re.I)
COMMIT = re.compile(r"[a-f0-9]{40}")
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.I)
REGISTRY_ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*/[a-z0-9]+(?:-[a-z0-9]+)*")
NPM_PACKAGE = re.compile(r"(?:@[a-z0-9._-]+/)?[a-z0-9][a-z0-9._-]*", re.I)
EXPECTED = ("source", "url", "ref", "path", "enabled")
COORD_PATH = "~/.local/share/djbclark-ade/coord/current/plugins/ade-coord"
SETTINGS_VERSION = 1
SCALAR = (bool, int, float, str)


def load_manifest(raw: bytes) -> list[dict]:
    data = tomllib.loads(raw.decode())
    rows = data.get("plugin")
    if type(data.get("schema_version")) is not int or data["schema_version"] != 1:
        raise ValueError("expected schema_version = 1")
    if not isinstance(rows, list) or not rows:
        raise ValueError("expected at least one [[plugin]]")
    seen = set()
    for row in rows:
        pid = row.get("id")
        if not isinstance(pid, str) or not NAME.fullmatch(pid) or pid in seen:
            raise ValueError(f"invalid or duplicate plugin id: {pid!r}")
        seen.add(pid)
        if row.get("kind") not in ("ade", "owned", "upstream"):
            raise ValueError(f"{pid}: invalid kind")
        if row.get("source") not in ("git", "local", "registry"):
            raise ValueError(f"{pid}: invalid source")
        if any(type(row.get(key)) is not bool for key in ("fork", "enabled")):
            raise ValueError(f"{pid}: fork and enabled must be booleans")
        for key in ("url", "ref", "path"):
            value = row.get(key)
            if not isinstance(value, str) or (key != "path" and any(c.isspace() for c in value)):
                raise ValueError(f"{pid}: invalid {key}")
        scope = row.get("host_scope")
        if scope is not None and (
            not isinstance(scope, list) or not scope
            or any(not isinstance(host, str) or not NAME.fullmatch(host) for host in scope)
            or len(set(scope)) != len(scope)
        ):
            raise ValueError(f"{pid}: invalid host_scope")
        if row.get("verify", "mac") != "mac" or (
            "state" in row and (row["state"] != "off" or row["enabled"])
        ):
            raise ValueError(f"{pid}: invalid verify or state marker")
        validate_source(row)
        validate_settings(row)
    return rows


def validate_settings(row: dict) -> None:
    """Check the optional ``[plugin.settings.<id>]`` tables (declared plugin settings)."""
    pid = row["id"]
    settings = row.get("settings")
    if settings is None:
        return
    if not isinstance(settings, dict) or not settings:
        raise ValueError(f"{pid}: settings must be a non-empty table of tables")
    if not row["enabled"]:
        raise ValueError(f"{pid}: settings require an enabled plugin")
    for sid, values in settings.items():
        if not NAME.fullmatch(sid):
            raise ValueError(f"{pid}: invalid settings id {sid!r}")
        if not isinstance(values, dict) or not values:
            raise ValueError(f"{pid}: settings {sid} must be a non-empty table")
        for key, value in values.items():
            if not key or not isinstance(value, SCALAR):
                raise ValueError(f"{pid}: settings {sid}.{key}: expected a boolean, number or string")
            if isinstance(value, str) and value.startswith("~") and value != "~" and not value.startswith("~/"):
                raise ValueError(f"{pid}: settings {sid}.{key}: only ~ and ~/ expand")


def protected_plugin(row: dict) -> bool:
    return row["kind"] in ("ade", "owned") or row["fork"]


def explicit_managed_source(row: dict) -> bool:
    return row["source"] == "git" or (
        row["source"] == "registry" and row["url"].startswith("npm:")
    )


def wants_pin(row: dict) -> bool:
    return row.get("pin", protected_plugin(row) and explicit_managed_source(row))


def validate_source(row: dict) -> None:
    pid, source, url, ref, path = (row[key] for key in ("id", "source", "url", "ref", "path"))
    protected = protected_plugin(row)
    if "pin" in row and type(row["pin"]) is not bool:
        raise ValueError(f"{pid}: pin must be a boolean")
    if wants_pin(row) and not explicit_managed_source(row):
        raise ValueError(f"{pid}: pin requires explicit Git or npm")
    if protected and explicit_managed_source(row) and not wants_pin(row):
        raise ValueError(f"{pid}: protected managed installs require pin protection")
    if protected and source == "registry":
        raise ValueError(f"{pid}: owned installs cannot use a registry")
    if protected and source == "git" and not OWNED_URL.fullmatch(url):
        raise ValueError(f"{pid}: expected an explicit https://github.com/frdminc/ remote")
    if ref and (source != "git" or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._/-]*", ref)):
        raise ValueError(f"{pid}: invalid git ref")
    if source == "local":
        if url or (path and not path.startswith(("/", "~/"))):
            raise ValueError(f"{pid}: expected a local absolute or home-relative path")
    else:
        if path and (path.startswith("/") or ".." in Path(path).parts or ":" in path):
            raise ValueError(f"{pid}: expected a repository-relative plugin path")
        if url and not valid_remote(source, url):
            raise ValueError(f"{pid}: invalid source URL")
    if row["enabled"] and "verify" not in row:
        if not (path if source == "local" else url and path):
            raise ValueError(f"{pid}: missing install source")


def valid_remote(source: str, url: str) -> bool:
    if source == "registry" and url.startswith("npm:") and NPM_PACKAGE.fullmatch(url[4:]):
        return True
    parsed = urlsplit(url)
    return bool(
        url.startswith("https://") and parsed.hostname
        and len(parsed.hostname) <= 253 and all(DNS_LABEL.fullmatch(label) for label in parsed.hostname.split("."))
        and parsed.username is None
        and parsed.password is None and not parsed.query and not parsed.fragment
        and (source != "registry" or (
            ("." in parsed.hostname or parsed.port is not None)
            and REGISTRY_ID.fullmatch(parsed.path.removeprefix("/"))
        ))
    )


def read_map(path: Path, *, optional: bool = False) -> dict:
    try:
        data = json.loads(path.read_text())
    except FileNotFoundError:
        if optional:
            return {}
        raise
    if not isinstance(data, dict):
        raise ValueError(f"expected a JSON object in {path.name}")
    return data


def cli(home: Path, *args: str, group: str = "plugin") -> str:
    env = {**os.environ, "PASEO_HOME": str(home)}
    env.pop("PASEO_HOST", None)
    proc = subprocess.run(
        [os.environ.get("ADE_PASEO_BIN", "paseo"), group, *args, "--json"],
        env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=180, check=False,
    )
    if proc.returncode:
        # CLI output can include remote URLs or preparation logs containing credentials.
        raise RuntimeError(f"paseo {group} {args[0]} exited {proc.returncode}")
    return proc.stdout


def daemon_status(home: Path) -> tuple[bool, datetime | None]:
    status = json.loads(cli(home, "status", group="daemon"))
    if not isinstance(status, dict):
        raise ValueError("invalid Paseo daemon status")
    if status.get("connectedDaemon", "reachable") != "reachable":
        raise ValueError("Paseo daemon status did not reach the daemon")
    # The CLI presents handshake features at the top level. Also accept
    # a status response carrying the original server_info envelope.
    info = status.get("server_info", status)
    features = info.get("features", {})
    if not isinstance(features, dict):
        raise ValueError("invalid Paseo daemon features")
    return features.get("pluginSourcePinning") is True, parse_timestamp(status.get("startedAt"))


def source_records(sources: dict) -> dict:
    wrapped = sources.get("sources")
    if set(sources) != {"sources"} or not isinstance(wrapped, dict):
        return sources
    identity = wrapped.get("identity")
    if isinstance(identity, dict) and any(
        key in identity and not isinstance(identity[key], dict)
        for key in ("kind", "remote", "pinned")
    ):
        return sources
    return wrapped if all(isinstance(value, dict) for value in wrapped.values()) else sources


def snapshot(home: Path) -> dict[str, dict]:
    config = read_map(home / "config.json")
    configured = config.get("plugins", {})
    sources = read_map(home / "plugins" / "sources.json", optional=True)
    sources = source_records(sources)
    listing = json.loads(cli(home, "ls"))
    if isinstance(listing, dict):
        listing = listing.get("plugins")
    if not isinstance(listing, list) or not isinstance(configured, dict):
        raise ValueError("invalid Paseo inventory")
    if not isinstance(sources, dict) or any(not isinstance(record, dict) for record in sources.values()):
        raise ValueError("invalid Paseo source record")
    live = {}
    for row in listing:
        if not isinstance(row, dict) or not isinstance(row.get("id"), str):
            raise ValueError("invalid Paseo inventory row")
        pid = row["id"]
        if pid in live or type(row.get("enabled")) is not bool:
            raise ValueError(f"invalid or duplicate Paseo inventory row for {pid}")
        live[pid] = row
    if not configured.keys() <= live.keys():
        raise ValueError("Paseo configuration differs from daemon inventory")
    for pid, row in configured.items():
        if (
            not isinstance(row, dict)
            or type(row.get("enabled", True)) is not bool
            or row.get("enabled", True) != live[pid]["enabled"]
            or row.get("path") != live[pid].get("path")
        ):
            raise ValueError(f"{pid}: Paseo enablement differs from daemon inventory")
    return {
        pid: observed(live.get(pid, {}), sources.get(pid, {}), config.get("pluginsEnabled", True))
        for pid in live.keys() | sources.keys()
    }


def observed(row: dict, record: dict, plugins_enabled: bool = True) -> dict:
    installation = row.get("installation") or {}
    identity = installation.get("identity") or {}
    disk_identity = record.get("identity", {})
    if not isinstance(disk_identity, dict):
        raise ValueError("invalid Paseo source identity")
    binding = record.get("registry") or disk_identity.get("registry") or identity.get("registry")
    has_binding = any("registry" in fields for fields in (record, disk_identity, identity))
    disk_pin = disk_identity.get("pinned", record.get("pinned")) is True
    if "pinned" in record and record["pinned"] is not True:
        disk_pin = False
    pinned = disk_pin and identity.get("pinned") is True and not has_binding
    record = {**record, **disk_identity}
    kind = record.get("kind", identity.get("kind"))
    if kind is None and record.get("remote"):
        kind = "git"  # Legacy Git metadata omitted kind.
    source = {"directory": "local", "git": "git", "npm": "registry"}.get(kind)
    url = record.get("remote") or identity.get("remote")
    path = (identity.get("path") or row.get("path")) if source == "local" else identity.get("pluginPath")
    if has_binding:
        source = "registry"
        if isinstance(binding, dict) and isinstance(binding.get("url"), str) and isinstance(binding.get("id"), str):
            url = binding["url"].rstrip("/") + "/" + binding["id"]
    elif kind == "npm" and identity.get("packageName"):
        url = "npm:" + identity["packageName"]
    status = row.get("status")
    if (row.get("enabled") and not plugins_enabled) or status in ("failed", "error", "incompatible"):
        status = "error"
    else:
        status = "ok" if status in ("running", "ok") else "unknown"
    revision = installation.get("currentRevision")
    return {
        "installed": bool(row), "enabled": row.get("enabled", False), "status": status,
        "source": source, "url": url, "ref": record.get("ref"),
        "commit": revision if kind == "git" else None, "registry": binding,
        "path": path, "pinned": pinned,
        "_registry_present": has_binding, "_git_remote": identity.get("remote"),
        "_kind_conflict": bool(record and identity and kind != identity.get("kind")),
    }


def remote_key(url: str) -> str:
    return url.removesuffix(".git").lower() if url.startswith("https://github.com/") else url


def probe(argv: list[str], *, env: dict | None = None) -> str:
    """Run a bounded read or disposable Git fetch without disclosing command output."""
    executable = os.environ.get(f"ADE_{argv[0].upper()}_BIN", argv[0])
    try:
        proc = subprocess.run(
            [executable, *argv[1:]], env=env, stdin=subprocess.DEVNULL, capture_output=True,
            text=True, timeout=30, check=False,
        )
    except (OSError, UnicodeError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"{argv[0]} source probe unavailable") from exc
    if proc.returncode:
        raise RuntimeError(f"{argv[0]} source probe failed (exit {proc.returncode})")
    return proc.stdout


def resolve_git_ref(url: str, ref: str) -> str:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    names = ["HEAD"]
    if ref.startswith("refs/"):
        names = [ref + "^{}", ref] if ref.startswith("refs/tags/") else [ref]
    elif ref and not COMMIT.fullmatch(ref):
        names = [f"refs/heads/{ref}", f"refs/tags/{ref}^{{}}", f"refs/tags/{ref}"]
    stdout = probe(["git", "ls-remote", "--", url, *([] if COMMIT.fullmatch(ref) else names)], env=env)
    commits = {}
    for line in stdout.splitlines():
        commit, sep, name = line.partition("\t")
        if sep and COMMIT.fullmatch(commit):
            commits[name] = commit
    if COMMIT.fullmatch(ref):
        if ref not in commits.values():
            # A fully qualified commit can be fetchable without an advertised ref.
            with tempfile.TemporaryDirectory(prefix="ade-plugin-git-") as work:
                probe(["git", "init", "--bare", work], env=env)
                probe(["git", "-C", work, "fetch", "--depth=1", "--no-tags", "--", url, ref], env=env)
                probe(["git", "-C", work, "cat-file", "-e", ref + "^{commit}"], env=env)
        return ref
    for name in names:
        if name in commits:
            return commits[name]
    raise RuntimeError("Git ref is not advertised by the target remote")


def ref_matches(expected: dict, actual: dict) -> bool:
    ref = expected["ref"]
    if not ref:
        return True
    if COMMIT.fullmatch(ref):
        return actual["commit"] == ref
    if actual["ref"] and actual["ref"] != ref:
        return False
    return actual["commit"] == resolve_git_ref(expected["url"], ref)


def probe_npm(package: str, version: str = "") -> None:
    if not NPM_PACKAGE.fullmatch(package) or (version and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.+-]*", version)):
        raise RuntimeError("invalid npm package or version")
    spec = f"{package}@{version}" if version else package
    with tempfile.TemporaryDirectory(prefix="ade-plugin-npm-") as cache:
        result = json.loads(probe(["npm", "view", "--json", "--cache", cache, "--", spec, "version"]))
    if not isinstance(result, str) or not result or (version and version != result):
        raise RuntimeError("npm did not confirm the requested version")


def preflight_source(expected: dict) -> None:
    source, url, ref, path = (expected[key] for key in EXPECTED[:-1])
    if source == "git":
        resolve_git_ref(url, ref)
    elif source == "registry" and url.startswith("npm:"):
        probe_npm(url[4:])
    elif source == "registry":
        base, owner, slug = url.rsplit("/", 2)
        registry_id = f"{owner}/{slug}"
        document = json.loads(probe(["curl", "-q", "--fail", "--silent", "--", f"{base}/plugins/{registry_id}.json"]))
        if document["id"] != registry_id:
            raise RuntimeError("registry returned a different plugin ID")
        artifact = document["artifact"]
        kind = artifact["kind"]
        artifact_path = posixpath.normpath(artifact.get("pluginPath") or ".") if kind == "git" else "."
        if path != artifact_path:
            raise RuntimeError("registry artifact path differs from policy")
        if kind == "git" and COMMIT.fullmatch(artifact["commit"]) and valid_remote("git", artifact["remote"]):
            resolve_git_ref(artifact["remote"], artifact["commit"])
        elif (
            kind == "npm"
            and re.fullmatch(r"\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?", artifact["version"])
            and re.fullmatch(r"sha512-[A-Za-z0-9+/]+=*", artifact["integrity"])
            and valid_remote("git", artifact["resolved"])
        ):
            probe_npm(artifact["package"], artifact["version"])
        else:
            raise RuntimeError("registry artifact source is unsupported")
    # Local paths are checked while planning, before a migration can be emitted.


def public_url(value: str | None) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = urlsplit(value)
        if parsed.netloc:
            return parsed._replace(netloc=parsed.netloc.rsplit("@", 1)[-1], query="", fragment="").geturl()
        # Git can report an SCP-style user@host:path remote.
        path = parsed.path.rsplit("@", 1)[-1] if "@" in parsed.path and ":" in parsed.path else parsed.path
        return parsed._replace(path=path, query="", fragment="").geturl()
    except ValueError:
        return None


def public_actual(actual: dict) -> dict:
    public = {key: value for key, value in actual.items() if not key.startswith("_")}
    public["url"] = public_url(actual["url"])
    registry = actual["registry"]
    public["registry"] = (
        {
            "url": public_url(registry.get("url")),
            "id": registry["id"] if REGISTRY_ID.fullmatch(str(registry.get("id", ""))) else None,
        }
        if isinstance(registry, dict) else None
    )
    return public


def assess(plugin: dict, expected: dict, actual: dict, pin_capable: bool) -> tuple[str, str]:
    protected = protected_plugin(plugin)
    remotes = [actual["_git_remote"]]
    if actual["source"] == "git":
        remotes.append(actual["url"])
    if (protected or expected["pin"]) and actual["_registry_present"]:
        return "upstream_binding", "protected or pinned source has a registry binding"
    if protected and any(remote and not OWNED_URL.fullmatch(remote) for remote in remotes):
        return "upstream_binding", "protected source has a non-frdminc remote"
    if not expected["enabled"]:
        if actual["enabled"]:
            return "should_be_off", "disabled by fleet policy"
        return "ok", ""
    if not actual["installed"]:
        return "missing", "plugin is absent"
    if plugin.get("verify"):
        return "drift_source", "source awaits Mac verification"
    if actual["source"] != expected["source"] or actual["_kind_conflict"]:
        return "drift_source", "source type differs"
    if expected["source"] == "local":
        path = actual["path"]
        if not path or Path(path).resolve() != Path(expected["path"]).expanduser().resolve():
            return "drift_source", "directory differs"
    else:
        urls = [actual["url"]]
        if expected["source"] == "git":
            urls.extend(remote for remote in remotes if remote)
        if any(not url or remote_key(url) != remote_key(expected["url"]) for url in urls):
            return "drift_source", "source URL differs"
        if actual["path"] != expected["path"]:
            return "drift_source", "plugin subdirectory differs"
    try:
        if not ref_matches(expected, actual):
            return "drift_ref", "installed revision or selector differs"
    except RuntimeError:
        return "unknown_ref", "ref lookup failed; existing installation retained"
    if pin_capable and expected["pin"] and not actual["pinned"]:
        return "unpinned", "daemon inventory and source record must agree on the pin"
    if not actual["enabled"]:
        return "disabled", "plugin is disabled"
    if actual["status"] != "ok":
        return "errored", "plugin has no healthy daemon status"
    return "ok", ""


def inventory(
    manifest: list[dict], current: dict, host: str, pin_capable: bool, home: Path | None = None,
) -> list[dict]:
    outcomes = []
    for plugin in manifest:
        pid = plugin["id"]
        expected = {key: plugin[key] for key in EXPECTED}
        expected["pin"] = wants_pin(plugin)
        if pid == "ade-coord" and Path(COORD_PATH).expanduser().is_dir():
            expected["path"] = COORD_PATH
        actual = current.get(pid) or observed({}, {})
        in_scope = host in plugin["host_scope"] if "host_scope" in plugin else True
        state, detail = assess(plugin, expected, actual, pin_capable) if in_scope else ("ok", "outside host scope")
        if in_scope and expected["enabled"] and expected["pin"] and not pin_capable:
            detail = f"{detail}; pin_unsupported" if detail else "pin_unsupported"
        outcome = {
            "id": pid, "kind": plugin["kind"], "in_scope": in_scope,
            "expected": expected, "actual": public_actual(actual),
            "state": state, "action": "none", "detail": detail,
        }
        if in_scope and plugin.get("settings"):
            declared = expand_settings(plugin["settings"])
            outcome["settings"] = declared
            outcome["settings_state"] = "ok"
            if state != "ok":
                # The Stop hook trusts the settings file, so declared settings (turnReferences)
                # are written only for a running install of the manifest's source.
                outcome["settings_state"] = f"blocked_{state}"
                outcome["detail"] = "; ".join(filter(None, (
                    detail, f"settings_blocked_{state}: declared settings wait for an "
                    "ok install of the manifest source",
                )))
            elif home is not None:
                try:
                    drift = settings_drift(home, plugin)
                except ValueError as exc:
                    drift = [str(exc)]
                    outcome["settings_error"] = str(exc)
                if drift:
                    outcome["state"] = "settings_drift"
                    outcome["settings_state"] = "drift"
                    outcome["detail"] = "settings differ: " + ", ".join(drift)
        outcomes.append(outcome)
    declared = {p["id"] for p in manifest}
    for pid in sorted(current.keys() - declared):
        actual = current[pid]
        if actual["enabled"]:
            outcomes.append({
                "id": pid, "kind": "upstream", "in_scope": True,
                "expected": dict(source=None, url=None, ref=None, path=None, enabled=False, pin=False),
                "actual": public_actual(actual),
                "state": "should_be_off", "action": "none",
                "detail": "enabled plugin is absent from the fleet manifest",
            })
    return outcomes


def settings_path(home: Path, pid: str, sid: str) -> Path:
    return home / "plugin-settings" / pid / f"{sid}.json"


def expand_settings(settings: dict) -> dict:
    """Return the declared settings with ``~`` expanded to the absolute home."""
    expanded = {}
    for sid, values in settings.items():
        expanded[sid] = {}
        for key, value in values.items():
            if isinstance(value, str) and (value == "~" or value.startswith("~/")):
                value = str(Path(value).expanduser())
                if not os.path.isabs(value):
                    raise ValueError(f"settings {sid}.{key}: home directory is not absolute")
            expanded[sid][key] = value
    return expanded


def same_value(left: object, right: object) -> bool:
    return type(left) is type(right) and left == right


def read_envelope(path: Path) -> dict:
    """Read a plugin settings envelope; a missing file is an empty one."""
    if path.is_symlink():
        raise ValueError(f"{path.name}: refusing a symlinked settings file")
    try:
        envelope = json.loads(path.read_text())
    except FileNotFoundError:
        return {"version": SETTINGS_VERSION, "values": {}}
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{path.name}: unreadable settings ({type(exc).__name__})") from exc
    if not isinstance(envelope, dict) or type(envelope.get("version")) is not int:
        raise ValueError(f"{path.name}: unrecognized settings envelope")
    if envelope["version"] != SETTINGS_VERSION:
        raise ValueError(f"{path.name}: unsupported settings version {envelope['version']}")
    if not isinstance(envelope.get("values"), dict):
        raise ValueError(f"{path.name}: unrecognized settings envelope")
    return envelope


def settings_drift(home: Path, plugin: dict) -> list[str]:
    """Names of declared keys whose saved value differs; raises ValueError if unreadable."""
    drift = []
    for sid, values in expand_settings(plugin["settings"]).items():
        current = read_envelope(settings_path(home, plugin["id"], sid))["values"]
        drift.extend(
            f"{sid}.{key}" for key, value in values.items()
            if key not in current or not same_value(current[key], value)
        )
    return drift


def write_json_private(path: Path, data: dict) -> None:
    ensure_private_parent(path)
    descriptor, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    temp = Path(name)
    try:
        with os.fdopen(descriptor, "w") as handle:
            os.fchmod(handle.fileno(), 0o600)
            json.dump(data, handle)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def apply_settings(home: Path, plugin: dict) -> list[str]:
    """Merge only the declared keys into each settings envelope (atomic, 0600)."""
    pending = []
    for sid, values in expand_settings(plugin["settings"]).items():
        path = settings_path(home, plugin["id"], sid)
        envelope = read_envelope(path)  # validates every file before any write
        if all(k in envelope["values"] and same_value(envelope["values"][k], v) for k, v in values.items()):
            continue
        pending.append((path, {**envelope, "values": {**envelope["values"], **values}}))
    for path, envelope in pending:
        write_json_private(path, envelope)
    return [path.name for path, _ in pending]


def backup_settings(home: Path, pid: str) -> Path | None:
    """Copy plugin-settings/<pid> to a private temp dir before `plugin remove` deletes it."""
    source = home / "plugin-settings" / pid
    if not (source.exists() or source.is_symlink()):
        return None
    if source.is_symlink() or not source.is_dir():
        raise ValueError(f"{pid}: plugin settings are not a directory")
    backup = Path(tempfile.mkdtemp(prefix=f"ade-plugin-settings-{pid}-"))
    try:
        backup.chmod(0o700)
        shutil.copytree(source, backup / pid, symlinks=True)
    except BaseException:
        shutil.rmtree(backup, ignore_errors=True)
        raise
    return backup


def restore_settings(home: Path, pid: str, backup: Path) -> None:
    """Put a backup back atomically (staged beside the target, files renamed into place)."""
    source = backup / pid
    target = home / "plugin-settings" / pid
    ensure_private_parent(target)
    stage = Path(tempfile.mkdtemp(dir=target.parent, prefix=f".{pid}.restore-"))
    try:
        shutil.copytree(source, stage, symlinks=True, dirs_exist_ok=True)
        if not (target.exists() or target.is_symlink()):
            os.replace(stage, target)
        else:
            for item in sorted(stage.rglob("*")):
                destination = target / item.relative_to(stage)
                if item.is_dir() and not item.is_symlink():
                    destination.mkdir(mode=0o700, exist_ok=True)
                else:
                    os.replace(item, destination)
        for item in source.rglob("*"):
            if item.is_file() and not item.is_symlink():
                restored = target / item.relative_to(source)
                if restored.read_bytes() != item.read_bytes():
                    raise OSError(f"restored file differs: {item.relative_to(source)}")
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def plan(plugin: dict, row: dict, pin_capable: bool) -> tuple[str, list[list[str]]]:
    pid, state, expected = row["id"], row["state"], row["expected"]
    if state in ("ok", "settings_drift") or not plugin:
        return "none", []
    if not expected["enabled"]:
        if state == "upstream_binding" and row["actual"]["installed"]:
            return "removed", [["remove", pid]]
        if row["actual"]["enabled"]:
            return "disabled", [["disable", pid]]
        return "none", []
    if plugin.get("verify"):
        return "none", []
    if state == "disabled":
        return "enabled", [["enable", pid]]
    if state in ("errored", "unknown_ref", "pin_not_reflected"):
        return "none", []
    source, url, ref, path = (expected[key] for key in EXPECTED[:-1])
    if source == "local":
        local = Path(path).expanduser()
        if not (local / "paseo-plugin.json").is_file():
            row["detail"] += "; local plugin manifest unavailable"
            return "none", []
        target = str(local)
    elif source == "git":
        target = "git:" + url
        if path != ".":
            target += ":" + path
    else:
        target = url.removeprefix("https://")
    install = ["install", "--id", pid]
    if ref:
        install += ["--ref", ref]
    if pin_capable and expected["pin"]:
        install.append("--pin")
    if target.startswith("-"):
        raise ValueError(f"{pid}: invalid install target")
    # Paseo's Commander parser treats everything after -- as positional.
    install.extend(["--", target])
    if row["actual"]["installed"]:
        return "migrated", [["remove", pid], install]
    return "installed", [install]


def apply_pin_guards(receipt: dict, guards: dict) -> None:
    for row in receipt["plugins"]:
        if guards.get(row["id"]) != row["expected"]:
            continue
        if row["actual"]["pinned"]:
            guards.pop(row["id"], None)
        elif row["state"] == "unpinned":
            row.update(
                state="pin_not_reflected",
                detail="Paseo did not reflect the previous --pin install; retaining this installation",
            )


def run_commands(
    home: Path, row: dict, action: str, commands: list[list[str]], receipt: dict,
) -> str:
    """Run one plan; a migration backs up plugin settings before `remove` and restores after `install`.

    Returns a detail note. On failure it restores the settings too (the plugin is gone either
    way, so a retry's plain install finds them), and raises RuntimeError naming the failed step.
    A restore that fails keeps the backup and names its path.
    """
    pid = row["id"]
    backup = None
    restored = False
    step = "plan"
    try:
        for command in commands:
            step = command[0]
            if action == "migrated" and step == "remove":
                step = "settings backup"
                # Paseo's remove deletes plugin-settings/<id>; fail closed before it runs.
                backup = backup_settings(home, pid)
                step = "remove"
            cli(home, *command)
            if step == "install" and "--pin" in command[:-2]:
                receipt["pin_migrations_unconfirmed"][pid] = row["expected"]
            if step == "install" and backup is not None:
                step = "settings restore"
                restore_settings(home, pid, backup)
                restored = True
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        message = f"{step} failed: {exc}"
        if backup is not None and not restored and step == "settings restore":
            message += f"; backup kept at {backup}"
        elif backup is not None and not restored:
            try:
                restore_settings(home, pid, backup)
                restored = True
                message += "; plugin settings restored"
            except (OSError, ValueError, shutil.Error) as restore_exc:
                message += f"; settings restore failed: {restore_exc}; backup kept at {backup}"
        raise RuntimeError(message) from exc
    finally:
        if backup is not None and restored:
            shutil.rmtree(backup, ignore_errors=True)
    return "plugin settings preserved" if backup is not None else ""


def refresh_inventory(manifest: list[dict], receipt: dict, home: Path, actions: dict) -> None:
    """Re-read Paseo's state and lay this run's actions over it."""
    fresh = inventory(manifest, snapshot(home), receipt["host"], receipt["pin_capable"], home)
    for row in fresh:
        if row["id"] in actions:
            action, detail = actions[row["id"]]
            row["action"] = action
            if detail:
                row["detail"] = "; ".join(filter(None, (row["detail"], detail)))
    receipt["plugins"] = fresh
    apply_pin_guards(receipt, receipt["pin_migrations_unconfirmed"])


def reconcile_settings(
    manifest: list[dict], receipt: dict, home: Path, dry_run: bool,
    attempted: list[dict], actions: dict,
) -> bool:
    """Merge declared plugin settings (no restart needed); True if a write was attempted.

    Gate: only a row whose fresh inventory in this run is `ok` (or differs only in its settings)
    gets them, i.e. the installed source matches the manifest and the plugin is running.
    Every other state leaves the saved settings exactly as they are.
    """
    declared = {p["id"]: p for p in manifest if p.get("settings")}
    touched = False
    for row in receipt["plugins"]:
        plugin = declared.get(row["id"])
        if not plugin or not row["in_scope"] or row["state"] != "settings_drift" or plugin.get("verify"):
            continue
        if row["action"] == "failed":
            continue
        drift = row["detail"].removeprefix("settings differ: ")
        if dry_run:
            row["action"] = "skipped_dry_run"
            row["detail"] += "; would apply settings"
            continue
        attempt = {"id": row["id"], "action": "settings_applied", "detail": ""}
        attempted.append(attempt)
        touched = True
        try:
            written = apply_settings(home, plugin)
        except (OSError, ValueError) as exc:
            detail = f"settings failed: {exc} ({drift})"
            actions[row["id"]] = ("failed", detail)
            row.update(action="failed", detail=detail)
            attempt.update(action="failed", detail=detail)
            continue
        note = "settings applied: " + ", ".join(written)
        done, earlier = actions.get(row["id"], ("settings_applied", ""))
        if done == "none":
            done = "settings_applied"
        actions[row["id"]] = (done, "; ".join(filter(None, (earlier, note))))
        row["action"] = done
        attempt["detail"] = note
    return touched


def reconcile(
    manifest: list[dict], receipt: dict, home: Path, dry_run: bool, attempted: list[dict],
) -> None:
    declared = {p["id"]: p for p in manifest}
    actions = {}
    pin_capable = receipt["pin_capable"]
    for row in receipt["plugins"]:
        action, commands = plan(declared.get(row["id"], {}), row, pin_capable)
        if not commands:
            continue
        if action == "migrated":
            try:
                preflight_source(row["expected"])
            except (KeyError, TypeError, ValueError, RuntimeError, OSError):
                detail = "source preflight failed; existing installation retained"
                row["detail"] += f"; {detail}"
                actions[row["id"]] = ("none", detail)
                continue
        if dry_run:
            row["action"] = "skipped_dry_run"
            row["detail"] += f"; would be {action}"
            if action == "migrated" and (home / "plugin-settings" / row["id"]).is_dir():
                row["detail"] += " (plugin settings would be preserved)"
            continue
        if not receipt["restart_required"]:
            receipt["restart_required"] = True
            receipt["restart_required_since"] = datetime.now(timezone.utc).isoformat()
        attempt = {"id": row["id"], "action": action, "detail": ""}
        attempted.append(attempt)
        try:
            detail = run_commands(home, row, action, commands, receipt)
            actions[row["id"]] = (action, detail)
            row["action"] = action
            attempt["detail"] = detail
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            detail = str(exc)
            actions[row["id"]] = ("failed", detail)
            row.update(action="failed", detail=detail)
            attempt.update(action="failed", detail=detail)
            # Do not let a partial migration trigger more removals.
            break
    if attempted:
        # Declared settings are gated on this fresh read, never on the pre-action plan.
        refresh_inventory(manifest, receipt, home, actions)
    if reconcile_settings(manifest, receipt, home, dry_run, attempted, actions):
        refresh_inventory(manifest, receipt, home, actions)


def ensure_private_parent(path: Path) -> None:
    missing = []
    directory = path.parent
    while not directory.exists():
        missing.append(directory)
        directory = directory.parent
    for directory in reversed(missing):
        try:
            directory.mkdir(mode=0o700)
        except FileExistsError:
            continue
        directory.chmod(0o700)


def write_receipt(path: Path, output: str) -> None:
    ensure_private_parent(path)
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as handle:
        temp = Path(handle.name)
        try:
            handle.write(output)
            handle.flush()
            os.fsync(handle.fileno())
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


def parse_timestamp(value: object) -> datetime | None:
    if isinstance(value, str):
        try:
            stamp = datetime.fromisoformat(value)
            if stamp.tzinfo is not None:
                return stamp
        except ValueError:
            pass
    return None


def receipt_path(host: str, mode: str) -> Path:
    return Path.home() / ".local/state/djbclark-ade/paseo-plugins" / f"receipt-{host}.{mode}.json"


@contextmanager
def receipt_lock(path: Path):
    ensure_private_parent(path)
    with path.with_suffix(".lock").open("a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def prior_reconcile(path: Path, host: str) -> dict:
    prior = read_map(path, optional=True)
    if prior and (
        prior.get("schema") != "ade.paseo-plugins.receipt/v1"
        or prior.get("host") != host
        or prior.get("mode") != "reconcile"
        or not isinstance(prior.get("mutation_summary", []), list)
        or not isinstance(prior.get("pin_migrations_unconfirmed", {}), dict)
        or not isinstance(prior.get("plugins", []), list)
    ):
        raise ValueError("invalid prior reconcile receipt")
    return prior


def clear_restart(receipt: dict) -> None:
    receipt.update(restart_required=False, restart_required_since=None, mutation_summary=[])


def ack_restart(host: str) -> int:
    path = receipt_path(host, "reconcile")
    try:
        with receipt_lock(path):
            prior = prior_reconcile(path, host)
            if prior.get("restart_required") is True:
                clear_restart(prior)
                write_receipt(path, json.dumps(prior) + "\n")
    except (OSError, ValueError) as exc:
        print(f"Cannot acknowledge Paseo restart: {exc}", file=sys.stderr)
        return 3
    return 0


def run_host(
    args: argparse.Namespace, manifest: list[dict], receipt: dict, home: Path,
    path: Path, mutate: bool, dry_run: bool,
) -> int:
    attempted = []
    error = None
    prior_path = receipt_path(receipt["host"], "reconcile")
    preserve_prior = mutate
    try:
        prior = prior_reconcile(prior_path, receipt["host"])
        same_home = prior.get("paseo_home") == str(home)
        if mutate and prior.get("restart_required") is True:
            if not same_home:
                raise ValueError("pending restart belongs to another Paseo home")
            receipt["restart_required"] = True
            receipt["restart_required_since"] = prior.get("restart_required_since") or prior.get("generated_at")
            if "mutation_summary" in prior:
                receipt["mutation_summary"] = prior["mutation_summary"]
            else:
                receipt["mutation_summary"] = [
                    {key: row.get(key) for key in ("id", "action", "detail")}
                    for row in prior.get("plugins", []) if row.get("action") in (
                        "installed", "migrated", "enabled", "disabled", "removed", "failed",
                    )
                ]
        preserve_prior = False
        guards = receipt["pin_migrations_unconfirmed"]
        if same_home:
            guards.update(prior.get("pin_migrations_unconfirmed", {}))
        # Also serialize mutations to one daemon if callers use different host labels.
        lock = (home / ".ade-plugin-reconcile.lock").open("a") if mutate else nullcontext()
        with lock as handle:
            if handle:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            receipt["pin_capable"], started_at = daemon_status(home)
            since = parse_timestamp(receipt["restart_required_since"])
            if started_at and since and started_at > since:
                clear_restart(receipt)
            receipt["plugins"] = inventory(manifest, snapshot(home), receipt["host"], receipt["pin_capable"], home)
            for row in receipt["plugins"]:
                if guards.get(row["id"]) != row["expected"]:
                    guards.pop(row["id"], None)
            apply_pin_guards(receipt, guards)
            if args.mode == "reconcile":
                reconcile(manifest, receipt, home, dry_run, attempted)
    except (AttributeError, OSError, TypeError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        error = str(exc)
        receipt["error"] = error
        # Keep a prior reconcile receipt intact if it could not be loaded or
        # belongs to a different home. No mutation was attempted in either case.
        if preserve_prior:
            return emit_receipt(receipt, None, attempted, error)
    receipt["mutation_summary"].extend(attempted)
    return emit_receipt(receipt, path, attempted, error)


def emit_receipt(receipt: dict, path: Path | None, attempted: list[dict], error: str | None) -> int:
    rows = receipt["plugins"]
    summary = {
        "ok": sum(r["in_scope"] and r["state"] == "ok" for r in rows),
        "drift": sum(r["in_scope"] and r["state"] != "ok" for r in rows),
        "failed": sum(r["action"] == "failed" for r in rows),
        "out_of_scope": sum(not r["in_scope"] for r in rows),
    }
    receipt["summary"] = summary
    receipt["ok"] = error is None and not (summary["drift"] or summary["failed"])
    output = json.dumps(receipt) + "\n"
    try:
        if path is not None:
            write_receipt(path, output)
    except OSError as exc:
        print(f"Cannot write Paseo plugin receipt: {exc}", file=sys.stderr)
        receipt.update(ok=False, error=str(exc))
        print(json.dumps(receipt))
        return 4 if attempted else 3
    print(output, end="")
    if summary["failed"] or (error is not None and attempted):
        return 4
    if error is not None:
        return 3
    return 0 if receipt["ok"] else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="mode", required=True)
    ack = subparsers.add_parser("ack-restart")
    ack.add_argument("--host", required=True)
    for mode in ("verify", "reconcile", "check"):
        sub = subparsers.add_parser(mode)
        sub.add_argument("--manifest", type=Path, required=True)
        if mode != "check":
            sub.add_argument("--paseo-home", type=Path)
            sub.add_argument("--host")
            sub.add_argument("--json", action="store_true", required=True)
        if mode == "reconcile":
            sub.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    host = getattr(args, "host", None) or socket.gethostname().split(".", 1)[0].lower()
    if args.mode != "check" and not NAME.fullmatch(host):
        parser.error("invalid --host name")
    if args.mode == "ack-restart":
        return ack_restart(host)
    try:
        manifest_path = args.manifest.expanduser().resolve()
        raw = manifest_path.read_bytes()
        manifest = load_manifest(raw)
    except (AttributeError, OSError, ValueError) as exc:
        print(f"Invalid manifest: {exc}", file=sys.stderr)
        return 2
    if args.mode == "check":
        return 0
    home = (args.paseo_home or Path(os.environ.get("PASEO_HOME") or "~/.paseo")).expanduser().resolve()
    dry_run = getattr(args, "dry_run", False)
    mutate = args.mode == "reconcile" and not dry_run
    path = receipt_path(host, "dry-run" if dry_run else args.mode)
    receipt = {
        "schema": "ade.paseo-plugins.receipt/v1", "mode": args.mode, "host": host,
        "paseo_home": str(home), "manifest_path": str(manifest_path),
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "ok": False, "pin_capable": False, "plugins": [], "pin_migrations_unconfirmed": {},
    }
    clear_restart(receipt)
    try:
        with receipt_lock(path) if mutate else nullcontext():
            return run_host(args, manifest, receipt, home, path, mutate, dry_run)
    except OSError as exc:
        receipt["error"] = str(exc)
        return emit_receipt(receipt, None, [], str(exc))
