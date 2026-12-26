"""Audit and reconcile the fleet's Paseo plugin policy."""
from __future__ import annotations

import argparse
import errno
import fcntl
import hashlib
import json
import math
import os
import posixpath
import re
import secrets
import shutil
import socket
import stat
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
            if isinstance(value, float) and not math.isfinite(value):
                raise ValueError(f"{pid}: settings {sid}.{key}: expected a finite number")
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
        data = json.loads(path.read_text(), parse_constant=_reject_json_constant)
    except FileNotFoundError:
        if optional:
            return {}
        raise
    _assert_finite_json(data)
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


def _reject_json_constant(token: str) -> None:
    raise ValueError(f"non-finite JSON constant: {token}")


def _assert_finite_json(value: object) -> None:
    """Reject non-finite floats (including overflowing exponents like 1e309) without recursion limits."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, float) and not math.isfinite(item):
            raise ValueError(f"non-finite JSON number: {item}")
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def _open_dir_nofollow(parent_fd: int, name: str) -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(name, flags, dir_fd=parent_fd)
    try:
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            os.close(fd)
            raise NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), name)
    except OSError:
        os.close(fd)
        raise
    return fd


def _open_or_create_private_dir(
    parent_fd: int,
    name: str,
    label: str,
    *,
    tighten: bool = True,
    symlink_msg: str | None = None,
    not_dir_msg: str | None = None,
) -> int:
    """Open or create one directory component without following symlinks; optionally fchmod 0700."""
    for _ in range(4):
        try:
            fd = _open_dir_nofollow(parent_fd, name)
        except FileNotFoundError:
            try:
                os.mkdir(name, mode=0o700, dir_fd=parent_fd)
            except FileExistsError:
                continue
            continue
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                is_symlink = exc.errno == errno.ELOOP
                if not is_symlink:
                    try:
                        is_symlink = stat.S_ISLNK(os.lstat(name, dir_fd=parent_fd).st_mode)
                    except OSError:
                        is_symlink = False
                if is_symlink:
                    raise ValueError(symlink_msg or f"refusing symlinked {label}") from exc
                raise ValueError(not_dir_msg or f"{label} is not a directory") from exc
            raise
        if tighten:
            try:
                os.fchmod(fd, 0o700)
            except BaseException:
                os.close(fd)
                raise
        return fd
    raise ValueError(f"{label} changed concurrently")


@contextmanager
def _open_settings_dirs_fd(home: Path, pid: str, *, create: bool = False):
    """Yield (plugin_settings_fd, plugin_pid_fd) pinned with O_DIRECTORY | O_NOFOLLOW."""
    home_fd = -1
    root_fd = -1
    target_fd = -1
    try:
        home_fd = os.open(home, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        if create:
            root_fd = _open_or_create_private_dir(
                home_fd,
                "plugin-settings",
                f"{pid}: plugin-settings",
                tighten=False,
                symlink_msg=f"{pid}: plugin-settings is not a directory",
                not_dir_msg=f"{pid}: plugin-settings is not a directory",
            )
            target_fd = _open_or_create_private_dir(
                root_fd,
                pid,
                f"{pid}: plugin settings",
                tighten=False,
                symlink_msg=f"{pid}: plugin settings are not a directory",
                not_dir_msg=f"{pid}: plugin settings are not a directory",
            )
        else:
            try:
                root_fd = _open_dir_nofollow(home_fd, "plugin-settings")
            except FileNotFoundError:
                yield -1, -1
                return
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise ValueError(f"{pid}: plugin-settings is not a directory") from exc
                raise
            try:
                target_fd = _open_dir_nofollow(root_fd, pid)
            except FileNotFoundError:
                yield root_fd, -1
                return
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise ValueError(f"{pid}: plugin settings are not a directory") from exc
                raise
        yield root_fd, target_fd
    finally:
        if target_fd >= 0:
            os.close(target_fd)
        if root_fd >= 0:
            os.close(root_fd)
        if home_fd >= 0:
            os.close(home_fd)


def _copytree_nofollow(src_fd: int, dst_fd: int) -> None:
    """Recursively copy entries from src_fd to dst_fd without following symlinks."""
    for name in sorted(os.listdir(src_fd)):
        st = os.lstat(name, dir_fd=src_fd)
        if stat.S_ISLNK(st.st_mode):
            os.symlink(os.readlink(name, dir_fd=src_fd), name, dir_fd=dst_fd)
        elif stat.S_ISDIR(st.st_mode):
            os.mkdir(name, mode=0o700, dir_fd=dst_fd)
            sub_src = -1
            sub_dst = -1
            try:
                sub_src = _open_dir_nofollow(src_fd, name)
                sub_dst = _open_dir_nofollow(dst_fd, name)
                os.fchmod(sub_dst, 0o700)
                _copytree_nofollow(sub_src, sub_dst)
            finally:
                if sub_dst >= 0:
                    os.close(sub_dst)
                if sub_src >= 0:
                    os.close(sub_src)
        elif stat.S_ISREG(st.st_mode):
            rfd = -1
            wfd = -1
            try:
                rfd = os.open(
                    name,
                    os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0),
                    dir_fd=src_fd,
                )
                file_mode = stat.S_IMODE(st.st_mode)
                wfd = os.open(
                    name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                    file_mode,
                    dir_fd=dst_fd,
                )
                os.fchmod(wfd, file_mode)
                with os.fdopen(rfd, "rb") as src_fh:
                    rfd = -1
                    with os.fdopen(wfd, "wb") as dst_fh:
                        wfd = -1
                        shutil.copyfileobj(src_fh, dst_fh)
            finally:
                if wfd >= 0:
                    os.close(wfd)
                if rfd >= 0:
                    os.close(rfd)
        else:
            raise ValueError(f"refusing non-regular settings entry: {name}")


def _merge_dir_nofollow(stage_fd: int, target_fd: int, pid: str, rel: Path = Path()) -> None:
    """Merge entries from stage_fd into target_fd without following symlinks."""
    for name in sorted(os.listdir(stage_fd)):
        st = os.lstat(name, dir_fd=stage_fd)
        if stat.S_ISDIR(st.st_mode):
            child_rel = rel / name
            sub_stage = -1
            sub_target = -1
            try:
                sub_stage = _open_dir_nofollow(stage_fd, name)
                sub_target = _open_or_create_private_dir(
                    target_fd,
                    name,
                    f"{pid}: settings subdirectory: {child_rel}",
                    tighten=False,
                    symlink_msg=f"{pid}: refusing symlinked settings subdirectory: {child_rel}",
                    not_dir_msg=f"{pid}: settings subdirectory is not a directory: {child_rel}",
                )
                _merge_dir_nofollow(sub_stage, sub_target, pid, child_rel)
            finally:
                if sub_target >= 0:
                    os.close(sub_target)
                if sub_stage >= 0:
                    os.close(sub_stage)
        else:
            os.replace(name, name, src_dir_fd=stage_fd, dst_dir_fd=target_fd)


def _read_regular_bytes_nofollow(dir_fd: int, name: str) -> bytes:
    fd = -1
    try:
        fd = os.open(
            name,
            os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0),
            dir_fd=dir_fd,
        )
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"restored entry is not a regular file: {name}")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            return handle.read()
    finally:
        if fd >= 0:
            os.close(fd)


def _verify_restored_nofollow(src_fd: int, target_fd: int, rel: Path = Path()) -> None:
    """Verify every regular file in src_fd matches target_fd byte-for-byte without following symlinks."""
    for name in sorted(os.listdir(src_fd)):
        st = os.lstat(name, dir_fd=src_fd)
        child_rel = rel / name
        if stat.S_ISDIR(st.st_mode):
            sub_src = -1
            sub_target = -1
            try:
                sub_src = _open_dir_nofollow(src_fd, name)
                sub_target = _open_dir_nofollow(target_fd, name)
                _verify_restored_nofollow(sub_src, sub_target, child_rel)
            finally:
                if sub_target >= 0:
                    os.close(sub_target)
                if sub_src >= 0:
                    os.close(sub_src)
        elif stat.S_ISREG(st.st_mode):
            if _read_regular_bytes_nofollow(target_fd, name) != _read_regular_bytes_nofollow(src_fd, name):
                raise OSError(f"restored file differs: {child_rel}")


def check_settings_dirs(home: Path, pid: str) -> tuple[Path, Path]:
    """Return (plugin-settings, plugin-settings/<pid>), refusing symlinks or non-directories."""
    with _open_settings_dirs_fd(home, pid, create=False):
        pass
    root = home / "plugin-settings"
    return root, root / pid


def read_envelope(path: Path, *, dir_fd: int | None = None) -> dict:
    """Read a plugin settings envelope; a missing file is an empty one."""
    target = path.name if dir_fd is not None else path
    fd = -1
    try:
        fd = os.open(
            target,
            os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0),
            dir_fd=dir_fd,
        )
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"{path.name}: refusing a non-regular settings file")
        try:
            with os.fdopen(fd, "r", encoding="utf-8") as handle:
                fd = -1
                envelope = json.load(handle, parse_constant=_reject_json_constant)
            _assert_finite_json(envelope)
        except (UnicodeError, json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"{path.name}: unreadable settings ({type(exc).__name__})") from exc
    except FileNotFoundError:
        return {"version": SETTINGS_VERSION, "values": {}}
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"{path.name}: refusing a symlinked settings file") from exc
        raise ValueError(f"{path.name}: unreadable settings ({type(exc).__name__})") from exc
    finally:
        if fd >= 0:
            os.close(fd)
    if not isinstance(envelope, dict) or type(envelope.get("version")) is not int:
        raise ValueError(f"{path.name}: unrecognized settings envelope")
    if envelope["version"] != SETTINGS_VERSION:
        raise ValueError(f"{path.name}: unsupported settings version {envelope['version']}")
    if not isinstance(envelope.get("values"), dict):
        raise ValueError(f"{path.name}: unrecognized settings envelope")
    return envelope


def settings_drift(home: Path, plugin: dict) -> list[str]:
    """Names of declared keys whose saved value differs; raises ValueError if unreadable."""
    pid = plugin["id"]
    with _open_settings_dirs_fd(home, pid, create=False) as (_root_fd, target_fd):
        drift = []
        for sid, values in expand_settings(plugin["settings"]).items():
            current = (
                read_envelope(settings_path(home, pid, sid), dir_fd=target_fd)["values"]
                if target_fd >= 0
                else {}
            )
            drift.extend(
                f"{sid}.{key}" for key, value in values.items()
                if key not in current or not same_value(current[key], value)
            )
        return drift


def write_json_private(path: Path, data: dict, *, dir_fd: int | None = None) -> None:
    owns_fd = dir_fd is None
    if owns_fd:
        ensure_private_parent(path)
        dir_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    temp_name = None
    fd = -1
    try:
        for _ in range(8):
            candidate = f".{path.name}.{secrets.token_hex(6)}"
            try:
                fd = os.open(
                    candidate,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                    0o600,
                    dir_fd=dir_fd,
                )
                temp_name = candidate
                break
            except FileExistsError:
                continue
        if fd < 0 or temp_name is None:
            raise OSError(f"could not allocate temporary file for {path.name}")
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            os.fchmod(handle.fileno(), 0o600)
            json.dump(data, handle, allow_nan=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        temp_name = None
    finally:
        if fd >= 0:
            os.close(fd)
        if temp_name is not None:
            try:
                os.unlink(temp_name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
        if owns_fd:
            os.close(dir_fd)


def apply_settings(home: Path, plugin: dict) -> list[str]:
    """Merge only the declared keys into each settings envelope (atomic, 0600)."""
    pid = plugin["id"]
    with _open_settings_dirs_fd(home, pid, create=False) as (_root_fd, target_fd):
        pending = []
        for sid, values in expand_settings(plugin["settings"]).items():
            path = settings_path(home, pid, sid)
            envelope = (
                read_envelope(path, dir_fd=target_fd)
                if target_fd >= 0
                else {"version": SETTINGS_VERSION, "values": {}}
            )  # validates every file before any write
            if all(k in envelope["values"] and same_value(envelope["values"][k], v) for k, v in values.items()):
                continue
            pending.append((path, {**envelope, "values": {**envelope["values"], **values}}))
        if not pending:
            return []
        if target_fd >= 0:
            for path, envelope in pending:
                write_json_private(path, envelope, dir_fd=target_fd)
            return [path.name for path, _ in pending]
    with _open_settings_dirs_fd(home, pid, create=True) as (_c_root_fd, c_target_fd):
        for path, envelope in pending:
            write_json_private(path, envelope, dir_fd=c_target_fd)
    return [path.name for path, _ in pending]


def backup_settings(home: Path, pid: str) -> Path | None:
    """Copy plugin-settings/<pid> to a private durable state dir before `plugin remove` deletes it."""
    with _open_settings_dirs_fd(home, pid, create=False) as (_root_fd, source_fd):
        if source_fd < 0:
            return None
        with _open_settings_backup_root_fd() as (backup_root, backup_root_fd):
            backup_name = None
            for _ in range(8):
                candidate = f"{pid}-{secrets.token_hex(6)}"
                try:
                    os.mkdir(candidate, mode=0o700, dir_fd=backup_root_fd)
                    backup_name = candidate
                    break
                except FileExistsError:
                    continue
            if backup_name is None:
                raise OSError("could not allocate unique settings backup directory")
            backup = backup_root / backup_name
            backup_fd = -1
            dst_pid_fd = -1
            try:
                backup_fd = _open_dir_nofollow(backup_root_fd, backup_name)
                os.fchmod(backup_fd, 0o700)
                os.mkdir(pid, mode=0o700, dir_fd=backup_fd)
                dst_pid_fd = _open_dir_nofollow(backup_fd, pid)
                os.fchmod(dst_pid_fd, 0o700)
                _copytree_nofollow(source_fd, dst_pid_fd)
            except BaseException:
                shutil.rmtree(backup, ignore_errors=True)
                raise
            finally:
                if dst_pid_fd >= 0:
                    os.close(dst_pid_fd)
                if backup_fd >= 0:
                    os.close(backup_fd)
            return backup


def restore_settings(home: Path, pid: str, backup: Path) -> None:
    """Put a backup back atomically (staged beside the target, files renamed into place)."""
    source = backup / pid
    home_fd = -1
    root_fd = -1
    target_fd = -1
    source_fd = -1
    stage_fd = -1
    verify_fd = -1
    stage = None
    try:
        home_fd = os.open(home, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        root_fd = _open_or_create_private_dir(
            home_fd,
            "plugin-settings",
            f"{pid}: plugin-settings",
            tighten=False,
            symlink_msg=f"{pid}: plugin-settings is not a directory",
            not_dir_msg=f"{pid}: plugin-settings is not a directory",
        )
        try:
            target_fd = _open_dir_nofollow(root_fd, pid)
        except FileNotFoundError:
            target_fd = -1
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise ValueError(f"{pid}: plugin settings are not a directory") from exc
            raise
        source_fd = os.open(source, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
        stage_name = None
        for _ in range(8):
            candidate = f".{pid}.restore-{secrets.token_hex(6)}"
            try:
                os.mkdir(candidate, mode=0o700, dir_fd=root_fd)
                stage_name = candidate
                break
            except FileExistsError:
                continue
        if stage_name is None:
            raise OSError(f"could not allocate restore staging directory for {pid}")
        stage = home / "plugin-settings" / stage_name
        stage_fd = _open_dir_nofollow(root_fd, stage_name)
        os.fchmod(stage_fd, 0o700)
        _copytree_nofollow(source_fd, stage_fd)
        if target_fd < 0:
            os.replace(stage_name, pid, src_dir_fd=root_fd, dst_dir_fd=root_fd)
            stage = None
            verify_fd = _open_dir_nofollow(root_fd, pid)
        else:
            _merge_dir_nofollow(stage_fd, target_fd, pid)
            verify_fd = target_fd
            target_fd = -1
        _verify_restored_nofollow(source_fd, verify_fd)
    finally:
        if verify_fd >= 0:
            os.close(verify_fd)
        if stage_fd >= 0:
            os.close(stage_fd)
        if source_fd >= 0:
            os.close(source_fd)
        if target_fd >= 0:
            os.close(target_fd)
        if root_fd >= 0:
            os.close(root_fd)
        if home_fd >= 0:
            os.close(home_fd)
        if stage is not None:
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


def _restore_backup_record(receipt: dict, pid: str, prev_backup: str | None) -> None:
    backups = receipt.setdefault("settings_backups", {})
    if prev_backup is None:
        backups.pop(pid, None)
    else:
        backups[pid] = prev_backup


def record_backup_receipt(receipt: dict) -> None:
    """Persist the reconcile receipt before `remove` so the backup path survives a crash."""
    write_receipt(receipt_path(receipt["host"], "reconcile"), json.dumps(receipt, allow_nan=False) + "\n")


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
    prev_backup = None
    restored = False
    step = "plan"
    try:
        for command in commands:
            step = command[0]
            if action == "migrated" and step == "remove":
                step = "settings backup"
                # Paseo's remove deletes plugin-settings/<id>; fail closed before it runs.
                backup = backup_settings(home, pid)
                if backup is not None:
                    backups = receipt.setdefault("settings_backups", {})
                    prev_backup = backups.get(pid)
                    backups[pid] = str(backup)
                    record_backup_receipt(receipt)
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
        if backup is not None and step == "settings backup":
            # Remove never ran, so live settings are untouched; drop the unused backup.
            shutil.rmtree(backup, ignore_errors=True)
            _restore_backup_record(receipt, pid, prev_backup)
            backup = None
        elif backup is not None and not restored and step == "settings restore":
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
            _restore_backup_record(receipt, pid, prev_backup)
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
            if (
                action in ("migrated", "installed")
                and row.get("settings") is not None
                and row["state"] not in ("ok", "settings_drift")
            ):
                retained = (
                    "restored settings remain on disk"
                    if "plugin settings preserved" in detail
                    else "declared settings remain unapplied"
                )
                row["detail"] = "; ".join(filter(None, (
                    row["detail"],
                    f"WARNING: {row['id']} is {row['state']} (daemon status {row['actual']['status']}) "
                    f"after {action} with declared settings; {retained}",
                )))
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


def state_base() -> Path:
    raw = os.environ.get("XDG_STATE_HOME", "").strip()
    if raw and os.path.isabs(raw):
        return Path(raw)
    return Path.home() / ".local/state"


def state_dir() -> Path:
    return state_base() / "djbclark-ade" / "paseo-plugins"


@contextmanager
def _open_settings_backup_root_fd():
    """Open or create djbclark-ade/paseo-plugins/settings-backup via dir_fd + O_NOFOLLOW and fchmod 0700."""
    base = state_base()
    if not base.exists():
        ensure_private_parent(base / "placeholder")
    cur_fd = os.open(base, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    check = base
    try:
        for part in ("djbclark-ade", "paseo-plugins", "settings-backup"):
            check = check / part
            next_fd = _open_or_create_private_dir(cur_fd, part, f"backup directory: {check}")
            old_fd, cur_fd = cur_fd, next_fd
            os.close(old_fd)
        yield check, cur_fd
    finally:
        if cur_fd >= 0:
            os.close(cur_fd)


def settings_backup_root() -> Path:
    with _open_settings_backup_root_fd() as (root, _root_fd):
        return root


def receipt_path(host: str, mode: str) -> Path:
    return state_dir() / f"receipt-{host}.{mode}.json"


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
        or not isinstance(prior.get("settings_backups", {}), dict)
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
                write_receipt(path, json.dumps(prior, allow_nan=False) + "\n")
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
                _assert_finite_json(prior["mutation_summary"])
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
            receipt["settings_backups"].update(prior.get("settings_backups", {}))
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
    output = json.dumps(receipt, allow_nan=False) + "\n"
    try:
        if path is not None:
            write_receipt(path, output)
    except OSError as exc:
        print(f"Cannot write Paseo plugin receipt: {exc}", file=sys.stderr)
        receipt.update(ok=False, error=str(exc))
        print(json.dumps(receipt, allow_nan=False))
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
        "settings_backups": {},
    }
    clear_restart(receipt)
    try:
        with receipt_lock(path) if mutate else nullcontext():
            return run_host(args, manifest, receipt, home, path, mutate, dry_run)
    except OSError as exc:
        receipt["error"] = str(exc)
        return emit_receipt(receipt, None, [], str(exc))
