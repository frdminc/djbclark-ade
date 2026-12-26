"""ade_cursor_trust: narrow Cursor workspace trust to owned folders (issue #1852).

Writes and validates Cursor CLI's per-workspace trust marker
(`<CURSOR_DATA_DIR|~/.cursor>/projects/<slug>/.workspace-trusted`) atomically,
failing closed on unknown/corrupt marker formats and refusing `$HOME`, `/`,
container roots (`~/src`, `~/ops`), paths outside allowed roots, and third-party
git repositories.

Also provides a read-only Paseo config doctor check verifying that no `cursor`
provider command carries the global `--trust` flag (key names only; never prints
config values). See `docs/model-routing.md` section B4b.
"""
from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import tempfile
from typing import Any
from urllib.parse import urlparse

MARKER_NAME = ".workspace-trusted"
MAX_MARKER_BYTES = 64 * 1024
MAX_PASEO_CONFIG_BYTES = 2 * 1024 * 1024
KNOWN_MARKER_KEYS = frozenset({"trustedAt", "workspacePath", "trustMethod", "sourceWorkspacePath"})
OWNED_GITHUB_OWNERS = frozenset({"djbclark", "frdminc"})
OWNED_FORGEJO_OWNERS = frozenset({"djbclark"})
DEFAULT_ROOT_NAMES = ("src", "ops")
EXTRA_ROOTS_ENV = "ADE_CURSOR_TRUST_ROOTS"
PROVIDER_KEY_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
SCP_REMOTE_RE = re.compile(r"^(?:[^/@\s]+@)?([^:/\s]+):(.+)$")
GH_SEG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
GIT_LOCATION_VARS = (
    "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_IMPLICIT_WORK_TREE", "GIT_PREFIX", "GIT_NAMESPACE",
    "GIT_GRAFT_FILE", "GIT_SHALLOW_FILE", "GIT_REPLACE_REF_BASE", "GIT_NO_REPLACE_OBJECTS",
)


class CursorTrustError(Exception):
    """Base fail-closed error for Cursor trust operations."""

    exit_code: int = 2


class RefusalError(CursorTrustError):
    """Refused target path or policy violation."""


class FormatError(CursorTrustError):
    """Unknown, corrupt, or unsafe marker or config format."""


def _resolve_home(home: Path | None = None) -> Path:
    if home is not None:
        return Path(os.path.realpath(str(home)))
    env_home = os.environ.get("HOME", "").strip()
    if env_home:
        return Path(os.path.realpath(env_home))
    return Path(os.path.realpath(str(Path.home())))


def _expand_for_home(raw: str | Path, home: Path) -> Path:
    text = str(raw)
    if not text or "\x00" in text or any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise RefusalError("path is empty or contains control characters")
    if text == "~":
        return home
    if text.startswith("~/"):
        return home / text[2:]
    return Path(text)


def resolve_cursor_data_dir(
    *,
    home: Path | None = None,
    cursor_data_dir: Path | None = None,
) -> Path:
    """Resolve Cursor's data directory (`CURSOR_DATA_DIR` when `home` is default, else `<home>/.cursor`)."""
    if cursor_data_dir is not None:
        return Path(cursor_data_dir)
    if home is None:
        env_dir = os.environ.get("CURSOR_DATA_DIR", "").strip()
        if env_dir:
            return _expand_for_home(env_dir, _resolve_home(None))
    return _resolve_home(home) / ".cursor"


def resolve_paseo_home(
    *,
    home: Path | None = None,
    paseo_home: Path | None = None,
) -> Path:
    """Resolve Paseo's config directory (`PASEO_HOME` when `home` is default, else `<home>/.paseo`)."""
    if paseo_home is not None:
        return Path(paseo_home)
    if home is not None:
        return _resolve_home(home) / ".paseo"
    env_dir = os.environ.get("PASEO_HOME", "").strip()
    if env_dir:
        return _expand_for_home(env_dir, _resolve_home(None))
    return _resolve_home(None) / ".paseo"


def workspace_slug(path: str | Path) -> str:
    """Exact Cursor CLI project slug (`../utils/dist/workspace-paths.js:r_`)."""
    raw = str(path)
    slug = re.sub(r"[^a-zA-Z0-9]", "-", raw)
    slug = re.sub(r"-+", "-", slug).strip("-")
    if not slug:
        raise RefusalError("workspace path produces an empty project slug")
    return slug


def _path_depth(path: Path) -> int:
    return len([part for part in path.parts if part not in ("/", "")])


def is_non_inheriting_ancestor(path: Path, home: Path) -> bool:
    """Match Cursor CLI `approval.tsx:C(dir)`: exclude `$HOME`, its ancestors, and depth < 3."""
    p = Path(os.path.realpath(str(path)))
    h = Path(os.path.realpath(str(home)))
    return p == h or p in h.parents or _path_depth(p) < 3


def allowed_roots(
    *,
    home: Path | None = None,
    worktree_roots: Sequence[Path | str] | None = None,
) -> tuple[Path, ...]:
    """Return canonical allowed parent roots (`~/src`, `~/ops`, plus optional worktree roots)."""
    h = _resolve_home(home)
    candidates: list[Path] = [h / name for name in DEFAULT_ROOT_NAMES]
    extras: list[str | Path] = []
    if worktree_roots is not None:
        extras.extend(worktree_roots)
    else:
        raw_env = os.environ.get(EXTRA_ROOTS_ENV, "").strip()
        if raw_env:
            extras.extend(part for part in raw_env.split(os.pathsep) if part.strip())
    for item in extras:
        expanded = _expand_for_home(item, h)
        if not expanded.is_absolute():
            raise RefusalError(f"worktree root must be absolute: {item!r}")
        resolved = Path(os.path.realpath(str(expanded)))
        if resolved == Path("/") or resolved == h or resolved in h.parents:
            raise RefusalError(f"worktree root cannot be /, home, or an ancestor of home: {resolved}")
        if _path_depth(resolved) < 2:
            raise RefusalError(f"worktree root is too shallow (depth < 2): {resolved}")
        candidates.append(resolved)
    deduped: list[Path] = []
    seen: set[Path] = set()
    for root in candidates:
        resolved = Path(os.path.realpath(str(root)))
        if resolved not in seen:
            seen.add(resolved)
            deduped.append(resolved)
    return tuple(deduped)


def classify_origin_url(url: str) -> str:
    """Classify a git remote URL as `'owned'`, `'third-party'`, or `'local'`."""
    u = (url or "").strip()
    if not u:
        return "local"
    host: str | None = None
    path = ""
    if "://" in u:
        parsed = urlparse(u)
        scheme = parsed.scheme.lower()
        if scheme == "file":
            return "local"
        if scheme not in ("http", "https", "ssh", "git"):
            return "third-party"
        host = parsed.hostname
        path = parsed.path
    elif not u.startswith(("/", ".", "~")) and SCP_REMOTE_RE.match(u):
        m = SCP_REMOTE_RE.match(u)
        assert m is not None
        host, path = m.group(1), m.group(2)
    else:
        return "local"

    if not host:
        return "third-party"
    host_l = host.lower()
    parts = [seg for seg in path.strip("/").split("/") if seg]
    if len(parts) != 2:
        return "third-party"
    owner, repo = parts[0], parts[1]
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not GH_SEG_RE.match(owner) or not GH_SEG_RE.match(repo):
        return "third-party"
    if host_l == "github.com" and owner.lower() in OWNED_GITHUB_OWNERS:
        return "owned"
    if host_l == "forgejo.mit.edu" and owner.lower() in OWNED_FORGEJO_OWNERS:
        return "owned"
    return "third-party"


def git_origin_url(path: Path) -> str | None:
    """Return `origin` remote URL for `path` if it is inside a git checkout, else None."""
    env = {k: v for k, v in os.environ.items() if k not in GIT_LOCATION_VARS}
    env["GIT_TERMINAL_PROMPT"] = "0"
    try:
        proc = subprocess.run(
            ["git", "-C", str(path), "remote", "get-url", "origin"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            env=env,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip() or None


def validate_mark_path(
    raw_path: str | Path,
    *,
    home: Path | None = None,
    worktree_roots: Sequence[Path | str] | None = None,
    origin_url: str | None = None,
    check_git_origin: bool = True,
) -> Path:
    """Canonicalize and validate a directory that may be marked trusted for Cursor."""
    h = _resolve_home(home)
    expanded = _expand_for_home(raw_path, h)
    resolved = Path(os.path.realpath(str(expanded)))
    if resolved == Path("/"):
        raise RefusalError("refusing to trust root directory '/'")
    if resolved == h or resolved in h.parents:
        raise RefusalError(f"refusing to trust home directory or its ancestor: {resolved}")
    if not resolved.exists() or not resolved.is_dir():
        raise RefusalError(f"target directory does not exist: {resolved}")
    roots = allowed_roots(home=h, worktree_roots=worktree_roots)
    if resolved in roots:
        raise RefusalError(
            f"refusing to trust container root {resolved} itself (would inherit to every folder inside)"
        )
    if not any(root in resolved.parents for root in roots):
        allowed_str = ", ".join(str(r) for r in roots)
        raise RefusalError(f"refusing path outside allowed roots ({allowed_str}): {resolved}")
    if _path_depth(resolved) < 3:
        raise RefusalError(f"refusing shallow path (depth < 3): {resolved}")
    url = origin_url if origin_url is not None else (git_origin_url(resolved) if check_git_origin else None)
    if url is not None and classify_origin_url(url) == "third-party":
        raise RefusalError(f"refusing third-party git repository: {resolved}")
    return resolved


def _ensure_not_symlink_dir(path: Path, label: str) -> None:
    if not os.path.lexists(path):
        return
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise FormatError(f"cannot stat {label} ({path}): {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise FormatError(f"refusing symlink for {label}: {path}")
    if not stat.S_ISDIR(st.st_mode):
        raise FormatError(f"expected directory for {label}: {path}")


def read_marker(marker_path: Path) -> dict[str, str]:
    """Read and strictly validate a `.workspace-trusted` JSON marker; fail closed on unknown format."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(marker_path, flags)
    except OSError as exc:
        raise FormatError(f"cannot safely open trust marker {marker_path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FormatError(f"trust marker is not a regular file: {marker_path}")
        if st.st_size == 0 or st.st_size > MAX_MARKER_BYTES:
            raise FormatError(f"trust marker has invalid size ({st.st_size} bytes): {marker_path}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(MAX_MARKER_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > MAX_MARKER_BYTES:
        raise FormatError(f"trust marker exceeds size limit: {marker_path}")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise FormatError(f"trust marker is not valid UTF-8 JSON ({marker_path}): {type(exc).__name__}") from exc
    if not isinstance(data, dict):
        raise FormatError(f"trust marker JSON must be an object: {marker_path}")
    unknown = sorted(set(data) - KNOWN_MARKER_KEYS)
    if unknown:
        raise FormatError(f"trust marker has unknown key(s) {unknown}: {marker_path}")
    trusted_at = data.get("trustedAt")
    workspace_path = data.get("workspacePath")
    if not isinstance(trusted_at, str) or not trusted_at.strip():
        raise FormatError(f"trust marker missing non-empty string 'trustedAt': {marker_path}")
    if not isinstance(workspace_path, str) or not workspace_path.startswith("/"):
        raise FormatError(f"trust marker missing absolute string 'workspacePath': {marker_path}")
    out: dict[str, str] = {"trustedAt": trusted_at, "workspacePath": workspace_path}
    for opt in ("trustMethod", "sourceWorkspacePath"):
        if opt in data:
            val = data[opt]
            if not isinstance(val, str) or not val.strip():
                raise FormatError(f"trust marker field {opt!r} must be a non-empty string: {marker_path}")
            if opt == "sourceWorkspacePath" and not val.startswith("/"):
                raise FormatError(f"trust marker field {opt!r} must be an absolute path: {marker_path}")
            out[opt] = val
    return out


def _atomic_write_json(target: Path, payload: Mapping[str, str]) -> None:
    parent = target.parent
    body = json.dumps(payload, indent=2).encode("utf-8")
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=parent,
            prefix=f"{MARKER_NAME}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = fh.name
            fh.write(body)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, target)
        tmp_path = None
        try:
            dir_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def mark(
    raw_path: str | Path,
    *,
    home: Path | None = None,
    cursor_data_dir: Path | None = None,
    worktree_roots: Sequence[Path | str] | None = None,
    origin_url: str | None = None,
    check_git_origin: bool = True,
    now_iso: str | None = None,
) -> dict[str, Any]:
    """Mark one owned folder trusted atomically; fail closed on refusal or unknown marker format."""
    resolved = validate_mark_path(
        raw_path,
        home=home,
        worktree_roots=worktree_roots,
        origin_url=origin_url,
        check_git_origin=check_git_origin,
    )
    data_dir = resolve_cursor_data_dir(home=home, cursor_data_dir=cursor_data_dir)
    projects_dir = data_dir / "projects"
    slug = workspace_slug(resolved)
    proj_dir = projects_dir / slug
    marker = proj_dir / MARKER_NAME

    _ensure_not_symlink_dir(data_dir, "Cursor data dir")
    _ensure_not_symlink_dir(projects_dir, "Cursor projects dir")
    _ensure_not_symlink_dir(proj_dir, "Cursor project entry dir")

    if os.path.lexists(marker):
        existing = read_marker(marker)
        if existing["workspacePath"] != str(resolved):
            raise FormatError(
                f"trust marker slug collision at {marker}: existing marker points to a different workspace"
            )
        return {
            "action": "already-trusted",
            "workspacePath": str(resolved),
            "slug": slug,
            "marker": str(marker),
            "trustedAt": existing["trustedAt"],
        }

    data_dir.mkdir(parents=True, exist_ok=True)
    _ensure_not_symlink_dir(data_dir, "Cursor data dir")
    projects_dir.mkdir(exist_ok=True)
    _ensure_not_symlink_dir(projects_dir, "Cursor projects dir")
    proj_dir.mkdir(exist_ok=True)
    _ensure_not_symlink_dir(proj_dir, "Cursor project entry dir")

    ts = now_iso or datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    payload = {
        "trustedAt": ts,
        "workspacePath": str(resolved),
        "trustMethod": "cli-flag",
    }
    _atomic_write_json(marker, payload)
    return {
        "action": "marked",
        "workspacePath": str(resolved),
        "slug": slug,
        "marker": str(marker),
        "trustedAt": ts,
    }


def check(
    raw_path: str | Path,
    *,
    home: Path | None = None,
    cursor_data_dir: Path | None = None,
) -> dict[str, Any]:
    """Check whether `raw_path` is trusted (directly or via valid Cursor parent inheritance)."""
    h = _resolve_home(home)
    expanded = _expand_for_home(raw_path, h)
    resolved = Path(os.path.realpath(str(expanded)))
    data_dir = resolve_cursor_data_dir(home=home, cursor_data_dir=cursor_data_dir)
    projects_dir = data_dir / "projects"

    _ensure_not_symlink_dir(data_dir, "Cursor data dir")
    _ensure_not_symlink_dir(projects_dir, "Cursor projects dir")

    slug = workspace_slug(resolved) if resolved != Path("/") else ""
    direct = (projects_dir / slug / MARKER_NAME) if slug else None
    if not projects_dir.exists():
        return {
            "trusted": False,
            "workspacePath": str(resolved),
            "via": None,
            "marker": str(direct) if direct is not None else None,
        }

    if direct is not None and os.path.lexists(direct):
        _ensure_not_symlink_dir(projects_dir / slug, "Cursor project entry dir")
        rec = read_marker(direct)
        if rec["workspacePath"] != str(resolved):
            raise FormatError(f"trust marker slug collision at {direct}: workspacePath mismatch")
        return {
            "trusted": True,
            "workspacePath": str(resolved),
            "via": "direct",
            "marker": str(direct),
            "trustedAt": rec["trustedAt"],
        }

    for anc in resolved.parents:
        if is_non_inheriting_ancestor(anc, h):
            continue
        anc_slug = workspace_slug(anc)
        anc_marker = projects_dir / anc_slug / MARKER_NAME
        if os.path.lexists(anc_marker):
            _ensure_not_symlink_dir(projects_dir / anc_slug, "Cursor project entry dir")
            rec = read_marker(anc_marker)
            if rec["workspacePath"] != str(anc):
                raise FormatError(f"ancestor trust marker slug collision at {anc_marker}: workspacePath mismatch")
            return {
                "trusted": True,
                "workspacePath": str(resolved),
                "via": "inherited",
                "trustedBy": str(anc),
                "marker": str(anc_marker),
                "trustedAt": rec["trustedAt"],
            }

    return {
        "trusted": False,
        "workspacePath": str(resolved),
        "via": None,
        "marker": str(direct) if direct is not None else None,
    }


def list_trusted(
    *,
    home: Path | None = None,
    cursor_data_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """List every validated `.workspace-trusted` entry under `<cursor_data_dir>/projects`; fail closed on drift."""
    data_dir = resolve_cursor_data_dir(home=home, cursor_data_dir=cursor_data_dir)
    projects_dir = data_dir / "projects"
    _ensure_not_symlink_dir(data_dir, "Cursor data dir")
    _ensure_not_symlink_dir(projects_dir, "Cursor projects dir")
    if not projects_dir.exists():
        return []
    entries: list[dict[str, Any]] = []
    for child in sorted(projects_dir.iterdir(), key=lambda p: p.name):
        if child.is_symlink() or not child.is_dir():
            continue
        marker = child / MARKER_NAME
        if not os.path.lexists(marker):
            continue
        rec = read_marker(marker)
        entries.append({
            "slug": child.name,
            "workspacePath": rec["workspacePath"],
            "trustedAt": rec["trustedAt"],
            "trustMethod": rec.get("trustMethod"),
            "marker": str(marker),
        })
    return entries


def _read_paseo_config(config_file: Path) -> tuple[dict[str, Any] | None, str | None]:
    """Read Paseo config safely without ever echoing file contents or values in errors."""
    if not os.path.lexists(config_file):
        return None, None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(config_file, flags)
    except OSError:
        return None, "Paseo config.json is unreadable or is a symlink"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "Paseo config.json is not a regular file"
        if st.st_size > MAX_PASEO_CONFIG_BYTES:
            return None, "Paseo config.json exceeds size limit"
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(MAX_PASEO_CONFIG_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > MAX_PASEO_CONFIG_BYTES:
        return None, "Paseo config.json exceeds size limit"
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None, "Paseo config.json is not valid JSON"
    if not isinstance(data, dict):
        return None, "Paseo config.json root is not a JSON object"
    return data, None


def _is_cursor_provider_entry(key: str, providers: Mapping[str, Any]) -> bool:
    cur = key.strip().lower()
    seen: set[str] = set()
    lower_map = {
        str(k).strip().lower(): v
        for k, v in providers.items()
        if isinstance(k, str) and isinstance(v, dict)
    }
    for _ in range(8):
        if not cur or cur in seen:
            return False
        seen.add(cur)
        if cur == "cursor":
            return True
        entry = lower_map.get(cur)
        if not isinstance(entry, dict):
            return False
        ptype = entry.get("type")
        if isinstance(ptype, str) and ptype.strip().lower() == "cursor":
            return True
        ext = entry.get("extends")
        if not isinstance(ext, str) or not ext.strip():
            return False
        cur = ext.strip().lower()
    return False


def is_cursor_provider(
    provider_spec: str | None,
    *,
    home: Path | None = None,
    paseo_home: Path | None = None,
) -> bool:
    """True when `provider_spec` targets native Paseo `cursor` or a profile extending it."""
    head = (provider_spec or "").partition("/")[0].strip().lower()
    if not head:
        return False
    if head == "cursor":
        return True
    pdir = resolve_paseo_home(home=home, paseo_home=paseo_home)
    data, err = _read_paseo_config(pdir / "config.json")
    if err or not isinstance(data, dict):
        return False
    agents = data.get("agents")
    providers = agents.get("providers") if isinstance(agents, dict) else None
    if not isinstance(providers, dict):
        return False
    return _is_cursor_provider_entry(head, providers)


def _tokens_have_trust_flag(raw: Any) -> tuple[bool, bool]:
    """Return `(has_trust_flag, malformed)` without exposing raw values."""
    if raw is None:
        return False, False
    tokens: list[str]
    if isinstance(raw, list):
        if not all(isinstance(x, str) for x in raw):
            return False, True
        tokens = raw
    elif isinstance(raw, str):
        try:
            tokens = shlex.split(raw)
        except ValueError:
            tokens = raw.split()
    else:
        return False, True
    for tok in tokens:
        if tok == "--trust" or tok.startswith("--trust="):
            return True, False
    return False, False


def _safe_provider_key(raw_key: str) -> str:
    return raw_key if PROVIDER_KEY_RE.fullmatch(raw_key) else "<invalid-provider-key>"


def check_paseo_cursor_config(
    *,
    home: Path | None = None,
    paseo_home: Path | None = None,
    cursor_data_dir: Path | None = None,
) -> dict[str, Any]:
    """Check Paseo `cursor` provider config for `--trust` and check Cursor marker format drift.

    Reads Paseo config key names only; never prints or returns config values.
    """
    pdir = resolve_paseo_home(home=home, paseo_home=paseo_home)
    config_file = pdir / "config.json"
    data, cfg_err = _read_paseo_config(config_file)
    if cfg_err is not None:
        return {
            "status": "error",
            "checked_keys": [],
            "flagged_keys": [],
            "malformed_keys": [],
            "marker_count": 0,
            "invalid_marker_count": 0,
            "detail": cfg_err,
        }

    checked_keys: list[str] = []
    flagged_keys: list[str] = []
    malformed_keys: list[str] = []

    if isinstance(data, dict):
        agents = data.get("agents")
        providers = agents.get("providers") if isinstance(agents, dict) else None
        if isinstance(providers, dict):
            for raw_key in sorted(providers):
                if not isinstance(raw_key, str):
                    continue
                entry = providers.get(raw_key)
                if not isinstance(entry, dict):
                    continue
                if not _is_cursor_provider_entry(raw_key, providers):
                    continue
                safe_key = _safe_provider_key(raw_key)
                base_key = f"agents.providers.{safe_key}"
                checked_keys.append(base_key)
                for field in ("command", "args"):
                    if field not in entry:
                        continue
                    has_trust, malformed = _tokens_have_trust_flag(entry.get(field))
                    key_path = f"{base_key}.{field}"
                    if malformed:
                        malformed_keys.append(key_path)
                    elif has_trust:
                        flagged_keys.append(key_path)

    marker_count = 0
    invalid_marker_count = 0
    marker_dir_error: str | None = None
    data_dir = resolve_cursor_data_dir(home=home, cursor_data_dir=cursor_data_dir)
    projects_dir = data_dir / "projects"
    try:
        _ensure_not_symlink_dir(data_dir, "Cursor data dir")
        _ensure_not_symlink_dir(projects_dir, "Cursor projects dir")
    except FormatError as exc:
        marker_dir_error = str(exc)
    else:
        if projects_dir.exists():
            for child in sorted(projects_dir.iterdir(), key=lambda p: p.name):
                if child.is_symlink() or not child.is_dir():
                    continue
                marker = child / MARKER_NAME
                if not os.path.lexists(marker):
                    continue
                marker_count += 1
                try:
                    read_marker(marker)
                except FormatError:
                    invalid_marker_count += 1

    if marker_dir_error is not None:
        return {
            "status": "error",
            "checked_keys": checked_keys,
            "flagged_keys": flagged_keys,
            "malformed_keys": malformed_keys,
            "marker_count": marker_count,
            "invalid_marker_count": invalid_marker_count,
            "detail": marker_dir_error,
        }

    if not checked_keys and marker_count == 0 and data is None:
        return {
            "status": "not-configured",
            "checked_keys": [],
            "flagged_keys": [],
            "malformed_keys": [],
            "marker_count": 0,
            "invalid_marker_count": 0,
            "detail": "Paseo config.json absent and no Cursor trust markers present",
        }

    if not checked_keys and marker_count == 0:
        return {
            "status": "not-configured",
            "checked_keys": [],
            "flagged_keys": [],
            "malformed_keys": [],
            "marker_count": 0,
            "invalid_marker_count": 0,
            "detail": "no cursor provider key in Paseo config.json and no Cursor trust markers present",
        }

    problems: list[str] = []
    if flagged_keys:
        problems.append(
            f"forbidden global --trust flag present at {', '.join(flagged_keys)} "
            "(drop --trust and trust owned folders with bin/ade-cursor-trust mark)"
        )
    if malformed_keys:
        problems.append(f"malformed provider command/args type at {', '.join(malformed_keys)}")
    if invalid_marker_count:
        problems.append(
            f"{invalid_marker_count} of {marker_count} Cursor .workspace-trusted marker(s) have unknown/corrupt format"
        )
    if problems:
        return {
            "status": "flagged" if (flagged_keys and not malformed_keys and not invalid_marker_count) else "error",
            "checked_keys": checked_keys,
            "flagged_keys": flagged_keys,
            "malformed_keys": malformed_keys,
            "marker_count": marker_count,
            "invalid_marker_count": invalid_marker_count,
            "detail": "; ".join(problems),
        }

    parts: list[str] = []
    if checked_keys:
        parts.append(f"no --trust in {', '.join(checked_keys)}")
    if marker_count:
        parts.append(f"{marker_count} valid .workspace-trusted marker(s)")
    return {
        "status": "ok",
        "checked_keys": checked_keys,
        "flagged_keys": [],
        "malformed_keys": [],
        "marker_count": marker_count,
        "invalid_marker_count": 0,
        "detail": "; ".join(parts),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="ade-cursor-trust",
        description="Mark, check, list, and audit narrowed Cursor CLI workspace trust markers.",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--json", action="store_true", help="emit JSON output")
        p.add_argument("--home", type=Path, default=None, help="override HOME directory (tests)")
        p.add_argument("--cursor-data-dir", type=Path, default=None, help="override CURSOR_DATA_DIR (tests)")

    p_mark = sub.add_parser("mark", help="mark one owned directory trusted for Cursor CLI")
    p_mark.add_argument("path", help="directory to mark trusted (must be strictly inside ~/src, ~/ops, or a worktree root)")
    add_common(p_mark)

    p_check = sub.add_parser("check", help="check whether a directory is trusted for Cursor CLI")
    p_check.add_argument("path", help="directory to check")
    add_common(p_check)

    p_list = sub.add_parser("list", help="list trusted Cursor workspace markers")
    add_common(p_list)

    p_doc = sub.add_parser("doctor", help="check Paseo cursor provider config for --trust and marker format drift")
    add_common(p_doc)
    p_doc.add_argument("--paseo-home", type=Path, default=None, help="override PASEO_HOME directory (tests)")

    args = ap.parse_args(argv)
    try:
        if args.cmd == "mark":
            res = mark(args.path, home=args.home, cursor_data_dir=args.cursor_data_dir)
            if args.json:
                print(json.dumps(res, sort_keys=True))
            else:
                print(f"{res['action']}: {res['workspacePath']} ({res['marker']})")
            return 0
        if args.cmd == "check":
            res = check(args.path, home=args.home, cursor_data_dir=args.cursor_data_dir)
            if args.json:
                print(json.dumps(res, sort_keys=True))
            else:
                if res["trusted"]:
                    extra = f" via {res['via']}"
                    if res.get("trustedBy"):
                        extra += f" ({res['trustedBy']})"
                    print(f"trusted: {res['workspacePath']}{extra}")
                else:
                    print(f"untrusted: {res['workspacePath']}")
            return 0 if res["trusted"] else 1
        if args.cmd == "list":
            rows = list_trusted(home=args.home, cursor_data_dir=args.cursor_data_dir)
            if args.json:
                print(json.dumps(rows, sort_keys=True))
            else:
                for row in rows:
                    print(f"{row['workspacePath']}\t{row['trustedAt']}\t{row['slug']}")
            return 0
        if args.cmd == "doctor":
            res = check_paseo_cursor_config(
                home=args.home,
                paseo_home=args.paseo_home,
                cursor_data_dir=args.cursor_data_dir,
            )
            if args.json:
                print(json.dumps(res, sort_keys=True))
            else:
                print(f"{res['status']}: {res['detail']}")
            if res["status"] in ("ok", "not-configured"):
                return 0
            if res["status"] == "flagged":
                return 1
            return 2
    except CursorTrustError as exc:
        print(f"ade-cursor-trust: {exc}", file=sys.stderr)
        return exc.exit_code
    return 2


if __name__ == "__main__":
    sys.exit(main())
