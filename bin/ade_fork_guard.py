"""Shared fork-protection policy for ADE tool/plugin updaters.

Reads `config/forks.toml` (plus hard-coded owned GitHub namespaces and protected
forked runtimes) so every drop-in under `libexec/ade-updates.d/` enforces the
exact same never-overwrite-a-fork boundary.
"""
from __future__ import annotations

import os
import re
import signal
import subprocess
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_KILL_GRACE_SEC = 5.0
_REAP_POLL_SEC = 0.02


def _pgrp_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _wait_pgrp_gone(pgid: int, deadline: float) -> bool:
    while True:
        if not _pgrp_alive(pgid):
            return True
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            return False
        time.sleep(min(_REAP_POLL_SEC, rem))


def _close_proc_streams(proc: subprocess.Popen[str]) -> None:
    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def terminate_process_group(
    proc: subprocess.Popen[str],
    *,
    grace_sec: float = _KILL_GRACE_SEC,
) -> tuple[str, str]:
    pgid = proc.pid
    try:
        os.killpg(pgid, signal.SIGTERM)
    except (ProcessLookupError, OSError):
        try:
            proc.terminate()
        except OSError:
            pass

    term_deadline = time.monotonic() + grace_sec
    out = ""
    err = ""
    communicated = False
    try:
        rem = max(0.0, term_deadline - time.monotonic())
        out_r, err_r = proc.communicate(timeout=rem)
        out = out_r or ""
        err = err_r or ""
        communicated = True
        if _wait_pgrp_gone(pgid, term_deadline):
            return out, err
    except subprocess.TimeoutExpired:
        pass

    # Leader or surviving descendant in the process group is still alive -> SIGKILL the whole group.
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, OSError):
        try:
            proc.kill()
        except OSError:
            pass

    kill_deadline = time.monotonic() + grace_sec
    if not communicated:
        try:
            rem = max(0.0, kill_deadline - time.monotonic())
            out_r, err_r = proc.communicate(timeout=rem)
            out = out_r or out
            err = err_r or err
        except subprocess.TimeoutExpired:
            _close_proc_streams(proc)
            proc.poll()

    if not _wait_pgrp_gone(pgid, kill_deadline):
        note = f"warning: process group {pgid} still present after SIGKILL"
        err = f"{err}\n{note}".strip() if err else note
    return out, err


_terminate_pg = terminate_process_group


def run_safe(
    argv: list[str],
    *,
    input_text: str | None = None,
    env: dict[str, str] | None = None,
    cwd: Path | str | None = None,
    timeout: int = 240,
) -> subprocess.CompletedProcess[str]:
    """Run an argv list in its own process group with timeout/OSError isolation."""
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            cwd=cwd,
            start_new_session=True,
        )
    except OSError as exc:
        return subprocess.CompletedProcess(
            args=argv,
            returncode=127,
            stdout="",
            stderr=str(exc),
        )
    try:
        out, err = proc.communicate(input=input_text, timeout=timeout)
        return subprocess.CompletedProcess(
            args=argv,
            returncode=proc.returncode,
            stdout=out or "",
            stderr=err or "",
        )
    except subprocess.TimeoutExpired:
        out, err = _terminate_pg(proc)
        detail = f"timed out after {timeout}s"
        stderr = f"{err}\n{detail}".strip() if err else detail
        return subprocess.CompletedProcess(
            args=argv,
            returncode=124,
            stdout=out,
            stderr=stderr,
        )


def first_detail_line(proc: subprocess.CompletedProcess[str], limit: int = 240) -> str:
    text = (proc.stderr or proc.stdout or "").strip()
    lines = text.splitlines()
    return lines[0][:limit] if lines else f"exit {proc.returncode}"

OWNED_GITHUB_ORGS = frozenset({"djbclark", "frdminc"})
PROTECTED_APP_IDS = frozenset({"paseo", "@getpaseo/cli", "hermes", "hermes-agent"})
LOCAL_CLAUDE_MARKETPLACES = frozenset({"local", "djbclark-ade", "macroscope-local"})

_GITHUB_SSH_RE = re.compile(r"^(?:git@|ssh://git@)github\.com[:/](?P<owner>[^/]+)/(?P<repo>[^/\s#?]+?)(?:\.git)?/?$", re.I)
_GITHUB_GIT_PREFIX_RE = re.compile(r"^git:(?:https?://)?github\.com/(?P<owner>[^/]+)/(?P<repo>[^/\s#?]+?)(?:\.git)?(?:[#@].*)?$", re.I)
_GITHUB_SLUG_RE = re.compile(r"^(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+?)(?:\.git)?$")


@dataclass(frozen=True)
class ForkCatalog:
    """Normalized set of protected component IDs, catalog IDs, GitHub slugs, and npm packages."""

    component_ids: frozenset[str] = field(default_factory=frozenset)
    catalog_ids: frozenset[str] = field(default_factory=frozenset)
    github_slugs: frozenset[str] = field(default_factory=frozenset)
    owned_orgs: frozenset[str] = OWNED_GITHUB_ORGS
    protected_apps: frozenset[str] = PROTECTED_APP_IDS
    npm_packages: frozenset[str] = field(default_factory=frozenset)


def normalize_github_slug(value: str) -> str | None:
    """Extract lowercase `owner/repo` from a GitHub URL, git: ref, or owner/repo string."""
    raw = (value or "").strip()
    if not raw:
        return None
    for pat in (_GITHUB_GIT_PREFIX_RE, _GITHUB_SSH_RE):
        m = pat.match(raw)
        if m:
            return f"{m.group('owner').lower()}/{m.group('repo').lower()}"
    if "://" in raw:
        parsed = urlparse(raw)
        if (parsed.hostname or "").lower() == "github.com":
            parts = [p for p in parsed.path.strip("/").split("/") if p]
            if len(parts) >= 2:
                repo = parts[1][:-4] if parts[1].lower().endswith(".git") else parts[1]
                return f"{parts[0].lower()}/{repo.lower()}"
        return None
    if raw.lower().startswith("github.com/"):
        parts = [p for p in raw.split("/", 3)[1:] if p]
        if len(parts) >= 2:
            repo = parts[1].split("#", 1)[0].split("@", 1)[0]
            repo = repo[:-4] if repo.lower().endswith(".git") else repo
            return f"{parts[0].lower()}/{repo.lower()}"
        return None
    if not raw.startswith(("/", ".", "~", "npm:", "file:")):
        m = _GITHUB_SLUG_RE.match(raw)
        if m:
            return f"{m.group('owner').lower()}/{m.group('repo').lower()}"
    return None


def is_local_source(value: str) -> bool:
    """True when `value` points to a local filesystem path or file: URI."""
    raw = (value or "").strip()
    if not raw:
        return False
    return (
        raw.startswith(("/", "~/", "./", "../", "file:"))
        or raw in (".", "..", "~")
    )


def default_forks_toml(ade_root: Path | None = None) -> Path:
    env_override = os.environ.get("ADE_FORKS_TOML", "").strip()
    if env_override:
        return Path(env_override).expanduser()
    if ade_root is not None:
        return ade_root / "config" / "forks.toml"
    env_root = os.environ.get("ADE_ROOT", "").strip()
    if env_root:
        return Path(env_root).expanduser() / "config" / "forks.toml"
    return Path(__file__).resolve().parent.parent / "config" / "forks.toml"


def load_fork_catalog(path: Path | None = None) -> ForkCatalog:
    """Load `config/forks.toml`. Missing file raises FileNotFoundError (fail closed)."""
    target = path if path is not None else default_forks_toml()
    with target.open("rb") as fh:
        data = tomllib.load(fh)
    comp_ids: set[str] = set()
    cat_ids: set[str] = set()
    slugs: set[str] = set()
    npm_pkgs: set[str] = set()
    for comp in data.get("component") or []:
        if not isinstance(comp, dict):
            continue
        cid = str(comp.get("id") or "").strip().lower()
        if cid:
            comp_ids.add(cid)
        for item in comp.get("catalog_ids") or []:
            s = str(item or "").strip().lower()
            if s:
                cat_ids.add(s)
        if "npm_packages" in comp:
            raw_npm = comp["npm_packages"]
            if not isinstance(raw_npm, list):
                raise ValueError(
                    f"npm_packages must be a list for component {cid or '<unknown>'}"
                )
            for item in raw_npm:
                if not isinstance(item, str):
                    raise ValueError(
                        f"invalid npm_packages entry for component {cid or '<unknown>'}: {item!r}"
                    )
                pkg = _npm_pkg_name(item)
                if not pkg:
                    raise ValueError(
                        f"invalid npm_packages entry for component {cid or '<unknown>'}: {item!r}"
                    )
                npm_pkgs.add(pkg)
        for key in ("fork", "upstream"):
            slug = normalize_github_slug(str(comp.get(key) or ""))
            if slug:
                slugs.add(slug)
    return ForkCatalog(
        component_ids=frozenset(comp_ids),
        catalog_ids=frozenset(cat_ids),
        github_slugs=frozenset(slugs),
        npm_packages=frozenset(npm_pkgs),
    )


def _unparseable_npm_reason(raw: str) -> str:
    summary = " ".join(raw.split())[:120]
    return f"unparseable npm spec ({summary})" if summary else "unparseable npm spec"


def is_protected_app(name: str, catalog: ForkCatalog) -> tuple[bool, str]:
    raw = (name or "").strip().lower()
    if not raw:
        return True, "empty app/package spec"
    key = _npm_pkg_name(raw)
    if not key:
        return True, _unparseable_npm_reason(raw)
    candidates = (raw,) if key == raw else (raw, key)
    for candidate in candidates:
        if candidate in catalog.protected_apps:
            return True, f"protected fork/app ({candidate})"
        if (
            candidate in catalog.component_ids
            or candidate in catalog.catalog_ids
            or candidate in catalog.npm_packages
        ):
            return True, f"listed in config/forks.toml ({candidate})"
    return False, ""


def is_fork_git_source(source: str, catalog: ForkCatalog) -> tuple[bool, str]:
    raw = (source or "").strip()
    if not raw:
        return False, ""
    if is_local_source(raw):
        return True, "local path"
    slug = normalize_github_slug(raw)
    if slug:
        owner = slug.split("/", 1)[0]
        if owner in catalog.owned_orgs:
            return True, f"owned fork namespace ({owner}/*)"
        if slug in catalog.github_slugs:
            return True, f"matches config/forks.toml ({slug})"
    return False, ""


_NPM_PKG_NAME_RE = re.compile(r"^(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*\Z")
_NPM_VERSION_SPEC_RE = re.compile(r"^[a-z0-9*^~<>=|+. _-]+\Z")


def _npm_pkg_name(raw_pkg: str) -> str:
    """Return lowercase registry package name from an npm spec, or "" if unparseable.

    Accepts plain or `npm:`-prefixed registry package names with an optional simple
    `@<version-or-dist-tag>` specifier (preserving `@scope/name`). Rejects non-registry
    sources that npm accepts (tarball URLs/files, `npm:` aliases, `github:`/`git+` refs,
    GitHub `owner/repo` shorthand, `file:`/local paths) and malformed specs so callers
    can fail closed.
    """
    pkg = (raw_pkg or "").strip().lower()
    if pkg.startswith("npm:"):
        pkg = pkg[4:]
        if not pkg or pkg[0].isspace():
            return ""
    if not pkg:
        return ""

    if pkg.startswith("@"):
        scope, sep, rest = pkg.partition("/")
        if not sep or not rest:
            return ""
        name_part, at, version_spec = rest.partition("@")
        candidate = f"{scope}/{name_part}"
    else:
        candidate, at, version_spec = pkg.partition("@")

    if not _NPM_PKG_NAME_RE.fullmatch(candidate):
        return ""
    if ".." in candidate or ".tgz" in candidate or ".tar" in candidate:
        return ""

    if at:
        spec = version_spec.strip()
        if (
            not spec
            or ".." in spec
            or ".tgz" in spec
            or ".tar" in spec
            or not _NPM_VERSION_SPEC_RE.fullmatch(spec)
            or not any(c.isalnum() or c == "*" for c in spec)
        ):
            return ""

    return candidate


def is_pi_goal_source(source: str) -> bool:
    """True when a Pi package/extension source refers to `pi-goal` (npm, git, or local path)."""
    raw = (source or "").strip()
    if not raw:
        return False
    low = raw.lower()
    if low.startswith("npm:"):
        return _npm_pkg_name(raw) == "pi-goal"
    slug = normalize_github_slug(raw)
    if slug and slug.endswith("/pi-goal"):
        return True
    norm = raw.rstrip("/").lower()
    return norm.endswith("/pi-goal") or norm == "pi-goal"


def is_fork_pi_extension(source: str, catalog: ForkCatalog) -> tuple[bool, str]:
    raw = (source or "").strip()
    if not raw:
        return True, "empty source"
    if is_local_source(raw):
        return True, "local extension path"
    if raw.lower().startswith("npm:"):
        pkg = _npm_pkg_name(raw)
        if not pkg:
            return True, _unparseable_npm_reason(raw)
        if pkg.startswith(("@djbclark/", "@frdminc/")):
            return True, f"owned npm scope ({pkg})"
        if pkg in catalog.protected_apps:
            return True, f"protected fork/app ({pkg})"
        if pkg in catalog.component_ids or pkg in catalog.catalog_ids or pkg in catalog.npm_packages:
            return True, f"listed in config/forks.toml ({pkg})"
        return False, ""
    return is_fork_git_source(raw, catalog)


def load_paseo_protected_ids() -> frozenset[str]:
    """Read the bundled fleet policy even when the legacy catalog is overridden."""
    from ade_paseo_plugins import load_manifest

    manifest = Path(__file__).resolve().parent.parent / "config" / "paseo-plugins.toml"
    plugins = load_manifest(manifest.read_bytes())
    return frozenset(p["id"] for p in plugins if p["kind"] in ("ade", "owned") or p["fork"])


def is_fork_paseo_plugin(
    plugin: dict[str, Any], catalog: ForkCatalog, protected_ids: frozenset[str] | None = None,
) -> tuple[bool, str]:
    """Judge a Paseo plugin row (from `plugin ls --json` or `plugin update --all --check --json`)."""
    pid = str(plugin.get("id") or "").strip().lower()
    if pid in (load_paseo_protected_ids() if protected_ids is None else protected_ids):
        return True, f"protected by the Paseo fleet manifest ({pid})"
    if pid in catalog.component_ids or pid in catalog.catalog_ids or f"paseo-plugin-{pid}" in catalog.catalog_ids:
        return True, f"listed in config/forks.toml ({pid})"

    outcome = str(plugin.get("outcome") or "").strip().lower()
    if outcome == "local":
        return True, "local directory plugin"

    identity = (
        (plugin.get("current") or {}).get("identity")
        or (plugin.get("installation") or {}).get("identity")
        or {}
    )
    if isinstance(identity, dict):
        kind = str(identity.get("kind") or "").strip().lower()
        if kind == "directory":
            return True, "directory plugin"
        for field_name in ("remote", "url", "repo", "gitUrl", "path"):
            val = identity.get(field_name)
            if isinstance(val, str) and val.strip():
                is_fork, reason = is_fork_git_source(val, catalog)
                if is_fork:
                    return True, reason
        reg = identity.get("registry")
        if isinstance(reg, dict):
            reg_id = str(reg.get("id") or "").strip().lower()
            if reg_id:
                owner = reg_id.split("/", 1)[0]
                if owner in catalog.owned_orgs:
                    return True, f"owned registry namespace ({reg_id})"
                if reg_id in catalog.github_slugs:
                    return True, f"matches config/forks.toml ({reg_id})"

    for field_name in ("remote", "url", "repo", "gitUrl", "source"):
        val = plugin.get(field_name)
        if isinstance(val, str) and val.strip():
            is_fork, reason = is_fork_git_source(val, catalog)
            if is_fork:
                return True, reason

    return False, ""


def is_fork_claude_marketplace(name: str, meta: dict[str, Any], catalog: ForkCatalog) -> tuple[bool, str]:
    mname = (name or "").strip().lower()
    if mname in LOCAL_CLAUDE_MARKETPLACES:
        return True, f"local/owned Claude marketplace ({mname})"
    src = meta.get("source") if isinstance(meta, dict) else None
    if isinstance(src, dict):
        src_kind = str(src.get("source") or "").strip().lower()
        if src_kind in ("directory", "local", "path", "file"):
            return True, f"local directory marketplace ({mname})"
        for field_name in ("repo", "url", "path"):
            val = src.get(field_name)
            if isinstance(val, str) and val.strip():
                is_fork, reason = is_fork_git_source(val, catalog)
                if is_fork:
                    return True, reason
    return False, ""


def is_fork_claude_plugin(
    plugin_id: str,
    local_marketplaces: set[str] | frozenset[str],
    catalog: ForkCatalog,
) -> tuple[bool, str]:
    raw = (plugin_id or "").strip()
    if not raw:
        return True, "empty plugin id"
    name_part, _, market = raw.partition("@")
    m_lower = market.strip().lower()
    if m_lower and (m_lower in local_marketplaces or m_lower in LOCAL_CLAUDE_MARKETPLACES):
        return True, f"from local/fork marketplace ({m_lower})"
    p_lower = name_part.strip().lower()
    if p_lower in catalog.component_ids or p_lower in catalog.catalog_ids:
        return True, f"listed in config/forks.toml ({p_lower})"
    return False, ""
