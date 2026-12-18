"""Shared Stage 0 dual-read helpers for tendcf multi-site ops paths and legacy ~/ops (queue #123).

Implements the locked-in `frdminc/tendcf` #98 (PR #105, `f03cb9b0`) workspace contract
alongside legacy `~/ops/site-{public,private}-*` fallback for Stage 0 dual-read:

- Default ops root: `~/tendcf-ops` (overridable via `TENDCF_OPS_ROOT`).
- Deterministic matched site pair: `tendcf-private-<slug>` (required) <-> `tendcf-public-<slug>` (optional).
- Strict slug grammar: `^[a-z][a-z0-9]*(?:-[a-z0-9]+)*\\Z`, <= 64 chars, no `-wt` suffix, no legacy aliases.
- Pair-bound selector precedence: explicit `site_name` > `TENDCF_SITE` > `$XDG_CONFIG_HOME/tendcf/active-site`
  (when `XDG_CONFIG_HOME` is an absolute path, else `~/.config/tendcf/active-site`).
- Fail-closed: never globs a sole directory under `~/tendcf-ops`; invalid/malformed selectors or
  symlinked/case-mismatched/identity-mismatched site directories are rejected rather than guessed.
- `bgrun` dual-read: `~/.local/bin/bgrun`, `<TENDCF_OPS_ROOT>/tendcf-{public,private}-<slug>/bin/bgrun`,
  and legacy `<OPS_ROOT>/site-*/bin/bgrun` (plus `bg` where supported), anchored strictly to the
  configured installation roots.
- Touch ID / approval authority (`find_trusted_bgrun`) is strictly separate from general wrapper
  discovery (`find_bgrun`): it ignores caller env overrides (`OPS_ROOT`, `TENDCF_OPS_ROOT`,
  `TENDCF_SITE`, `XDG_CONFIG_HOME`) and trusts only fixed paths under `Path.home()`.

CLI usage (for shell callers such as `bin/skill-everywhere`; library module, no shebang):
  python3 bin/ade_ops_paths.py skill-roots            # print active private then site skills dirs
  python3 bin/ade_ops_paths.py managed-root-bases     # print tendcf ops root then legacy ops root
  python3 bin/ade_ops_paths.py find-bgrun [--include-bg]
  python3 bin/ade_ops_paths.py default-bm-store       # print active or legacy Basic Memory store
  python3 bin/ade_ops_paths.py merge-ledger PATH      # apply tab-delimited set/del deltas under flock
  python3 bin/ade_ops_paths.py ade-root [--root PATH]          # print the resolved ADE root (R1)
  python3 bin/ade_ops_paths.py ade-dev-checkout [--root PATH]  # print the git checkout ade-update links from (R2)

ADE root resolver (prep P1, docs/tendcf-module-readiness.md section 3.3, rules R1/R2): `ade_root()` is the tree
the ADE reads (explicit > `ADE_ROOT` > deprecated `SKILL_EVERYWHERE_ADE` > the nearest ancestor of this file that
holds `bin/ade-update` and `skills/` > `~/src/djbclark-ade`), valid for a read-only, non-git generation tree.
`ade_dev_checkout()` is the git working copy `ade-update` pulls and links from (explicit > `ADE_DEV_CHECKOUT` >
`ADE_ROOT` > `SKILL_EVERYWHERE_ADE` > `~/src/djbclark-ade` when it is a root, else self-location collapsed from a
linked worktree to its primary checkout, else `~/src/djbclark-ade`). `ade_path()` joins relative parts onto the root.

Python 3.9+ stdlib only.
"""
from __future__ import annotations

import errno
import fcntl
import os
import pwd
import re
import stat
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

sys.dont_write_bytecode = True

DEFAULT_TENDCF_OPS_ROOT_NAME = "tendcf-ops"
LEGACY_OPS_ROOT_NAME = "ops"
TENDCF_PRIVATE_PREFIX = "tendcf-private-"
TENDCF_PUBLIC_PREFIX = "tendcf-public-"
MAX_SLUG_LENGTH = 64
MAX_ACTIVE_SITE_BYTES = 4096
WORKTREE_SUFFIX = "-wt"

# Lowercase ASCII slug: `\Z` (not `$`) refuses a trailing newline.
SITE_SLUG_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z")
LEGACY_SITE_DIR_RE = re.compile(r"^site-[A-Za-z0-9][A-Za-z0-9._-]*\Z")
LEGACY_SITE_NAMES = (
    "site-private-djbclark",
    "site-private",
    "site-public-djbclark",
    "site-djbclark",
)
_HOME_PREFIXES = ("~/", "$HOME/", "${HOME}/")
_CLI_USAGE = (
    "usage: python3 bin/ade_ops_paths.py "
    "{skill-roots | managed-root-bases | find-bgrun [--include-bg] | default-bm-store | merge-ledger PATH"
    " | ade-root [--root PATH] | ade-dev-checkout [--root PATH]}\n"
)


class OpsPathError(ValueError):
    """Raised on invalid tendcf workspace slugs, config files, or paths."""


@dataclass(frozen=True)
class SitePair:
    """Resolved pair-bound tendcf site workspace under `ops_root`."""

    ops_root: Path
    slug: str
    private_dir: Path
    public_dir: Path | None


def _env_map(env: Mapping[str, str] | None) -> Mapping[str, str]:
    return os.environ if env is None else env


def _home_dir(env: Mapping[str, str], home: Path | None = None) -> Path:
    if home is not None:
        return home
    raw = env.get("HOME", "")
    if raw and "\x00" not in raw:
        candidate = Path(raw)
        if candidate.is_absolute():
            return candidate
    return Path.home()


def _expand_path(raw: str, env: Mapping[str, str], home: Path | None = None) -> Path:
    """Expand strictly `~` and `~/...` against `_home_dir`; reject `~otheruser`, `~//...`, and NUL."""
    if not isinstance(raw, str) or not raw:
        raise OpsPathError("path must not be empty")
    if "\x00" in raw:
        raise OpsPathError("path contains a NUL byte")
    if raw == "~":
        return _home_dir(env, home)
    if raw.startswith("~/"):
        rest = raw[2:]
        if not rest or rest.startswith("/"):
            raise OpsPathError(f"malformed tilde path: {raw!r}")
        return _home_dir(env, home) / rest
    if raw.startswith("~"):
        raise OpsPathError(f"unsupported tilde user expansion in path: {raw!r}")
    return Path(raw)


def validate_site_slug(slug: str, *, label: str = "site slug") -> str:
    """Validate `<site>` slug grammar (`^[a-z][a-z0-9]*(?:-[a-z0-9]+)*\\Z`, <=64 chars, no `-wt`)."""
    if not isinstance(slug, str) or not slug:
        raise OpsPathError(f"{label} must not be empty")
    if "\x00" in slug:
        raise OpsPathError(f"{label} contains a NUL byte")
    if len(slug) > MAX_SLUG_LENGTH:
        raise OpsPathError(f"{label} {slug!r} exceeds maximum length of {MAX_SLUG_LENGTH} characters")
    if not SITE_SLUG_RE.match(slug):
        raise OpsPathError(f"invalid {label} {slug!r}")
    if slug.endswith(WORKTREE_SUFFIX):
        raise OpsPathError(f"invalid {label} {slug!r}: suffix {WORKTREE_SUFFIX!r} is reserved for worktrees")
    return slug


def is_valid_site_slug(slug: str) -> bool:
    """Return True iff `slug` satisfies the locked-in tendcf site slug grammar."""
    try:
        validate_site_slug(slug)
        return True
    except OpsPathError:
        return False


def active_site_config_path(
    env: Mapping[str, str] | None = None,
    *,
    home: Path | None = None,
) -> Path:
    """XDG active-site file (`$XDG_CONFIG_HOME/tendcf/active-site` when absolute, else `~/.config/tendcf/active-site`)."""
    env_m = _env_map(env)
    raw = env_m.get("XDG_CONFIG_HOME", "")
    if raw and "\x00" not in raw:
        candidate = Path(raw)
        if candidate.is_absolute():
            return candidate / "tendcf" / "active-site"
    return _home_dir(env_m, home) / ".config" / "tendcf" / "active-site"


def read_active_site_file(path: Path) -> str | None:
    """Read a plain single-line non-symlink active-site file; return None if absent, raise OpsPathError if invalid."""
    try:
        is_link = path.is_symlink()
    except OSError as exc:
        raise OpsPathError(f"cannot inspect active-site config {path}: {exc}") from exc
    if is_link:
        raise OpsPathError(f"active-site config must not be a symlink: {path}")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
            raise OpsPathError(f"active-site config must not be a symlink: {path}") from exc
        raise OpsPathError(f"cannot read active-site config {path}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OpsPathError(f"active-site config must be a regular file: {path}")
        if st.st_size > MAX_ACTIVE_SITE_BYTES:
            raise OpsPathError(f"active-site config exceeds {MAX_ACTIVE_SITE_BYTES} bytes: {path}")
        fh = os.fdopen(fd, "rb")
    except OpsPathError:
        os.close(fd)
        raise
    except OSError as exc:
        os.close(fd)
        raise OpsPathError(f"cannot inspect active-site config {path}: {exc}") from exc
    except BaseException:
        os.close(fd)
        raise

    with fh:
        try:
            data = fh.read(MAX_ACTIVE_SITE_BYTES + 1)
        except OSError as exc:
            raise OpsPathError(f"cannot read active-site config {path}: {exc}") from exc

    if len(data) > MAX_ACTIVE_SITE_BYTES:
        raise OpsPathError(f"active-site config exceeds {MAX_ACTIVE_SITE_BYTES} bytes: {path}")
    if b"\x00" in data:
        raise OpsPathError(f"active-site config contains a NUL byte: {path}")
    try:
        raw = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise OpsPathError(f"active-site config is not valid UTF-8: {path}: {exc}") from exc

    normalized = raw.replace("\r\n", "\n")
    if "\r" in normalized:
        raise OpsPathError(f"active-site config contains bare CR characters: {path}")

    entries: list[str] = []
    for line in normalized.split("\n"):
        stripped = line.strip(" \t")
        if not stripped or stripped.startswith("#"):
            continue
        entries.append(stripped)

    if not entries:
        raise OpsPathError(f"active-site config has no site slug: {path}")
    if len(entries) > 1:
        raise OpsPathError(f"active-site config is ambiguous ({len(entries)} entries): {path}")
    return validate_site_slug(entries[0], label=f"site slug in {path}")


def tendcf_ops_root(
    env: Mapping[str, str] | None = None,
    *,
    ops_root: str | Path | None = None,
    home: Path | None = None,
) -> Path | None:
    """Resolve `ops_root` > `TENDCF_OPS_ROOT` > `~/tendcf-ops`. Returns None fail-closed if explicit override is invalid."""
    env_m = _env_map(env)
    if ops_root is not None:
        raw = str(ops_root)
        if not raw.strip():
            return None
    elif "TENDCF_OPS_ROOT" in env_m:
        raw = env_m["TENDCF_OPS_ROOT"]
        if not raw.strip():
            return None
    else:
        return _home_dir(env_m, home) / DEFAULT_TENDCF_OPS_ROOT_NAME

    try:
        expanded = _expand_path(raw, env_m, home)
    except OpsPathError:
        return None
    if not expanded.is_absolute():
        return None
    if ".." in expanded.parts:
        return None
    return expanded


def legacy_ops_root(
    env: Mapping[str, str] | None = None,
    *,
    home: Path | None = None,
) -> Path:
    """Legacy `~/ops` root (honors valid absolute/`~` `OPS_ROOT`, else `~/ops`)."""
    env_m = _env_map(env)
    raw = env_m.get("OPS_ROOT", "")
    if raw.strip():
        try:
            expanded = _expand_path(raw, env_m, home)
            if expanded.is_absolute() and ".." not in expanded.parts:
                return expanded
        except OpsPathError:
            pass
    return _home_dir(env_m, home) / LEGACY_OPS_ROOT_NAME


def active_site_slug(
    env: Mapping[str, str] | None = None,
    *,
    site_name: str | None = None,
    config_path: str | Path | None = None,
    home: Path | None = None,
) -> str | None:
    """Resolve active tendcf site slug with precedence `site_name` > `TENDCF_SITE` > XDG `active-site`.

    Fail-closed: an invalid or empty higher-precedence selector returns None without falling
    through, and a missing/malformed active-site file returns None (never globs `~/tendcf-ops`).
    """
    env_m = _env_map(env)
    if site_name is not None:
        try:
            return validate_site_slug(site_name, label="--site-name")
        except OpsPathError:
            return None

    if config_path is not None:
        raw_cfg = str(config_path)
        if not raw_cfg.strip():
            return None
        try:
            cfg = _expand_path(raw_cfg, env_m, home)
            return read_active_site_file(cfg)
        except OpsPathError:
            return None

    if "TENDCF_SITE" in env_m:
        raw_env = env_m["TENDCF_SITE"]
        if not raw_env:
            return None
        try:
            return validate_site_slug(raw_env, label="TENDCF_SITE")
        except OpsPathError:
            return None

    default_cfg = active_site_config_path(env_m, home=home)
    try:
        return read_active_site_file(default_cfg)
    except OpsPathError:
        return None


def _check_site_repo_dir(ops_root: Path, name: str, *, required: bool) -> Path | None:
    """Verify `<ops_root>/<name>` is an exact-case real directory inside `ops_root` (no symlinks).

    Enforces exact-case `scandir` lookup, `O_DIRECTORY | O_NOFOLLOW` descriptor open, `(st_dev, st_ino)`
    identity equality across lookup/open/resolve, and exact `(resolved.parent, resolved.name)` equality
    so a concurrent sibling symlink swap under the same parent cannot redirect one slug to another site.
    Assumes a stable local filesystem after return; sensitive consumers revalidate at point of use.
    """
    exact = None
    case_mismatch = None
    target_lower = name.lower()
    try:
        with os.scandir(ops_root) as it:
            for entry in it:
                if entry.name == name:
                    exact = entry
                    break
                if case_mismatch is None and entry.name.lower() == target_lower:
                    case_mismatch = entry
    except OSError as exc:
        raise OpsPathError(f"cannot read ops root {ops_root}: {exc}") from exc

    if exact is None:
        if case_mismatch is not None:
            raise OpsPathError(f"wrong directory casing for {name!r} under {ops_root}: found {case_mismatch.name!r}")
        if required:
            raise OpsPathError(f"required site repo not found: {ops_root / name}")
        return None

    candidate = Path(exact.path)
    try:
        is_link = exact.is_symlink()
        is_dir = exact.is_dir(follow_symlinks=False)
        entry_st = exact.stat(follow_symlinks=False)
    except OSError as exc:
        raise OpsPathError(f"cannot inspect site repo {candidate}: {exc}") from exc

    if is_link:
        raise OpsPathError(f"site repo must not be a symlink: {candidate}")
    if not is_dir:
        raise OpsPathError(f"site repo is not a directory: {candidate}")

    open_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    try:
        fd = os.open(candidate, open_flags)
        fd_st = os.fstat(fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
            raise OpsPathError(f"site repo must not be a symlink: {candidate}") from exc
        raise OpsPathError(f"cannot open site repo directory {candidate}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)

    if not stat.S_ISDIR(fd_st.st_mode):
        raise OpsPathError(f"site repo is not a directory: {candidate}")
    if (fd_st.st_dev, fd_st.st_ino) != (entry_st.st_dev, entry_st.st_ino):
        raise OpsPathError(f"site repo directory identity changed during lookup: {candidate}")

    try:
        resolved = candidate.resolve(strict=True)
        resolved_st = os.lstat(resolved)
    except (OSError, RuntimeError) as exc:
        raise OpsPathError(f"cannot resolve site repo {candidate}: {exc}") from exc
    if resolved.parent != ops_root or resolved.name != name:
        raise OpsPathError(f"site repo resolves to unexpected target under {ops_root}: {resolved}")
    if (resolved_st.st_dev, resolved_st.st_ino) != (fd_st.st_dev, fd_st.st_ino):
        raise OpsPathError(f"site repo resolved identity mismatch: {resolved}")
    return resolved


def resolve_tendcf_site_pair(
    env: Mapping[str, str] | None = None,
    *,
    site_name: str | None = None,
    ops_root: str | Path | None = None,
    config_path: str | Path | None = None,
    home: Path | None = None,
) -> SitePair | None:
    """Resolve the pair-bound `(tendcf-private-<slug>, tendcf-public-<slug>)` under `tendcf_ops_root`.

    Returns `SitePair` only when a valid selector is present and `<ops_root>/tendcf-private-<slug>`
    exists as an exact-case real non-symlink directory (and `<ops_root>/tendcf-public-<slug>`, if
    present, is likewise an exact-case real non-symlink directory). Returns None fail-closed otherwise.
    Never globs `ops_root`.
    """
    env_m = _env_map(env)
    root = tendcf_ops_root(env_m, ops_root=ops_root, home=home)
    if root is None:
        return None
    slug = active_site_slug(env_m, site_name=site_name, config_path=config_path, home=home)
    if slug is None:
        return None
    try:
        if not root.is_dir():
            return None
        resolved_root = root.resolve(strict=True)
        priv = _check_site_repo_dir(resolved_root, f"{TENDCF_PRIVATE_PREFIX}{slug}", required=True)
        assert priv is not None
        pub = _check_site_repo_dir(resolved_root, f"{TENDCF_PUBLIC_PREFIX}{slug}", required=False)
    except (OSError, RuntimeError, OpsPathError):
        return None
    return SitePair(ops_root=resolved_root, slug=slug, private_dir=priv, public_dir=pub)


def candidate_bgrun_paths(
    env: Mapping[str, str] | None = None,
    *,
    site_name: str | None = None,
    ops_root: str | Path | None = None,
    include_bg: bool = False,
    home: Path | None = None,
) -> list[Path]:
    """Ordered Stage 0 dual-read candidate paths for `bgrun` (and transitional `bg` if `include_bg`)."""
    env_m = _env_map(env)
    h = _home_dir(env_m, home)
    names = ("bgrun", "bg") if include_bg else ("bgrun",)
    candidates: list[Path] = []

    def _add(p: Path) -> None:
        if p not in candidates:
            candidates.append(p)

    for exe in names:
        _add(h / ".local" / "bin" / exe)

    pair = resolve_tendcf_site_pair(env_m, site_name=site_name, ops_root=ops_root, home=h)
    if pair is not None:
        if pair.public_dir is not None:
            for exe in names:
                _add(pair.public_dir / "bin" / exe)
        for exe in names:
            _add(pair.private_dir / "bin" / exe)

    legacy = legacy_ops_root(env_m, home=h)
    for site_dir in LEGACY_SITE_NAMES:
        for exe in names:
            _add(legacy / site_dir / "bin" / exe)

    return candidates


def find_bgrun(
    env: Mapping[str, str] | None = None,
    *,
    site_name: str | None = None,
    ops_root: str | Path | None = None,
    include_bg: bool = False,
    home: Path | None = None,
) -> Path | None:
    """Return the first existing executable `bgrun` (or `bg` when `include_bg`) across Stage 0 locations."""
    for cand in candidate_bgrun_paths(
        env, site_name=site_name, ops_root=ops_root, include_bg=include_bg, home=home
    ):
        try:
            if cand.is_file() and os.access(cand, os.X_OK):
                return cand
        except OSError:
            continue
    return None


def real_account_home() -> Path | None:
    """Return the OS account home directory from the passwd database (immune to `$HOME` spoofing).

    Fails closed (returns None) if `pwd.getpwuid` fails or yields an invalid/non-absolute path.
    """
    try:
        pw_dir = pwd.getpwuid(os.getuid()).pw_dir
    except (KeyError, OSError, AttributeError):
        return None
    if not isinstance(pw_dir, str) or not pw_dir or "\x00" in pw_dir:
        return None
    candidate = Path(pw_dir)
    if not candidate.is_absolute():
        return None
    return candidate


def trusted_bgrun_paths(*, home: Path | None = None) -> list[Path]:
    """Fixed trusted `bgrun` paths under the OS account home for Touch ID / approval-authority verification.

    Strictly ignores caller environment overrides (`HOME`, `OPS_ROOT`, `TENDCF_OPS_ROOT`, `TENDCF_SITE`,
    `XDG_CONFIG_HOME`) so a caller cannot redirect approval checks into an arbitrary checkout.
    Fails closed (returns `[]`) if `home` is not provided and `real_account_home()` cannot resolve
    the OS account home. Unit tests may pass an explicit `home=` path.
    Resolution order under `h = real_account_home() if home is None else home`:
      1. `h/.local/bin/bgrun`
      2. `h/tendcf-ops/tendcf-{public,private}-<slug>/bin/bgrun` only when `h/.config/tendcf/active-site`
         selects a valid, real non-symlink pair under `h/tendcf-ops`
      3. legacy `h/ops/site-{private-djbclark,private,public-djbclark,djbclark}/bin/bgrun`
    """
    h = real_account_home() if home is None else home
    if h is None:
        return []
    empty_env: dict[str, str] = {}
    candidates: list[Path] = [h / ".local" / "bin" / "bgrun"]

    pair = resolve_tendcf_site_pair(empty_env, home=h)
    if pair is not None:
        if pair.public_dir is not None:
            candidates.append(pair.public_dir / "bin" / "bgrun")
        candidates.append(pair.private_dir / "bin" / "bgrun")

    legacy = h / LEGACY_OPS_ROOT_NAME
    for site_dir in LEGACY_SITE_NAMES:
        candidates.append(legacy / site_dir / "bin" / "bgrun")
    return candidates


def find_trusted_bgrun(*, home: Path | None = None) -> Path | None:
    """Return the first existing executable trusted `bgrun` under the OS account home (ignoring caller env overrides)."""
    for cand in trusted_bgrun_paths(home=home):
        try:
            if cand.is_file() and os.access(cand, os.X_OK):
                return cand
        except OSError:
            continue
    return None


def _is_tendcf_site_dir_name(name: str) -> bool:
    for prefix in (TENDCF_PUBLIC_PREFIX, TENDCF_PRIVATE_PREFIX):
        if name.startswith(prefix):
            return is_valid_site_slug(name[len(prefix):])
    return False


def _is_legacy_site_dir_name(name: str) -> bool:
    return bool(LEGACY_SITE_DIR_RE.match(name)) and not name.endswith(WORKTREE_SUFFIX)


def _anchored_root_candidates(root: Path) -> list[Path]:
    out = [root]
    try:
        resolved = root.resolve()
        if resolved != root:
            out.append(resolved)
    except (OSError, RuntimeError):
        pass
    return out


def _matches_anchored_ops_roots(
    cand: Path,
    allowed_exes: tuple[str, ...],
    env: Mapping[str, str],
    home: Path,
) -> bool:
    tendcf_roots: list[Path] = []
    if "TENDCF_OPS_ROOT" in env:
        custom_troot = tendcf_ops_root(env, home=home)
        if custom_troot is not None:
            tendcf_roots.append(custom_troot)
    else:
        tendcf_roots.append(home / DEFAULT_TENDCF_OPS_ROOT_NAME)
    default_troot = home / DEFAULT_TENDCF_OPS_ROOT_NAME
    if "TENDCF_OPS_ROOT" in env and tendcf_roots and default_troot not in tendcf_roots:
        tendcf_roots.append(default_troot)

    for base in tendcf_roots:
        for root in _anchored_root_candidates(base):
            try:
                rel = cand.relative_to(root).parts
            except ValueError:
                continue
            if len(rel) == 3 and rel[1] == "bin" and rel[2] in allowed_exes and _is_tendcf_site_dir_name(rel[0]):
                return True

    legacy_roots: list[Path] = [legacy_ops_root(env, home=home)]
    default_lroot = home / LEGACY_OPS_ROOT_NAME
    if default_lroot not in legacy_roots:
        legacy_roots.append(default_lroot)
    for base in legacy_roots:
        for root in _anchored_root_candidates(base):
            try:
                rel = cand.relative_to(root).parts
            except ValueError:
                continue
            if len(rel) == 3 and rel[1] == "bin" and rel[2] in allowed_exes and _is_legacy_site_dir_name(rel[0]):
                return True
    return False


def is_bgrun_path(
    token: str,
    env: Mapping[str, str] | None = None,
    *,
    allow_bg: bool = True,
    home: Path | None = None,
) -> bool:
    """Return True iff `token` names a valid Stage 0 `bgrun` (or `bg` when `allow_bg`) path.

    Accepted forms (anchored strictly to `$HOME`, `TENDCF_OPS_ROOT`, and `OPS_ROOT`; never
    arbitrary unrelated absolute directories, never relative, never `..`, never lookalikes):
      1. `~/.local/bin/bgrun` or `<HOME>/.local/bin/bgrun` (and `/bg` when `allow_bg`)
      2. `<TENDCF_OPS_ROOT>/tendcf-{public,private}-<valid-slug>/bin/bgrun` (default `<HOME>/tendcf-ops`)
      3. `<OPS_ROOT>/site-<name>/bin/bgrun` (default `<HOME>/ops/site-*/bin/bgrun`)
    """
    if not isinstance(token, str) or not token or "\x00" in token:
        return False
    if any(ch.isspace() for ch in token):
        return False
    allowed_exes = ("bgrun", "bg") if allow_bg else ("bgrun",)
    env_m = _env_map(env)
    h = _home_dir(env_m, home)

    rel_after_home: str | None = None
    for prefix in _HOME_PREFIXES:
        if token.startswith(prefix):
            rel_after_home = token[len(prefix):]
            break

    if rel_after_home is not None:
        if not rel_after_home or rel_after_home.startswith("/"):
            return False
        parts = rel_after_home.split("/")
        if any(p in ("", ".", "..") for p in parts):
            return False
        exe = parts[-1]
        if exe not in allowed_exes:
            return False
        if parts == [".local", "bin", exe]:
            return True
        if len(parts) == 4 and parts[0] == DEFAULT_TENDCF_OPS_ROOT_NAME and parts[2] == "bin":
            return _is_tendcf_site_dir_name(parts[1])
        if len(parts) == 4 and parts[0] == LEGACY_OPS_ROOT_NAME and parts[2] == "bin":
            return _is_legacy_site_dir_name(parts[1])
        return _matches_anchored_ops_roots(h.joinpath(*parts), allowed_exes, env_m, h)

    if not token.startswith("/") or "//" in token:
        return False
    parts = token[1:].split("/")
    if any(p in ("", ".", "..") for p in parts):
        return False
    exe = parts[-1]
    if exe not in allowed_exes:
        return False
    cand = Path(token)

    for hroot in _anchored_root_candidates(h):
        try:
            rel = cand.relative_to(hroot).parts
        except ValueError:
            continue
        if rel == (".local", "bin", exe):
            return True

    return _matches_anchored_ops_roots(cand, allowed_exes, env_m, h)


def resolve_default_bm_store(
    env: Mapping[str, str] | None = None,
    *,
    home: Path | None = None,
) -> Path:
    """Default Basic Memory store: active `tendcf-private-<slug>/memory` if present, else `~/ops/site-private/memory`."""
    env_m = _env_map(env)
    pair = resolve_tendcf_site_pair(env_m, home=home)
    if pair is not None:
        candidate = pair.private_dir / "memory"
        try:
            if candidate.is_dir():
                return candidate
        except OSError:
            pass
    return legacy_ops_root(env_m, home=home) / "site-private" / "memory"


def resolve_skill_roots(
    env: Mapping[str, str] | None = None,
    *,
    home: Path | None = None,
) -> tuple[Path, Path]:
    """Resolve `(private_skills_dir, site_skills_dir)` for `bin/skill-everywhere` Stage 0 dual-read.

    When an active tendcf site pair resolves, prefers `<tendcf-private-<slug>>/skills` and
    `<tendcf-public-<slug>>/skills` when those directories exist (or when the legacy dirs are absent),
    falling back seamlessly to legacy `~/ops/site-private/skills` and `~/ops/site-public-djbclark/skills`.
    """
    env_m = _env_map(env)
    legacy = legacy_ops_root(env_m, home=home)
    legacy_priv = legacy / "site-private" / "skills"
    legacy_site = legacy / "site-public-djbclark" / "skills"

    pair = resolve_tendcf_site_pair(env_m, home=home)
    if pair is None:
        return legacy_priv, legacy_site

    new_priv = pair.private_dir / "skills"
    if new_priv.is_dir() or not legacy_priv.is_dir():
        priv_root = new_priv
    else:
        priv_root = legacy_priv

    if pair.public_dir is not None:
        new_site = pair.public_dir / "skills"
        if new_site.is_dir() or not legacy_site.is_dir():
            site_root = new_site
        else:
            site_root = legacy_site
    else:
        site_root = legacy_site

    return priv_root, site_root


def resolve_ops_checkout_name(
    directory: Path,
    env: Mapping[str, str] | None = None,
    *,
    home: Path | None = None,
) -> str | None:
    """Return the ops checkout directory name if `directory` is inside `tendcf-ops` or legacy `~/ops`, else None.

    Under `tendcf_ops_root`: recognizes `tendcf-private-<valid-slug>`, `tendcf-public-<valid-slug>`,
    and `tendcf` (excluding `.worktrees` and `*-wt` worktrees so they resolve as normal git worktrees).
    Under legacy `~/ops`: recognizes any direct child `<repo>`.
    """
    env_m = _env_map(env)
    h = _home_dir(env_m, home)
    try:
        d = Path(directory).expanduser().resolve()
    except (OSError, RuntimeError):
        return None

    troot = tendcf_ops_root(env_m, home=h)
    if troot is not None:
        for base in _anchored_root_candidates(troot):
            try:
                parts = d.relative_to(base).parts
            except ValueError:
                continue
            if parts:
                top = parts[0]
                if top.startswith(".") or top.endswith(WORKTREE_SUFFIX):
                    return None
                if top == "tendcf" or _is_tendcf_site_dir_name(top):
                    return top
                return None

    lroot = legacy_ops_root(env_m, home=h)
    for base in _anchored_root_candidates(lroot):
        try:
            parts = d.relative_to(base).parts
        except ValueError:
            continue
        if parts:
            return parts[0]
    return None


def merge_skill_ledger(ledger_path: Path, deltas: list[tuple[str, str, str, str]]) -> None:
    """Apply `(op, kind, dest, target)` deltas to `ledger_path` under an exclusive `flock` lock.

    Uses a sibling `.lock` file that is never unlinked so concurrent `bin/skill-everywhere` runs
    serialize cleanly, merge their distinct deltas against the latest on-disk snapshot, and replace
    `ledger_path` atomically. Refuses to write through a symlinked ledger or lock file.
    """
    if not deltas:
        return
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = ledger_path.parent / f"{ledger_path.stem}.lock"
    if lock_path.is_symlink() or ledger_path.is_symlink():
        raise OpsPathError(f"refusing symlinked skill ledger or lock file: {ledger_path}")

    lock_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    lock_fd = os.open(lock_path, lock_flags, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        if ledger_path.is_symlink():
            raise OpsPathError(f"refusing symlinked skill ledger: {ledger_path}")
        entries: dict[tuple[str, str], str] = {}
        if ledger_path.is_file():
            for raw in ledger_path.read_text(encoding="utf-8", errors="replace").splitlines():
                parts = raw.split("\t", 2)
                if len(parts) == 3 and parts[0] in ("link", "copy") and parts[1] and parts[2]:
                    entries[(parts[0], parts[1])] = parts[2]
        for op, kind, dest, target in deltas:
            if kind not in ("link", "copy") or not dest:
                continue
            if op == "set" and target:
                entries[(kind, dest)] = target
            elif op == "del":
                entries.pop((kind, dest), None)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(ledger_path.parent),
            prefix=f".{ledger_path.name}.",
            suffix=".tmp",
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                for (kind, dest), target in sorted(entries.items()):
                    fh.write(f"{kind}\t{dest}\t{target}\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, ledger_path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


# --- ADE root resolver (prep P1, R1/R2) ---------------------------------------------------------

ADE_ROOT_ENV = "ADE_ROOT"
ADE_DEV_CHECKOUT_ENV = "ADE_DEV_CHECKOUT"
SKILLS_ALIAS_ENV = "SKILL_EVERYWHERE_ADE"  # deprecated: names `<root>/skills`
LEGACY_ADE_CHECKOUT_PARTS = ("src", "djbclark-ade")


def _is_ade_root(path: Path | str) -> bool:
    """True iff `path` is a directory holding `bin/ade-update` and `skills/` (the anchor `ade-update` uses)."""
    try:
        p = Path(path)
        if "\x00" in str(p):
            return False
        return (p / "bin" / "ade-update").is_file() and (p / "skills").is_dir()
    except (OSError, ValueError, TypeError):
        return False


def _resolve_raw(
    raw: str | os.PathLike[str],
    env: Mapping[str, str],
    home: Path | None,
    *,
    strict_env: bool = False,
    label: str = "ADE path",
) -> Path:
    text = os.fspath(raw)
    if not isinstance(text, str) or not text.strip():
        raise OpsPathError(f"{label} must not be empty or whitespace")
    expanded = _expand_path(text, env, home)
    if strict_env:
        if not expanded.is_absolute():
            raise OpsPathError(f"{label} must be an absolute path: {text!r}")
        if ".." in expanded.parts:
            raise OpsPathError(f"{label} must not contain '..' components: {text!r}")
    return expanded.resolve()


def _env_path(name: str, env: Mapping[str, str], home: Path | None) -> Path | None:
    raw = env.get(name, "")
    return _resolve_raw(raw, env, home, strict_env=True, label=name) if raw else None


def _skills_alias_root(env: Mapping[str, str], home: Path | None) -> Path | None:
    """`SKILL_EVERYWHERE_ADE` names `<root>/skills`: return `<root>` (the dir itself when it is already a root)."""
    raw = env.get(SKILLS_ALIAS_ENV, "")
    if not raw:
        return None
    if not raw.strip():
        raise OpsPathError(f"{SKILLS_ALIAS_ENV} must not be whitespace")
    p = _expand_path(raw, env, home)
    if not p.is_absolute():
        raise OpsPathError(f"{SKILLS_ALIAS_ENV} must be an absolute path: {raw!r}")
    if ".." in p.parts:
        raise OpsPathError(f"{SKILLS_ALIAS_ENV} must not contain '..' components: {raw!r}")
    if p.name != "skills" and _is_ade_root(p):
        return p.resolve()
    return p.parent.resolve()


def _legacy_checkout(env: Mapping[str, str], home: Path | None) -> Path:
    return _home_dir(env, home).joinpath(*LEGACY_ADE_CHECKOUT_PARTS)


def _nearest_ade_root(start: Path | str | None) -> Path | None:
    here = Path(start if start is not None else __file__).resolve()
    for cand in (here, *here.parents):
        if _is_ade_root(cand):
            return cand
    return None


def _read_small_regular_text(path: Path, *, max_bytes: int = 4096) -> str | None:
    """Read a regular non-symlink file safely (O_NOFOLLOW, O_NONBLOCK, size cap); return None on any error."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(max_bytes + 1)
    except OSError:
        return None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    if len(data) > max_bytes or b"\x00" in data:
        return None
    return data.decode("utf-8", errors="replace")


def _primary_checkout(cand: Path) -> Path:
    """Collapse a linked worktree to the primary checkout that owns it, when that is an ADE root too (stdlib only)."""
    try:
        raw_git = _read_small_regular_text(cand / ".git")
        if not raw_git:
            return cand
        first = raw_git.splitlines()[0]
        if not first.startswith("gitdir:"):
            return cand
        gitdir = Path(first.split(":", 1)[1].strip())
        if not gitdir.is_absolute():
            gitdir = cand / gitdir
        raw_common = _read_small_regular_text(gitdir / "commondir")
        common = (gitdir / raw_common.strip()).resolve() if raw_common and raw_common.strip() else gitdir.resolve()
        if not ((common / "HEAD").is_file() or (common / "objects").is_dir()):
            return cand
        primary = common.parent
        if common.name == ".git" and primary != cand.resolve() and _is_ade_root(primary):
            return primary
    except (OSError, ValueError, IndexError):
        pass
    return cand


def ade_root(
    explicit: str | os.PathLike[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    home: Path | None = None,
    start: Path | str | None = None,
) -> Path:
    """The ADE tree to read: explicit > `ADE_ROOT` > `SKILL_EVERYWHERE_ADE` (deprecated) > self-location > legacy."""
    env_m = _env_map(env)
    if explicit is not None and os.fspath(explicit):
        return _resolve_raw(explicit, env_m, home)
    found = _env_path(ADE_ROOT_ENV, env_m, home)
    if found is not None:
        return found
    found = _skills_alias_root(env_m, home)
    if found is not None:
        return found
    found = _nearest_ade_root(start)
    if found is not None:
        return found
    return _legacy_checkout(env_m, home).resolve()


def ade_dev_checkout(
    explicit: str | os.PathLike[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    home: Path | None = None,
    start: Path | str | None = None,
    self_locate: bool = True,
) -> Path:
    """The git checkout `ade-update` pulls and links from: explicit > `ADE_DEV_CHECKOUT` > `ADE_ROOT` >
    `SKILL_EVERYWHERE_ADE` > legacy `~/src/djbclark-ade` when it is a root > self-location (a linked worktree collapses
    to its primary checkout) > legacy. `self_locate=False` (what `ade-update` passes) skips self-location, so the
    legacy path is the default even when it does not exist."""
    env_m = _env_map(env)
    if explicit is not None and os.fspath(explicit):
        return _resolve_raw(explicit, env_m, home)
    for name in (ADE_DEV_CHECKOUT_ENV, ADE_ROOT_ENV):
        found = _env_path(name, env_m, home)
        if found is not None:
            return found
    found = _skills_alias_root(env_m, home)
    if found is not None:
        return found
    legacy = _legacy_checkout(env_m, home)
    if self_locate and not _is_ade_root(legacy):
        here = _nearest_ade_root(start)
        if here is not None:
            return _primary_checkout(here).resolve()
    return legacy.resolve()


def ade_path(
    *parts: str,
    explicit: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
    home: Path | None = None,
    start: Path | str | None = None,
) -> Path:
    """`ade_root(...)` joined with relative `parts`; NUL, absolute parts and `..` components are `OpsPathError`."""
    if not parts:
        raise OpsPathError("ade_path needs at least one path part")
    for part in parts:
        if not isinstance(part, str) or not part:
            raise OpsPathError("path part must be a non-empty string")
        if "\x00" in part:
            raise OpsPathError("path part contains a NUL byte")
        if part.startswith("/") or part.startswith("~"):
            raise OpsPathError(f"path part must be relative: {part!r}")
        if ".." in part.split("/"):
            raise OpsPathError(f"path part must not contain '..': {part!r}")
    return ade_root(explicit, env=env, home=home, start=start).joinpath(*parts)


def _root_option(args: list[str]) -> str | None:
    """Parse `[--root PATH]`; raise ValueError on anything else."""
    if not args:
        return None
    if len(args) == 2 and args[0] == "--root" and args[1]:
        return args[1]
    if len(args) == 1 and args[0].startswith("--root=") and args[0][7:]:
        return args[0][7:]
    raise ValueError("bad arguments")


def _cli_ade(cmd: str, args: list[str]) -> int:
    try:
        root = _root_option(args)
    except ValueError:
        sys.stderr.write(_CLI_USAGE)
        return 2
    try:
        found = ade_root(root) if cmd == "ade-root" else ade_dev_checkout(root)
    except OpsPathError as exc:
        sys.stderr.write(f"ade_ops_paths: {exc}\n")
        return 1
    sys.stdout.write(f"{found}\n")
    return 0


def _cli(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        stream = sys.stdout if argv and argv[0] in ("-h", "--help") else sys.stderr
        stream.write(_CLI_USAGE)
        return 0 if argv and argv[0] in ("-h", "--help") else 2
    cmd = argv[0]
    if cmd == "skill-roots":
        priv, site = resolve_skill_roots()
        sys.stdout.write(f"{priv}\n{site}\n")
        return 0
    if cmd == "managed-root-bases":
        troot = tendcf_ops_root() or (_home_dir(_env_map(None)) / DEFAULT_TENDCF_OPS_ROOT_NAME)
        lroot = legacy_ops_root()
        sys.stdout.write(f"{troot}\n{lroot}\n")
        return 0
    if cmd == "find-bgrun":
        include_bg = "--include-bg" in argv[1:]
        found = find_bgrun(include_bg=include_bg)
        if found is None:
            return 1
        sys.stdout.write(f"{found}\n")
        return 0
    if cmd == "default-bm-store":
        sys.stdout.write(f"{resolve_default_bm_store()}\n")
        return 0
    if cmd in ("ade-root", "ade-dev-checkout"):
        return _cli_ade(cmd, argv[1:])
    if cmd == "merge-ledger":
        if len(argv) != 2 or not argv[1]:
            sys.stderr.write(_CLI_USAGE)
            return 2
        deltas: list[tuple[str, str, str, str]] = []
        for line in sys.stdin.read().splitlines():
            if not line:
                continue
            parts = line.split("\t", 3)
            if len(parts) < 3:
                continue
            op, kind, dest = parts[0], parts[1], parts[2]
            target = parts[3] if len(parts) > 3 else ""
            deltas.append((op, kind, dest, target))
        try:
            merge_skill_ledger(Path(argv[1]), deltas)
        except (OSError, OpsPathError) as exc:
            sys.stderr.write(f"ade_ops_paths: {exc}\n")
            return 1
        return 0
    sys.stderr.write(_CLI_USAGE)
    return 2


if __name__ == "__main__":
    raise SystemExit(_cli(sys.argv[1:]))
