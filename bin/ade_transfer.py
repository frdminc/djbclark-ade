"""Resumable, atomic-ledger-backed cross-host agent transfer controller.

Wraps ADE's existing transfer primitives (``ade-host-parity``,
``ade-tell-all-local``, ``paseo-set-model``, ``ade-coord``, ``ade-lead-of``,
and ``ade_send_guard.py``) across six idempotent, fail-closed stages:

1. ``preflight_parity`` — destination parity, transfer-plan, and sync-deny policy
2. ``quiesce_fence`` — scoped quiet drain and pre-transfer checkpoint snapshot
3. ``sync_repo_worktrees`` — sync-deny/cache-filtered sync, pointer/hook/symlink rewrites, HEAD parity
4. ``stage_transcripts_import`` — transcript cwd/Claude-slug rewrite, fenced import, explicit model/mode restore
5. ``rebind_labels_coord`` — transfer-rebind, resource-free ade-coord handoff, bidirectional proof verification
6. ``verify_retire_source`` — ade-lead-of & ade-send-guard destination verification before source retirement

Pure stdlib, Python 3.9+ compatible. All external commands execute with argv lists
(never ``shell=True``) and explicit tool-path flags or environment overrides.
"""
from __future__ import annotations

import argparse
import contextlib
import errno
import fcntl
import fnmatch
import json
import os
import posixpath
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, FrozenSet, Iterator, List, Mapping, Optional, Sequence, Tuple

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
    try:
        import tomli as tomllib  # type: ignore[import-not-found,no-redef]
    except ModuleNotFoundError:  # pragma: no cover - pure stdlib Python 3.9/3.10
        tomllib = None  # type: ignore[assignment]


LEDGER_SCHEMA = "ade-transfer-ledger-v1"
PLAN_SCHEMA = "ade-transfer-plan-v1"
CHECKPOINT_SCHEMA = "ade-transfer-checkpoint-v1"

STAGES: Tuple[str, ...] = (
    "preflight_parity",
    "quiesce_fence",
    "sync_repo_worktrees",
    "stage_transcripts_import",
    "rebind_labels_coord",
    "verify_retire_source",
)

STAGE_STATUS_PENDING = "pending"
STAGE_STATUS_DONE = "done"
STAGE_STATUS_FAILED = "failed"
STAGE_STATUS_SKIPPED_DRY_RUN = "skipped_dry_run"

VALID_STAGE_STATUSES = frozenset({
    STAGE_STATUS_PENDING,
    STAGE_STATUS_DONE,
    STAGE_STATUS_FAILED,
    STAGE_STATUS_SKIPPED_DRY_RUN,
})

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_LOCKED = 3

SEND_GUARD_EXIT_REDIRECT = 3

DEFAULT_BUILD_CACHE_EXCLUDES: Tuple[str, ...] = (
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    "target",
    "build",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".nox",
    ".dev",
    "graft/.cache",
    ".gradle",
    "dist",
    ".next",
    ".turbo",
)

DEFAULT_TIMEOUT_S = 120

_TRANSFER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_HOST_OR_SERVER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_BASH_SHEBANG_TARGETS = frozenset({
    "/bin/bash",
    "/opt/homebrew/bin/bash",
    "/usr/local/bin/bash",
    "/run/current-system/sw/bin/bash",
})


class TransferError(Exception):
    """Fail-closed operational error raised by the transfer controller."""


class TransferValidationError(TransferError):
    """Input, path, or schema validation failure."""


class TransferLockError(TransferError):
    """Concurrent transfer lock contention."""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def validate_transfer_id(value: str) -> str:
    if not isinstance(value, str) or not value or _has_control_chars(value):
        raise TransferValidationError("transfer_id must be a non-empty string without control characters")
    if ".." in value or "/" in value or "\\" in value:
        raise TransferValidationError(f"invalid transfer_id (path characters forbidden): {value!r}")
    if not _TRANSFER_ID_RE.fullmatch(value):
        raise TransferValidationError(f"invalid transfer_id format: {value!r}")
    return value


def validate_repo(value: str) -> str:
    if not isinstance(value, str) or not value or _has_control_chars(value):
        raise TransferValidationError("repo must be a non-empty string without control characters")
    if ".." in value or "/" in value or "\\" in value:
        raise TransferValidationError(f"invalid repo name: {value!r}")
    if not _REPO_RE.fullmatch(value):
        raise TransferValidationError(f"invalid repo name format: {value!r}")
    return value


def validate_host_or_server(value: str, label: str) -> str:
    if not isinstance(value, str) or not value or _has_control_chars(value):
        raise TransferValidationError(f"{label} must be a non-empty string without control characters")
    if any(ch.isspace() for ch in value) or ".." in value or value.startswith("-"):
        raise TransferValidationError(f"invalid {label}: {value!r}")
    if not _HOST_OR_SERVER_RE.fullmatch(value):
        raise TransferValidationError(f"invalid {label} format: {value!r}")
    return value


def validate_abs_path(value: str, label: str) -> str:
    if not isinstance(value, str) or not value or _has_control_chars(value) or "\x00" in value:
        raise TransferValidationError(f"{label} must be an absolute path without control characters")
    if not value.startswith("/"):
        raise TransferValidationError(f"{label} must be an absolute path: {value!r}")
    parts = [p for p in value.split("/") if p]
    if any(p == ".." for p in parts):
        raise TransferValidationError(f"{label} must not contain '..' traversal components: {value!r}")
    normalized = posixpath.normpath(value)
    if not normalized.startswith("/"):
        raise TransferValidationError(f"{label} normalized outside root: {value!r}")
    return normalized


def validate_uuid(value: str, label: str = "agent_id") -> str:
    if not isinstance(value, str) or not _UUID_RE.fullmatch(value.strip()):
        raise TransferValidationError(f"invalid {label}: {value!r}")
    return value.strip().lower()


def generate_transfer_id(repo: str) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", repo).strip("-")[:32] or "transfer"
    suffix = secrets.token_hex(3)
    return validate_transfer_id(f"xfer-{slug}-{stamp}-{suffix}")


def default_state_dir(env: Optional[Mapping[str, str]] = None) -> Path:
    source = os.environ if env is None else env
    explicit = (source.get("ADE_TRANSFER_STATE_DIR") or "").strip()
    if explicit:
        return Path(validate_abs_path(explicit, "ADE_TRANSFER_STATE_DIR"))
    xdg = (source.get("XDG_STATE_HOME") or "").strip()
    if xdg:
        return Path(validate_abs_path(xdg, "XDG_STATE_HOME")) / "djbclark-ade" / "transfers"
    return Path.home() / ".local" / "state" / "djbclark-ade" / "transfers"


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _bin_dir() -> Path:
    return Path(__file__).resolve().parent


# ---------------------------------------------------------------------------
# Atomic secure state directory, file lock, and ledger storage
# ---------------------------------------------------------------------------


def _assert_not_symlink(path: Path, label: str) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise TransferValidationError(f"refusing symlink for {label}: {path}")


def ensure_state_dir(state_dir: Path) -> Path:
    """Create or verify a private 0700 state directory, refusing symlinks."""
    resolved_str = validate_abs_path(str(state_dir), "state_dir")
    target = Path(resolved_str)
    # Reject symlink on target itself or any existing trailing component up to first existing parent.
    _assert_not_symlink(target, "state_dir")
    parent = target.parent
    if parent.exists():
        _assert_not_symlink(parent, "state_dir parent")
    if not target.exists():
        target.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(target, 0o700)
    st = os.lstat(target)
    if stat.S_ISLNK(st.st_mode):
        raise TransferValidationError(f"refusing symlink state_dir: {target}")
    if not stat.S_ISDIR(st.st_mode):
        raise TransferValidationError(f"state_dir is not a directory: {target}")
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        raise TransferValidationError(f"state_dir owned by unexpected UID: {target}")
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise TransferValidationError(f"state_dir permissions too permissive (require 0700): {target}")
    return target


def atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Atomically write bytes via sibling temp file + fsync + os.replace, refusing symlinks."""
    _assert_not_symlink(path, "target file")
    parent = path.parent
    _assert_not_symlink(parent, "target parent")
    fd = -1
    tmp_path: Optional[Path] = None
    try:
        for _ in range(16):
            cand = parent / f".{path.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
            try:
                fd = os.open(
                    cand,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                )
                tmp_path = cand
                break
            except FileExistsError:
                continue
        if fd < 0 or tmp_path is None:
            raise TransferError(f"unable to create temporary file in {parent}")
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fchmod(handle.fileno(), mode)
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)


def atomic_write_json(path: Path, payload: Mapping[str, Any], mode: int = 0o600) -> None:
    encoded = (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")
    atomic_write_bytes(path, encoded, mode=mode)


def read_private_json(path: Path, *, max_bytes: int = 4 * 1024 * 1024) -> Dict[str, Any]:
    """Read a JSON object with O_NOFOLLOW, owner check, and permission check (0600)."""
    _assert_not_symlink(path, "json file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise TransferValidationError(f"refusing symlink: {path}") from exc
        raise TransferError(f"cannot open {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise TransferValidationError(f"expected regular file: {path}")
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            raise TransferValidationError(f"file owned by unexpected UID: {path}")
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise TransferValidationError(f"private file permissions too permissive (require 0600): {path}")
        if st.st_size > max_bytes:
            raise TransferValidationError(f"JSON file exceeds size limit ({max_bytes} bytes): {path}")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw = handle.read(max_bytes + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > max_bytes:
        raise TransferValidationError(f"JSON file exceeds size limit ({max_bytes} bytes): {path}")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TransferValidationError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise TransferValidationError(f"expected JSON object in {path}")
    return parsed


@contextlib.contextmanager
def transfer_lock(state_dir: Path, transfer_id: str) -> Iterator[Path]:
    """Acquire a non-blocking exclusive flock for a transfer_id."""
    safe_dir = ensure_state_dir(state_dir)
    safe_tid = validate_transfer_id(transfer_id)
    lock_path = safe_dir / f"{safe_tid}.lock"
    _assert_not_symlink(lock_path, "transfer lock")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise TransferValidationError(f"refusing symlink lock file: {lock_path}") from exc
        raise TransferError(f"cannot open lock file {lock_path}: {exc}") from exc
    try:
        os.fchmod(fd, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES):
                raise TransferLockError(f"concurrent transfer run already holds lock for {safe_tid}") from exc
            raise TransferError(f"flock failed for {lock_path}: {exc}") from exc
        yield lock_path
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def ledger_path_for(state_dir: Path, transfer_id: str) -> Path:
    return ensure_state_dir(state_dir) / f"{validate_transfer_id(transfer_id)}.json"


def init_ledger(
    *,
    transfer_id: str,
    repo: str,
    source_host: str,
    dest_host: str,
    dest_server_id: str,
    source_root: str,
    dest_root: str,
    mode: str,
    source_server_id: Optional[str] = None,
) -> Dict[str, Any]:
    now = utc_now_iso()
    stages: Dict[str, Dict[str, Any]] = {}
    for stage in STAGES:
        stages[stage] = {
            "status": STAGE_STATUS_PENDING,
            "started_at": None,
            "finished_at": None,
            "summary": "",
            "artifacts": {},
            "error": None,
        }
    return {
        "schema": LEDGER_SCHEMA,
        "transfer_id": validate_transfer_id(transfer_id),
        "repo": validate_repo(repo),
        "source_host": validate_host_or_server(source_host, "source_host"),
        "dest_host": validate_host_or_server(dest_host, "dest_host"),
        "source_server_id": (
            validate_host_or_server(source_server_id, "source_server_id") if source_server_id else None
        ),
        "dest_server_id": validate_host_or_server(dest_server_id, "dest_server_id"),
        "source_root": validate_abs_path(source_root, "source_root"),
        "dest_root": validate_abs_path(dest_root, "dest_root"),
        "mode": mode,
        "created_at": now,
        "updated_at": now,
        "checkpoint": {},
        "stages": stages,
    }


def validate_ledger(data: Mapping[str, Any]) -> Dict[str, Any]:
    if not isinstance(data, dict):
        raise TransferValidationError("ledger must be a JSON object")
    if data.get("schema") != LEDGER_SCHEMA:
        raise TransferValidationError(f"unsupported ledger schema: {data.get('schema')!r}")
    validate_transfer_id(str(data.get("transfer_id") or ""))
    validate_repo(str(data.get("repo") or ""))
    validate_host_or_server(str(data.get("source_host") or ""), "source_host")
    validate_host_or_server(str(data.get("dest_host") or ""), "dest_host")
    validate_host_or_server(str(data.get("dest_server_id") or ""), "dest_server_id")
    validate_abs_path(str(data.get("source_root") or ""), "source_root")
    validate_abs_path(str(data.get("dest_root") or ""), "dest_root")
    stages = data.get("stages")
    if not isinstance(stages, dict):
        raise TransferValidationError("ledger stages must be a dict")
    for name in STAGES:
        entry = stages.get(name)
        if not isinstance(entry, dict):
            raise TransferValidationError(f"ledger missing stage entry: {name}")
        status = entry.get("status")
        if status not in VALID_STAGE_STATUSES:
            raise TransferValidationError(f"ledger stage {name} has invalid status: {status!r}")
    return dict(data)


def load_ledger(path: Path) -> Dict[str, Any]:
    return validate_ledger(read_private_json(path))


def save_ledger(path: Path, ledger: Dict[str, Any]) -> None:
    ensure_state_dir(path.parent)
    ledger["updated_at"] = utc_now_iso()
    validate_ledger(ledger)
    atomic_write_json(path, ledger, mode=0o600)


# ---------------------------------------------------------------------------
# Sync-deny policy and build-cache exclusion helpers
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SyncPolicy:
    fleet_deny_patterns: Tuple[str, ...]
    secret_deny_patterns: Tuple[str, ...]
    secret_allow_patterns: Tuple[str, ...]
    cache_excludes: Tuple[str, ...] = DEFAULT_BUILD_CACHE_EXCLUDES

    @property
    def all_deny_patterns(self) -> Tuple[str, ...]:
        seen: Dict[str, None] = {}
        for pat in (*self.fleet_deny_patterns, *self.secret_deny_patterns):
            seen[pat] = None
        return tuple(seen.keys())

    @staticmethod
    def _norm_rel(rel_path: str) -> str:
        norm = rel_path.replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        return norm.lstrip("/")

    def is_build_cache(self, rel_path: str) -> bool:
        norm = self._norm_rel(rel_path)
        parts = [p for p in norm.split("/") if p]
        for excl in self.cache_excludes:
            if "/" in excl:
                if norm == excl or norm.startswith(excl + "/") or ("/" + excl + "/") in ("/" + norm + "/"):
                    return True
            elif excl in parts:
                return True
        return False

    def _matches_pattern(self, rel_path: str, pattern: str) -> bool:
        norm = self._norm_rel(rel_path)
        parts = [p for p in norm.split("/") if p]
        name = parts[-1] if parts else norm
        if pattern.startswith("~/"):
            stripped = pattern[2:]
            if stripped.endswith("/**"):
                prefix = stripped[:-3].rstrip("/")
                return norm == prefix or norm.startswith(prefix + "/")
            return norm == stripped or fnmatch.fnmatchcase(norm, stripped)
        if pattern.startswith("/"):
            return fnmatch.fnmatchcase("/" + norm, pattern)
        if "/" in pattern:
            if pattern.endswith("/**"):
                prefix = pattern[:-3].rstrip("/")
                return norm == prefix or norm.startswith(prefix + "/")
            return fnmatch.fnmatchcase(norm, pattern)
        return any(fnmatch.fnmatchcase(seg, pattern) for seg in parts) or fnmatch.fnmatchcase(name, pattern)

    def is_secret_denied(self, rel_path: str) -> Tuple[bool, Optional[str]]:
        norm = self._norm_rel(rel_path)
        # Check explicit allow exceptions (such as .env.example, *.pub) ONLY against .env.* / *.pub-compatible rules.
        allowed = any(self._matches_pattern(norm, pat) for pat in self.secret_allow_patterns)
        for pat in self.fleet_deny_patterns:
            if self._matches_pattern(norm, pat):
                if allowed and pat in (".env.*",):
                    continue
                return True, pat
        for pat in self.secret_deny_patterns:
            if self._matches_pattern(norm, pat):
                if allowed:
                    continue
                return True, pat
        return False, None


def _parse_fleet_sync_deny_fallback(raw_text: str) -> List[str]:
    """Minimal pure-stdlib parser for [fleet.sync_deny] patterns when tomllib/tomli are absent."""
    in_section = False
    collecting = False
    buf: List[str] = []
    for raw_line in raw_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            in_section = line == "[fleet.sync_deny]"
            collecting = False
            continue
        if not in_section:
            continue
        if line.startswith("patterns"):
            _, sep, rest = line.partition("=")
            if not sep:
                raise TransferValidationError("malformed [fleet.sync_deny].patterns entry")
            rest = rest.strip()
            if not rest.startswith("["):
                raise TransferValidationError("[fleet.sync_deny].patterns must be a list")
            buf.append(rest)
            collecting = "]" not in rest
            if not collecting:
                break
        elif collecting:
            buf.append(line)
            if "]" in line:
                collecting = False
                break
    if not buf:
        raise TransferValidationError("missing [fleet.sync_deny].patterns in fleet.toml")
    joined = " ".join(buf)
    # Remove trailing commas before closing bracket so JSON parser handles standard TOML string lists.
    cleaned = re.sub(r",\s*\]", "]", joined)
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise TransferValidationError(f"failed to parse [fleet.sync_deny].patterns: {exc}") from exc
    if not isinstance(parsed, list) or not all(isinstance(x, str) and x for x in parsed):
        raise TransferValidationError("[fleet.sync_deny].patterns must be a non-empty list of strings")
    return list(parsed)


def load_sync_deny_policy(
    *,
    fleet_toml: Optional[Path] = None,
    secret_deny_json: Optional[Path] = None,
    cache_excludes: Sequence[str] = DEFAULT_BUILD_CACHE_EXCLUDES,
) -> SyncPolicy:
    """Load [fleet.sync_deny] from config/fleet.toml and deny/allow from config/secret_deny_policy.json."""
    root = _repo_root()
    fleet_path = fleet_toml if fleet_toml is not None else (root / "config" / "fleet.toml")
    secret_path = secret_deny_json if secret_deny_json is not None else (root / "config" / "secret_deny_policy.json")

    if not fleet_path.is_file():
        raise TransferValidationError(f"fleet config not found: {fleet_path}")
    raw_fleet = fleet_path.read_text(encoding="utf-8")
    fleet_patterns: List[str]
    if tomllib is not None:
        try:
            doc = tomllib.loads(raw_fleet)
        except Exception as exc:  # noqa: BLE001
            raise TransferValidationError(f"invalid TOML in {fleet_path}: {exc}") from exc
        fleet_tbl = doc.get("fleet") if isinstance(doc, dict) else None
        sd_tbl = fleet_tbl.get("sync_deny") if isinstance(fleet_tbl, dict) else None
        raw_pats = sd_tbl.get("patterns") if isinstance(sd_tbl, dict) else None
        if not isinstance(raw_pats, list) or not raw_pats or not all(isinstance(p, str) and p for p in raw_pats):
            raise TransferValidationError(f"missing or invalid [fleet.sync_deny].patterns in {fleet_path}")
        fleet_patterns = list(raw_pats)
    else:
        fleet_patterns = _parse_fleet_sync_deny_fallback(raw_fleet)

    secret_deny: List[str] = []
    secret_allow: List[str] = []
    if secret_path.is_file():
        try:
            sdoc = json.loads(secret_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise TransferValidationError(f"invalid secret deny policy {secret_path}: {exc}") from exc
        if not isinstance(sdoc, dict):
            raise TransferValidationError(f"secret deny policy must be a JSON object: {secret_path}")
        raw_deny = sdoc.get("deny")
        raw_allow = sdoc.get("allow", [])
        if not isinstance(raw_deny, list) or not all(isinstance(p, str) for p in raw_deny):
            raise TransferValidationError(f"invalid deny list in {secret_path}")
        if not isinstance(raw_allow, list) or not all(isinstance(p, str) for p in raw_allow):
            raise TransferValidationError(f"invalid allow list in {secret_path}")
        secret_deny = list(raw_deny)
        secret_allow = list(raw_allow)
    elif secret_deny_json is not None:
        raise TransferValidationError(f"secret deny policy not found: {secret_path}")

    if not fleet_patterns and not secret_deny:
        raise TransferValidationError("sync deny policy resolved to empty pattern set; refusing fail-closed")

    return SyncPolicy(
        fleet_deny_patterns=tuple(fleet_patterns),
        secret_deny_patterns=tuple(secret_deny),
        secret_allow_patterns=tuple(secret_allow),
        cache_excludes=tuple(cache_excludes),
    )


def build_rsync_args(
    src_dir: Path,
    dest_spec: str,
    policy: SyncPolicy,
    *,
    rsync_bin: str = "rsync",
    dry_run: bool = False,
) -> List[str]:
    """Build deterministic rsync argv list enforcing build-cache and [fleet.sync_deny] exclusions."""
    src_str = validate_abs_path(str(src_dir), "src_dir").rstrip("/") + "/"
    if not dest_spec or _has_control_chars(dest_spec) or dest_spec.startswith("-"):
        raise TransferValidationError(f"invalid rsync destination: {dest_spec!r}")
    argv = [rsync_bin, "-rltDz", "--executability", "--no-perms"]
    if dry_run:
        argv.append("--dry-run")
    for excl in policy.cache_excludes:
        argv.extend(["--exclude", excl])
    for pat in policy.all_deny_patterns:
        if pat.startswith("~/") or pat.startswith("/"):
            continue
        argv.extend(["--exclude", pat])
    argv.extend([src_str, dest_spec])
    return argv


def filter_sync_tree(src_root: Path, policy: SyncPolicy) -> Dict[str, Any]:
    """Classify every relative path in src_root into included, excluded_cache, excluded_secret, or refused."""
    root = Path(validate_abs_path(str(src_root), "src_root"))
    if not root.is_dir():
        raise TransferValidationError(f"source directory does not exist: {root}")
    real_root = root.resolve()

    included: List[str] = []
    included_dirs: List[str] = []
    excluded_cache: List[str] = []
    excluded_secret: List[Dict[str, str]] = []
    refused: List[Dict[str, str]] = []

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root)
        kept_dirs: List[str] = []
        for dname in sorted(dirnames):
            rel_path = str((rel_dir / dname).as_posix()) if str(rel_dir) != "." else dname
            full = Path(dirpath) / dname
            if policy.is_build_cache(rel_path):
                excluded_cache.append(rel_path)
                continue
            denied, pat = policy.is_secret_denied(rel_path)
            if denied:
                excluded_secret.append({"path": rel_path, "pattern": pat or ""})
                continue
            if full.is_symlink():
                # Check symlinked directory target safety without descending into it.
                link_target = os.readlink(full)
                resolved_target = (full.parent / link_target).resolve() if not os.path.isabs(link_target) else Path(link_target).resolve()
                target_denied, target_pat = policy.is_secret_denied(str(resolved_target))
                if target_denied:
                    refused.append({"path": rel_path, "reason": f"symlink targets secret-denied path ({target_pat})"})
                    continue
                included.append(rel_path)
                continue
            kept_dirs.append(dname)
            included_dirs.append(rel_path)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            rel_path = str((rel_dir / fname).as_posix()) if str(rel_dir) != "." else fname
            full = Path(dirpath) / fname
            if policy.is_build_cache(rel_path):
                excluded_cache.append(rel_path)
                continue
            denied, pat = policy.is_secret_denied(rel_path)
            if denied:
                excluded_secret.append({"path": rel_path, "pattern": pat or ""})
                continue
            if full.is_symlink():
                link_target = os.readlink(full)
                resolved_target = (full.parent / link_target).resolve() if not os.path.isabs(link_target) else Path(link_target).resolve()
                target_denied, target_pat = policy.is_secret_denied(str(resolved_target))
                if target_denied:
                    refused.append({"path": rel_path, "reason": f"symlink targets secret-denied path ({target_pat})"})
                    continue
                try:
                    resolved_target.relative_to(real_root)
                except ValueError:
                    # Relative symlink escaping outside root is refused; absolute old-root symlinks are checked in rewriter.
                    if not os.path.isabs(link_target):
                        refused.append({"path": rel_path, "reason": "relative symlink escapes source root"})
                        continue
            included.append(rel_path)

    return {
        "included": included,
        "included_dirs": included_dirs,
        "excluded_cache": excluded_cache,
        "excluded_secret": excluded_secret,
        "refused": refused,
    }


def _open_no_follow_dir_fd(path: str, *, dir_fd: Optional[int] = None, display: str = "") -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise TransferError(f"destination path component is a symlink or non-directory: {display or path!r}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise TransferError(f"destination path component is not a directory: {display or path!r}")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _ensure_safe_subdir_fd(root_fd: int, rel_parts: Sequence[str], dest_root: Path) -> int:
    cur_fd = os.dup(root_fd)
    acc = dest_root
    try:
        for part in rel_parts:
            if not part or part in (".", ".."):
                raise TransferValidationError(f"unsafe relative directory component: {part!r}")
            acc = acc / part
            try:
                os.mkdir(part, 0o755, dir_fd=cur_fd)
            except FileExistsError:
                pass
            next_fd = _open_no_follow_dir_fd(part, dir_fd=cur_fd, display=str(acc))
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _atomic_write_bytes_in_dir_fd(parent_fd: int, name: str, data: bytes, *, mode: int, display: str) -> None:
    try:
        st_existing = os.lstat(name, dir_fd=parent_fd)
        if stat.S_ISDIR(st_existing.st_mode):
            raise TransferError(f"cannot overwrite destination directory with file: {display!r}")
    except FileNotFoundError:
        pass
    tmp_name = f".{name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_name, flags, mode & 0o777, dir_fd=parent_fd)
    try:
        os.fchmod(fd, mode & 0o777)
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write while copying file")
            written += n
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        with contextlib.suppress(OSError):
            os.unlink(tmp_name, dir_fd=parent_fd)
        raise
    else:
        os.close(fd)
    try:
        os.replace(tmp_name, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name, dir_fd=parent_fd)
        raise


def copy_safe_tree(src_root: Path, dest_root: Path, policy: SyncPolicy, *, dry_run: bool = False) -> Dict[str, Any]:
    """Deterministically copy safe non-cache, non-secret files/symlinks from src_root to dest_root."""
    classified = filter_sync_tree(src_root, policy)
    if classified["refused"]:
        reasons = "; ".join(f"{r['path']}: {r['reason']}" for r in classified["refused"][:5])
        raise TransferError(f"sync refused unsafe paths: {reasons}")
    if dry_run:
        return {**classified, "copied": 0, "dry_run": True}

    src = Path(validate_abs_path(str(src_root), "src_root"))
    dst = Path(validate_abs_path(str(dest_root), "dest_root"))
    if dst.is_symlink():
        raise TransferError(f"destination root is a symlink: {dst!r}")
    dst.mkdir(parents=True, exist_ok=True)
    root_fd = _open_no_follow_dir_fd(str(dst), display=str(dst))
    try:
        for rel_dir in classified["included_dirs"]:
            parts = Path(rel_dir).parts
            sub_fd = _ensure_safe_subdir_fd(root_fd, parts, dst)
            os.close(sub_fd)
        copied = 0
        for rel in classified["included"]:
            src_item = src / rel
            rel_parts = Path(rel).parts
            if not rel_parts or any(p in ("", ".", "..") for p in rel_parts):
                raise TransferValidationError(f"unsafe relative path in sync tree: {rel!r}")
            parent_parts, leaf = rel_parts[:-1], rel_parts[-1]
            parent_fd = _ensure_safe_subdir_fd(root_fd, parent_parts, dst)
            dst_display = str(dst / rel)
            try:
                st = os.lstat(src_item)
                if stat.S_ISLNK(st.st_mode):
                    target = os.readlink(src_item)
                    try:
                        dst_st = os.lstat(leaf, dir_fd=parent_fd)
                    except FileNotFoundError:
                        dst_st = None
                    if dst_st is not None:
                        if stat.S_ISDIR(dst_st.st_mode):
                            raise TransferError(
                                f"refusing to replace existing destination directory with symlink: {dst_display!r}"
                            )
                        os.unlink(leaf, dir_fd=parent_fd)
                    os.symlink(target, leaf, dir_fd=parent_fd)
                    copied += 1
                elif stat.S_ISREG(st.st_mode):
                    data = src_item.read_bytes()
                    mode = stat.S_IMODE(st.st_mode)
                    _atomic_write_bytes_in_dir_fd(parent_fd, leaf, data, mode=mode, display=dst_display)
                    copied += 1
            finally:
                os.close(parent_fd)
    finally:
        os.close(root_fd)
    return {**classified, "copied": copied, "dry_run": False}


# ---------------------------------------------------------------------------
# Git pointer, hook shebang, symlink rewriters & HEAD parity verifier
# ---------------------------------------------------------------------------


def _replace_prefix(value: str, old_prefix: str, new_prefix: str) -> Optional[str]:
    old_norm = validate_abs_path(old_prefix, "old_root").rstrip("/")
    new_norm = validate_abs_path(new_prefix, "new_root").rstrip("/")
    if value == old_norm:
        return new_norm
    if value.startswith(old_norm + "/"):
        suffix = value[len(old_norm):]
        candidate = new_norm + suffix
        if ".." in Path(suffix).parts:
            raise TransferValidationError(f"path traversal detected in rewritten target: {value!r}")
        return candidate
    return None


def _replace_prefix_mappings(value: str, mappings: Sequence[Tuple[str, str]]) -> Optional[str]:
    for old_prefix, new_prefix in mappings:
        replaced = _replace_prefix(value, old_prefix, new_prefix)
        if replaced is not None:
            return replaced
    return None


def _normalize_path_mappings(
    old_root: Optional[str],
    new_root: Optional[str],
    path_mappings: Optional[Sequence[Tuple[str, str]]],
) -> List[Tuple[str, str]]:
    pairs: List[Tuple[str, str]] = []
    seen: Dict[str, str] = {}
    if path_mappings is not None:
        for old_p, new_p in path_mappings:
            o_norm = validate_abs_path(old_p, "old_prefix")
            n_norm = validate_abs_path(new_p, "new_prefix")
            if o_norm in seen and seen[o_norm] != n_norm:
                raise TransferValidationError(f"conflicting path mapping for {o_norm!r}")
            seen[o_norm] = n_norm
        pairs = sorted(seen.items(), key=lambda kv: len(kv[0]), reverse=True)
    if old_root and new_root:
        o_norm = validate_abs_path(old_root, "old_root")
        n_norm = validate_abs_path(new_root, "new_root")
        if o_norm not in seen:
            pairs.append((o_norm, n_norm))
    if not pairs:
        raise TransferValidationError("at least one path mapping is required")
    return pairs


def collect_workspace_mappings(
    manifest: Mapping[str, Any],
    dest_root: str,
) -> List[Dict[str, str]]:
    """Extract validated manifest (source_cwd, destination_cwd) workspace mappings."""
    dst_root_norm = validate_abs_path(dest_root, "dest_root")
    workspaces = manifest.get("workspaces")
    if not isinstance(workspaces, list) or not workspaces:
        raise TransferValidationError("transfer-plan manifest must contain at least one workspace")

    out: List[Dict[str, str]] = []
    seen_dests: set[str] = set()
    seen_labels: set[str] = set()
    for idx, ws in enumerate(workspaces):
        if not isinstance(ws, dict):
            raise TransferValidationError(f"manifest workspace entry #{idx} must be a JSON object")
        src_raw = ws.get("source_cwd") or ws.get("cwd")
        dst_raw = ws.get("destination_cwd")
        if not isinstance(src_raw, str) or not src_raw:
            raise TransferValidationError(f"manifest workspace entry #{idx} missing source_cwd/cwd")
        if not isinstance(dst_raw, str) or not dst_raw:
            raise TransferValidationError(f"manifest workspace entry #{idx} missing destination_cwd")
        src_norm = validate_abs_path(src_raw, "source_cwd")
        dst_norm = validate_abs_path(dst_raw, "destination_cwd")
        if dst_norm != dst_root_norm and not dst_norm.startswith(dst_root_norm.rstrip("/") + "/"):
            raise TransferValidationError(
                f"manifest destination_cwd {dst_norm!r} escapes dest_root {dst_root_norm!r}"
            )
        if dst_norm in seen_dests:
            raise TransferValidationError(f"duplicate manifest destination_cwd: {dst_norm!r}")
        seen_dests.add(dst_norm)
        label = str(ws.get("source_workspace_id") or ws.get("repo") or f"ws-{idx}")
        if label in seen_labels:
            label = f"{label}-{idx}"
        seen_labels.add(label)
        out.append({
            "label": label,
            "source_cwd": src_norm,
            "destination_cwd": dst_norm,
        })
    return out


def _ordered_path_mappings(
    workspaces: Sequence[Mapping[str, str]],
    *,
    source_root: Optional[str] = None,
    dest_root: Optional[str] = None,
) -> List[Tuple[str, str]]:
    pairs = [(str(w["source_cwd"]), str(w["destination_cwd"])) for w in workspaces]
    return _normalize_path_mappings(source_root, dest_root, pairs)


def _resolve_scan_dirs(root: Path, scan_dirs: Optional[Sequence[Path]]) -> List[Path]:
    if scan_dirs is None:
        return [root]
    resolved: List[Path] = []
    for raw in scan_dirs:
        p = Path(validate_abs_path(str(raw), "scan_dir"))
        _assert_not_symlink(p, "scan_dir")
        if not p.is_dir():
            raise TransferValidationError(f"destination workspace directory does not exist: {p}")
        _ensure_within(p, root, "destination workspace")
        resolved.append(p)
    return resolved


def _ensure_within(target: Path, boundary: Path, label: str) -> None:
    try:
        target.resolve().relative_to(boundary.resolve())
    except ValueError as exc:
        raise TransferValidationError(f"{label} escapes target root {boundary}: {target}") from exc


def rewrite_git_pointers(
    dest_root: Path,
    old_root: str,
    new_root: str,
    *,
    dry_run: bool = False,
    path_mappings: Optional[Sequence[Tuple[str, str]]] = None,
    scan_dirs: Optional[Sequence[Path]] = None,
) -> Dict[str, Any]:
    """Rewrite linked-worktree ``.git`` files and ``.git/worktrees/*/gitdir`` pointers safely."""
    root = Path(validate_abs_path(str(dest_root), "dest_root"))
    mappings = _normalize_path_mappings(old_root, new_root, path_mappings)
    if not root.is_dir():
        raise TransferValidationError(f"destination root does not exist: {root}")
    targets = _resolve_scan_dirs(root, scan_dirs)

    rewritten: List[Dict[str, str]] = []
    unchanged = 0

    for scan_base in targets:
        for dirpath, dirnames, filenames in os.walk(scan_base, followlinks=False):
            current_dir = Path(dirpath)
            # 1. Linked worktree `.git` pointer files (`gitdir: <path>`)
            if ".git" in filenames:
                dot_git = current_dir / ".git"
                _assert_not_symlink(dot_git, ".git pointer file")
                _ensure_within(dot_git, root, ".git pointer")
                raw = dot_git.read_text(encoding="utf-8")
                lines = raw.splitlines(keepends=True)
                if lines and lines[0].startswith("gitdir:"):
                    raw_target = lines[0][len("gitdir:"):].strip()
                    if os.path.isabs(raw_target):
                        if ".." in Path(raw_target).parts:
                            raise TransferValidationError(f"path traversal in .git gitdir pointer: {dot_git}")
                    else:
                        _ensure_within(current_dir / raw_target, root, ".git relative gitdir")
                    replaced = _replace_prefix_mappings(raw_target, mappings)
                    if replaced is not None and replaced != raw_target:
                        ending = "\n" if lines[0].endswith("\n") else ""
                        new_text = f"gitdir: {replaced}{ending}" + "".join(lines[1:])
                        if not dry_run:
                            mode = stat.S_IMODE(os.lstat(dot_git).st_mode)
                            atomic_write_bytes(dot_git, new_text.encode("utf-8"), mode=mode)
                        rewritten.append({
                            "file": str(dot_git),
                            "kind": "dot_git",
                            "before": raw_target,
                            "after": replaced,
                        })
                    else:
                        unchanged += 1

            # 2. Common `.git/worktrees/<name>/gitdir` (and absolute `commondir` if any)
            if ".git" in dirnames:
                wt_root = current_dir / ".git" / "worktrees"
                if wt_root.is_dir() and not wt_root.is_symlink():
                    for entry in sorted(wt_root.iterdir()):
                        if not entry.is_dir() or entry.is_symlink():
                            continue
                        for fname in ("gitdir", "commondir"):
                            ptr = entry / fname
                            if not ptr.exists():
                                continue
                            _assert_not_symlink(ptr, f".git/worktrees/{entry.name}/{fname}")
                            _ensure_within(ptr, root, f"worktree {fname}")
                            raw = ptr.read_text(encoding="utf-8")
                            stripped = raw.strip()
                            if os.path.isabs(stripped):
                                if ".." in Path(stripped).parts:
                                    raise TransferValidationError(f"path traversal in {ptr}: {stripped!r}")
                                replaced = _replace_prefix_mappings(stripped, mappings)
                                if replaced is not None and replaced != stripped:
                                    new_text = replaced + ("\n" if raw.endswith("\n") else "")
                                    if not dry_run:
                                        mode = stat.S_IMODE(os.lstat(ptr).st_mode)
                                        atomic_write_bytes(ptr, new_text.encode("utf-8"), mode=mode)
                                    rewritten.append({
                                        "file": str(ptr),
                                        "kind": f"worktree_{fname}",
                                        "before": stripped,
                                        "after": replaced,
                                    })
                                else:
                                    unchanged += 1
                            else:
                                unchanged += 1

    return {"rewritten": rewritten, "unchanged": unchanged, "dry_run": dry_run}


def rewrite_hook_shebangs(
    dest_root: Path,
    old_root: str,
    new_root: str,
    *,
    dry_run: bool = False,
    path_mappings: Optional[Sequence[Tuple[str, str]]] = None,
    scan_dirs: Optional[Sequence[Path]] = None,
) -> Dict[str, Any]:
    """Migrate hardcoded bash hook shebangs to ``#!/usr/bin/env bash`` and rewrite old_root prefixes."""
    root = Path(validate_abs_path(str(dest_root), "dest_root"))
    mappings = _normalize_path_mappings(old_root, new_root, path_mappings)
    if not root.is_dir():
        raise TransferValidationError(f"destination root does not exist: {root}")
    targets = _resolve_scan_dirs(root, scan_dirs)

    rewritten: List[Dict[str, str]] = []
    scanned = 0
    for scan_base in targets:
        for dirpath, dirnames, _filenames in os.walk(scan_base, followlinks=False):
            if ".git" not in dirnames:
                continue
            hooks_dir = Path(dirpath) / ".git" / "hooks"
            if not hooks_dir.is_dir() or hooks_dir.is_symlink():
                continue
            for hook in sorted(hooks_dir.iterdir()):
                if hook.name.endswith(".sample") or hook.is_symlink() or not hook.is_file():
                    continue
                _ensure_within(hook, root, "git hook")
                raw_bytes = hook.read_bytes()
                if b"\x00" in raw_bytes or not raw_bytes.startswith(b"#!"):
                    continue
                scanned += 1
                newline_idx = raw_bytes.find(b"\n")
                first_bytes = raw_bytes if newline_idx == -1 else raw_bytes[:newline_idx]
                rest_bytes = b"" if newline_idx == -1 else raw_bytes[newline_idx:]
                try:
                    first_line = first_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    continue
                shebang_body = first_line[2:].strip()
                tokens = shebang_body.split(None, 1)
                if not tokens:
                    continue
                interp = tokens[0]
                trailing = (" " + tokens[1]) if len(tokens) > 1 else ""
                new_first: Optional[str] = None
                if interp in _BASH_SHEBANG_TARGETS:
                    new_first = f"#!/usr/bin/env bash{trailing}"
                else:
                    replaced = _replace_prefix_mappings(interp, mappings)
                    if replaced is not None and replaced != interp:
                        new_first = f"#!{replaced}{trailing}"
                if new_first is not None and new_first != first_line:
                    if not dry_run:
                        mode = stat.S_IMODE(os.lstat(hook).st_mode)
                        atomic_write_bytes(hook, new_first.encode("utf-8") + rest_bytes, mode=mode)
                    rewritten.append({
                        "file": str(hook),
                        "before": first_line,
                        "after": new_first,
                    })

    return {"rewritten": rewritten, "scanned": scanned, "dry_run": dry_run}


def _atomic_replace_symlink(link_path: Path, target: str) -> None:
    parent = link_path.parent
    tmp_link: Optional[Path] = None
    try:
        for _ in range(16):
            cand = parent / f".{link_path.name}.symlink.{os.getpid()}.{secrets.token_hex(6)}"
            try:
                os.symlink(target, cand)
                tmp_link = cand
                break
            except FileExistsError:
                continue
        if tmp_link is None:
            raise TransferError(f"unable to create temporary symlink in {parent}")
        os.replace(tmp_link, link_path)
        tmp_link = None
    finally:
        if tmp_link is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp_link)


def rewrite_symlinks(
    dest_root: Path,
    old_root: str,
    new_root: str,
    *,
    dry_run: bool = False,
    path_mappings: Optional[Sequence[Tuple[str, str]]] = None,
    scan_dirs: Optional[Sequence[Path]] = None,
) -> Dict[str, Any]:
    """Rewrite absolute symlinks pointing under old_root/source_cwd -> dest_cwd and refuse escaping symlinks."""
    root = Path(validate_abs_path(str(dest_root), "dest_root"))
    mappings = _normalize_path_mappings(old_root, new_root, path_mappings)
    real_root = root.resolve()
    if not root.is_dir():
        raise TransferValidationError(f"destination root does not exist: {root}")
    targets = _resolve_scan_dirs(root, scan_dirs)

    rewritten: List[Dict[str, str]] = []
    verified = 0

    for scan_base in targets:
        for dirpath, dirnames, filenames in os.walk(scan_base, followlinks=False):
            entries = list(sorted(dirnames)) + list(sorted(filenames))
            for name in entries:
                cand = Path(dirpath) / name
                if not cand.is_symlink():
                    continue
                target = os.readlink(cand)
                if os.path.isabs(target):
                    if ".." in Path(target).parts:
                        raise TransferValidationError(f"refusing symlink with path traversal: {cand} -> {target!r}")
                    replaced = _replace_prefix_mappings(target, mappings)
                    if replaced is not None and replaced != target:
                        if not dry_run:
                            _atomic_replace_symlink(cand, replaced)
                        rewritten.append({"link": str(cand), "before": target, "after": replaced})
                    else:
                        verified += 1
                else:
                    resolved = (cand.parent / target).resolve()
                    try:
                        resolved.relative_to(real_root)
                    except ValueError as exc:
                        raise TransferValidationError(
                            f"refusing relative symlink escaping destination root: {cand} -> {target!r}"
                        ) from exc
                    verified += 1

    return {"rewritten": rewritten, "verified": verified, "dry_run": dry_run}


def rewrite_destination_workspaces(
    dest_root: Path,
    workspaces: Sequence[Mapping[str, str]],
    *,
    source_root: Optional[str] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Run pointer, hook-shebang, and symlink rewrites across mapped destination workspaces."""
    root_norm = validate_abs_path(str(dest_root), "dest_root")
    root = Path(root_norm)
    if not workspaces:
        raise TransferValidationError("rewrite_destination_workspaces requires at least one workspace mapping")
    validated = collect_workspace_mappings({"workspaces": list(workspaces)}, root_norm)
    mappings = _ordered_path_mappings(validated, source_root=source_root, dest_root=root_norm)
    scan_dirs = [Path(w["destination_cwd"]) for w in validated]
    fallback_old = validate_abs_path(source_root, "source_root") if source_root else mappings[-1][0]

    ptr_report = rewrite_git_pointers(
        root,
        fallback_old,
        root_norm,
        dry_run=dry_run,
        path_mappings=mappings,
        scan_dirs=scan_dirs,
    )
    hook_report = rewrite_hook_shebangs(
        root,
        fallback_old,
        root_norm,
        dry_run=dry_run,
        path_mappings=mappings,
        scan_dirs=scan_dirs,
    )
    sym_report = rewrite_symlinks(
        root,
        fallback_old,
        root_norm,
        dry_run=dry_run,
        path_mappings=mappings,
        scan_dirs=scan_dirs,
    )
    return {
        "ok": True,
        "dest_root": root_norm,
        "workspace_count": len(validated),
        "pointers": ptr_report,
        "hooks": hook_report,
        "symlinks": sym_report,
    }


def read_git_head(repo_path: Path, *, git_bin: str = "git", timeout_s: int = 30) -> str:
    """Return full HEAD SHA for repo_path via argv-only git invocation."""
    path_str = validate_abs_path(str(repo_path), "repo_path")
    proc = subprocess.run(
        [git_bin, "-C", path_str, "rev-parse", "--verify", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout_s,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()[:240]
        raise TransferError(f"git rev-parse HEAD failed for {path_str}: {detail}")
    sha = proc.stdout.strip()
    if not re.fullmatch(r"[0-9a-fA-F]{40,64}", sha):
        raise TransferError(f"unexpected git HEAD output for {path_str}: {sha!r}")
    return sha.lower()


def verify_head_parity(
    source_repos: Mapping[str, Path],
    dest_repos: Mapping[str, Path],
    *,
    git_bin: str = "git",
    dest_head_reader: Optional[Callable[[str, Path], str]] = None,
) -> Dict[str, Any]:
    """Verify exact ``git rev-parse HEAD`` parity across source and destination repos/worktrees."""
    if not source_repos:
        raise TransferValidationError("verify_head_parity requires at least one repository/worktree")
    if set(source_repos.keys()) != set(dest_repos.keys()):
        raise TransferError("source and destination repo sets do not match")

    results: Dict[str, Dict[str, str]] = {}
    mismatches: List[Dict[str, str]] = []
    for name in sorted(source_repos.keys()):
        src_sha = read_git_head(source_repos[name], git_bin=git_bin)
        if dest_head_reader is not None:
            dst_sha = dest_head_reader(name, dest_repos[name])
        else:
            dst_sha = read_git_head(dest_repos[name], git_bin=git_bin)
        results[name] = {"source_head": src_sha, "dest_head": dst_sha}
        if src_sha != dst_sha:
            mismatches.append({"name": name, "source_head": src_sha, "dest_head": dst_sha})
    if mismatches:
        detail = ", ".join(f"{m['name']} ({m['source_head'][:12]} != {m['dest_head'][:12]})" for m in mismatches)
        raise TransferError(f"HEAD parity mismatch between source and destination: {detail}")
    return {"ok": True, "repos": results}


# ---------------------------------------------------------------------------
# Claude project slug & transcript JSONL cwd rewriter
# ---------------------------------------------------------------------------


def claude_project_slug(cwd: str) -> str:
    """Compute Claude Code's sanitized project directory slug matching ``ade_tell_all_local.claude_project``."""
    if not isinstance(cwd, str) or not cwd or _has_control_chars(cwd):
        raise TransferValidationError("cwd must be a non-empty string without control characters")
    raw = cwd.encode("utf-16-le")
    units = [int.from_bytes(raw[i : i + 2], "little") for i in range(0, len(raw), 2)]
    escaped = re.sub(r"[^a-zA-Z0-9]", "-", "".join(map(chr, units)))
    if len(escaped) <= 200:
        return escaped
    digest = 0
    for unit in units:
        digest = (31 * digest + unit) & 0xFFFFFFFF
    digest = abs(digest - 2**32 if digest >= 2**31 else digest)
    suffix = ""
    while digest:
        digest, digit = divmod(digest, 36)
        suffix = "0123456789abcdefghijklmnopqrstuvwxyz"[digit] + suffix
    return escaped[:200] + "-" + (suffix or "0")


def _rewrite_cwd_value(
    value: str,
    old_cwd: str,
    new_cwd: str,
    old_root: Optional[str],
    new_root: Optional[str],
    path_mappings: Optional[Sequence[Tuple[str, str]]] = None,
) -> Tuple[str, bool]:
    replaced = _replace_prefix(value, old_cwd, new_cwd)
    if replaced is not None:
        return replaced, replaced != value
    if path_mappings:
        replaced_map = _replace_prefix_mappings(value, path_mappings)
        if replaced_map is not None:
            return replaced_map, replaced_map != value
    if old_root and new_root:
        replaced_root = _replace_prefix(value, old_root, new_root)
        if replaced_root is not None:
            return replaced_root, replaced_root != value
    return value, False


def _rewrite_obj_cwds(
    obj: Any,
    old_cwd: str,
    new_cwd: str,
    old_root: Optional[str],
    new_root: Optional[str],
    path_mappings: Optional[Sequence[Tuple[str, str]]] = None,
) -> Tuple[Any, bool]:
    changed = False
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            if k == "cwd" and isinstance(v, str) and v.startswith("/"):
                new_v, did = _rewrite_cwd_value(v, old_cwd, new_cwd, old_root, new_root, path_mappings)
                out[k] = new_v
                changed = changed or did
            else:
                new_v, did = _rewrite_obj_cwds(v, old_cwd, new_cwd, old_root, new_root, path_mappings)
                out[k] = new_v
                changed = changed or did
        return out, changed
    if isinstance(obj, list):
        out_list: List[Any] = []
        for item in obj:
            new_item, did = _rewrite_obj_cwds(item, old_cwd, new_cwd, old_root, new_root, path_mappings)
            out_list.append(new_item)
            changed = changed or did
        return out_list, changed
    return obj, False


def rewrite_transcript_jsonl(
    src_file: Path,
    dest_file: Path,
    old_cwd: str,
    new_cwd: str,
    *,
    old_root: Optional[str] = None,
    new_root: Optional[str] = None,
    path_mappings: Optional[Sequence[Tuple[str, str]]] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Rewrite ``cwd`` fields in a provider JSONL transcript atomically; fail closed on malformed JSON."""
    src = Path(validate_abs_path(str(src_file), "src_file"))
    dst = Path(validate_abs_path(str(dest_file), "dest_file"))
    old_c = validate_abs_path(old_cwd, "old_cwd")
    new_c = validate_abs_path(new_cwd, "new_cwd")
    old_r = validate_abs_path(old_root, "old_root") if old_root else None
    new_r = validate_abs_path(new_root, "new_root") if new_root else None

    _assert_not_symlink(src, "source transcript")
    _assert_not_symlink(dst, "destination transcript")
    if not src.is_file():
        raise TransferError(f"source transcript not found: {src}")

    raw_text = src.read_text(encoding="utf-8")
    out_lines: List[str] = []
    lines_total = 0
    lines_rewritten = 0
    for idx, line in enumerate(raw_text.splitlines(), start=1):
        if not line.strip():
            continue
        lines_total += 1
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise TransferError(f"malformed JSON in transcript {src} line {idx}: {exc}") from exc
        if not isinstance(record, dict):
            raise TransferError(f"transcript {src} line {idx} is not a JSON object")
        updated, did_change = _rewrite_obj_cwds(record, old_c, new_c, old_r, new_r, path_mappings)
        if did_change:
            lines_rewritten += 1
        out_lines.append(json.dumps(updated, ensure_ascii=False, separators=(",", ":")))

    if not dry_run:
        dst.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(dst.parent, 0o700)
        payload = ("\n".join(out_lines) + ("\n" if out_lines else "")).encode("utf-8")
        atomic_write_bytes(dst, payload, mode=0o600)

    return {
        "src_file": str(src),
        "dest_file": str(dst),
        "lines_total": lines_total,
        "lines_rewritten": lines_rewritten,
        "dry_run": dry_run,
    }


def stage_claude_transcript(
    src_claude_dir: Path,
    dest_claude_dir: Path,
    session_id: str,
    old_cwd: str,
    new_cwd: str,
    *,
    old_root: Optional[str] = None,
    new_root: Optional[str] = None,
    path_mappings: Optional[Sequence[Tuple[str, str]]] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Rewrite a Claude transcript JSONL into its destination sanitized project-slug directory."""
    safe_sid = validate_transfer_id(session_id)
    src_base = Path(validate_abs_path(str(src_claude_dir), "src_claude_dir"))
    dst_base = Path(validate_abs_path(str(dest_claude_dir), "dest_claude_dir"))
    old_slug = claude_project_slug(validate_abs_path(old_cwd, "old_cwd"))
    new_slug = claude_project_slug(validate_abs_path(new_cwd, "new_cwd"))

    src_file = src_base / "projects" / old_slug / f"{safe_sid}.jsonl"
    dst_file = dst_base / "projects" / new_slug / f"{safe_sid}.jsonl"
    result = rewrite_transcript_jsonl(
        src_file,
        dst_file,
        old_cwd,
        new_cwd,
        old_root=old_root,
        new_root=new_root,
        path_mappings=path_mappings,
        dry_run=dry_run,
    )
    result["old_slug"] = old_slug
    result["new_slug"] = new_slug
    result["session_id"] = safe_sid
    return result


# ---------------------------------------------------------------------------
# Bidirectional transfer proof verification
# ---------------------------------------------------------------------------


def verify_bidirectional_transfer_proof(
    *,
    source_server_id: str,
    dest_server_id: str,
    agent_map: Mapping[str, str],
    source_labels_by_agent: Mapping[str, Mapping[str, Any]],
    dest_labels_by_agent: Mapping[str, Mapping[str, Any]],
) -> Dict[str, Any]:
    """Verify bidirectional ``ade.transferred_from`` / ``ade.transferred_to`` proof for every moved agent."""
    if not agent_map:
        raise TransferError("bidirectional transfer proof requires at least one mapped agent")
    src_srv = validate_host_or_server(source_server_id, "source_server_id")
    dst_srv = validate_host_or_server(dest_server_id, "dest_server_id")
    if src_srv == dst_srv:
        raise TransferError("source_server_id and dest_server_id must differ")

    verified: List[Dict[str, str]] = []
    for old_id, new_id in sorted(agent_map.items()):
        old_norm = validate_uuid(old_id, "old_agent_id")
        new_norm = validate_uuid(new_id, "new_agent_id")
        if old_norm == new_norm:
            raise TransferError(f"source and destination agent IDs must differ: {old_norm}")

        dst_labels = dest_labels_by_agent.get(new_norm)
        if not isinstance(dst_labels, Mapping):
            raise TransferError(f"missing destination labels for agent {new_norm}")
        expected_from = f"{src_srv}:{old_norm}"
        actual_from = dst_labels.get("ade.transferred_from")
        if actual_from != expected_from:
            raise TransferError(
                f"destination agent {new_norm} ade.transferred_from mismatch: "
                f"expected {expected_from!r}, got {actual_from!r}"
            )

        src_labels = source_labels_by_agent.get(old_norm)
        if not isinstance(src_labels, Mapping):
            raise TransferError(f"missing source labels for agent {old_norm}")
        expected_to = f"{dst_srv}:{new_norm}"
        actual_to = src_labels.get("ade.transferred_to")
        if actual_to != expected_to:
            raise TransferError(
                f"source agent {old_norm} ade.transferred_to mismatch: "
                f"expected {expected_to!r}, got {actual_to!r}"
            )
        retired_to = src_labels.get("ade.retired_to")
        if retired_to is not None and retired_to != new_norm:
            raise TransferError(
                f"source agent {old_norm} ade.retired_to mismatch: "
                f"expected {new_norm!r}, got {retired_to!r}"
            )

        verified.append({
            "old_agent_id": old_norm,
            "new_agent_id": new_norm,
            "transferred_from": expected_from,
            "transferred_to": expected_to,
        })

    return {"ok": True, "verified": verified}


# ---------------------------------------------------------------------------
# Injectable external tool configuration & subprocess wrapper
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ToolPaths:
    ade_host_parity: str
    ade_tell_all_local: str
    paseo_set_model: str
    ade_coord: str
    ade_lead_of: str
    ade_send_guard: str
    ade_transfer: str
    paseo_bin: str
    git_bin: str
    rsync_bin: str
    ssh_bin: str
    import_cmd: Optional[str] = None
    retire_cmd: Optional[str] = None
    dest_head_cmd: Optional[str] = None
    dest_cmd: Optional[str] = None
    dest_ssh: Optional[str] = None
    dest_ade_root: Optional[str] = None
    fleet_config: Optional[Path] = None
    secret_deny_policy: Optional[Path] = None
    explicit_tools: FrozenSet[str] = frozenset()

    @property
    def paseo_bin_explicit(self) -> bool:
        return "paseo" in self.explicit_tools


def resolve_tool_paths(
    args: Optional[argparse.Namespace] = None,
    env: Optional[Mapping[str, str]] = None,
) -> ToolPaths:
    source = os.environ if env is None else env
    bdir = _bin_dir()
    explicit: set[str] = set()

    def _pick(attr: str, env_key: str, default: Optional[str], logical_name: Optional[str] = None) -> Optional[str]:
        val = getattr(args, attr, None) if args is not None else None
        if val:
            if logical_name:
                explicit.add(logical_name)
            return str(val)
        from_env = (source.get(env_key) or "").strip()
        if from_env:
            if logical_name:
                explicit.add(logical_name)
            return from_env
        return default

    fleet_raw = _pick("fleet_config", "ADE_TRANSFER_FLEET_CONFIG", None)
    secret_raw = _pick("secret_deny_policy", "ADE_TRANSFER_SECRET_DENY_POLICY", None)

    return ToolPaths(
        ade_host_parity=_pick("ade_host_parity", "ADE_TRANSFER_HOST_PARITY_BIN", str(bdir / "ade-host-parity"), "ade-host-parity") or "",
        ade_tell_all_local=_pick("ade_tell_all_local", "ADE_TRANSFER_TELL_ALL_BIN", str(bdir / "ade-tell-all-local"), "ade-tell-all-local") or "",
        paseo_set_model=_pick("paseo_set_model", "ADE_TRANSFER_PASEO_SET_MODEL_BIN", str(bdir / "paseo-set-model"), "paseo-set-model") or "",
        ade_coord=_pick("ade_coord", "ADE_TRANSFER_COORD_BIN", str(bdir / "ade-coord"), "ade-coord") or "",
        ade_lead_of=_pick("ade_lead_of", "ADE_TRANSFER_LEAD_OF_BIN", str(bdir / "ade-lead-of"), "ade-lead-of") or "",
        ade_send_guard=_pick("ade_send_guard", "ADE_TRANSFER_SEND_GUARD_BIN", str(bdir / "ade_send_guard.py"), "ade-send-guard") or "",
        ade_transfer=_pick("ade_transfer", "ADE_TRANSFER_BIN", str(bdir / "ade-transfer"), "ade-transfer") or "",
        paseo_bin=_pick("paseo_bin", "ADE_TRANSFER_PASEO_BIN", shutil.which("paseo") or "paseo", "paseo") or "paseo",
        git_bin=_pick("git_bin", "ADE_TRANSFER_GIT_BIN", shutil.which("git") or "git", "git") or "git",
        rsync_bin=_pick("rsync_bin", "ADE_TRANSFER_RSYNC_BIN", shutil.which("rsync") or "rsync", "rsync") or "rsync",
        ssh_bin=_pick("ssh_bin", "ADE_TRANSFER_SSH_BIN", shutil.which("ssh") or "ssh", "ssh") or "ssh",
        import_cmd=_pick("import_cmd", "ADE_TRANSFER_IMPORT_BIN", None),
        retire_cmd=_pick("retire_cmd", "ADE_TRANSFER_RETIRE_BIN", None),
        dest_head_cmd=_pick("dest_head_cmd", "ADE_TRANSFER_DEST_HEAD_BIN", None),
        dest_cmd=_pick("dest_cmd", "ADE_TRANSFER_DEST_CMD", None),
        dest_ssh=_pick("dest_ssh", "ADE_TRANSFER_DEST_SSH", None),
        dest_ade_root=_pick("dest_ade_root", "ADE_TRANSFER_DEST_ADE_ROOT", None),
        fleet_config=Path(fleet_raw) if fleet_raw else None,
        secret_deny_policy=Path(secret_raw) if secret_raw else None,
        explicit_tools=frozenset(explicit),
    )


def _clean_controller_env(base_env: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """Return environment for controller subprocesses with PASEO_AGENT_ID unset (SKILL.md Phase 5.1)."""
    env = dict(os.environ if base_env is None else base_env)
    env.pop("PASEO_AGENT_ID", None)
    return env


def _command_argv(tool: str, *extra: str) -> List[str]:
    """Invoke executable scripts directly, or .py library modules via sys.executable."""
    if tool.endswith(".py") and not os.access(tool, os.X_OK):
        return [sys.executable, tool, *extra]
    return [tool, *extra]


def run_tool(
    argv: Sequence[str],
    *,
    stdin_text: Optional[str] = None,
    timeout_s: int = DEFAULT_TIMEOUT_S,
    env: Optional[Mapping[str, str]] = None,
) -> subprocess.CompletedProcess:  # type: ignore[type-arg]
    cmd = list(argv)
    if not cmd:
        raise TransferValidationError("empty command argv")
    try:
        return subprocess.run(
            cmd,
            input=stdin_text,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout_s,
            env=_clean_controller_env(env),
        )
    except FileNotFoundError as exc:
        raise TransferError(f"tool executable not found: {cmd[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise TransferError(f"tool timed out after {timeout_s}s: {cmd[0]}") from exc
    except OSError as exc:
        raise TransferError(f"failed to execute {cmd[0]}: {exc}") from exc


def _parse_json_stdout(proc: subprocess.CompletedProcess, label: str) -> Any:  # type: ignore[type-arg]
    raw = (proc.stdout or "").strip()
    if not raw:
        raise TransferError(f"{label} produced empty stdout (exit={proc.returncode})")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise TransferError(f"{label} produced invalid JSON: {exc}") from exc


@dataclass(frozen=True)
class DestinationTransport:
    """Explicit transport for destination-local primitives (parity, rewrites, HEAD, transfer-rebind)."""

    kind: str  # "dest_cmd" | "ssh" | "local" | "none"
    dest_host: str
    tools: ToolPaths
    dest_cmd: Optional[str] = None
    dest_ssh: Optional[str] = None
    dest_ade_root: Optional[str] = None

    @property
    def is_configured(self) -> bool:
        return self.kind != "none"

    def resolve_tool(self, tool_name: str) -> str:
        ade_tools = {
            "ade-host-parity": self.tools.ade_host_parity,
            "ade-tell-all-local": self.tools.ade_tell_all_local,
            "ade-transfer": self.tools.ade_transfer,
        }
        other_tools = {
            "git": self.tools.git_bin,
            "paseo": self.tools.paseo_bin,
        }
        if self.dest_ade_root and tool_name in ade_tools:
            return posixpath.join(self.dest_ade_root.rstrip("/"), "bin", tool_name)
        if self.kind == "ssh":
            if tool_name in self.tools.explicit_tools:
                return ade_tools.get(tool_name) or other_tools.get(tool_name) or tool_name
            return tool_name
        if tool_name in ade_tools:
            return ade_tools[tool_name]
        if tool_name in other_tools:
            return other_tools[tool_name]
        return tool_name

    def build_argv(self, remote_argv: Sequence[str], *, operation: str = "destination command") -> List[str]:
        cmd = list(remote_argv)
        if not cmd:
            raise TransferValidationError("empty destination command argv")
        if self.kind == "local":
            return cmd
        if self.kind == "dest_cmd":
            if not self.dest_cmd:
                raise TransferValidationError("dest_cmd transport missing executable")
            return _command_argv(self.dest_cmd, "--dest-host", self.dest_host, "--", *cmd)
        if self.kind == "ssh":
            if not self.dest_ssh:
                raise TransferValidationError("ssh transport missing --dest-ssh target")
            target = validate_host_or_server(self.dest_ssh, "--dest-ssh")
            quoted_cmd = " ".join(shlex.quote(arg) for arg in cmd)
            return [self.tools.ssh_bin, "-o", "BatchMode=yes", "--", target, quoted_cmd]
        raise TransferError(
            f"refusing to execute destination-local {operation} on source host for remote destination "
            f"{self.dest_host!r}: configure an explicit destination transport (--dest-ssh, --dest-cmd, or --local-dest)"
        )

    def run(
        self,
        remote_argv: Sequence[str],
        *,
        operation: str = "destination command",
        stdin_text: Optional[str] = None,
        timeout_s: int = DEFAULT_TIMEOUT_S,
        env: Optional[Mapping[str, str]] = None,
    ) -> subprocess.CompletedProcess:  # type: ignore[type-arg]
        argv = self.build_argv(remote_argv, operation=operation)
        return run_tool(argv, stdin_text=stdin_text, timeout_s=timeout_s, env=env)


def resolve_destination_transport(cfg: "TransferConfig") -> DestinationTransport:
    """Resolve the explicit destination transport, failing closed (kind='none') if unconfigured for remote dest."""
    dest_cmd = cfg.dest_cmd or cfg.tools.dest_cmd
    dest_ssh = cfg.dest_ssh or cfg.tools.dest_ssh
    dest_ade_root = cfg.dest_ade_root or cfg.tools.dest_ade_root
    if dest_ade_root is not None:
        dest_ade_root = validate_abs_path(dest_ade_root, "--dest-ade-root")
    if dest_cmd and dest_ssh:
        raise TransferValidationError("cannot combine --dest-cmd and --dest-ssh")
    if cfg.local_dest and (dest_cmd or dest_ssh):
        raise TransferValidationError("cannot combine --local-dest with --dest-cmd or --dest-ssh")
    if dest_cmd:
        return DestinationTransport(
            kind="dest_cmd",
            dest_host=cfg.dest_host,
            tools=cfg.tools,
            dest_cmd=dest_cmd,
            dest_ade_root=dest_ade_root,
        )
    if dest_ssh:
        return DestinationTransport(
            kind="ssh",
            dest_host=cfg.dest_host,
            tools=cfg.tools,
            dest_ssh=validate_host_or_server(dest_ssh, "--dest-ssh"),
            dest_ade_root=dest_ade_root,
        )
    if cfg.local_dest or cfg.source_host == cfg.dest_host:
        return DestinationTransport(
            kind="local",
            dest_host=cfg.dest_host,
            tools=cfg.tools,
            dest_ade_root=dest_ade_root,
        )
    return DestinationTransport(
        kind="none",
        dest_host=cfg.dest_host,
        tools=cfg.tools,
        dest_ade_root=dest_ade_root,
    )


def _clean_setting_value(raw: Any) -> Optional[str]:
    if not isinstance(raw, str):
        return None
    val = raw.strip()
    if not val or val in ("-", "?"):
        return None
    return val


def _extract_model_value(info: Mapping[str, Any]) -> Optional[str]:
    for key in ("Model", "model"):
        val = _clean_setting_value(info.get(key))
        if val is not None:
            return val
    for nested_key in ("config", "runtimeInfo"):
        nested = info.get(nested_key)
        if isinstance(nested, Mapping):
            val = _clean_setting_value(nested.get("model"))
            if val is not None:
                return val
    return None


def _extract_permission_mode_value(info: Mapping[str, Any]) -> Optional[str]:
    for key in ("Mode", "permission_mode", "permissionMode", "currentModeId", "mode"):
        val = _clean_setting_value(info.get(key))
        if val is not None:
            return val
    cfg = info.get("config")
    if isinstance(cfg, Mapping):
        for key in ("permissionMode", "permission_mode", "mode", "currentModeId"):
            val = _clean_setting_value(cfg.get(key))
            if val is not None:
                return val
    return None


_ACTIVE_AGENT_STATUSES = frozenset({
    "running",
    "busy",
    "streaming",
    "working",
    "queued",
    "pending",
    "active",
    "starting",
})


def _assess_source_retirement_state(info: Mapping[str, Any]) -> Dict[str, Any]:
    archived = bool(
        info.get("Archived") is True
        or info.get("archived") is True
        or bool(info.get("ArchivedAt"))
        or bool(info.get("archivedAt"))
    )
    status = str(info.get("Status") or info.get("status") or "").strip().lower()
    retired = archived and (status not in _ACTIVE_AGENT_STATUSES)
    return {
        "archived": archived,
        "status": status or "unknown",
        "retired": retired,
    }


# ---------------------------------------------------------------------------
# Deterministic plan generation & 6-stage controller
# ---------------------------------------------------------------------------


@dataclass
class TransferConfig:
    transfer_id: str
    repo: str
    source_host: str
    dest_host: str
    dest_server_id: str
    source_root: str
    dest_root: str
    state_dir: Path
    tools: ToolPaths
    apply: bool = False
    source_server_id: Optional[str] = None
    leads: Tuple[str, ...] = ()
    providers: Tuple[str, ...] = ()
    claude_config_dirs: Tuple[str, ...] = ()
    src_claude_dir: Optional[Path] = None
    dest_claude_dir: Optional[Path] = None
    sync_mode: str = "local"
    dest_parity_report: Optional[Path] = None
    source_proof_path: Optional[Path] = None
    dest_cmd: Optional[str] = None
    dest_ssh: Optional[str] = None
    dest_ade_root: Optional[str] = None
    local_dest: bool = False
    retire_via_paseo_archive: bool = False
    env: Optional[Mapping[str, str]] = None


def build_transfer_plan(cfg: TransferConfig) -> Dict[str, Any]:
    """Compute the deterministic 6-stage transfer plan without mutating source or destination."""
    policy = load_sync_deny_policy(
        fleet_toml=cfg.tools.fleet_config,
        secret_deny_json=cfg.tools.secret_deny_policy,
    )
    transport = resolve_destination_transport(cfg)

    parity_remote = _command_argv(
        transport.resolve_tool("ade-host-parity"),
        "--expect-server",
        cfg.dest_server_id,
        "--json",
    )
    for prov in cfg.providers:
        parity_remote.extend(["--provider", prov])
    for cdir in cfg.claude_config_dirs:
        parity_remote.extend(["--claude-config-dir", cdir])
    parity_cmd = transport.build_argv(parity_remote) if transport.is_configured else parity_remote

    tplan_cmd = _command_argv(cfg.tools.ade_tell_all_local, "transfer-plan")
    if cfg.leads:
        for lead in cfg.leads:
            tplan_cmd.extend(["--lead", lead])
    else:
        tplan_cmd.extend(["--repo", cfg.repo])
    tplan_cmd.extend([
        "--dest-server", cfg.dest_server_id,
        "--dest-root", cfg.dest_root,
        "--json",
    ])

    quiet_cmd = _command_argv(cfg.tools.ade_tell_all_local, "quiet")
    for lead in cfg.leads:
        quiet_cmd.extend(["--lead", lead])
    quiet_cmd.extend(["--reason", f"ade-transfer {cfg.transfer_id}", "--json"])

    rebind_remote = _command_argv(
        transport.resolve_tool("ade-tell-all-local"),
        "transfer-rebind",
        "--source-manifest",
        str(cfg.state_dir / f"{cfg.transfer_id}.manifest.json"),
        "--dest-server",
        cfg.dest_server_id,
        "--apply" if cfg.apply else "--json",
    )
    if cfg.apply:
        rebind_remote.append("--json")
    rebind_cmd = transport.build_argv(rebind_remote) if transport.is_configured else rebind_remote

    rewrite_remote = _command_argv(transport.resolve_tool("ade-transfer"), "rewrite-dest", "--mapping-stdin", "--json")
    rewrite_cmd = transport.build_argv(rewrite_remote) if transport.is_configured else rewrite_remote

    return {
        "schema": PLAN_SCHEMA,
        "transfer_id": cfg.transfer_id,
        "repo": cfg.repo,
        "source_host": cfg.source_host,
        "dest_host": cfg.dest_host,
        "source_server_id": cfg.source_server_id,
        "dest_server_id": cfg.dest_server_id,
        "source_root": cfg.source_root,
        "dest_root": cfg.dest_root,
        "mode": "apply" if cfg.apply else "dry-run",
        "sync_mode": cfg.sync_mode,
        "dest_transport": transport.kind,
        "sync_deny_count": len(policy.all_deny_patterns),
        "cache_exclude_count": len(policy.cache_excludes),
        "stages": [
            {
                "stage": "preflight_parity",
                "commands": [parity_cmd, tplan_cmd],
                "checks": ["ade-host-parity", "transfer-plan", "fleet.sync_deny"],
            },
            {
                "stage": "quiesce_fence",
                "commands": [quiet_cmd, _command_argv(cfg.tools.paseo_bin, "agent", "inspect", "<old_agent_id>", "--json")],
                "checks": ["drain_active_turns", "capture_source_model_mode", "checkpoint_snapshot"],
            },
            {
                "stage": "sync_repo_worktrees",
                "sync_mode": cfg.sync_mode,
                "commands": [rewrite_cmd],
                "checks": [
                    "manifest_destination_cwd_copy",
                    "sync_deny_filter",
                    "cache_exclude",
                    "git_pointer_rewrite",
                    "hook_shebang_rewrite",
                    "symlink_rewrite",
                    "head_parity",
                ],
            },
            {
                "stage": "stage_transcripts_import",
                "commands": [_command_argv(cfg.tools.paseo_set_model, "get", "<agent_id>", "--json", "--host", cfg.dest_host)],
                "checks": ["transcript_cwd_slug_rewrite", "fenced_import", "explicit_model_restore", "permission_mode_verify"],
            },
            {
                "stage": "rebind_labels_coord",
                "commands": [rebind_cmd, _command_argv(cfg.tools.ade_coord, "handoff", "transfer")],
                "checks": ["transfer_rebind", "resource_free_coord_handoff", "bidirectional_transfer_proof"],
            },
            {
                "stage": "verify_retire_source",
                "commands": [
                    _command_argv(cfg.tools.ade_lead_of, "get", cfg.repo, "--json"),
                    _command_argv(cfg.tools.ade_send_guard, "<old_agent_id>"),
                    _command_argv(cfg.tools.paseo_bin, "agent", "inspect", "<old_agent_id>", "--json"),
                ],
                "checks": [
                    "lead_of_dest_resolution",
                    "send_guard_redirect",
                    "source_retirement_and_archive_verify",
                ],
            },
        ],
    }


class TransferController:
    """Executes and persists the 6 idempotent transfer stages under an exclusive flock."""

    def __init__(self, cfg: TransferConfig, ledger_path: Path, ledger: Dict[str, Any]) -> None:
        self.cfg = cfg
        self.ledger_path = ledger_path
        self.ledger = ledger
        self.dest_transport = resolve_destination_transport(cfg)
        self.policy = load_sync_deny_policy(
            fleet_toml=cfg.tools.fleet_config,
            secret_deny_json=cfg.tools.secret_deny_policy,
        )

    def _artifact_path(self, suffix: str) -> Path:
        return ensure_state_dir(self.cfg.state_dir) / f"{self.cfg.transfer_id}.{suffix}"

    def _persist(self) -> None:
        save_ledger(self.ledger_path, self.ledger)

    def _stage_artifact(self, stage: str, key: str, default: Any = None) -> Any:
        return self.ledger.get("stages", {}).get(stage, {}).get("artifacts", {}).get(key, default)

    def _load_manifest(self) -> Dict[str, Any]:
        mpath_str = self._stage_artifact("preflight_parity", "manifest_path")
        if not mpath_str:
            raise TransferError("missing manifest_path from preflight_parity stage")
        return read_private_json(Path(mpath_str))

    def _inspect_source_agent(self, agent_id: str) -> Dict[str, Any]:
        proc = run_tool(
            _command_argv(self.cfg.tools.paseo_bin, "agent", "inspect", agent_id, "--json"),
            env=self.cfg.env,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()[:240]
            raise TransferError(f"source paseo agent inspect failed for {agent_id} (exit {proc.returncode}): {err}")
        info = _parse_json_stdout(proc, "paseo agent inspect (source)")
        if not isinstance(info, dict):
            raise TransferError(f"source paseo agent inspect returned non-object JSON for {agent_id}")
        return info

    def _inspect_dest_agent(self, agent_id: str) -> Dict[str, Any]:
        if self.dest_transport.is_configured:
            remote_argv = _command_argv(
                self.dest_transport.resolve_tool("paseo"),
                "agent",
                "inspect",
                agent_id,
                "--json",
            )
            proc = self.dest_transport.run(
                remote_argv,
                operation="paseo agent inspect",
                env=self.cfg.env,
            )
        else:
            proc = run_tool(
                _command_argv(self.cfg.tools.paseo_bin, "--host", self.cfg.dest_host, "agent", "inspect", agent_id, "--json"),
                env=self.cfg.env,
            )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()[:240]
            raise TransferError(f"destination paseo agent inspect failed for {agent_id} (exit {proc.returncode}): {err}")
        info = _parse_json_stdout(proc, "paseo agent inspect (destination)")
        if not isinstance(info, dict):
            raise TransferError(f"destination paseo agent inspect returned non-object JSON for {agent_id}")
        return info

    def _capture_source_agent_settings(
        self,
        manifest: Mapping[str, Any],
        *,
        existing: Optional[Mapping[str, Mapping[str, Any]]] = None,
    ) -> Dict[str, Dict[str, str]]:
        """Capture source model and permission mode for every manifest agent before import (fail closed)."""
        captured: Dict[str, Dict[str, str]] = {}
        if isinstance(existing, Mapping):
            for aid, row in existing.items():
                if isinstance(row, Mapping):
                    m_val = _clean_setting_value(row.get("model"))
                    p_val = _clean_setting_value(row.get("permission_mode"))
                    if m_val and p_val:
                        captured[validate_uuid(str(aid), "old_agent_id")] = {
                            "model": m_val,
                            "permission_mode": p_val,
                            "capture_source": str(row.get("capture_source") or "checkpoint"),
                        }

        workspaces = manifest.get("workspaces") if isinstance(manifest.get("workspaces"), list) else []
        for ws in workspaces:
            if not isinstance(ws, dict):
                continue
            for row in ws.get("agents") or ():
                if not isinstance(row, dict):
                    continue
                raw_id = row.get("old_agent_id")
                if not isinstance(raw_id, str) or not raw_id.strip():
                    raise TransferError("manifest agent entry missing old_agent_id")
                old_id = validate_uuid(raw_id, "old_agent_id")
                if old_id in captured:
                    continue

                manifest_model = _extract_model_value(row)
                manifest_mode = _extract_permission_mode_value(row)
                model_val = manifest_model
                mode_val = manifest_mode
                sources_used: List[str] = []
                if manifest_model or manifest_mode:
                    sources_used.append("manifest")

                if model_val is None or mode_val is None:
                    inspect_info = self._inspect_source_agent(old_id)
                    sources_used.append("paseo_inspect")
                    if model_val is None:
                        model_val = _extract_model_value(inspect_info)
                    if mode_val is None:
                        mode_val = _extract_permission_mode_value(inspect_info)

                if model_val is None:
                    mproc = run_tool(
                        _command_argv(self.cfg.tools.paseo_set_model, "get", old_id, "--json"),
                        env=self.cfg.env,
                    )
                    if mproc.returncode == 0:
                        minfo = _parse_json_stdout(mproc, "paseo-set-model get (source)")
                        if isinstance(minfo, dict):
                            model_val = _extract_model_value(minfo)
                            if model_val is not None:
                                sources_used.append("paseo_set_model")

                if model_val is None:
                    raise TransferError(
                        f"failed to capture source model for agent {old_id} before import; refusing silent skip"
                    )
                if mode_val is None:
                    raise TransferError(
                        f"failed to capture source permission mode for agent {old_id} before import; refusing silent skip"
                    )
                captured[old_id] = {
                    "model": model_val,
                    "permission_mode": mode_val,
                    "capture_source": "+".join(sources_used) or "paseo_inspect",
                }
        return captured

    def _verify_source_agents_retired(self, agent_ids: Sequence[str]) -> Tuple[bool, List[Dict[str, Any]], List[str]]:
        details: List[Dict[str, Any]] = []
        live_ids: List[str] = []
        for old_id in sorted(set(agent_ids)):
            info = self._inspect_source_agent(old_id)
            assessed = _assess_source_retirement_state(info)
            details.append({"agent_id": old_id, **assessed})
            if not assessed["retired"]:
                live_ids.append(old_id)
        return (len(live_ids) == 0), details, live_ids

    # -- Stage 1: preflight_parity -----------------------------------------

    def stage_preflight_parity(self) -> Tuple[str, Dict[str, Any]]:
        parity_path = self._artifact_path("parity.json")
        if self.cfg.dest_parity_report is not None:
            parity_report = read_private_json(self.cfg.dest_parity_report)
            atomic_write_json(parity_path, parity_report, mode=0o600)
        else:
            parity_argv = _command_argv(
                self.dest_transport.resolve_tool("ade-host-parity"),
                "--expect-server",
                self.cfg.dest_server_id,
                "--json",
            )
            for prov in self.cfg.providers:
                parity_argv.extend(["--provider", prov])
            for cdir in self.cfg.claude_config_dirs:
                parity_argv.extend(["--claude-config-dir", cdir])
            proc = self.dest_transport.run(
                parity_argv,
                operation="ade-host-parity",
                env=self.cfg.env,
            )
            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout).strip()[:300]
                raise TransferError(f"ade-host-parity failed (exit {proc.returncode}): {err}")
            parity_report = _parse_json_stdout(proc, "ade-host-parity")
            if not isinstance(parity_report, dict):
                raise TransferError("ade-host-parity returned non-object JSON")
            atomic_write_json(parity_path, parity_report, mode=0o600)

        if parity_report.get("ok") is not True:
            missing = parity_report.get("missing")
            raise TransferError(f"destination parity check failed (missing={missing})")
        reported_srv = parity_report.get("server_id") or parity_report.get("serverId")
        if reported_srv != self.cfg.dest_server_id:
            raise TransferError(
                f"parity report bound to server {reported_srv!r}, expected {self.cfg.dest_server_id!r}"
            )

        manifest_path = self._artifact_path("manifest.json")
        tplan_argv = _command_argv(self.cfg.tools.ade_tell_all_local, "transfer-plan")
        if self.cfg.leads:
            for lead in self.cfg.leads:
                tplan_argv.extend(["--lead", lead])
        else:
            tplan_argv.extend(["--repo", self.cfg.repo])
        tplan_argv.extend([
            "--dest-server", self.cfg.dest_server_id,
            "--dest-root", self.cfg.dest_root,
            "--dest-parity-report", str(parity_path),
            "--output", str(manifest_path),
            "--json",
        ])
        tproc = run_tool(tplan_argv, env=self.cfg.env)
        if tproc.returncode != 0:
            err = (tproc.stderr or tproc.stdout).strip()[:300]
            raise TransferError(f"ade-tell-all-local transfer-plan refused (exit {tproc.returncode}): {err}")
        manifest = _parse_json_stdout(tproc, "transfer-plan")
        if not isinstance(manifest, dict):
            raise TransferError("transfer-plan returned non-object JSON")
        if manifest.get("eligible_for_native_set") is not True:
            raise TransferError("transfer-plan marked workspace set ineligible for native transfer")
        if manifest.get("dest_server_id") != self.cfg.dest_server_id:
            raise TransferError(
                f"transfer-plan dest_server_id mismatch: {manifest.get('dest_server_id')!r} != {self.cfg.dest_server_id!r}"
            )
        src_srv = manifest.get("source_server_id")
        if not isinstance(src_srv, str) or not src_srv:
            raise TransferError("transfer-plan manifest missing source_server_id")
        if src_srv == self.cfg.dest_server_id:
            raise TransferError("source_server_id and dest_server_id must differ")

        workspace_mappings = collect_workspace_mappings(manifest, self.cfg.dest_root)

        atomic_write_json(manifest_path, manifest, mode=0o600)
        self.ledger["source_server_id"] = validate_host_or_server(src_srv, "source_server_id")

        workspaces = manifest.get("workspaces") if isinstance(manifest.get("workspaces"), list) else []
        agent_count = sum(
            len(ws.get("agents", [])) for ws in workspaces if isinstance(ws, dict) and isinstance(ws.get("agents"), list)
        )
        summary = (
            f"parity ok for {self.cfg.dest_server_id}; transfer-plan eligible "
            f"({len(workspace_mappings)} workspaces, {agent_count} agents, {len(self.policy.all_deny_patterns)} sync_deny rules)"
        )
        artifacts = {
            "parity_report_path": str(parity_path),
            "manifest_path": str(manifest_path),
            "source_server_id": src_srv,
            "dest_server_id": self.cfg.dest_server_id,
            "dest_transport": self.dest_transport.kind,
            "workspace_count": len(workspace_mappings),
            "agent_count": agent_count,
            "sync_deny_pattern_count": len(self.policy.all_deny_patterns),
        }
        return summary, artifacts

    # -- Stage 2: quiesce_fence --------------------------------------------

    def stage_quiesce_fence(self) -> Tuple[str, Dict[str, Any]]:
        manifest = self._load_manifest()
        quiet_argv = _command_argv(self.cfg.tools.ade_tell_all_local, "quiet")
        for lead in self.cfg.leads or tuple(manifest.get("leads") or ()):
            quiet_argv.extend(["--lead", str(lead)])
        if not self.cfg.apply:
            quiet_argv.append("--dry-run")
        quiet_argv.extend(["--reason", f"ade-transfer {self.cfg.transfer_id}", "--json"])

        proc = run_tool(quiet_argv, env=self.cfg.env)
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()[:300]
            raise TransferError(f"ade-tell-all-local quiet failed (exit {proc.returncode}): {err}")
        qreport = _parse_json_stdout(proc, "ade-tell-all-local quiet")
        if not isinstance(qreport, dict):
            raise TransferError("ade-tell-all-local quiet returned non-object JSON")

        if self.cfg.apply:
            for blocker_key in ("active", "running", "pending_permissions", "pending_questions", "unavailable_hosts"):
                val = qreport.get(blocker_key)
                if isinstance(val, list) and val:
                    raise TransferError(f"quiesce incomplete: non-empty {blocker_key} ({len(val)})")
                if isinstance(val, int) and val > 0:
                    raise TransferError(f"quiesce incomplete: {blocker_key}={val}")

        source_agent_settings = self._capture_source_agent_settings(manifest)

        checkpoint = {
            "schema": CHECKPOINT_SCHEMA,
            "transfer_id": self.cfg.transfer_id,
            "repo": self.cfg.repo,
            "source_host": self.cfg.source_host,
            "dest_host": self.cfg.dest_host,
            "source_server_id": self.ledger.get("source_server_id"),
            "dest_server_id": self.cfg.dest_server_id,
            "captured_at": utc_now_iso(),
            "mode": "apply" if self.cfg.apply else "dry-run",
            "manifest_path": self._stage_artifact("preflight_parity", "manifest_path"),
            "leads": list(manifest.get("leads") or ()),
            "source_agent_settings": source_agent_settings,
            "quiet_summary": {
                "status": qreport.get("status", "quiet"),
                "idle_count": qreport.get("idle_count", 0),
            },
        }
        checkpoint_path = self._artifact_path("checkpoint.json")
        atomic_write_json(checkpoint_path, checkpoint, mode=0o600)
        self.ledger["checkpoint"] = checkpoint
        summary = (
            f"quiesced source ({checkpoint['quiet_summary'].get('status')}); "
            f"captured {len(source_agent_settings)} agent setting(s); checkpoint saved"
        )
        return summary, {
            "checkpoint_path": str(checkpoint_path),
            "quiet_report": qreport,
            "source_agent_settings_count": len(source_agent_settings),
        }

    # -- Stage 3: sync_repo_worktrees --------------------------------------

    def _collect_repo_pairs(
        self,
        workspace_mappings: Sequence[Mapping[str, str]],
    ) -> Tuple[Dict[str, Path], Dict[str, Path]]:
        src_repos: Dict[str, Path] = {}
        dst_repos: Dict[str, Path] = {}
        for ws in workspace_mappings:
            src_path = Path(ws["source_cwd"])
            dst_path = Path(ws["destination_cwd"])
            if (src_path / ".git").exists():
                src_repos[ws["label"]] = src_path
                dst_repos[ws["label"]] = dst_path
        return src_repos, dst_repos

    def _make_dest_head_reader(self) -> Optional[Callable[[str, Path], str]]:
        if self.cfg.tools.dest_head_cmd:
            tool = self.cfg.tools.dest_head_cmd

            def _read_via_cmd(name: str, path: Path) -> str:
                proc = run_tool(
                    _command_argv(tool, "--host", self.cfg.dest_host, "--path", str(path), "--name", name),
                    env=self.cfg.env,
                )
                if proc.returncode != 0:
                    err = (proc.stderr or proc.stdout).strip()[:240]
                    raise TransferError(f"dest-head-cmd failed for {name}: {err}")
                sha = proc.stdout.strip()
                if not re.fullmatch(r"[0-9a-fA-F]{40,64}", sha):
                    raise TransferError(f"unexpected dest HEAD output for {name}: {sha!r}")
                return sha.lower()

            return _read_via_cmd

        if self.dest_transport.kind == "local":
            return None

        git_bin = self.dest_transport.resolve_tool("git")

        def _read_via_transport(name: str, path: Path) -> str:
            safe_path = validate_abs_path(str(path), "dest_repo_path")
            proc = self.dest_transport.run(
                [git_bin, "-C", safe_path, "rev-parse", "--verify", "HEAD"],
                operation=f"git rev-parse HEAD ({name})",
                env=self.cfg.env,
            )
            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout).strip()[:240]
                raise TransferError(f"destination git rev-parse HEAD failed for {name}: {err}")
            sha = proc.stdout.strip()
            if not re.fullmatch(r"[0-9a-fA-F]{40,64}", sha):
                raise TransferError(f"unexpected destination git HEAD output for {name}: {sha!r}")
            return sha.lower()

        return _read_via_transport

    def _run_dest_rewrites(
        self,
        workspace_mappings: Sequence[Mapping[str, str]],
        *,
        dry_run: bool,
    ) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
        if dry_run:
            return (
                {"rewritten": [], "unchanged": 0, "dry_run": True},
                {"rewritten": [], "scanned": 0, "dry_run": True},
                {"rewritten": [], "verified": 0, "dry_run": True},
            )
        if self.dest_transport.kind == "local":
            res = rewrite_destination_workspaces(
                Path(self.cfg.dest_root),
                workspace_mappings,
                source_root=self.cfg.source_root,
                dry_run=False,
            )
            return res["pointers"], res["hooks"], res["symlinks"]

        payload = {
            "source_root": self.cfg.source_root,
            "dest_root": self.cfg.dest_root,
            "workspaces": list(workspace_mappings),
        }
        remote_argv = _command_argv(
            self.dest_transport.resolve_tool("ade-transfer"),
            "rewrite-dest",
            "--mapping-stdin",
            "--json",
        )
        proc = self.dest_transport.run(
            remote_argv,
            operation="ade-transfer rewrite-dest",
            stdin_text=json.dumps(payload),
            env=self.cfg.env,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()[:300]
            raise TransferError(f"destination rewrite-dest failed (exit {proc.returncode}): {err}")
        parsed = _parse_json_stdout(proc, "ade-transfer rewrite-dest")
        if not isinstance(parsed, dict) or parsed.get("ok") is not True:
            raise TransferError(f"destination rewrite-dest returned failure: {parsed}")
        for key in ("pointers", "hooks", "symlinks"):
            if not isinstance(parsed.get(key), dict):
                raise TransferError(f"destination rewrite-dest response missing {key!r}")
        return parsed["pointers"], parsed["hooks"], parsed["symlinks"]

    def stage_sync_repo_worktrees(self) -> Tuple[str, Dict[str, Any]]:
        manifest = self._load_manifest()
        workspace_mappings = collect_workspace_mappings(manifest, self.cfg.dest_root)
        dry_run = not self.cfg.apply

        if not dry_run and not self.dest_transport.is_configured:
            raise TransferError(
                f"refusing to sync/rewrite destination workspaces for remote host {self.cfg.dest_host!r} "
                "without an explicit destination transport (--dest-ssh, --dest-cmd, or --local-dest)"
            )

        total_copied = 0
        excluded_cache: List[str] = []
        excluded_secret: List[Dict[str, str]] = []
        rsync_invocations: List[List[str]] = []

        if self.cfg.sync_mode == "rsync":
            if not dry_run and self.dest_transport.kind == "ssh":
                mkdir_argv = ["mkdir", "-p", *(ws["destination_cwd"] for ws in workspace_mappings)]
                mproc = self.dest_transport.run(
                    mkdir_argv,
                    operation="prepare destination workspace directories",
                    env=self.cfg.env,
                )
                if mproc.returncode != 0:
                    err = (mproc.stderr or mproc.stdout).strip()[:300]
                    raise TransferError(f"failed to prepare destination directories (exit {mproc.returncode}): {err}")

            for ws in workspace_mappings:
                src_ws = Path(ws["source_cwd"])
                dst_ws = Path(ws["destination_cwd"])
                classified = filter_sync_tree(src_ws, self.policy)
                if classified["refused"]:
                    reasons = "; ".join(f"{r['path']}: {r['reason']}" for r in classified["refused"][:5])
                    raise TransferError(f"sync refused unsafe paths in {ws['label']}: {reasons}")
                excluded_cache.extend(f"{ws['label']}/{p}" for p in classified["excluded_cache"])
                excluded_secret.extend(
                    {"path": f"{ws['label']}/{item['path']}", "pattern": item["pattern"]}
                    for item in classified["excluded_secret"]
                )
                if self.dest_transport.kind == "local":
                    if not dry_run:
                        dst_ws.mkdir(parents=True, exist_ok=True)
                    dest_spec = f"{str(dst_ws).rstrip('/')}/"
                elif self.dest_transport.kind == "ssh":
                    dest_spec = f"{self.dest_transport.dest_ssh}:{str(dst_ws).rstrip('/')}/"
                else:
                    dest_spec = f"{self.cfg.dest_host}:{str(dst_ws).rstrip('/')}/"
                rsync_argv = build_rsync_args(
                    src_ws,
                    dest_spec,
                    self.policy,
                    rsync_bin=self.cfg.tools.rsync_bin,
                    dry_run=dry_run,
                )
                rsync_invocations.append(rsync_argv)
                if not dry_run:
                    proc = run_tool(rsync_argv, env=self.cfg.env)
                    if proc.returncode != 0:
                        err = (proc.stderr or proc.stdout).strip()[:300]
                        raise TransferError(f"rsync failed for {ws['label']} (exit {proc.returncode}): {err}")
                    total_copied += len(classified["included"])
            ptr_report, hook_report, sym_report = self._run_dest_rewrites(workspace_mappings, dry_run=dry_run)
        else:
            for ws in workspace_mappings:
                src_ws = Path(ws["source_cwd"])
                dst_ws = Path(ws["destination_cwd"])
                res = copy_safe_tree(src_ws, dst_ws, self.policy, dry_run=dry_run)
                total_copied += int(res.get("copied", 0))
                excluded_cache.extend(f"{ws['label']}/{p}" for p in res.get("excluded_cache", []))
                excluded_secret.extend(
                    {"path": f"{ws['label']}/{item['path']}", "pattern": item["pattern"]}
                    for item in res.get("excluded_secret", [])
                )
            ptr_report, hook_report, sym_report = self._run_dest_rewrites(workspace_mappings, dry_run=dry_run)

        src_repos, dst_repos = self._collect_repo_pairs(workspace_mappings)
        head_report: Dict[str, Any] = {"ok": True, "repos": {}}
        if not dry_run and src_repos:
            head_report = verify_head_parity(
                src_repos,
                dst_repos,
                git_bin=self.cfg.tools.git_bin,
                dest_head_reader=self._make_dest_head_reader(),
            )

        summary = (
            f"synced {len(workspace_mappings)} workspace(s) ({self.cfg.sync_mode}); "
            f"pointers_rewritten={len(ptr_report['rewritten'])}, "
            f"hooks_rewritten={len(hook_report['rewritten'])}, "
            f"symlinks_rewritten={len(sym_report['rewritten'])}, "
            f"heads_verified={len(head_report.get('repos', {}))}"
        )
        artifacts = {
            "sync": {
                "mode": self.cfg.sync_mode,
                "workspaces": workspace_mappings,
                "copied": total_copied,
                "excluded_cache_count": len(excluded_cache),
                "excluded_secret_count": len(excluded_secret),
                "rsync_invocations": rsync_invocations,
            },
            "pointers": ptr_report,
            "hooks": hook_report,
            "symlinks": sym_report,
            "head_parity": head_report,
        }
        return summary, artifacts

    # -- Stage 4: stage_transcripts_import ---------------------------------

    def _verify_and_restore_model(self, agent_id: str, expected_model: str, expected_mode: str) -> Dict[str, Any]:
        if not expected_model:
            raise TransferError(f"missing expected source model for destination agent {agent_id}")
        if not expected_mode:
            raise TransferError(f"missing expected source permission mode for destination agent {agent_id}")

        get_argv = _command_argv(
            self.cfg.tools.paseo_set_model,
            "get",
            agent_id,
            "--json",
            "--host",
            self.cfg.dest_host,
        )
        proc = run_tool(get_argv, env=self.cfg.env)
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()[:240]
            raise TransferError(f"paseo-set-model get failed for {agent_id} (exit {proc.returncode}): {err}")
        info = _parse_json_stdout(proc, "paseo-set-model get")
        if not isinstance(info, dict):
            raise TransferError(f"paseo-set-model get returned non-object JSON for {agent_id}")

        current_model = _extract_model_value(info)
        restored = False
        if current_model != expected_model:
            if self.cfg.apply:
                set_argv = _command_argv(
                    self.cfg.tools.paseo_set_model,
                    "set",
                    agent_id,
                    expected_model,
                    "--host",
                    self.cfg.dest_host,
                )
                sproc = run_tool(set_argv, env=self.cfg.env)
                if sproc.returncode != 0:
                    err = (sproc.stderr or sproc.stdout).strip()[:240]
                    raise TransferError(
                        f"paseo-set-model set failed for {agent_id} -> {expected_model} (exit {sproc.returncode}): {err}"
                    )
                verify_proc = run_tool(get_argv, env=self.cfg.env)
                if verify_proc.returncode != 0:
                    raise TransferError(f"post-set paseo-set-model get failed for {agent_id}")
                verified_info = _parse_json_stdout(verify_proc, "paseo-set-model get (post-set)")
                if not isinstance(verified_info, dict) or _extract_model_value(verified_info) != expected_model:
                    raise TransferError(
                        f"model restore readback mismatch for {agent_id}: "
                        f"expected {expected_model!r}, got {_extract_model_value(verified_info) if isinstance(verified_info, dict) else None!r}"
                    )
                info = verified_info
                current_model = _extract_model_value(info)
                restored = True

        current_mode = _extract_permission_mode_value(info)
        if current_mode is None and self.cfg.apply:
            dest_inspect = self._inspect_dest_agent(agent_id)
            current_mode = _extract_permission_mode_value(dest_inspect)

        if self.cfg.apply and current_mode != expected_mode:
            raise TransferError(
                f"permission mode mismatch for {agent_id} under destination fence: "
                f"expected {expected_mode!r}, got {current_mode!r}"
            )

        return {
            "agent_id": agent_id,
            "expected_model": expected_model,
            "verified_model": current_model,
            "restored": restored,
            "expected_mode": expected_mode,
            "verified_mode": current_mode,
        }

    def stage_stage_transcripts_import(self) -> Tuple[str, Dict[str, Any]]:
        manifest = self._load_manifest()
        dry_run = not self.cfg.apply
        workspace_mappings = collect_workspace_mappings(manifest, self.cfg.dest_root)
        path_mappings = _ordered_path_mappings(
            workspace_mappings,
            source_root=self.cfg.source_root,
            dest_root=self.cfg.dest_root,
        )

        # Ensure every transferred agent's source model & permission mode were captured before import.
        existing_settings = self.ledger.get("checkpoint", {}).get("source_agent_settings")
        captured_settings = self._capture_source_agent_settings(
            manifest,
            existing=existing_settings if isinstance(existing_settings, Mapping) else None,
        )
        if isinstance(self.ledger.get("checkpoint"), dict):
            self.ledger["checkpoint"]["source_agent_settings"] = captured_settings

        workspaces = manifest.get("workspaces") if isinstance(manifest.get("workspaces"), list) else []
        staged_transcripts: List[Dict[str, Any]] = []
        agent_specs: List[Dict[str, Any]] = []
        for ws in workspaces:
            if not isinstance(ws, dict):
                continue
            old_cwd = ws.get("source_cwd") or ws.get("cwd") or self.cfg.source_root
            new_cwd = ws.get("destination_cwd") or self.cfg.dest_root
            for row in ws.get("agents") or ():
                if not isinstance(row, dict):
                    continue
                old_id = validate_uuid(str(row.get("old_agent_id") or ""), "old_agent_id")
                session_id = row.get("session_id")
                provider = row.get("provider")
                src_settings = captured_settings.get(old_id)
                if not isinstance(src_settings, dict):
                    raise TransferError(f"missing captured source model/permission settings for {old_id}")
                agent_specs.append({
                    "old_agent_id": old_id,
                    "session_id": session_id,
                    "provider": provider,
                    "model": src_settings["model"],
                    "permission_mode": src_settings["permission_mode"],
                    "capture_source": src_settings.get("capture_source", "paseo_inspect"),
                    "new_agent_id": row.get("new_agent_id"),
                })
                if (
                    provider == "claude"
                    and isinstance(session_id, str)
                    and session_id
                    and self.cfg.src_claude_dir is not None
                    and self.cfg.dest_claude_dir is not None
                ):
                    staged = stage_claude_transcript(
                        self.cfg.src_claude_dir,
                        self.cfg.dest_claude_dir,
                        session_id,
                        str(old_cwd),
                        str(new_cwd),
                        old_root=self.cfg.source_root,
                        new_root=self.cfg.dest_root,
                        path_mappings=path_mappings,
                        dry_run=dry_run,
                    )
                    staged_transcripts.append(staged)

        imported_map: Dict[str, str] = {}
        manifest_path = self._stage_artifact("preflight_parity", "manifest_path")
        if self.cfg.tools.import_cmd:
            imp_argv = _command_argv(
                self.cfg.tools.import_cmd,
                "--manifest",
                str(manifest_path),
                "--dest-host",
                self.cfg.dest_host,
                "--dest-server",
                self.cfg.dest_server_id,
                "--fenced",
                "--json",
            )
            if dry_run:
                imp_argv.append("--dry-run")
            iproc = run_tool(imp_argv, env=self.cfg.env)
            if iproc.returncode != 0:
                err = (iproc.stderr or iproc.stdout).strip()[:300]
                raise TransferError(f"fenced session import failed (exit {iproc.returncode}): {err}")
            imp_json = _parse_json_stdout(iproc, "import-cmd")
            if not isinstance(imp_json, dict):
                raise TransferError("import-cmd returned non-object JSON")
            raw_map = imp_json.get("imported") or imp_json.get("agent_map") or {}
            if not isinstance(raw_map, dict):
                raise TransferError("import-cmd returned invalid agent_map")
            for k, v in raw_map.items():
                imported_map[validate_uuid(str(k), "old_agent_id")] = validate_uuid(str(v), "new_agent_id")
        else:
            for spec in agent_specs:
                old_id = spec.get("old_agent_id")
                new_id = spec.get("new_agent_id")
                if isinstance(old_id, str) and isinstance(new_id, str):
                    imported_map[validate_uuid(old_id, "old_agent_id")] = validate_uuid(new_id, "new_agent_id")

        model_checks: List[Dict[str, Any]] = []
        if not dry_run:
            for spec in agent_specs:
                old_id = str(spec["old_agent_id"])
                expected_model = str(spec["model"])
                expected_mode = str(spec["permission_mode"])
                target_new_id = imported_map.get(old_id.lower())
                if not target_new_id:
                    raise TransferError(
                        f"cannot verify explicit model {expected_model!r} and permission mode {expected_mode!r} "
                        f"for {old_id}: no imported destination agent ID"
                    )
                model_checks.append(
                    self._verify_and_restore_model(target_new_id, expected_model, expected_mode)
                )

        summary = (
            f"staged {len(staged_transcripts)} transcripts, "
            f"mapped {len(imported_map)} imported agents, "
            f"verified {len(model_checks)} models"
        )
        artifacts = {
            "staged_transcripts": staged_transcripts,
            "agent_map": imported_map,
            "source_agent_settings": captured_settings,
            "model_checks": model_checks,
            "fenced": True,
        }
        return summary, artifacts

    # -- Stage 5: rebind_labels_coord --------------------------------------

    def _stage_manifest_on_dest(self, local_manifest_path: Path) -> str:
        """Return manifest path usable by destination-side transfer-rebind (staging over SSH when needed)."""
        if self.dest_transport.kind != "ssh":
            return str(local_manifest_path)
        manifest_text = json.dumps(read_private_json(local_manifest_path), ensure_ascii=True)
        stage_argv = _command_argv(
            self.dest_transport.resolve_tool("ade-transfer"),
            "stage-manifest",
            "--transfer-id",
            self.cfg.transfer_id,
            "--json",
        )
        sproc = self.dest_transport.run(
            stage_argv,
            operation="ade-transfer stage-manifest",
            stdin_text=manifest_text,
            env=self.cfg.env,
        )
        if sproc.returncode != 0:
            err = (sproc.stderr or sproc.stdout).strip()[:300]
            raise TransferError(f"failed to stage manifest on destination (exit {sproc.returncode}): {err}")
        sjson = _parse_json_stdout(sproc, "ade-transfer stage-manifest")
        if not isinstance(sjson, dict) or sjson.get("ok") is not True or not isinstance(sjson.get("manifest_path"), str):
            raise TransferError(f"destination stage-manifest returned invalid response: {sjson}")
        return validate_abs_path(sjson["manifest_path"], "staged_manifest_path")

    def stage_rebind_labels_coord(self) -> Tuple[str, Dict[str, Any]]:
        manifest_path_str = self._stage_artifact("preflight_parity", "manifest_path")
        checkpoint_path = self._stage_artifact("quiesce_fence", "checkpoint_path")
        if not manifest_path_str:
            raise TransferError("missing manifest_path from preflight_parity")
        if not self.dest_transport.is_configured:
            raise TransferError(
                f"refusing to run destination-local transfer-rebind on source host for remote destination "
                f"{self.cfg.dest_host!r}: configure --dest-ssh, --dest-cmd, or --local-dest"
            )

        dest_manifest_path = self._stage_manifest_on_dest(Path(manifest_path_str))
        rebind_argv = _command_argv(
            self.dest_transport.resolve_tool("ade-tell-all-local"),
            "transfer-rebind",
            "--source-manifest",
            dest_manifest_path,
            "--dest-server",
            self.cfg.dest_server_id,
        )
        for cdir in self.cfg.claude_config_dirs:
            rebind_argv.extend(["--claude-config-dir", cdir])
        if self.cfg.apply:
            rebind_argv.append("--apply")
        rebind_argv.append("--json")

        rproc = self.dest_transport.run(
            rebind_argv,
            operation="ade-tell-all-local transfer-rebind",
            env=self.cfg.env,
        )
        if rproc.returncode != 0:
            err = (rproc.stderr or rproc.stdout).strip()[:300]
            raise TransferError(f"ade-tell-all-local transfer-rebind failed (exit {rproc.returncode}): {err}")
        rebind_res = _parse_json_stdout(rproc, "transfer-rebind")
        if not isinstance(rebind_res, dict):
            raise TransferError("transfer-rebind returned non-object JSON")
        blockers = rebind_res.get("blockers")
        if isinstance(blockers, list) and blockers:
            raise TransferError(f"transfer-rebind reported blockers: {json.dumps(blockers)[:300]}")

        # Build agent_map and destination labels from transfer-rebind output (fallback to Stage 4).
        agent_map: Dict[str, str] = dict(self._stage_artifact("stage_transcripts_import", "agent_map", {}) or {})
        dest_labels: Dict[str, Dict[str, Any]] = {}
        for upd in rebind_res.get("label_updates") or ():
            if not isinstance(upd, dict):
                continue
            old_id = upd.get("old_agent_id")
            new_id = upd.get("new_agent_id")
            labels = upd.get("labels")
            if isinstance(old_id, str) and isinstance(new_id, str):
                old_norm = validate_uuid(old_id, "old_agent_id")
                new_norm = validate_uuid(new_id, "new_agent_id")
                agent_map[old_norm] = new_norm
                if isinstance(labels, dict):
                    dest_labels[new_norm] = dict(labels)

        # Drive ade-coord handoff transfer for resource_free: true roles.
        coord_results: List[Dict[str, Any]] = []
        coord_actions = rebind_res.get("coordination_actions") or []
        if not isinstance(coord_actions, list):
            raise TransferError("transfer-rebind returned invalid coordination_actions")
        for action in coord_actions:
            if not isinstance(action, dict):
                continue
            role_id = action.get("role_id")
            if not isinstance(role_id, str) or not role_id:
                raise TransferError("coordination action missing role_id")
            # Enforce resource_free: true contract (no active source claims).
            source_claims = action.get("source_claim_ids") or []
            if action.get("resource_free") is False or (isinstance(source_claims, list) and len(source_claims) > 0):
                raise TransferError(
                    f"refusing cross-host ade-coord transfer for non-resource-free role {role_id!r} "
                    f"(source_claim_ids={source_claims})"
                )
            next_owner_in = action.get("next_owner") if isinstance(action.get("next_owner"), dict) else {}
            next_agent = next_owner_in.get("agent")
            if not isinstance(next_agent, str) or not next_agent:
                raise TransferError(f"coordination action for {role_id!r} missing next_owner.agent")
            req_payload = {
                "role_id": role_id,
                "attempt_id": f"{self.cfg.transfer_id}:{role_id}",
                "next_owner": {
                    "host": self.cfg.dest_host,
                    "server": self.cfg.dest_server_id,
                    "agent": validate_uuid(next_agent, "next_owner.agent"),
                },
                "checkpoint_path": str(checkpoint_path or ""),
                "bind_successor_alias": True,
                "resource_free": True,
            }
            if self.cfg.apply:
                cproc = run_tool(
                    _command_argv(self.cfg.tools.ade_coord, "handoff", "transfer"),
                    stdin_text=json.dumps(req_payload),
                    env=self.cfg.env,
                )
                if cproc.returncode != 0:
                    err = (cproc.stderr or cproc.stdout).strip()[:300]
                    raise TransferError(f"ade-coord handoff transfer failed for {role_id!r} (exit {cproc.returncode}): {err}")
                cjson = _parse_json_stdout(cproc, "ade-coord handoff transfer")
                if not isinstance(cjson, dict) or cjson.get("ok") is not True:
                    raise TransferError(f"ade-coord handoff transfer rejected {role_id!r}: {cjson}")
                coord_results.append({"role_id": role_id, "status": "transferred", "response": cjson.get("result")})
            else:
                coord_results.append({"role_id": role_id, "status": "planned_dry_run", "request": req_payload})

        # Bidirectional proof verification (ade.transferred_from <-> ade.transferred_to).
        source_labels: Dict[str, Dict[str, Any]] = {}
        if isinstance(rebind_res.get("source_labels"), dict):
            for k, v in rebind_res["source_labels"].items():
                if isinstance(v, dict):
                    source_labels[validate_uuid(str(k), "old_agent_id")] = dict(v)
        if self.cfg.source_proof_path is not None:
            proof_doc = read_private_json(self.cfg.source_proof_path)
            raw_src = proof_doc.get("source_labels", proof_doc)
            if isinstance(raw_src, dict):
                for k, v in raw_src.items():
                    if isinstance(v, dict):
                        source_labels[validate_uuid(str(k), "old_agent_id")] = dict(v)
            raw_dst = proof_doc.get("dest_labels")
            if isinstance(raw_dst, dict):
                for k, v in raw_dst.items():
                    if isinstance(v, dict):
                        dest_labels[validate_uuid(str(k), "new_agent_id")] = dict(v)

        proof_result: Dict[str, Any] = {"ok": False, "verified": []}
        if self.cfg.apply:
            src_srv = self.ledger.get("source_server_id")
            if not isinstance(src_srv, str) or not src_srv:
                raise TransferError("source_server_id unavailable for bidirectional proof check")
            proof_result = verify_bidirectional_transfer_proof(
                source_server_id=src_srv,
                dest_server_id=self.cfg.dest_server_id,
                agent_map=agent_map,
                source_labels_by_agent=source_labels,
                dest_labels_by_agent=dest_labels,
            )

        lead_ids_raw = rebind_res.get("lead_ids") if isinstance(rebind_res.get("lead_ids"), dict) else {}
        lead_ids = {
            validate_uuid(str(k), "old_lead_id"): validate_uuid(str(v), "new_lead_id")
            for k, v in lead_ids_raw.items()
        }

        summary = (
            f"rebound {len(agent_map)} agents, "
            f"coord_handoffs={len(coord_results)}, "
            f"bidirectional_proof={'ok' if proof_result.get('ok') else 'dry-run'}"
        )
        artifacts = {
            "agent_map": agent_map,
            "lead_ids": lead_ids,
            "workspace_ids": rebind_res.get("workspace_ids", {}),
            "coord_results": coord_results,
            "bidirectional_proof": proof_result,
            "dest_transport": self.dest_transport.kind,
        }
        return summary, artifacts

    # -- Stage 6: verify_retire_source -------------------------------------

    def stage_verify_retire_source(self) -> Tuple[str, Dict[str, Any]]:
        rebind_artifacts = self.ledger.get("stages", {}).get("rebind_labels_coord", {}).get("artifacts", {})
        lead_ids: Dict[str, str] = dict(rebind_artifacts.get("lead_ids") or {})
        agent_map: Dict[str, str] = dict(rebind_artifacts.get("agent_map") or {})
        if not lead_ids and agent_map:
            lead_ids = dict(agent_map)

        if not self.cfg.apply:
            return (
                "dry-run: skipped live ade-lead-of / ade-send-guard verification and source retirement",
                {"source_retired": False, "verified_destination": False},
            )

        if not lead_ids:
            raise TransferError("no rebound lead_ids available for destination verification; refusing source retirement")

        # 1. Verify ade-lead-of get --json resolves to destination host + dest_server_id.
        lead_proc = run_tool(
            _command_argv(self.cfg.tools.ade_lead_of, "get", self.cfg.repo, "--json"),
            env=self.cfg.env,
        )
        if lead_proc.returncode != 0:
            err = (lead_proc.stderr or lead_proc.stdout).strip()[:300]
            raise TransferError(
                f"ade-lead-of get {self.cfg.repo} failed (exit {lead_proc.returncode}); refusing source retirement: {err}"
            )
        lead_info = _parse_json_stdout(lead_proc, "ade-lead-of get")
        if not isinstance(lead_info, dict):
            raise TransferError("ade-lead-of get returned non-object JSON; refusing source retirement")
        if lead_info.get("verified") is not True:
            raise TransferError("ade-lead-of get returned unverified lead; refusing source retirement")
        resolved_lead = str(lead_info.get("lead") or "").lower()
        resolved_server = lead_info.get("server_id") or lead_info.get("serverId")
        resolved_host = lead_info.get("host")
        if resolved_server != self.cfg.dest_server_id:
            raise TransferError(
                f"ade-lead-of resolved server_id {resolved_server!r} != dest_server_id {self.cfg.dest_server_id!r}; "
                "refusing source retirement"
            )
        if resolved_host != self.cfg.dest_host:
            raise TransferError(
                f"ade-lead-of resolved host {resolved_host!r} != dest_host {self.cfg.dest_host!r}; "
                "refusing source retirement"
            )
        if resolved_lead not in set(lead_ids.values()):
            raise TransferError(
                f"ade-lead-of resolved lead {resolved_lead!r} not in expected destination leads {sorted(lead_ids.values())}; "
                "refusing source retirement"
            )

        # 2. Verify ade-send-guard redirect resolves every moved lead to its destination ID & server_id.
        guard_checks: List[Dict[str, Any]] = []
        for old_id, expected_new_id in sorted(lead_ids.items()):
            gproc = run_tool(
                _command_argv(self.cfg.tools.ade_send_guard, old_id),
                env=self.cfg.env,
            )
            if gproc.returncode != SEND_GUARD_EXIT_REDIRECT:
                err = (gproc.stderr or gproc.stdout).strip()[:300]
                raise TransferError(
                    f"ade-send-guard did not redirect {old_id} (exit {gproc.returncode}); "
                    f"refusing source retirement: {err}"
                )
            decision = _parse_json_stdout(gproc, "ade-send-guard")
            if not isinstance(decision, dict):
                raise TransferError(f"ade-send-guard returned non-object JSON for {old_id}; refusing source retirement")
            if decision.get("action") != "redirect":
                raise TransferError(
                    f"ade-send-guard action for {old_id} was {decision.get('action')!r}, expected 'redirect'; "
                    "refusing source retirement"
                )
            target_id = str(decision.get("target") or "").lower()
            target_srv = decision.get("target_server_id") or decision.get("server_id")
            if target_id != expected_new_id:
                raise TransferError(
                    f"ade-send-guard target mismatch for {old_id}: expected {expected_new_id!r}, got {target_id!r}; "
                    "refusing source retirement"
                )
            if target_srv != self.cfg.dest_server_id:
                raise TransferError(
                    f"ade-send-guard server mismatch for {old_id}: expected {self.cfg.dest_server_id!r}, got {target_srv!r}; "
                    "refusing source retirement"
                )
            guard_checks.append({
                "old_agent_id": old_id,
                "target": target_id,
                "target_server_id": target_srv,
                "action": "redirect",
            })

        # 3. Destination verified — require actual source retirement and/or verified archived state.
        source_agent_ids = sorted(set(agent_map.keys()) | set(lead_ids.keys()))
        if not source_agent_ids:
            raise TransferError("no source agent IDs available for retirement verification")

        retirement_receipt: Dict[str, Any]
        if self.cfg.tools.retire_cmd:
            retire_payload = {
                "transfer_id": self.cfg.transfer_id,
                "source_host": self.cfg.source_host,
                "dest_host": self.cfg.dest_host,
                "dest_server_id": self.cfg.dest_server_id,
                "agent_map": agent_map or lead_ids,
            }
            rproc = run_tool(
                _command_argv(self.cfg.tools.retire_cmd, "--json"),
                stdin_text=json.dumps(retire_payload),
                env=self.cfg.env,
            )
            if rproc.returncode != 0:
                err = (rproc.stderr or rproc.stdout).strip()[:300]
                raise TransferError(f"source retirement command failed (exit {rproc.returncode}): {err}")
            rjson = _parse_json_stdout(rproc, "retire-cmd")
            if not isinstance(rjson, dict) or rjson.get("ok") is not True:
                raise TransferError(f"source retirement command returned failure: {rjson}")
            reported_retired = rjson.get("retired")
            if isinstance(reported_retired, list):
                reported_set = {str(x).lower() for x in reported_retired}
                missing_retired = [aid for aid in source_agent_ids if aid.lower() not in reported_set]
                if missing_retired:
                    raise TransferError(
                        f"source retirement command did not report all transferred agents retired: {missing_retired}"
                    )
            verified_details: List[Dict[str, Any]] = []
            if self.cfg.tools.paseo_bin_explicit:
                all_retired, verified_details, live_ids = self._verify_source_agents_retired(source_agent_ids)
                if not all_retired:
                    raise TransferError(
                        f"source agents still live/unarchived after --retire-cmd: {', '.join(live_ids)}"
                    )
            retirement_receipt = {
                "method": "retire_cmd",
                "retired_agents": source_agent_ids,
                "response": rjson,
                "source_inventory_checks": verified_details,
            }
        elif self.cfg.retire_via_paseo_archive:
            archived_now: List[str] = []
            for old_id in source_agent_ids:
                pre_state = _assess_source_retirement_state(self._inspect_source_agent(old_id))
                if pre_state["retired"]:
                    continue
                aproc = run_tool(
                    _command_argv(self.cfg.tools.paseo_bin, "agent", "archive", old_id),
                    env=self.cfg.env,
                )
                if aproc.returncode != 0:
                    err = (aproc.stderr or aproc.stdout).strip()[:300]
                    raise TransferError(f"paseo agent archive failed for {old_id} (exit {aproc.returncode}): {err}")
                archived_now.append(old_id)
            all_retired, verified_details, live_ids = self._verify_source_agents_retired(source_agent_ids)
            if not all_retired:
                raise TransferError(
                    f"source agents still live/unarchived after paseo agent archive: {', '.join(live_ids)}"
                )
            retirement_receipt = {
                "method": "paseo_agent_archive",
                "archived_agents": archived_now,
                "retired_agents": source_agent_ids,
                "source_inventory_checks": verified_details,
            }
        else:
            all_retired, verified_details, live_ids = self._verify_source_agents_retired(source_agent_ids)
            if not all_retired:
                raise TransferError(
                    "refusing to mark source retired: --retire-cmd omitted and source agent(s) remain "
                    f"live/unarchived ({', '.join(live_ids)}); pass --retire-cmd, pass --retire-via-paseo-archive, "
                    "or archive source agents before resuming"
                )
            retirement_receipt = {
                "method": "verified_already_retired",
                "retired_agents": source_agent_ids,
                "source_inventory_checks": verified_details,
            }

        summary = (
            f"verified ade-lead-of ({resolved_host}/{resolved_server}) and "
            f"{len(guard_checks)} ade-send-guard redirect(s); source retired ({retirement_receipt['method']})"
        )
        artifacts = {
            "verified_destination": True,
            "lead_of": {
                "lead": resolved_lead,
                "host": resolved_host,
                "server_id": resolved_server,
                "verified": True,
            },
            "send_guard": guard_checks,
            "source_retired": True,
            "retirement": retirement_receipt,
        }
        return summary, artifacts

    # -- Runner loop with atomic per-stage ledger checkpoints --------------

    def run_all(self) -> Dict[str, Any]:
        handlers: Dict[str, Callable[[], Tuple[str, Dict[str, Any]]]] = {
            "preflight_parity": self.stage_preflight_parity,
            "quiesce_fence": self.stage_quiesce_fence,
            "sync_repo_worktrees": self.stage_sync_repo_worktrees,
            "stage_transcripts_import": self.stage_stage_transcripts_import,
            "rebind_labels_coord": self.stage_rebind_labels_coord,
            "verify_retire_source": self.stage_verify_retire_source,
        }
        self.ledger["mode"] = "apply" if self.cfg.apply else "dry-run"
        self._persist()

        for stage_name in STAGES:
            entry = self.ledger["stages"][stage_name]
            if entry.get("status") == STAGE_STATUS_DONE:
                continue
            entry["started_at"] = utc_now_iso()
            entry["error"] = None
            self._persist()
            try:
                summary, artifacts = handlers[stage_name]()
            except Exception as exc:  # noqa: BLE001 - record failure atomically in ledger before re-raising
                entry["status"] = STAGE_STATUS_FAILED
                entry["finished_at"] = utc_now_iso()
                entry["error"] = str(exc)
                self._persist()
                raise
            entry["status"] = STAGE_STATUS_DONE if self.cfg.apply else STAGE_STATUS_SKIPPED_DRY_RUN
            entry["finished_at"] = utc_now_iso()
            entry["summary"] = summary
            entry["artifacts"] = artifacts
            entry["error"] = None
            self._persist()

        return self.ledger


# ---------------------------------------------------------------------------
# CLI parsing & entrypoints
# ---------------------------------------------------------------------------


def _add_tool_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--ade-host-parity", default=None, help="Path to ade-host-parity executable")
    parser.add_argument("--ade-tell-all-local", default=None, help="Path to ade-tell-all-local executable")
    parser.add_argument("--paseo-set-model", default=None, help="Path to paseo-set-model executable")
    parser.add_argument("--ade-coord", default=None, help="Path to ade-coord executable")
    parser.add_argument("--ade-lead-of", default=None, help="Path to ade-lead-of executable")
    parser.add_argument("--ade-send-guard", default=None, help="Path to ade_send_guard.py or wrapper executable")
    parser.add_argument("--ade-transfer", default=None, help="Path to destination ade-transfer executable")
    parser.add_argument("--paseo-bin", default=None, help="Path to paseo CLI executable")
    parser.add_argument("--git-bin", default=None, help="Path to git binary")
    parser.add_argument("--rsync-bin", default=None, help="Path to rsync binary")
    parser.add_argument("--ssh-bin", default=None, help="Path to ssh binary")
    parser.add_argument("--import-cmd", default=None, help="Path to fenced session import helper")
    parser.add_argument("--retire-cmd", default=None, help="Path to source retirement helper")
    parser.add_argument("--dest-head-cmd", default=None, help="Path to destination HEAD reader helper")
    parser.add_argument("--dest-cmd", default=None, help="Injectable destination runner for destination-local primitives")
    parser.add_argument("--dest-ssh", default=None, help="SSH target ([user@]host) for destination-local primitives")
    parser.add_argument("--dest-ade-root", default=None, help="ADE checkout root path on destination host")
    parser.add_argument("--local-dest", action="store_true", help="Explicitly allow local execution of destination-local primitives")
    parser.add_argument(
        "--retire-via-paseo-archive",
        action="store_true",
        help="Archive live source agents via `paseo agent archive` in Stage 6 when --retire-cmd is omitted",
    )
    parser.add_argument("--fleet-config", default=None, help="Path to config/fleet.toml")
    parser.add_argument("--secret-deny-policy", default=None, help="Path to config/secret_deny_policy.json")


def _add_target_args(parser: argparse.ArgumentParser, *, required_fresh: bool) -> None:
    parser.add_argument("--state-dir", type=Path, default=None, help="Private 0700 ledger state directory")
    parser.add_argument("--transfer-id", default=None, help="Explicit transfer ID")
    parser.add_argument("--repo", default=None, help="Repository name")
    parser.add_argument("--source-host", default=None, help="Source host identifier")
    parser.add_argument("--dest-host", default=None, help="Destination host identifier")
    parser.add_argument("--dest-server-id", "--dest-server", dest="dest_server_id", default=None, help="Destination Paseo server ID")
    parser.add_argument("--source-server-id", default=None, help="Optional source Paseo server ID")
    parser.add_argument("--source-root", default=None, help="Source workspace root path")
    parser.add_argument("--dest-root", default=None, help="Destination workspace root path")
    parser.add_argument("--lead", action="append", default=[], help="Explicit lead agent UUID (repeatable)")
    parser.add_argument("--provider", action="append", default=[], help="Provider to check in ade-host-parity (repeatable)")
    parser.add_argument("--claude-config-dir", action="append", default=[], help="Additional Claude config dir (repeatable)")
    parser.add_argument("--src-claude-dir", type=Path, default=None, help="Source Claude config dir for transcript staging")
    parser.add_argument("--dest-claude-dir", type=Path, default=None, help="Destination Claude config dir for transcript staging")
    parser.add_argument("--sync-mode", choices=("local", "rsync"), default="local", help="Workspace sync transport (default: local)")
    parser.add_argument("--dest-parity-report", type=Path, default=None, help="Pre-collected ade-host-parity JSON report")
    parser.add_argument("--source-proof", type=Path, default=None, help="Optional JSON file with source/dest transfer labels")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON output")
    _ = required_fresh


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ade-transfer",
        description="Resumable, atomic-ledger-backed cross-host ADE agent transfer controller.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_plan = sub.add_parser("plan", help="Compute and print/record the deterministic 6-stage transfer plan (no mutations)")
    _add_target_args(p_plan, required_fresh=True)
    _add_tool_args(p_plan)
    p_plan.add_argument("--write-ledger", action="store_true", help="Initialize a pending ledger in --state-dir")

    p_run = sub.add_parser("run", help="Execute the 6-stage transfer controller (--dry-run default; --apply for mutations)")
    _add_target_args(p_run, required_fresh=False)
    _add_tool_args(p_run)
    mode_grp = p_run.add_mutually_exclusive_group()
    mode_grp.add_argument("--dry-run", action="store_true", help="Run non-mutating verification/plan only (default)")
    mode_grp.add_argument("--apply", action="store_true", help="Execute mutating transfer stages")
    mode_grp.add_argument("--plan", action="store_true", help="Print the deterministic 6-stage plan and exit")
    p_run.add_argument("--resume", default=None, metavar="TRANSFER_ID", help="Resume an existing transfer from its ledger")
    p_run.add_argument("--ledger", type=Path, default=None, help="Explicit path to an existing transfer ledger JSON")

    p_status = sub.add_parser("status", help="Inspect transfer ledger state and per-stage outcomes")
    p_status.add_argument("--state-dir", type=Path, default=None, help="Private 0700 ledger state directory")
    p_status.add_argument("--transfer-id", default=None, help="Transfer ID to inspect")
    p_status.add_argument("--ledger", type=Path, default=None, help="Explicit path to ledger JSON")
    p_status.add_argument("--json", action="store_true", help="Emit structured JSON output")

    p_rewrite = sub.add_parser(
        "rewrite-dest",
        help="Destination-side worktree pointer, hook shebang, and symlink rewriter driven by manifest mappings",
    )
    src_grp = p_rewrite.add_mutually_exclusive_group(required=True)
    src_grp.add_argument("--mapping-json", type=Path, default=None, help="JSON file describing destination workspace mappings")
    src_grp.add_argument("--mapping-stdin", action="store_true", help="Read workspace mapping JSON from stdin")
    src_grp.add_argument("--manifest", type=Path, default=None, help="transfer-plan manifest JSON file")
    p_rewrite.add_argument("--source-root", default=None, help="Optional fallback source root path")
    p_rewrite.add_argument("--dest-root", default=None, help="Optional override for destination root path")
    p_rewrite.add_argument("--dry-run", action="store_true", help="Preview rewrites without mutating files")
    p_rewrite.add_argument("--json", action="store_true", help="Emit structured JSON output")

    p_stage_manifest = sub.add_parser(
        "stage-manifest",
        help="Atomically stage a private 0600 transfer-plan manifest from stdin onto the destination host",
    )
    p_stage_manifest.add_argument("--state-dir", type=Path, default=None, help="Private 0700 state directory on destination")
    p_stage_manifest.add_argument("--transfer-id", required=True, help="Transfer ID for staged manifest naming")
    p_stage_manifest.add_argument("--json", action="store_true", help="Emit structured JSON output")

    return parser


def _format_status_human(ledger: Mapping[str, Any]) -> str:
    lines = [
        f"transfer: {ledger.get('transfer_id')} (mode={ledger.get('mode')}, repo={ledger.get('repo')})",
        f"route:    {ledger.get('source_host')} -> {ledger.get('dest_host')} (dest_server={ledger.get('dest_server_id')})",
        f"roots:    {ledger.get('source_root')} -> {ledger.get('dest_root')}",
        "stages:",
    ]
    stages = ledger.get("stages") or {}
    for name in STAGES:
        st = stages.get(name, {})
        status = st.get("status", "unknown")
        summary = st.get("summary") or ""
        err = st.get("error")
        tail = f" error={err}" if err else (f" ({summary})" if summary else "")
        lines.append(f"  - {name}: {status}{tail}")
    return "\n".join(lines)


def _format_plan_human(plan: Mapping[str, Any]) -> str:
    lines = [
        f"ade-transfer plan: {plan.get('transfer_id')} (repo={plan.get('repo')}, mode={plan.get('mode')})",
        f"route: {plan.get('source_host')} -> {plan.get('dest_host')} (dest_server={plan.get('dest_server_id')}, transport={plan.get('dest_transport')})",
        f"roots: {plan.get('source_root')} -> {plan.get('dest_root')}",
        f"sync_deny_rules={plan.get('sync_deny_count')}, cache_excludes={plan.get('cache_exclude_count')}",
        "stages:",
    ]
    for idx, st in enumerate(plan.get("stages") or (), start=1):
        lines.append(f"  {idx}. {st.get('stage')}: checks={', '.join(st.get('checks') or ())}")
    return "\n".join(lines)


def _resolve_config_from_args(
    args: argparse.Namespace,
    *,
    existing_ledger: Optional[Mapping[str, Any]] = None,
    apply: bool = False,
    env: Optional[Mapping[str, str]] = None,
) -> TransferConfig:
    state_dir = args.state_dir if args.state_dir is not None else default_state_dir(env)
    repo = args.repo or (existing_ledger.get("repo") if existing_ledger else None)
    source_host = args.source_host or (existing_ledger.get("source_host") if existing_ledger else None)
    dest_host = args.dest_host or (existing_ledger.get("dest_host") if existing_ledger else None)
    dest_server_id = args.dest_server_id or (existing_ledger.get("dest_server_id") if existing_ledger else None)
    source_root = args.source_root or (existing_ledger.get("source_root") if existing_ledger else None)
    dest_root = args.dest_root or (existing_ledger.get("dest_root") if existing_ledger else None)
    source_server_id = args.source_server_id or (existing_ledger.get("source_server_id") if existing_ledger else None)

    missing = [
        flag
        for flag, val in (
            ("--repo", repo),
            ("--source-host", source_host),
            ("--dest-host", dest_host),
            ("--dest-server-id", dest_server_id),
            ("--source-root", source_root),
            ("--dest-root", dest_root),
        )
        if not val
    ]
    if missing:
        raise TransferValidationError(f"missing required option(s): {', '.join(missing)}")

    tid_raw = args.transfer_id or (existing_ledger.get("transfer_id") if existing_ledger else None)
    tid = validate_transfer_id(tid_raw) if tid_raw else generate_transfer_id(str(repo))

    if existing_ledger is not None:
        # Refuse conflicting overrides when resuming a ledger.
        for key, actual in (
            ("repo", repo),
            ("source_host", source_host),
            ("dest_host", dest_host),
            ("dest_server_id", dest_server_id),
            ("source_root", source_root),
            ("dest_root", dest_root),
        ):
            if existing_ledger.get(key) != actual:
                raise TransferValidationError(
                    f"resume mismatch for {key}: ledger has {existing_ledger.get(key)!r}, argument has {actual!r}"
                )

    tools = resolve_tool_paths(args, env=env)
    leads = tuple(validate_uuid(x, "--lead") for x in (args.lead or ()))
    cfg = TransferConfig(
        transfer_id=tid,
        repo=validate_repo(str(repo)),
        source_host=validate_host_or_server(str(source_host), "source_host"),
        dest_host=validate_host_or_server(str(dest_host), "dest_host"),
        dest_server_id=validate_host_or_server(str(dest_server_id), "dest_server_id"),
        source_server_id=validate_host_or_server(str(source_server_id), "source_server_id") if source_server_id else None,
        source_root=validate_abs_path(str(source_root), "source_root"),
        dest_root=validate_abs_path(str(dest_root), "dest_root"),
        state_dir=Path(validate_abs_path(str(state_dir), "state_dir")),
        tools=tools,
        apply=apply,
        leads=leads,
        providers=tuple(args.provider or ()),
        claude_config_dirs=tuple(validate_abs_path(c, "--claude-config-dir") for c in (args.claude_config_dir or ())),
        src_claude_dir=Path(validate_abs_path(str(args.src_claude_dir), "--src-claude-dir")) if args.src_claude_dir else None,
        dest_claude_dir=Path(validate_abs_path(str(args.dest_claude_dir), "--dest-claude-dir")) if args.dest_claude_dir else None,
        sync_mode=str(args.sync_mode),
        dest_parity_report=args.dest_parity_report,
        source_proof_path=args.source_proof,
        dest_cmd=tools.dest_cmd,
        dest_ssh=tools.dest_ssh,
        dest_ade_root=tools.dest_ade_root,
        local_dest=bool(getattr(args, "local_dest", False)),
        retire_via_paseo_archive=bool(getattr(args, "retire_via_paseo_archive", False)),
        env=env,
    )
    # Validate destination transport options up front (e.g., reject conflicting --dest-ssh + --dest-cmd).
    resolve_destination_transport(cfg)
    return cfg


def _cmd_rewrite_dest(args: argparse.Namespace) -> int:
    if args.mapping_stdin:
        raw = sys.stdin.read(4 * 1024 * 1024 + 1)
        if len(raw) > 4 * 1024 * 1024:
            raise TransferValidationError("mapping JSON on stdin exceeds 4 MiB limit")
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise TransferValidationError(f"invalid mapping JSON on stdin: {exc}") from exc
    elif args.mapping_json is not None:
        p = Path(validate_abs_path(str(args.mapping_json), "--mapping-json"))
        _assert_not_symlink(p, "--mapping-json")
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise TransferValidationError(f"failed to read --mapping-json {p}: {exc}") from exc
    else:
        p = Path(validate_abs_path(str(args.manifest), "--manifest"))
        _assert_not_symlink(p, "--manifest")
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise TransferValidationError(f"failed to read --manifest {p}: {exc}") from exc

    if not isinstance(doc, dict):
        raise TransferValidationError("rewrite-dest input must be a JSON object")
    dest_root = args.dest_root or doc.get("dest_root")
    if not isinstance(dest_root, str) or not dest_root:
        raise TransferValidationError("rewrite-dest requires dest_root in input JSON or --dest-root")
    source_root = args.source_root or doc.get("source_root")
    if source_root is not None and not isinstance(source_root, str):
        raise TransferValidationError("source_root must be a string")
    workspaces = collect_workspace_mappings(doc, dest_root)
    result = rewrite_destination_workspaces(
        Path(validate_abs_path(dest_root, "dest_root")),
        workspaces,
        source_root=source_root,
        dry_run=bool(args.dry_run),
    )
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True, ensure_ascii=True))
    else:
        print(
            f"rewrite-dest: ok workspaces={result['workspace_count']} "
            f"pointers={len(result['pointers']['rewritten'])} "
            f"hooks={len(result['hooks']['rewritten'])} "
            f"symlinks={len(result['symlinks']['rewritten'])}"
        )
    return EXIT_OK


def _cmd_stage_manifest(args: argparse.Namespace, *, env: Optional[Mapping[str, str]] = None) -> int:
    tid = validate_transfer_id(args.transfer_id)
    raw = sys.stdin.read(4 * 1024 * 1024 + 1)
    if len(raw) > 4 * 1024 * 1024:
        raise TransferValidationError("manifest JSON on stdin exceeds 4 MiB limit")
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise TransferValidationError(f"invalid manifest JSON on stdin: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("version") != 1:
        raise TransferValidationError("stage-manifest requires a version 1 transfer-plan JSON object")
    sdir = ensure_state_dir(args.state_dir if args.state_dir is not None else default_state_dir(env))
    out_path = sdir / f"{tid}.staged-manifest.json"
    atomic_write_json(out_path, doc, mode=0o600)
    payload = {"ok": True, "manifest_path": str(out_path)}
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True))
    else:
        print(str(out_path))
    return EXIT_OK


def main(argv: Optional[Sequence[str]] = None, *, env: Optional[Mapping[str, str]] = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_USAGE

    try:
        if args.command == "rewrite-dest":
            return _cmd_rewrite_dest(args)

        if args.command == "stage-manifest":
            return _cmd_stage_manifest(args, env=env)

        if args.command == "status":
            if args.ledger is not None:
                lpath = Path(validate_abs_path(str(args.ledger), "--ledger"))
            elif args.transfer_id:
                sdir = args.state_dir if args.state_dir is not None else default_state_dir(env)
                lpath = ledger_path_for(sdir, args.transfer_id)
            else:
                raise TransferValidationError("status requires --ledger or --transfer-id")
            ledger = load_ledger(lpath)
            if args.json:
                print(json.dumps(ledger, indent=2, sort_keys=True, ensure_ascii=True))
            else:
                print(_format_status_human(ledger))
            return EXIT_OK

        if args.command == "plan" or (args.command == "run" and getattr(args, "plan", False)):
            cfg = _resolve_config_from_args(args, apply=False, env=env)
            plan = build_transfer_plan(cfg)
            if getattr(args, "write_ledger", False):
                with transfer_lock(cfg.state_dir, cfg.transfer_id):
                    lpath = ledger_path_for(cfg.state_dir, cfg.transfer_id)
                    ledger = init_ledger(
                        transfer_id=cfg.transfer_id,
                        repo=cfg.repo,
                        source_host=cfg.source_host,
                        dest_host=cfg.dest_host,
                        source_server_id=cfg.source_server_id,
                        dest_server_id=cfg.dest_server_id,
                        source_root=cfg.source_root,
                        dest_root=cfg.dest_root,
                        mode="plan",
                    )
                    save_ledger(lpath, ledger)
                    plan["ledger_path"] = str(lpath)
            if args.json:
                print(json.dumps(plan, indent=2, sort_keys=True, ensure_ascii=True))
            else:
                print(_format_plan_human(plan))
            return EXIT_OK

        # command == "run"
        existing_ledger: Optional[Dict[str, Any]] = None
        explicit_ledger_path: Optional[Path] = None
        if args.ledger is not None:
            explicit_ledger_path = Path(validate_abs_path(str(args.ledger), "--ledger"))
            existing_ledger = load_ledger(explicit_ledger_path)
            if args.state_dir is None:
                args.state_dir = explicit_ledger_path.parent
        elif args.resume:
            sdir = args.state_dir if args.state_dir is not None else default_state_dir(env)
            explicit_ledger_path = ledger_path_for(sdir, args.resume)
            existing_ledger = load_ledger(explicit_ledger_path)

        apply_mode = bool(args.apply)
        cfg = _resolve_config_from_args(args, existing_ledger=existing_ledger, apply=apply_mode, env=env)
        lpath = explicit_ledger_path if explicit_ledger_path is not None else ledger_path_for(cfg.state_dir, cfg.transfer_id)

        with transfer_lock(cfg.state_dir, cfg.transfer_id):
            if existing_ledger is not None:
                ledger = existing_ledger
            elif lpath.exists():
                raise TransferValidationError(
                    f"ledger already exists for {cfg.transfer_id} ({lpath}); pass --resume {cfg.transfer_id} or --ledger"
                )
            else:
                ledger = init_ledger(
                    transfer_id=cfg.transfer_id,
                    repo=cfg.repo,
                    source_host=cfg.source_host,
                    dest_host=cfg.dest_host,
                    source_server_id=cfg.source_server_id,
                    dest_server_id=cfg.dest_server_id,
                    source_root=cfg.source_root,
                    dest_root=cfg.dest_root,
                    mode="apply" if apply_mode else "dry-run",
                )
            controller = TransferController(cfg, lpath, ledger)
            result = controller.run_all()
            if args.json:
                print(json.dumps(result, indent=2, sort_keys=True, ensure_ascii=True))
            else:
                print(_format_status_human(result))
            return EXIT_OK
    except TransferLockError as exc:
        print(f"ade-transfer: {exc}", file=sys.stderr)
        return EXIT_LOCKED
    except TransferValidationError as exc:
        print(f"ade-transfer: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except TransferError as exc:
        print(f"ade-transfer: {exc}", file=sys.stderr)
        return EXIT_ERROR
