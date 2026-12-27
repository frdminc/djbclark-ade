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
import hashlib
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
from typing import Any, Callable, Dict, FrozenSet, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple, Type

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
STAGE_STATUS_IN_PROGRESS = "in_progress"
STAGE_STATUS_DONE = "done"
STAGE_STATUS_FAILED = "failed"
STAGE_STATUS_SKIPPED_DRY_RUN = "skipped_dry_run"

VALID_STAGE_STATUSES = frozenset({
    STAGE_STATUS_PENDING,
    STAGE_STATUS_IN_PROGRESS,
    STAGE_STATUS_DONE,
    STAGE_STATUS_FAILED,
    STAGE_STATUS_SKIPPED_DRY_RUN,
})

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_LOCKED = 3

SEND_GUARD_EXIT_REDIRECT = 3
_STREAM_CHUNK_SIZE = 64 * 1024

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
QUIET_TIMEOUT_S = 660

_TRUSTED_DARWIN_ROOT_ALIASES: Mapping[str, str] = {
    "/tmp": "/private/tmp",
    "/var": "/private/var",
    "/etc": "/private/etc",
}

_TRACKED_EXTRA_SECRET_PATTERNS: Tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.keystore",
    "*.jks",
    "*.kdbx",
    "*.age",
    "*.tfstate*",
    "id_rsa",
    "id_rsa*",
    "id_ecdsa",
    "id_ecdsa*",
    "id_ed25519",
    "id_ed25519*",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "auth.json",
    "credentials.json",
    "secrets.json",
)

_TRANSFER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_HOST_OR_SERVER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_REMOTE_RSYNC_PATH_RE = re.compile(r"^/[A-Za-z0-9._/@:+-]*$")
_CLAUDE_SLUG_RE = re.compile(r"^[A-Za-z0-9_-]{1,255}$")
_SENSITIVE_PATTERNS: Tuple[Tuple[re.Pattern, str], ...] = (  # type: ignore[type-arg]
    (re.compile(r"(?i)(authorization\s*:\s*bearer\s+)\S+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY)\s*[=:]\s*)\S+"), r"\1[REDACTED]"),
)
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


def _sanitize_error_snippet(text: str, limit: int = 240) -> str:
    """Scrub control characters and obvious secret/token assignments and bound snippet length."""
    cleaned = "".join(" " if (ord(ch) < 32 or ord(ch) == 127) else ch for ch in (text or ""))
    cleaned = " ".join(cleaned.split())
    for pat, repl in _SENSITIVE_PATTERNS:
        cleaned = pat.sub(repl, cleaned)
    if len(cleaned) > limit:
        return cleaned[: max(0, limit - 3)] + "..."
    return cleaned


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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
# Atomic secure dir-FD traversal, state directory, file lock, and ledger storage
# ---------------------------------------------------------------------------


def _assert_not_symlink(path: Path, label: str) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise TransferValidationError(f"refusing symlink for {label}: {path}")


def _open_no_follow_dir_fd(
    path: str,
    *,
    dir_fd: Optional[int] = None,
    display: str = "",
    exc_cls: Type[TransferError] = TransferError,
) -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise exc_cls(
                f"refusing symlink or non-directory component: {display or path!r}"
            ) from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise exc_cls(f"refusing non-directory component: {display or path!r}")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _canonicalize_trusted_system_root_prefix(
    norm_path: str,
    *,
    platform: Optional[str] = None,
    trusted_root_aliases: Optional[Mapping[str, str]] = None,
) -> str:
    """Canonicalize standard macOS root symlink aliases (/tmp->/private/tmp, /var->/private/var, /etc->/private/etc).

    Only exact trusted system root prefixes whose realpath matches the expected canonical target are rewritten;
    component-by-component O_NOFOLLOW is still enforced for every component below the canonical prefix.
    """
    if trusted_root_aliases is not None:
        aliases = trusted_root_aliases
    elif (platform or sys.platform) == "darwin":
        aliases = _TRUSTED_DARWIN_ROOT_ALIASES
    else:
        return norm_path

    for alias_raw, target_raw in sorted(aliases.items(), key=lambda kv: len(kv[0]), reverse=True):
        alias = alias_raw.rstrip("/")
        target = target_raw.rstrip("/")
        if not alias or not target:
            continue
        if norm_path == alias or norm_path.startswith(alias + "/"):
            try:
                st = os.lstat(alias)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode) and os.path.realpath(alias) == os.path.realpath(target):
                return target + norm_path[len(alias):]
    return norm_path


def _open_or_create_dir_fd_from_root(
    abs_path: Path,
    *,
    mode: int = 0o755,
    create: bool = True,
    label: str = "directory",
    exc_cls: Type[TransferError] = TransferError,
    _trusted_root_aliases: Optional[Mapping[str, str]] = None,
) -> Tuple[int, bool]:
    """Open or create an absolute directory component-by-component from `/` with O_NOFOLLOW | O_DIRECTORY.

    Returns ``(dir_fd, created_leaf)`` where ``created_leaf`` is True only if the final component was created now.
    """
    norm = _canonicalize_trusted_system_root_prefix(
        validate_abs_path(str(abs_path), label),
        trusted_root_aliases=_trusted_root_aliases,
    )
    parts = [p for p in norm.split("/") if p]
    cur_fd = os.open("/", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    acc = Path("/")
    created_leaf = False
    try:
        for idx, part in enumerate(parts):
            if part in (".", ".."):
                raise TransferValidationError(f"unsafe directory component in {label}: {part!r}")
            acc = acc / part
            is_last = idx == len(parts) - 1
            try:
                next_fd = _open_no_follow_dir_fd(part, dir_fd=cur_fd, display=str(acc), exc_cls=exc_cls)
            except FileNotFoundError as exc:
                if not create:
                    raise exc_cls(f"{label} does not exist: {acc}") from exc
                try:
                    os.mkdir(part, mode, dir_fd=cur_fd)
                    if is_last:
                        created_leaf = True
                except FileExistsError:
                    pass
                next_fd = _open_no_follow_dir_fd(part, dir_fd=cur_fd, display=str(acc), exc_cls=exc_cls)
                if created_leaf or (not is_last):
                    # Enforce requested mode on newly created directories regardless of process umask.
                    with contextlib.suppress(OSError):
                        os.fchmod(next_fd, mode)
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd, created_leaf
    except BaseException:
        os.close(cur_fd)
        raise


def _open_subdir_fd_readonly(
    root_fd: int,
    rel_parts: Sequence[str],
    base_path: Path,
    *,
    exc_cls: Type[TransferError] = TransferError,
) -> int:
    cur_fd = os.dup(root_fd)
    acc = base_path
    try:
        for part in rel_parts:
            if not part or part in (".", ".."):
                raise TransferValidationError(f"unsafe relative directory component: {part!r}")
            acc = acc / part
            next_fd = _open_no_follow_dir_fd(part, dir_fd=cur_fd, display=str(acc), exc_cls=exc_cls)
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _ensure_safe_subdir_fd(
    root_fd: int,
    rel_parts: Sequence[str],
    dest_root: Path,
    *,
    mode: int = 0o755,
    exc_cls: Type[TransferError] = TransferError,
) -> int:
    cur_fd = os.dup(root_fd)
    acc = dest_root
    try:
        for part in rel_parts:
            if not part or part in (".", ".."):
                raise TransferValidationError(f"unsafe relative directory component: {part!r}")
            acc = acc / part
            created = False
            try:
                os.mkdir(part, mode, dir_fd=cur_fd)
                created = True
            except FileExistsError:
                pass
            next_fd = _open_no_follow_dir_fd(part, dir_fd=cur_fd, display=str(acc), exc_cls=exc_cls)
            if created:
                with contextlib.suppress(OSError):
                    os.fchmod(next_fd, mode)
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _read_regular_file_in_dir_fd(
    parent_fd: int,
    name: str,
    *,
    max_bytes: Optional[int] = None,
    display: str = "",
    exc_cls: Type[TransferError] = TransferError,
) -> Tuple[bytes, int]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(name, flags, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise exc_cls(f"refusing symlink: {display or name}") from exc
        raise exc_cls(f"cannot open {display or name}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise exc_cls(f"expected regular file: {display or name}")
        if max_bytes is not None and st.st_size > max_bytes:
            raise exc_cls(f"file exceeds size limit ({max_bytes} bytes): {display or name}")
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, _STREAM_CHUNK_SIZE)
            if not chunk:
                break
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                raise exc_cls(f"file exceeds size limit ({max_bytes} bytes): {display or name}")
            chunks.append(chunk)
        return b"".join(chunks), stat.S_IMODE(st.st_mode)
    finally:
        os.close(fd)


def _sha256_file_nofollow(path: Path) -> Tuple[int, str]:
    """Compute (byte_size, sha256_hex) of a regular file via O_NOFOLLOW dir-FD streaming reads."""
    safe = Path(validate_abs_path(str(path), "file_path"))
    parent_fd, _ = _open_or_create_dir_fd_from_root(safe.parent, create=False, label="file parent", exc_cls=TransferError)
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(safe.name, flags, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise TransferValidationError(f"refusing symlink: {safe}") from exc
            raise TransferError(f"cannot open {safe}: {exc}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise TransferValidationError(f"expected regular file: {safe}")
            hasher = hashlib.sha256()
            size = 0
            while True:
                chunk = os.read(fd, _STREAM_CHUNK_SIZE)
                if not chunk:
                    break
                size += len(chunk)
                hasher.update(chunk)
            return size, hasher.hexdigest()
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)


def _atomic_write_bytes_in_dir_fd(
    parent_fd: int,
    name: str,
    data: bytes,
    *,
    mode: int,
    display: str,
    refuse_existing_symlink: bool = False,
    exc_cls: Type[TransferError] = TransferError,
) -> None:
    try:
        st_existing = os.lstat(name, dir_fd=parent_fd)
        if stat.S_ISDIR(st_existing.st_mode):
            raise exc_cls(f"cannot overwrite destination directory with file: {display!r}")
        if refuse_existing_symlink and stat.S_ISLNK(st_existing.st_mode):
            raise exc_cls(f"refusing symlink target: {display!r}")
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


def _stream_copy_file_between_dir_fds(
    src_parent_fd: int,
    dst_parent_fd: int,
    name: str,
    *,
    display: str,
) -> None:
    """Stream-copy a regular file from src_parent_fd to dst_parent_fd using O_NOFOLLOW + fstat (no read_bytes OOM)."""
    src_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        src_fd = os.open(name, src_flags, dir_fd=src_parent_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise TransferError(f"source file became a symlink during copy: {display!r}") from exc
        raise TransferError(f"cannot open source file for copy ({display!r}): {exc}") from exc
    try:
        st = os.fstat(src_fd)
        if not stat.S_ISREG(st.st_mode):
            raise TransferError(f"source path is no longer a regular file during copy: {display!r}")
        mode = stat.S_IMODE(st.st_mode)
        try:
            st_existing = os.lstat(name, dir_fd=dst_parent_fd)
            if stat.S_ISDIR(st_existing.st_mode):
                raise TransferError(f"cannot overwrite destination directory with file: {display!r}")
        except FileNotFoundError:
            pass
        tmp_name = f".{name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
        dst_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        dst_fd = os.open(tmp_name, dst_flags, mode & 0o777, dir_fd=dst_parent_fd)
        try:
            os.fchmod(dst_fd, mode & 0o777)
            while True:
                chunk = os.read(src_fd, _STREAM_CHUNK_SIZE)
                if not chunk:
                    break
                view = memoryview(chunk)
                written = 0
                while written < len(view):
                    n = os.write(dst_fd, view[written:])
                    if n <= 0:
                        raise OSError("short write while streaming copy")
                    written += n
            os.fsync(dst_fd)
        except BaseException:
            os.close(dst_fd)
            with contextlib.suppress(OSError):
                os.unlink(tmp_name, dir_fd=dst_parent_fd)
            raise
        else:
            os.close(dst_fd)
        try:
            os.replace(tmp_name, name, src_dir_fd=dst_parent_fd, dst_dir_fd=dst_parent_fd)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name, dir_fd=dst_parent_fd)
            raise
    finally:
        os.close(src_fd)


def _atomic_replace_symlink_in_dir_fd(
    parent_fd: int,
    name: str,
    target: str,
    *,
    display: str,
) -> None:
    try:
        dst_st = os.lstat(name, dir_fd=parent_fd)
        if stat.S_ISDIR(dst_st.st_mode):
            raise TransferError(f"refusing to replace existing destination directory with symlink: {display!r}")
    except FileNotFoundError:
        pass
    tmp_name: Optional[str] = None
    try:
        for _ in range(16):
            cand = f".{name}.symlink.{os.getpid()}.{secrets.token_hex(6)}"
            try:
                os.symlink(target, cand, dir_fd=parent_fd)
                tmp_name = cand
                break
            except FileExistsError:
                continue
        if tmp_name is None:
            raise TransferError(f"unable to create temporary symlink for {display!r}")
        os.replace(tmp_name, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        tmp_name = None
    finally:
        if tmp_name is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name, dir_fd=parent_fd)


def ensure_state_dir(state_dir: Path) -> Path:
    """Create or verify a private 0700 state directory component-by-component from `/`, refusing symlinks."""
    resolved_str = validate_abs_path(str(state_dir), "state_dir")
    target = Path(resolved_str)
    fd, created_leaf = _open_or_create_dir_fd_from_root(
        target,
        mode=0o700,
        create=True,
        label="state_dir",
        exc_cls=TransferValidationError,
    )
    try:
        if created_leaf:
            os.fchmod(fd, 0o700)
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise TransferValidationError(f"state_dir is not a directory: {target}")
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            raise TransferValidationError(f"state_dir owned by unexpected UID: {target}")
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise TransferValidationError(f"state_dir permissions too permissive (require 0700): {target}")
    finally:
        os.close(fd)
    return target


def atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Atomically write bytes via dir-FD O_NOFOLLOW sibling temp file + fsync + os.replace."""
    safe = Path(validate_abs_path(str(path), "target file"))
    parent_fd, _ = _open_or_create_dir_fd_from_root(
        safe.parent,
        create=False,
        label="target parent",
        exc_cls=TransferValidationError,
    )
    try:
        _atomic_write_bytes_in_dir_fd(
            parent_fd,
            safe.name,
            data,
            mode=mode,
            display=str(safe),
            refuse_existing_symlink=True,
            exc_cls=TransferValidationError,
        )
    finally:
        os.close(parent_fd)


def atomic_write_json(path: Path, payload: Mapping[str, Any], mode: int = 0o600) -> None:
    encoded = (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")
    atomic_write_bytes(path, encoded, mode=mode)


def read_private_json(path: Path, *, max_bytes: int = 4 * 1024 * 1024) -> Dict[str, Any]:
    """Read a JSON object via dir-FD + O_NOFOLLOW, owner check, and permission check (0600)."""
    safe = Path(validate_abs_path(str(path), "json file"))
    parent_fd, _ = _open_or_create_dir_fd_from_root(
        safe.parent,
        create=False,
        label="json parent",
        exc_cls=TransferValidationError,
    )
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(safe.name, flags, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise TransferValidationError(f"refusing symlink: {safe}") from exc
            raise TransferError(f"cannot open {safe}: {exc}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise TransferValidationError(f"expected regular file: {safe}")
            if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
                raise TransferValidationError(f"file owned by unexpected UID: {safe}")
            if stat.S_IMODE(st.st_mode) & 0o077:
                raise TransferValidationError(f"private file permissions too permissive (require 0600): {safe}")
            if st.st_size > max_bytes:
                raise TransferValidationError(f"JSON file exceeds size limit ({max_bytes} bytes): {safe}")
            with os.fdopen(fd, "rb") as handle:
                fd = -1
                raw = handle.read(max_bytes + 1)
        finally:
            if fd >= 0:
                os.close(fd)
    finally:
        os.close(parent_fd)
    if len(raw) > max_bytes:
        raise TransferValidationError(f"JSON file exceeds size limit ({max_bytes} bytes): {safe}")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TransferValidationError(f"invalid JSON in {safe}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise TransferValidationError(f"expected JSON object in {safe}")
    return parsed


def lock_path_for_ledger(ledger_path: Path) -> Path:
    """Derive the exclusive flock path directly from the resolved ledger path (``<ledger_path>.lock``)."""
    safe_ledger = Path(validate_abs_path(str(ledger_path), "ledger_path"))
    if not safe_ledger.name or safe_ledger.name in (".", ".."):
        raise TransferValidationError(f"invalid ledger filename: {safe_ledger}")
    safe_dir = ensure_state_dir(safe_ledger.parent)
    return safe_dir / f"{safe_ledger.name}.lock"


@contextlib.contextmanager
def transfer_lock_for_ledger(ledger_path: Path) -> Iterator[Path]:
    """Acquire a non-blocking exclusive flock derived directly from ``ledger_path`` (L3)."""
    lock_path = lock_path_for_ledger(ledger_path)
    safe_dir = lock_path.parent
    parent_fd, _ = _open_or_create_dir_fd_from_root(
        safe_dir,
        create=False,
        label="state_dir",
        exc_cls=TransferValidationError,
    )
    fd = -1
    try:
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(lock_path.name, flags, 0o600, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise TransferValidationError(f"refusing symlink lock file: {lock_path}") from exc
            raise TransferError(f"cannot open lock file {lock_path}: {exc}") from exc
    finally:
        os.close(parent_fd)
    try:
        os.fchmod(fd, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES):
                raise TransferLockError(f"concurrent transfer run already holds lock for {ledger_path.name}") from exc
            raise TransferError(f"flock failed for {lock_path}: {exc}") from exc
        yield lock_path
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def ledger_path_for(state_dir: Path, transfer_id: str) -> Path:
    return ensure_state_dir(state_dir) / f"{validate_transfer_id(transfer_id)}.json"


@contextlib.contextmanager
def transfer_lock(state_dir: Path, transfer_id: str) -> Iterator[Path]:
    """Acquire a non-blocking exclusive flock for a transfer_id (delegating to ledger-path lock)."""
    with transfer_lock_for_ledger(ledger_path_for(state_dir, transfer_id)) as lock_path:
        yield lock_path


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


def _validate_uuid_mapping(raw: Any, label: str) -> None:
    if not isinstance(raw, dict):
        raise TransferValidationError(f"ledger {label} must be a JSON object")
    for k, v in raw.items():
        validate_uuid(str(k), f"{label} key")
        validate_uuid(str(v), f"{label} value")


def _validate_owned_dest_transport(raw: Any, label: str) -> str:
    if not isinstance(raw, str) or not raw or _has_control_chars(raw):
        raise TransferValidationError(f"{label} must be a non-empty string without control characters")
    if raw == "local":
        return raw
    if raw.startswith("ssh:"):
        target = raw[len("ssh:"):]
        validate_host_or_server(target, f"{label} ssh target")
        return raw
    if raw.startswith("dest_cmd:"):
        cmd = raw[len("dest_cmd:"):]
        if not cmd or _has_control_chars(cmd) or cmd.strip() != cmd:
            raise TransferValidationError(f"invalid {label} dest_cmd target: {raw!r}")
        return raw
    raise TransferValidationError(
        f"{label} must be 'local', 'ssh:<target>', or 'dest_cmd:<cmd>', got {raw!r}"
    )


def validate_ledger(data: Mapping[str, Any]) -> Dict[str, Any]:
    if not isinstance(data, dict):
        raise TransferValidationError("ledger must be a JSON object")
    if data.get("schema") != LEDGER_SCHEMA:
        raise TransferValidationError(f"unsupported ledger schema: {data.get('schema')!r}")
    validate_transfer_id(str(data.get("transfer_id") or ""))
    validate_repo(str(data.get("repo") or ""))
    validate_host_or_server(str(data.get("source_host") or ""), "source_host")
    validate_host_or_server(str(data.get("dest_host") or ""), "dest_host")
    if data.get("source_server_id") is not None:
        validate_host_or_server(str(data.get("source_server_id") or ""), "source_server_id")
    validate_host_or_server(str(data.get("dest_server_id") or ""), "dest_server_id")
    validate_abs_path(str(data.get("source_root") or ""), "source_root")
    validate_abs_path(str(data.get("dest_root") or ""), "dest_root")
    checkpoint = data.get("checkpoint")
    if isinstance(checkpoint, dict):
        ckpt_settings = checkpoint.get("source_agent_settings")
        if isinstance(ckpt_settings, dict):
            for k in ckpt_settings:
                validate_uuid(str(k), "checkpoint.source_agent_settings key")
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
        arts = entry.get("artifacts")
        if isinstance(arts, dict):
            if "agent_map" in arts and arts["agent_map"] is not None:
                _validate_uuid_mapping(arts["agent_map"], f"{name}.agent_map")
            if "lead_ids" in arts and arts["lead_ids"] is not None:
                _validate_uuid_mapping(arts["lead_ids"], f"{name}.lead_ids")
            if "source_agent_settings" in arts and isinstance(arts["source_agent_settings"], dict):
                for k in arts["source_agent_settings"]:
                    validate_uuid(str(k), f"{name}.source_agent_settings key")
            if "owned_dest_transfer_id" in arts and arts["owned_dest_transfer_id"] is not None:
                validate_transfer_id(str(arts["owned_dest_transfer_id"]))
            if "owned_dest_sync_mode" in arts and arts["owned_dest_sync_mode"] is not None:
                if arts["owned_dest_sync_mode"] not in ("local", "rsync"):
                    raise TransferValidationError(
                        f"ledger {name}.owned_dest_sync_mode must be 'local' or 'rsync', got {arts['owned_dest_sync_mode']!r}"
                    )
            if "owned_dest_transport" in arts and arts["owned_dest_transport"] is not None:
                _validate_owned_dest_transport(arts["owned_dest_transport"], f"ledger {name}.owned_dest_transport")
            if "owned_dest_cwds" in arts and arts["owned_dest_cwds"] is not None:
                if not isinstance(arts["owned_dest_cwds"], list) or not all(
                    isinstance(p, str) and p for p in arts["owned_dest_cwds"]
                ):
                    raise TransferValidationError(f"ledger {name}.owned_dest_cwds must be a list of paths")
                for p in arts["owned_dest_cwds"]:
                    validate_abs_path(p, f"{name}.owned_dest_cwds entry")
            if "owned_dest_dir_ids" in arts and arts["owned_dest_dir_ids"] is not None:
                raw_dir_ids = arts["owned_dest_dir_ids"]
                if not isinstance(raw_dir_ids, dict):
                    raise TransferValidationError(f"ledger {name}.owned_dest_dir_ids must be a JSON object")
                for p, ident in raw_dir_ids.items():
                    if not isinstance(p, str) or not p:
                        raise TransferValidationError(f"ledger {name}.owned_dest_dir_ids key must be a path")
                    validate_abs_path(p, f"{name}.owned_dest_dir_ids key")
                    if _parse_dest_dir_id(ident) is None:
                        raise TransferValidationError(
                            f"ledger {name}.owned_dest_dir_ids[{p!r}] must contain non-negative integer st_dev and st_ino"
                        )
    return dict(data)


def load_ledger(path: Path) -> Dict[str, Any]:
    return validate_ledger(read_private_json(path))


def save_ledger(path: Path, ledger: Dict[str, Any]) -> None:
    ensure_state_dir(path.parent)
    ledger["updated_at"] = utc_now_iso()
    validate_ledger(ledger)
    atomic_write_json(path, ledger, mode=0o600)


def create_new_ledger(path: Path, ledger: Dict[str, Any], *, force: bool = False) -> Optional[Path]:
    """Create a brand-new ledger with O_CREAT | O_EXCL | O_NOFOLLOW (0600).

    Refuses to overwrite an existing ledger unless ``force=True``, in which case a
    timestamped 0600 backup (``<name>.bak.<timestamp>``) is written before replacement.
    """
    state_dir = ensure_state_dir(path.parent)
    ledger["updated_at"] = utc_now_iso()
    validate_ledger(ledger)
    encoded = (json.dumps(ledger, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")

    parent_fd, _ = _open_or_create_dir_fd_from_root(
        state_dir,
        create=False,
        label="state_dir",
        exc_cls=TransferValidationError,
    )
    backup_path: Optional[Path] = None
    try:
        excl_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(path.name, excl_flags, 0o600, dir_fd=parent_fd)
        except FileExistsError as exc:
            if not force:
                raise TransferValidationError(
                    f"ledger already exists for {ledger['transfer_id']} ({path}); "
                    "refusing to overwrite (pass --resume to continue or --force to replace with backup)"
                ) from exc
            existing_bytes, _ = _read_regular_file_in_dir_fd(
                parent_fd,
                path.name,
                max_bytes=4 * 1024 * 1024,
                display=str(path),
                exc_cls=TransferValidationError,
            )
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            bak_fd = -1
            bak_name = ""
            for _ in range(16):
                cand = f"{path.name}.bak.{stamp}.{secrets.token_hex(3)}"
                try:
                    bak_fd = os.open(cand, excl_flags, 0o600, dir_fd=parent_fd)
                    bak_name = cand
                    break
                except FileExistsError:
                    continue
            if bak_fd < 0 or not bak_name:
                raise TransferError(f"unable to create ledger backup in {state_dir}") from None
            try:
                os.fchmod(bak_fd, 0o600)
                with os.fdopen(bak_fd, "wb") as bfh:
                    bak_fd = -1
                    bfh.write(existing_bytes)
                    bfh.flush()
                    os.fsync(bfh.fileno())
            finally:
                if bak_fd >= 0:
                    os.close(bak_fd)
            backup_path = state_dir / bak_name
            _atomic_write_bytes_in_dir_fd(
                parent_fd,
                path.name,
                encoded,
                mode=0o600,
                display=str(path),
                refuse_existing_symlink=True,
                exc_cls=TransferValidationError,
            )
            return backup_path
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise TransferValidationError(f"refusing symlink ledger: {path}") from exc
            raise TransferError(f"cannot create ledger {path}: {exc}") from exc
        else:
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fd = -1
                    fh.write(encoded)
                    fh.flush()
                    os.fsync(fh.fileno())
            except BaseException:
                if fd >= 0:
                    os.close(fd)
                with contextlib.suppress(OSError):
                    os.unlink(path.name, dir_fd=parent_fd)
                raise
            return None
    finally:
        os.close(parent_fd)


# ---------------------------------------------------------------------------
# Sync-deny policy and build-cache exclusion helpers
# ---------------------------------------------------------------------------


def _is_git_metadata_path(rel_path: str) -> bool:
    """Return True ONLY if a relative path is top-level `.git` or inside the top-level `.git/` directory.

    Nested `sub/.git/...` directories remain subject to normal build-cache and secret-deny filtering.
    """
    norm = SyncPolicy._norm_rel(rel_path)
    parts = [p for p in norm.split("/") if p]
    return bool(parts) and parts[0] == ".git"


def _is_broad_substring_glob(pattern: str) -> bool:
    """Return True for broad prose/filename substring globs (e.g. ``*secret*``, ``*credentials*``)."""
    return (
        len(pattern) >= 3
        and pattern.startswith("*")
        and pattern.endswith("*")
        and "/" not in pattern
        and "." not in pattern
    )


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
        if not rel_path.startswith("/") and _is_git_metadata_path(rel_path):
            return False
        norm = self._norm_rel(rel_path)
        parts = [p for p in norm.split("/") if p]
        for excl in self.cache_excludes:
            if "/" in excl:
                if norm == excl or norm.startswith(excl + "/") or ("/" + excl + "/") in ("/" + norm + "/"):
                    return True
            elif excl in parts:
                return True
        return False

    def _matches_pattern(
        self,
        rel_path: str,
        pattern: str,
        *,
        home: Optional[Path] = None,
        is_dir: bool = False,
    ) -> bool:
        norm = self._norm_rel(rel_path)
        parts = [p for p in norm.split("/") if p]
        name = parts[-1] if parts else norm
        if pattern.startswith("~/"):
            stripped = pattern[2:]
            if stripped.endswith("/**"):
                prefix = stripped[:-3].rstrip("/")
                if norm == prefix or norm.startswith(prefix + "/"):
                    return True
                if is_dir and prefix.startswith(norm + "/"):
                    return True
            else:
                if norm == stripped or fnmatch.fnmatchcase(norm, stripped):
                    return True
                if is_dir and stripped.startswith(norm + "/"):
                    return True
            if rel_path.startswith("/"):
                eff_home = (home if home is not None else Path.home()).resolve()
                home_str = str(eff_home).rstrip("/")
                abs_norm = posixpath.normpath(rel_path)
                if abs_norm.startswith(home_str + "/"):
                    rel_home = abs_norm[len(home_str) + 1:]
                    if stripped.endswith("/**"):
                        prefix = stripped[:-3].rstrip("/")
                        if rel_home == prefix or rel_home.startswith(prefix + "/"):
                            return True
                        if is_dir and prefix.startswith(rel_home + "/"):
                            return True
                    else:
                        if rel_home == stripped or fnmatch.fnmatchcase(rel_home, stripped):
                            return True
                        if is_dir and stripped.startswith(rel_home + "/"):
                            return True
            return False
        if pattern.startswith("/"):
            return fnmatch.fnmatchcase("/" + norm, pattern)
        if "/" in pattern:
            if pattern.endswith("/**"):
                prefix = pattern[:-3].rstrip("/")
                if norm == prefix or norm.startswith(prefix + "/"):
                    return True
                if is_dir and prefix.startswith(norm + "/"):
                    return True
                return False
            if fnmatch.fnmatchcase(norm, pattern):
                return True
            return bool(is_dir and pattern.startswith(norm + "/"))
        return any(fnmatch.fnmatchcase(seg, pattern) for seg in parts) or fnmatch.fnmatchcase(name, pattern)

    def is_secret_denied(
        self,
        rel_path: str,
        *,
        home: Optional[Path] = None,
        is_dir: bool = False,
        tracked: bool = False,
    ) -> Tuple[bool, Optional[str]]:
        """Check whether ``rel_path`` matches secret-deny rules.

        For git-tracked paths (``tracked=True``), this check is a **best-effort guardrail / early warning**,
        not a cryptographic security barrier against leaking already-committed secrets: git-tracked blobs and
        history already travel inside top-level ``.git/objects``, and narrower filenames such as
        ``config/secrets.yaml``, ``k8s/secret.yaml``, or ``client_secret_*.json`` are not blocked by
        tracked-file filename rules.
        """
        if not rel_path.startswith("/") and _is_git_metadata_path(rel_path):
            return False, None
        # Check explicit allow exceptions (never broadening is_dir prefix allow so ~/.ssh/known_hosts never allows ~/.ssh).
        allowed = any(
            self._matches_pattern(rel_path, pat, home=home, is_dir=False)
            for pat in self.secret_allow_patterns
        )
        if tracked:
            # MED #4: For git-tracked files/dirs, apply only genuinely secret/credential-material rules
            # (never broad prose/doc substring globs like *secret* or *credentials*).
            tracked_patterns: List[str] = []
            seen: set[str] = set()
            for pat in self.fleet_deny_patterns:
                if _is_broad_substring_glob(pat):
                    continue
                if pat not in seen:
                    seen.add(pat)
                    tracked_patterns.append(pat)
            for pat in self.secret_deny_patterns:
                if pat not in seen:
                    seen.add(pat)
                    tracked_patterns.append(pat)
            if self.fleet_deny_patterns or self.secret_deny_patterns:
                for pat in _TRACKED_EXTRA_SECRET_PATTERNS:
                    if pat not in seen:
                        seen.add(pat)
                        tracked_patterns.append(pat)
            for pat in tracked_patterns:
                if self._matches_pattern(rel_path, pat, home=home, is_dir=is_dir):
                    if allowed:
                        continue
                    return True, pat
            return False, None

        for pat in self.fleet_deny_patterns:
            if self._matches_pattern(rel_path, pat, home=home, is_dir=is_dir):
                if allowed and pat in (".env.*",):
                    continue
                return True, pat
        for pat in self.secret_deny_patterns:
            if self._matches_pattern(rel_path, pat, home=home, is_dir=is_dir):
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


def _git_ls_files_in_repo(repo_dir: Path, *, git_bin: str = "git", timeout_s: int = 30) -> FrozenSet[str]:
    """Return normalized relative paths of all git-tracked files in repo_dir via `git ls-files -z`."""
    safe_dir = validate_abs_path(str(repo_dir), "repo_dir")
    proc = subprocess.run(
        [git_bin, "-C", safe_dir, "ls-files", "-z"],
        capture_output=True,
        check=False,
        timeout=timeout_s,
    )
    if proc.returncode != 0:
        err = _sanitize_error_snippet((proc.stderr or proc.stdout).decode("utf-8", errors="replace"))
        raise TransferError(f"git ls-files failed for {safe_dir}: {err}")
    tracked: List[str] = []
    for raw in proc.stdout.split(b"\x00"):
        if not raw:
            continue
        rel = SyncPolicy._norm_rel(raw.decode("utf-8", errors="surrogateescape"))
        if rel:
            tracked.append(rel)
    return frozenset(tracked)


def _git_ls_ignored_in_repo(repo_dir: Path, *, git_bin: str = "git", timeout_s: int = 30) -> FrozenSet[str]:
    """Return normalized relative paths of all gitignored untracked files in repo_dir."""
    safe_dir = validate_abs_path(str(repo_dir), "repo_dir")
    proc = subprocess.run(
        [git_bin, "-C", safe_dir, "ls-files", "--others", "--ignored", "--exclude-standard", "-z"],
        capture_output=True,
        check=False,
        timeout=timeout_s,
    )
    if proc.returncode != 0:
        err = _sanitize_error_snippet((proc.stderr or proc.stdout).decode("utf-8", errors="replace"))
        raise TransferError(f"git ls-files --ignored failed for {safe_dir}: {err}")
    ignored: List[str] = []
    for raw in proc.stdout.split(b"\x00"):
        if not raw:
            continue
        rel = SyncPolicy._norm_rel(raw.decode("utf-8", errors="surrogateescape"))
        if rel:
            ignored.append(rel)
    return frozenset(ignored)


def _collect_tracked_paths_under(
    root: Path,
    *,
    git_bin: str = "git",
) -> Tuple[FrozenSet[str], FrozenSet[str]]:
    """Return ``(tracked_files, tracked_dirs)`` relative to ``root`` for git repo(s) at or under ``root``."""
    tracked_files: set[str] = set()
    if (root / ".git").exists():
        tracked_files.update(_git_ls_files_in_repo(root, git_bin=git_bin))
    else:
        for dirpath, dirnames, _filenames in os.walk(root, followlinks=False):
            cur = Path(dirpath)
            if cur != root and (cur / ".git").exists():
                rel_prefix = cur.relative_to(root).as_posix()
                for item in _git_ls_files_in_repo(cur, git_bin=git_bin):
                    tracked_files.add(f"{rel_prefix}/{item}")
                dirnames[:] = []
                continue
            dirnames[:] = [d for d in sorted(dirnames) if d != ".git" and not (cur / d).is_symlink()]

    tracked_dirs: set[str] = set()
    for rel in tracked_files:
        parts = [p for p in rel.split("/") if p]
        for idx in range(1, len(parts)):
            tracked_dirs.add("/".join(parts[:idx]))
    return frozenset(tracked_files), frozenset(tracked_dirs)


def _escape_rsync_literal(path_rel: str) -> str:
    """Escape rsync wildcard metacharacters so an exact tracked path rule matches literally."""
    return re.sub(r"([*?\[\]\\])", r"\\\1", path_rel)


def _validate_rsync_dest_spec(dest_spec: str) -> Tuple[str, bool]:
    """Validate local or remote rsync destination spec; reject control/shell metacharacters in remote paths."""
    if not isinstance(dest_spec, str) or not dest_spec or _has_control_chars(dest_spec) or dest_spec.startswith("-"):
        raise TransferValidationError(f"invalid rsync destination: {dest_spec!r}")
    if dest_spec.startswith("/"):
        norm = validate_abs_path(dest_spec.rstrip("/") or "/", "rsync_dest")
        return norm + ("/" if dest_spec.endswith("/") else ""), False
    if ":" not in dest_spec:
        raise TransferValidationError(f"rsync destination must be an absolute path or host:/path: {dest_spec!r}")
    host_part, remote_path = dest_spec.split(":", 1)
    validate_host_or_server(host_part, "rsync_dest_host")
    if not remote_path or not remote_path.startswith("/") or ".." in remote_path.split("/"):
        raise TransferValidationError(f"invalid remote rsync destination path: {dest_spec!r}")
    if not _REMOTE_RSYNC_PATH_RE.fullmatch(remote_path):
        raise TransferValidationError(
            f"refusing remote rsync path with unsafe/shell characters: {dest_spec!r}"
        )
    return dest_spec, True


def _inspect_local_dest_empty_or_absent(
    dest_path: Path,
    *,
    label: str = "destination directory",
    _trusted_root_aliases: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Check via component-wise O_NOFOLLOW traversal from `/` whether ``dest_path`` is absent or an empty dir."""
    norm = _canonicalize_trusted_system_root_prefix(
        validate_abs_path(str(dest_path), label),
        trusted_root_aliases=_trusted_root_aliases,
    )
    parts = [p for p in norm.split("/") if p]
    cur_fd = os.open("/", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    acc = Path("/")
    try:
        for part in parts:
            if part in (".", ".."):
                raise TransferValidationError(f"unsafe directory component in {label}: {part!r}")
            acc = acc / part
            try:
                next_fd = _open_no_follow_dir_fd(part, dir_fd=cur_fd, display=str(acc), exc_cls=TransferError)
            except FileNotFoundError:
                return {"path": str(dest_path), "status": "absent", "empty": True, "entry_count": 0}
            os.close(cur_fd)
            cur_fd = next_fd
        entries = os.listdir(cur_fd)
        return {
            "path": str(dest_path),
            "status": "empty" if not entries else "nonempty",
            "empty": len(entries) == 0,
            "entry_count": len(entries),
        }
    finally:
        os.close(cur_fd)


def build_rsync_args(
    src_dir: Path,
    dest_spec: str,
    policy: SyncPolicy,
    *,
    rsync_bin: str = "rsync",
    ssh_bin: str = "ssh",
    git_bin: str = "git",
    dry_run: bool = False,
    delete: bool = True,
    tracked_files: Optional[Sequence[str]] = None,
) -> List[str]:
    """Build hardened rsync argv preserving `.git` metadata and git-tracked files while enforcing deny/cache excludes."""
    src_norm = validate_abs_path(str(src_dir), "src_dir")
    src_str = src_norm.rstrip("/") + "/"
    validated_dest, is_remote = _validate_rsync_dest_spec(dest_spec)
    argv = [rsync_bin, "-rltDz", "--executability", "--no-perms"]
    if dry_run:
        argv.append("--dry-run")
    argv.append("-s")
    if delete:
        argv.append("--delete")
    if is_remote:
        if not isinstance(ssh_bin, str) or not ssh_bin or _has_control_chars(ssh_bin):
            raise TransferValidationError(f"invalid ssh_bin: {ssh_bin!r}")
        argv.extend(["-e", f"{shlex.quote(ssh_bin)} -o BatchMode=yes"])

    # 0. MED #3 + LOW #2: NEVER apply build-cache or secret-deny excludes inside top-level `.git` metadata
    #    (refs/logs/objects). Leading `/` anchors strictly to transfer root so nested `sub/.git/...` directories
    #    remain subject to normal build-cache and secret-deny filtering.
    argv.extend(["--include", "/.git", "--include", "/.git/***"])

    # 1. Preserve git-tracked files that would otherwise match untracked-only broad deny globs (e.g. *secret* on
    #    docs/secret-deny.md, MED #4) OR build-cache patterns (e.g. pkg/build/gen.py, H2), while excluding
    #    untracked siblings inside cache/denied ancestor directories and NEVER including tracked real secrets.
    effective_tracked: FrozenSet[str]
    if tracked_files is not None:
        effective_tracked = frozenset(SyncPolicy._norm_rel(p) for p in tracked_files if p)
    elif (Path(src_norm) / ".git").exists():
        effective_tracked = _git_ls_files_in_repo(Path(src_norm), git_bin=git_bin)
    else:
        effective_tracked = frozenset()

    tracked_preserved: List[str] = []
    ancestor_dirs: set[str] = set()
    restricted_ancestor_dirs: set[str] = set()
    for rel in sorted(effective_tracked):
        denied_tracked, _ = policy.is_secret_denied(rel, tracked=True)
        if denied_tracked:
            continue
        denied_untracked, _ = policy.is_secret_denied(rel, tracked=False)
        if policy.is_build_cache(rel) or denied_untracked:
            tracked_preserved.append(rel)
            parts = [p for p in rel.split("/") if p]
            for idx in range(1, len(parts)):
                anc = "/".join(parts[:idx])
                ancestor_dirs.add(anc)
                anc_denied_untracked, _ = policy.is_secret_denied(anc, is_dir=True, tracked=False)
                if policy.is_build_cache(anc) or anc_denied_untracked:
                    restricted_ancestor_dirs.add(anc)

    for anc in sorted(ancestor_dirs, key=lambda s: (s.count("/"), s)):
        argv.extend(["--include", f"/{_escape_rsync_literal(anc)}/"])
    for rel in tracked_preserved:
        argv.extend(["--include", f"/{_escape_rsync_literal(rel)}"])
    for ranc in sorted(restricted_ancestor_dirs, key=lambda s: (-s.count("/"), s)):
        argv.extend(["--exclude", f"/{_escape_rsync_literal(ranc)}/**"])

    # 2. Explicit secret-allow exceptions (e.g. .env.example) come before secret-deny exclusions.
    for pat in policy.secret_allow_patterns:
        if pat.startswith("~/") or pat.startswith("/"):
            continue
        argv.extend(["--include", pat])

    # 3. Secret-deny exclusions for untracked files (and any tracked real secret files).
    for pat in policy.all_deny_patterns:
        if pat.startswith("~/") or pat.startswith("/"):
            continue
        argv.extend(["--exclude", pat])

    # 4. General untracked build-cache exclusions.
    for excl in policy.cache_excludes:
        argv.extend(["--exclude", excl])

    argv.extend([src_str, validated_dest])
    return argv


def filter_sync_tree(
    src_root: Path,
    policy: SyncPolicy,
    *,
    git_bin: str = "git",
    allowed_abs_roots: Sequence[Path] = (),
    home: Optional[Path] = None,
) -> Dict[str, Any]:
    """Classify every relative path in src_root into included, excluded_cache, excluded_secret, or refused.

    Only the workspace's top-level `.git` metadata is exempt from cache and name-glob deny rules; nested
    `*/.git/...` directories remain subject to normal filtering. Git-tracked files are never dropped by
    build-cache exclusions or broad untracked substring globs, while tracked-file secret checks act as a
    best-effort guardrail / early warning (not a cryptographic barrier, because already-committed blobs travel
    inside top-level `.git/objects`). Both file and directory symlinks are checked for secret-denied targets
    (with ``~/`` home-relative expansion) and root escape.
    """
    root = Path(validate_abs_path(str(src_root), "src_root"))
    if not root.is_dir():
        raise TransferValidationError(f"source directory does not exist: {root}")
    real_root = root.resolve()
    allowed_resolved: List[Path] = [real_root]
    for extra in allowed_abs_roots:
        allowed_resolved.append(Path(validate_abs_path(str(extra), "allowed_abs_root")).resolve())

    tracked_files, tracked_dirs = _collect_tracked_paths_under(root, git_bin=git_bin)

    def _is_within_any(candidate: Path, roots: Sequence[Path]) -> bool:
        for base in roots:
            try:
                candidate.relative_to(base)
                return True
            except ValueError:
                continue
        return False

    def _check_symlink_target(full: Path, *, is_dir_link: bool) -> Optional[str]:
        link_target = os.readlink(full)
        resolved_target = (
            (full.parent / link_target).resolve()
            if not os.path.isabs(link_target)
            else Path(link_target).resolve()
        )
        effective_dir_link = is_dir_link or resolved_target.is_dir()
        target_denied, target_pat = policy.is_secret_denied(
            str(resolved_target),
            home=home,
            is_dir=effective_dir_link,
            tracked=False,
        )
        if target_denied:
            return f"symlink targets secret-denied path ({target_pat})"
        if not os.path.isabs(link_target):
            if not _is_within_any(resolved_target, (real_root,)):
                return "relative symlink escapes source root"
        else:
            if ".." in Path(link_target).parts:
                return "absolute symlink contains path traversal"
            if not _is_within_any(resolved_target, allowed_resolved):
                return "absolute symlink escapes source root"
        return None

    included: List[str] = []
    included_dirs: List[str] = []
    included_symlinks: Dict[str, str] = {}
    excluded_cache: List[str] = []
    excluded_secret: List[Dict[str, str]] = []
    refused: List[Dict[str, str]] = []

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root)
        kept_dirs: List[str] = []
        for dname in sorted(dirnames):
            rel_path = str((rel_dir / dname).as_posix()) if str(rel_dir) != "." else dname
            full = Path(dirpath) / dname
            is_git_meta = _is_git_metadata_path(rel_path)
            is_tracked_dir = rel_path in tracked_dirs
            is_tracked_file = rel_path in tracked_files

            if full.is_symlink():
                if not is_git_meta:
                    denied, pat = policy.is_secret_denied(rel_path, home=home, is_dir=True, tracked=is_tracked_file)
                    if denied:
                        if is_tracked_file:
                            refused.append({"path": rel_path, "reason": f"git-tracked symlink matches secret-deny ({pat})"})
                        else:
                            excluded_secret.append({"path": rel_path, "pattern": pat or ""})
                        continue
                    if policy.is_build_cache(rel_path) and not is_tracked_file:
                        excluded_cache.append(rel_path)
                        continue
                sym_err = _check_symlink_target(full, is_dir_link=True)
                if sym_err is not None:
                    refused.append({"path": rel_path, "reason": sym_err})
                    continue
                included.append(rel_path)
                included_symlinks[rel_path] = os.readlink(full)
                continue

            if is_git_meta:
                kept_dirs.append(dname)
                included_dirs.append(rel_path)
                continue

            denied, pat = policy.is_secret_denied(rel_path, home=home, is_dir=True, tracked=is_tracked_dir)
            if denied:
                if is_tracked_dir:
                    refused.append({"path": rel_path, "reason": f"git-tracked directory matches secret-deny ({pat})"})
                else:
                    excluded_secret.append({"path": rel_path, "pattern": pat or ""})
                continue
            if policy.is_build_cache(rel_path) and not is_tracked_dir:
                excluded_cache.append(rel_path)
                continue
            kept_dirs.append(dname)
            included_dirs.append(rel_path)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            rel_path = str((rel_dir / fname).as_posix()) if str(rel_dir) != "." else fname
            full = Path(dirpath) / fname
            is_git_meta = _is_git_metadata_path(rel_path)
            is_tracked = rel_path in tracked_files

            if not is_git_meta:
                denied, pat = policy.is_secret_denied(rel_path, home=home, is_dir=False, tracked=is_tracked)
                if denied:
                    if is_tracked:
                        refused.append({"path": rel_path, "reason": f"git-tracked file matches secret-deny ({pat})"})
                    else:
                        excluded_secret.append({"path": rel_path, "pattern": pat or ""})
                    continue
                if policy.is_build_cache(rel_path) and not is_tracked:
                    excluded_cache.append(rel_path)
                    continue
            if full.is_symlink():
                sym_err = _check_symlink_target(full, is_dir_link=False)
                if sym_err is not None:
                    refused.append({"path": rel_path, "reason": sym_err})
                    continue
                included_symlinks[rel_path] = os.readlink(full)
            included.append(rel_path)

    return {
        "included": included,
        "included_dirs": included_dirs,
        "included_symlinks": included_symlinks,
        "excluded_cache": excluded_cache,
        "excluded_secret": excluded_secret,
        "refused": refused,
        "tracked_count": len(tracked_files),
    }


def _expand_expected_dirs(
    expected_files: Iterable[str],
    expected_dirs: Iterable[str],
) -> FrozenSet[str]:
    """Return normalized expected relative directory paths including all ancestor directories."""
    dir_acc: set[str] = set()
    for raw_d in expected_dirs:
        norm_d = SyncPolicy._norm_rel(raw_d)
        if not norm_d:
            continue
        parts = [p for p in norm_d.split("/") if p]
        for idx in range(1, len(parts) + 1):
            dir_acc.add("/".join(parts[:idx]))
    for raw_f in expected_files:
        norm_f = SyncPolicy._norm_rel(raw_f)
        if not norm_f:
            continue
        parts = [p for p in norm_f.split("/") if p]
        for idx in range(1, len(parts)):
            dir_acc.add("/".join(parts[:idx]))
    return frozenset(dir_acc)


def _remove_dir_tree_nofollow(
    dir_fd: int,
    display_root: Path,
    *,
    exc_cls: Type[TransferError] = TransferError,
) -> int:
    """Recursively remove all entries inside an already-opened O_NOFOLLOW|O_DIRECTORY fd without following symlinks."""
    st_dir = os.fstat(dir_fd)
    if not stat.S_ISDIR(st_dir.st_mode):
        raise exc_cls(f"refusing non-directory fd during prune: {display_root!r}")
    if (stat.S_IMODE(st_dir.st_mode) & 0o700) != 0o700:
        with contextlib.suppress(OSError):
            os.fchmod(dir_fd, stat.S_IMODE(st_dir.st_mode) | 0o700)

    removed = 0
    for name in sorted(os.listdir(dir_fd)):
        child_display = display_root / name
        try:
            st = os.lstat(name, dir_fd=dir_fd)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode):
            # Never follow symlinks: unlink the symlink itself so external targets remain untouched.
            os.unlink(name, dir_fd=dir_fd)
            removed += 1
        elif stat.S_ISDIR(st.st_mode):
            child_fd = _open_no_follow_dir_fd(
                name,
                dir_fd=dir_fd,
                display=str(child_display),
                exc_cls=exc_cls,
            )
            try:
                removed += _remove_dir_tree_nofollow(child_fd, child_display, exc_cls=exc_cls)
            finally:
                os.close(child_fd)
            os.rmdir(name, dir_fd=dir_fd)
            removed += 1
        else:
            os.unlink(name, dir_fd=dir_fd)
            removed += 1
    return removed


def _prune_extra_dest_entries(
    dst_root_fd: int,
    dst_root: Path,
    expected_files: Iterable[str],
    expected_dirs: Iterable[str],
) -> int:
    """Prune destination-only files, symlinks, and unwanted directories via O_NOFOLLOW dir-FDs."""
    expected_file_set = frozenset(SyncPolicy._norm_rel(p) for p in expected_files if p)
    expected_dir_set = _expand_expected_dirs(expected_file_set, expected_dirs)

    def _walk(cur_fd: int, rel_prefix: str) -> int:
        removed = 0
        for name in sorted(os.listdir(cur_fd)):
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            display = dst_root / rel
            try:
                st = os.lstat(name, dir_fd=cur_fd)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(st.st_mode):
                if rel in expected_dir_set:
                    raise TransferError(f"refusing symlink at expected destination directory: {display!r}")
                if rel not in expected_file_set:
                    os.unlink(name, dir_fd=cur_fd)
                    removed += 1
            elif stat.S_ISDIR(st.st_mode):
                child_fd = _open_no_follow_dir_fd(
                    name,
                    dir_fd=cur_fd,
                    display=str(display),
                    exc_cls=TransferError,
                )
                if rel in expected_dir_set:
                    try:
                        removed += _walk(child_fd, rel)
                    finally:
                        os.close(child_fd)
                else:
                    try:
                        removed += _remove_dir_tree_nofollow(child_fd, display, exc_cls=TransferError)
                    finally:
                        os.close(child_fd)
                    os.rmdir(name, dir_fd=cur_fd)
                    removed += 1
            else:
                if rel in expected_dir_set or rel not in expected_file_set:
                    os.unlink(name, dir_fd=cur_fd)
                    removed += 1
        return removed

    return _walk(dst_root_fd, "")


def find_unexpected_dest_entries(
    dest_root: Path,
    expected_files: Iterable[str],
    *,
    expected_dirs: Optional[Iterable[str]] = None,
    exclude_git_metadata: bool = False,
) -> List[str]:
    """Return sorted relative paths in dest_root outside expected_files/expected_dirs via O_NOFOLLOW dir-FDs."""
    dst = Path(validate_abs_path(str(dest_root), "dest_root"))
    expected_file_set = frozenset(SyncPolicy._norm_rel(p) for p in expected_files if p)
    expected_dir_set: Optional[FrozenSet[str]] = (
        _expand_expected_dirs(expected_file_set, expected_dirs) if expected_dirs is not None else None
    )

    unexpected: List[str] = []
    root_fd, _ = _open_or_create_dir_fd_from_root(
        dst,
        create=False,
        label="destination root",
        exc_cls=TransferError,
    )

    def _scan(cur_fd: int, rel_prefix: str) -> None:
        for name in sorted(os.listdir(cur_fd)):
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            if exclude_git_metadata and _is_git_metadata_path(rel):
                continue
            try:
                st = os.lstat(name, dir_fd=cur_fd)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(st.st_mode):
                if rel not in expected_file_set:
                    unexpected.append(rel)
            elif stat.S_ISDIR(st.st_mode):
                child_fd = _open_no_follow_dir_fd(
                    name,
                    dir_fd=cur_fd,
                    display=str(dst / rel),
                    exc_cls=TransferError,
                )
                before_count = len(unexpected)
                try:
                    _scan(child_fd, rel)
                finally:
                    os.close(child_fd)
                if expected_dir_set is not None and rel not in expected_dir_set and len(unexpected) == before_count:
                    unexpected.append(rel + "/")
            else:
                if rel not in expected_file_set:
                    unexpected.append(rel)

    try:
        _scan(root_fd, "")
    finally:
        os.close(root_fd)
    return sorted(unexpected)


def _parse_dest_dir_id(raw: Any) -> Optional[Tuple[int, int]]:
    """Return ``(st_dev, st_ino)`` if ``raw`` holds valid non-bool non-negative integer identity fields."""
    if not isinstance(raw, Mapping):
        return None
    dev = raw.get("st_dev")
    ino = raw.get("st_ino")
    if isinstance(dev, bool) or not isinstance(dev, int) or dev < 0:
        return None
    if isinstance(ino, bool) or not isinstance(ino, int) or ino < 0:
        return None
    return (dev, ino)


def _open_and_verify_owned_local_dest_fd(
    dst: Path,
    expected_dir_id: Tuple[int, int],
    *,
    label: str,
) -> int:
    """Open an existing local destination without following symlinks and verify its ``(st_dev, st_ino)``."""
    fd, _ = _open_or_create_dir_fd_from_root(
        dst,
        create=False,
        label=label,
        exc_cls=TransferError,
    )
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise TransferError(f"{label} is not a directory: {dst}")
        actual_dir_id = (int(st.st_dev), int(st.st_ino))
        if actual_dir_id != expected_dir_id:
            raise TransferError(
                f"{label} directory identity mismatch for {dst}: "
                f"expected (st_dev={expected_dir_id[0]}, st_ino={expected_dir_id[1]}), "
                f"got (st_dev={actual_dir_id[0]}, st_ino={actual_dir_id[1]}); "
                "refusing to prune or overwrite a replacement directory"
            )
        return fd
    except BaseException:
        os.close(fd)
        raise


def copy_safe_tree(
    src_root: Path,
    dest_root: Path,
    policy: SyncPolicy,
    *,
    dry_run: bool = False,
    allow_nonempty_dest: bool = False,
    prune_extra: bool = False,
    claim_empty_dest: Optional[Callable[[Path, Tuple[int, int]], None]] = None,
    expected_dest_dir_id: Optional[Tuple[int, int]] = None,
    git_bin: str = "git",
    allowed_abs_roots: Sequence[Path] = (),
    home: Optional[Path] = None,
) -> Dict[str, Any]:
    """Deterministically copy safe non-cache, non-secret files/symlinks via component-wise O_NOFOLLOW dir-FDs."""
    classified = filter_sync_tree(
        src_root,
        policy,
        git_bin=git_bin,
        allowed_abs_roots=allowed_abs_roots,
        home=home,
    )
    if classified["refused"]:
        reasons = "; ".join(f"{r['path']}: {r['reason']}" for r in classified["refused"][:5])
        raise TransferError(f"sync refused unsafe paths: {reasons}")
    if dry_run:
        return {**classified, "copied": 0, "pruned": 0, "dry_run": True}

    src = Path(validate_abs_path(str(src_root), "src_root"))
    dst = Path(validate_abs_path(str(dest_root), "dest_root"))

    expected_symlinks: Mapping[str, str] = classified.get("included_symlinks") or {}
    src_root_fd, _ = _open_or_create_dir_fd_from_root(
        src,
        create=False,
        label="source root",
        exc_cls=TransferError,
    )
    dst_root_fd = -1
    pruned = 0
    try:
        if not allow_nonempty_dest and expected_dest_dir_id is not None:
            dst_root_fd = _open_and_verify_owned_local_dest_fd(
                dst,
                expected_dest_dir_id,
                label="destination root",
            )
            can_prune = prune_extra
        else:
            dst_root_fd, _ = _open_or_create_dir_fd_from_root(
                dst,
                mode=0o755,
                create=True,
                label="destination root",
                exc_cls=TransferError,
            )
            if not allow_nonempty_dest:
                entry_count = len(os.listdir(dst_root_fd))
                if entry_count:
                    raise TransferError(
                        f"destination root is non-empty ({entry_count} entries): {dst}; "
                        "refusing to copy over stale files (pass --allow-nonempty-dest to override)"
                    )
                dst_st = os.fstat(dst_root_fd)
                if not stat.S_ISDIR(dst_st.st_mode):
                    raise TransferError(f"destination root is not a directory: {dst}")
                if claim_empty_dest is not None:
                    claim_empty_dest(dst, (int(dst_st.st_dev), int(dst_st.st_ino)))
                can_prune = False
            else:
                can_prune = prune_extra
        if can_prune:
            pruned = _prune_extra_dest_entries(
                dst_root_fd,
                dst,
                classified["included"],
                classified["included_dirs"],
            )
        for rel_dir in classified["included_dirs"]:
            parts = Path(rel_dir).parts
            sub_fd = _ensure_safe_subdir_fd(dst_root_fd, parts, dst, exc_cls=TransferError)
            os.close(sub_fd)
        copied = 0
        for rel in classified["included"]:
            rel_parts = Path(rel).parts
            if not rel_parts or any(p in ("", ".", "..") for p in rel_parts):
                raise TransferValidationError(f"unsafe relative path in sync tree: {rel!r}")
            parent_parts, leaf = rel_parts[:-1], rel_parts[-1]
            src_parent_fd = _open_subdir_fd_readonly(src_root_fd, parent_parts, src, exc_cls=TransferError)
            dst_parent_fd = -1
            try:
                dst_parent_fd = _ensure_safe_subdir_fd(dst_root_fd, parent_parts, dst, exc_cls=TransferError)
                dst_display = str(dst / rel)
                st = os.lstat(leaf, dir_fd=src_parent_fd)
                if stat.S_ISLNK(st.st_mode):
                    # L6: Never copy a symlink if entry was classified as a regular file or its target changed!
                    if rel not in expected_symlinks:
                        raise TransferError(f"source entry changed type to symlink during copy: {rel!r}")
                    target = os.readlink(leaf, dir_fd=src_parent_fd)
                    if target != expected_symlinks[rel]:
                        raise TransferError(f"source symlink target changed during copy: {rel!r}")
                    _atomic_replace_symlink_in_dir_fd(dst_parent_fd, leaf, target, display=dst_display)
                    copied += 1
                elif stat.S_ISREG(st.st_mode):
                    if rel in expected_symlinks:
                        raise TransferError(f"source symlink changed type to regular file during copy: {rel!r}")
                    _stream_copy_file_between_dir_fds(src_parent_fd, dst_parent_fd, leaf, display=dst_display)
                    copied += 1
            finally:
                if dst_parent_fd >= 0:
                    os.close(dst_parent_fd)
                os.close(src_parent_fd)
    finally:
        if dst_root_fd >= 0:
            os.close(dst_root_fd)
        os.close(src_root_fd)
    return {**classified, "copied": copied, "pruned": pruned, "dry_run": False}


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
    root_fd, _ = _open_or_create_dir_fd_from_root(
        root,
        create=False,
        label="dest_root",
        exc_cls=TransferValidationError,
    )
    os.close(root_fd)
    if scan_dirs is None:
        return [root]
    resolved: List[Path] = []
    for raw in scan_dirs:
        p = Path(validate_abs_path(str(raw), "scan_dir"))
        fd, _ = _open_or_create_dir_fd_from_root(
            p,
            create=False,
            label="destination workspace",
            exc_cls=TransferValidationError,
        )
        os.close(fd)
        _ensure_within(p, root, "destination workspace")
        resolved.append(p)
    return resolved


def _ensure_within(target: Path, boundary: Path, label: str) -> None:
    try:
        target.resolve().relative_to(boundary.resolve())
    except ValueError as exc:
        raise TransferValidationError(f"{label} escapes target root {boundary}: {target}") from exc


def _rewrite_dot_git_pointer_bytes(
    raw_bytes: bytes,
    mappings: Sequence[Tuple[str, str]],
) -> Optional[Tuple[bytes, str, str]]:
    """Deterministically rewrite a ``.git`` ``gitdir:`` pointer file payload if matched."""
    raw = raw_bytes.decode("utf-8")
    lines = raw.splitlines(keepends=True)
    if not lines or not lines[0].startswith("gitdir:"):
        return None
    raw_target = lines[0][len("gitdir:"):].strip()
    if not os.path.isabs(raw_target):
        return None
    if ".." in Path(raw_target).parts:
        raise TransferValidationError(f"path traversal in .git gitdir pointer: {raw_target!r}")
    replaced = _replace_prefix_mappings(raw_target, mappings)
    if replaced is None or replaced == raw_target:
        return None
    ending = "\n" if lines[0].endswith("\n") else ""
    new_text = f"gitdir: {replaced}{ending}" + "".join(lines[1:])
    return new_text.encode("utf-8"), raw_target, replaced


def _rewrite_worktree_pointer_bytes(
    raw_bytes: bytes,
    mappings: Sequence[Tuple[str, str]],
) -> Optional[Tuple[bytes, str, str]]:
    """Deterministically rewrite a ``.git/worktrees/*/gitdir|commondir`` payload if matched."""
    raw = raw_bytes.decode("utf-8")
    stripped = raw.strip()
    if not os.path.isabs(stripped):
        return None
    if ".." in Path(stripped).parts:
        raise TransferValidationError(f"path traversal in worktree pointer: {stripped!r}")
    replaced = _replace_prefix_mappings(stripped, mappings)
    if replaced is None or replaced == stripped:
        return None
    new_text = replaced + ("\n" if raw.endswith("\n") else "")
    return new_text.encode("utf-8"), stripped, replaced


def _rewrite_hook_shebang_bytes(
    raw_bytes: bytes,
    mappings: Sequence[Tuple[str, str]],
) -> Optional[Tuple[bytes, str, str]]:
    """Deterministically rewrite a bash or mapped-prefix hook shebang line if matched."""
    if b"\x00" in raw_bytes or not raw_bytes.startswith(b"#!"):
        return None
    newline_idx = raw_bytes.find(b"\n")
    first_bytes = raw_bytes if newline_idx == -1 else raw_bytes[:newline_idx]
    rest_bytes = b"" if newline_idx == -1 else raw_bytes[newline_idx:]
    try:
        first_line = first_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None
    shebang_body = first_line[2:].strip()
    tokens = shebang_body.split(None, 1)
    if not tokens:
        return None
    interp = tokens[0]
    trailing = (" " + tokens[1]) if len(tokens) > 1 else ""
    new_first: Optional[str] = None
    if interp in _BASH_SHEBANG_TARGETS:
        new_first = f"#!/usr/bin/env bash{trailing}"
    else:
        replaced = _replace_prefix_mappings(interp, mappings)
        if replaced is not None and replaced != interp:
            new_first = f"#!{replaced}{trailing}"
    if new_first is None or new_first == first_line:
        return None
    return new_first.encode("utf-8") + rest_bytes, first_line, new_first


def _expected_rewritten_extra_file_bytes(
    src_root: Path,
    rel: str,
    path_mappings: Sequence[Tuple[str, str]],
) -> Optional[bytes]:
    """Return expected rewritten bytes ONLY for exact rewrite-eligible nested metadata files."""
    norm = SyncPolicy._norm_rel(rel)
    parts = Path(norm).parts
    if not norm or not parts or any(p in ("", ".", "..") for p in parts):
        return None
    if parts[-1] == ".git":
        max_bytes = 1024 * 1024
        rewriter: Callable[[bytes, Sequence[Tuple[str, str]]], Optional[Tuple[bytes, str, str]]] = _rewrite_dot_git_pointer_bytes
    elif len(parts) >= 4 and parts[-4] == ".git" and parts[-3] == "worktrees" and parts[-1] in ("gitdir", "commondir"):
        max_bytes = 1024 * 1024
        rewriter = _rewrite_worktree_pointer_bytes
    elif len(parts) >= 3 and parts[-3] == ".git" and parts[-2] == "hooks" and not parts[-1].endswith(".sample"):
        max_bytes = 4 * 1024 * 1024
        rewriter = _rewrite_hook_shebang_bytes
    else:
        return None

    safe_root = Path(validate_abs_path(str(src_root), "src_root"))
    root_fd, _ = _open_or_create_dir_fd_from_root(safe_root, create=False, label="src_root", exc_cls=TransferError)
    try:
        parent_fd = _open_subdir_fd_readonly(root_fd, parts[:-1], safe_root, exc_cls=TransferError)
        try:
            raw_bytes, _ = _read_regular_file_in_dir_fd(
                parent_fd,
                parts[-1],
                max_bytes=max_bytes,
                display=str(safe_root / norm),
                exc_cls=TransferError,
            )
        finally:
            os.close(parent_fd)
    finally:
        os.close(root_fd)

    try:
        rewritten = rewriter(raw_bytes, path_mappings)
    except (UnicodeDecodeError, TransferValidationError):
        return None
    return rewritten[0] if rewritten is not None else None


def rewrite_git_pointers(
    dest_root: Path,
    old_root: str,
    new_root: str,
    *,
    dry_run: bool = False,
    path_mappings: Optional[Sequence[Tuple[str, str]]] = None,
    scan_dirs: Optional[Sequence[Path]] = None,
) -> Dict[str, Any]:
    """Rewrite linked-worktree ``.git`` files and ``.git/worktrees/*/gitdir`` pointers safely via dir-FD + O_NOFOLLOW."""
    root = Path(validate_abs_path(str(dest_root), "dest_root"))
    mappings = _normalize_path_mappings(old_root, new_root, path_mappings)
    targets = _resolve_scan_dirs(root, scan_dirs)

    rewritten: List[Dict[str, str]] = []
    unchanged = 0

    for scan_base in targets:
        base_fd, _ = _open_or_create_dir_fd_from_root(scan_base, create=False, label="scan_base", exc_cls=TransferValidationError)
        try:
            for dirpath, dirnames, filenames in os.walk(scan_base, followlinks=False):
                current_dir = Path(dirpath)
                rel_parts = () if current_dir == scan_base else current_dir.relative_to(scan_base).parts
                cur_fd = _open_subdir_fd_readonly(base_fd, rel_parts, scan_base, exc_cls=TransferValidationError)
                try:
                    # 1. Linked worktree `.git` pointer files (`gitdir: <path>`)
                    if ".git" in filenames:
                        dot_git = current_dir / ".git"
                        _ensure_within(dot_git, root, ".git pointer")
                        raw_bytes, mode = _read_regular_file_in_dir_fd(
                            cur_fd,
                            ".git",
                            max_bytes=1024 * 1024,
                            display=str(dot_git),
                            exc_cls=TransferValidationError,
                        )
                        raw = raw_bytes.decode("utf-8")
                        lines = raw.splitlines(keepends=True)
                        if lines and lines[0].startswith("gitdir:"):
                            raw_target = lines[0][len("gitdir:"):].strip()
                            if os.path.isabs(raw_target):
                                if ".." in Path(raw_target).parts:
                                    raise TransferValidationError(f"path traversal in .git gitdir pointer: {dot_git}")
                            else:
                                _ensure_within(current_dir / raw_target, root, ".git relative gitdir")
                            ptr_res = _rewrite_dot_git_pointer_bytes(raw_bytes, mappings)
                            if ptr_res is not None:
                                new_bytes, before, after = ptr_res
                                if not dry_run:
                                    _atomic_write_bytes_in_dir_fd(
                                        cur_fd,
                                        ".git",
                                        new_bytes,
                                        mode=mode,
                                        display=str(dot_git),
                                        refuse_existing_symlink=True,
                                        exc_cls=TransferValidationError,
                                    )
                                rewritten.append({
                                    "file": str(dot_git),
                                    "kind": "dot_git",
                                    "before": before,
                                    "after": after,
                                })
                            else:
                                unchanged += 1

                    # 2. Common `.git/worktrees/<name>/gitdir` (and absolute `commondir` if any)
                    if ".git" in dirnames:
                        wt_root = current_dir / ".git" / "worktrees"
                        if wt_root.is_dir() and not wt_root.is_symlink():
                            wt_fd = _open_subdir_fd_readonly(
                                cur_fd,
                                (".git", "worktrees"),
                                current_dir,
                                exc_cls=TransferValidationError,
                            )
                            try:
                                for entry in sorted(wt_root.iterdir()):
                                    if not entry.is_dir() or entry.is_symlink():
                                        continue
                                    entry_fd = _open_no_follow_dir_fd(
                                        entry.name,
                                        dir_fd=wt_fd,
                                        display=str(entry),
                                        exc_cls=TransferValidationError,
                                    )
                                    try:
                                        for fname in ("gitdir", "commondir"):
                                            ptr = entry / fname
                                            if not os.path.lexists(ptr):
                                                continue
                                            _ensure_within(ptr, root, f"worktree {fname}")
                                            raw_bytes, mode = _read_regular_file_in_dir_fd(
                                                entry_fd,
                                                fname,
                                                max_bytes=1024 * 1024,
                                                display=str(ptr),
                                                exc_cls=TransferValidationError,
                                            )
                                            raw = raw_bytes.decode("utf-8")
                                            stripped = raw.strip()
                                            if os.path.isabs(stripped):
                                                if ".." in Path(stripped).parts:
                                                    raise TransferValidationError(f"path traversal in {ptr}: {stripped!r}")
                                            wt_res = _rewrite_worktree_pointer_bytes(raw_bytes, mappings)
                                            if wt_res is not None:
                                                new_bytes, before, after = wt_res
                                                if not dry_run:
                                                    _atomic_write_bytes_in_dir_fd(
                                                        entry_fd,
                                                        fname,
                                                        new_bytes,
                                                        mode=mode,
                                                        display=str(ptr),
                                                        refuse_existing_symlink=True,
                                                        exc_cls=TransferValidationError,
                                                    )
                                                rewritten.append({
                                                    "file": str(ptr),
                                                    "kind": f"worktree_{fname}",
                                                    "before": before,
                                                    "after": after,
                                                })
                                            else:
                                                unchanged += 1
                                    finally:
                                        os.close(entry_fd)
                            finally:
                                os.close(wt_fd)
                finally:
                    os.close(cur_fd)
        finally:
            os.close(base_fd)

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
    """Migrate hardcoded bash hook shebangs to ``#!/usr/bin/env bash`` and rewrite old_root prefixes via dir-FD."""
    root = Path(validate_abs_path(str(dest_root), "dest_root"))
    mappings = _normalize_path_mappings(old_root, new_root, path_mappings)
    targets = _resolve_scan_dirs(root, scan_dirs)

    rewritten: List[Dict[str, str]] = []
    scanned = 0
    for scan_base in targets:
        base_fd, _ = _open_or_create_dir_fd_from_root(scan_base, create=False, label="scan_base", exc_cls=TransferValidationError)
        try:
            for dirpath, dirnames, _filenames in os.walk(scan_base, followlinks=False):
                if ".git" not in dirnames:
                    continue
                current_dir = Path(dirpath)
                hooks_dir = current_dir / ".git" / "hooks"
                if not hooks_dir.is_dir() or hooks_dir.is_symlink():
                    continue
                rel_parts = () if current_dir == scan_base else current_dir.relative_to(scan_base).parts
                hooks_fd = _open_subdir_fd_readonly(
                    base_fd,
                    (*rel_parts, ".git", "hooks"),
                    scan_base,
                    exc_cls=TransferValidationError,
                )
                try:
                    for hook in sorted(hooks_dir.iterdir()):
                        if hook.name.endswith(".sample") or hook.is_symlink() or not hook.is_file():
                            continue
                        _ensure_within(hook, root, "git hook")
                        raw_bytes, mode = _read_regular_file_in_dir_fd(
                            hooks_fd,
                            hook.name,
                            max_bytes=4 * 1024 * 1024,
                            display=str(hook),
                            exc_cls=TransferValidationError,
                        )
                        if b"\x00" in raw_bytes or not raw_bytes.startswith(b"#!"):
                            continue
                        scanned += 1
                        hook_res = _rewrite_hook_shebang_bytes(raw_bytes, mappings)
                        if hook_res is not None:
                            new_bytes, before, after = hook_res
                            if not dry_run:
                                _atomic_write_bytes_in_dir_fd(
                                    hooks_fd,
                                    hook.name,
                                    new_bytes,
                                    mode=mode,
                                    display=str(hook),
                                    refuse_existing_symlink=True,
                                    exc_cls=TransferValidationError,
                                )
                            rewritten.append({
                                "file": str(hook),
                                "before": before,
                                "after": after,
                            })
                finally:
                    os.close(hooks_fd)
        finally:
            os.close(base_fd)

    return {"rewritten": rewritten, "scanned": scanned, "dry_run": dry_run}


def rewrite_symlinks(
    dest_root: Path,
    old_root: str,
    new_root: str,
    *,
    dry_run: bool = False,
    path_mappings: Optional[Sequence[Tuple[str, str]]] = None,
    scan_dirs: Optional[Sequence[Path]] = None,
) -> Dict[str, Any]:
    """Rewrite absolute symlinks pointing under old_root/source_cwd -> dest_cwd via dir-FD and refuse escapes."""
    root = Path(validate_abs_path(str(dest_root), "dest_root"))
    mappings = _normalize_path_mappings(old_root, new_root, path_mappings)
    real_root = root.resolve()
    targets = _resolve_scan_dirs(root, scan_dirs)

    rewritten: List[Dict[str, str]] = []
    verified = 0

    for scan_base in targets:
        base_fd, _ = _open_or_create_dir_fd_from_root(scan_base, create=False, label="scan_base", exc_cls=TransferValidationError)
        try:
            for dirpath, dirnames, filenames in os.walk(scan_base, followlinks=False):
                current_dir = Path(dirpath)
                rel_parts = () if current_dir == scan_base else current_dir.relative_to(scan_base).parts
                cur_fd = _open_subdir_fd_readonly(base_fd, rel_parts, scan_base, exc_cls=TransferValidationError)
                try:
                    entries = list(sorted(dirnames)) + list(sorted(filenames))
                    for name in entries:
                        cand = current_dir / name
                        try:
                            st = os.lstat(name, dir_fd=cur_fd)
                        except FileNotFoundError:
                            continue
                        if not stat.S_ISLNK(st.st_mode):
                            continue
                        target = os.readlink(name, dir_fd=cur_fd)
                        if os.path.isabs(target):
                            if ".." in Path(target).parts:
                                raise TransferValidationError(f"refusing symlink with path traversal: {cand} -> {target!r}")
                            replaced = _replace_prefix_mappings(target, mappings)
                            if replaced is not None and replaced != target:
                                if not dry_run:
                                    _atomic_replace_symlink_in_dir_fd(cur_fd, name, replaced, display=str(cand))
                                rewritten.append({"link": str(cand), "before": target, "after": replaced})
                            else:
                                try:
                                    Path(target).resolve().relative_to(real_root)
                                except ValueError as exc:
                                    raise TransferValidationError(
                                        f"refusing absolute symlink escaping destination root: {cand} -> {target!r}"
                                    ) from exc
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
                finally:
                    os.close(cur_fd)
        finally:
            os.close(base_fd)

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
        detail = _sanitize_error_snippet(proc.stderr or proc.stdout)
        raise TransferError(f"git rev-parse HEAD failed for {path_str}: {detail}")
    sha = proc.stdout.strip()
    if not re.fullmatch(r"[0-9a-fA-F]{40,64}", sha):
        raise TransferError(f"unexpected git HEAD output for {path_str}: {sha!r}")
    return sha.lower()


def _parse_for_each_ref_output(raw_text: str) -> Tuple[Dict[str, str], str]:
    refs: Dict[str, str] = {}
    for line in (raw_text or "").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split(None, 1)
        if len(parts) == 2:
            refs[parts[0]] = parts[1].lower()
    canonical = "\n".join(f"{k} {refs[k]}" for k in sorted(refs))
    return refs, _sha256_bytes(canonical.encode("utf-8"))


def read_git_refs(repo_path: Path, *, git_bin: str = "git", timeout_s: int = 30) -> Tuple[Dict[str, str], str]:
    """Return ``(refs_dict, refs_sha256)`` from ``git for-each-ref --format=%(refname) %(objectname)``."""
    path_str = validate_abs_path(str(repo_path), "repo_path")
    proc = subprocess.run(
        [git_bin, "-C", path_str, "for-each-ref", "--format=%(refname) %(objectname)"],
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout_s,
    )
    if proc.returncode != 0:
        detail = _sanitize_error_snippet(proc.stderr or proc.stdout)
        raise TransferError(f"git for-each-ref failed for {path_str}: {detail}")
    return _parse_for_each_ref_output(proc.stdout)


def read_git_tracked_state(repo_path: Path, *, git_bin: str = "git", timeout_s: int = 30) -> Dict[str, Any]:
    """Read HEAD SHA, tracked file manifest, tracked porcelain status, binary diffs, and full ref map."""
    path_str = validate_abs_path(str(repo_path), "repo_path")
    head = read_git_head(repo_path, git_bin=git_bin, timeout_s=timeout_s)

    ls_proc = subprocess.run(
        [git_bin, "-C", path_str, "ls-files", "-z"],
        capture_output=True,
        check=False,
        timeout=timeout_s,
    )
    if ls_proc.returncode != 0:
        detail = _sanitize_error_snippet((ls_proc.stderr or ls_proc.stdout).decode("utf-8", errors="replace"))
        raise TransferError(f"git ls-files failed for {path_str}: {detail}")
    tracked_entries = sorted(p for p in ls_proc.stdout.split(b"\x00") if p)
    ls_sha = _sha256_bytes(b"\x00".join(tracked_entries))

    st_proc = subprocess.run(
        [git_bin, "--no-optional-locks", "-C", path_str, "status", "--porcelain=v1", "-z", "-uno"],
        capture_output=True,
        check=False,
        timeout=timeout_s,
    )
    if st_proc.returncode != 0:
        detail = _sanitize_error_snippet((st_proc.stderr or st_proc.stdout).decode("utf-8", errors="replace"))
        raise TransferError(f"git status --porcelain failed for {path_str}: {detail}")
    porcelain_sha = _sha256_bytes(st_proc.stdout)
    porcelain_preview = [
        item.decode("utf-8", errors="replace")
        for item in st_proc.stdout.split(b"\x00")
        if item
    ][:10]

    diff_head_proc = subprocess.run(
        [git_bin, "--no-optional-locks", "-C", path_str, "diff", "HEAD", "--binary"],
        capture_output=True,
        check=False,
        timeout=timeout_s,
    )
    if diff_head_proc.returncode != 0:
        detail = _sanitize_error_snippet((diff_head_proc.stderr or diff_head_proc.stdout).decode("utf-8", errors="replace"))
        raise TransferError(f"git diff HEAD failed for {path_str}: {detail}")

    diff_cached_proc = subprocess.run(
        [git_bin, "--no-optional-locks", "-C", path_str, "diff", "--cached", "--binary"],
        capture_output=True,
        check=False,
        timeout=timeout_s,
    )
    if diff_cached_proc.returncode != 0:
        detail = _sanitize_error_snippet((diff_cached_proc.stderr or diff_cached_proc.stdout).decode("utf-8", errors="replace"))
        raise TransferError(f"git diff --cached failed for {path_str}: {detail}")

    refs, refs_sha = read_git_refs(repo_path, git_bin=git_bin, timeout_s=timeout_s)
    return {
        "head": head,
        "tracked_count": len(tracked_entries),
        "ls_files_sha256": ls_sha,
        "tracked_porcelain_sha256": porcelain_sha,
        "tracked_porcelain_preview": porcelain_preview,
        "diff_head_sha256": _sha256_bytes(diff_head_proc.stdout),
        "diff_cached_sha256": _sha256_bytes(diff_cached_proc.stdout),
        "refs": refs,
        "refs_sha256": refs_sha,
        "refs_count": len(refs),
    }


def hash_relative_entries(root: Path, rel_paths: Sequence[str]) -> Dict[str, Dict[str, Any]]:
    """Hash regular files (size + sha256) and symlinks (target) under ``root`` via O_NOFOLLOW dir-FDs."""
    safe_root = Path(validate_abs_path(str(root), "root"))
    root_fd, _ = _open_or_create_dir_fd_from_root(safe_root, create=False, label="root", exc_cls=TransferError)
    entries: Dict[str, Dict[str, Any]] = {}
    try:
        for raw_rel in sorted(set(rel_paths)):
            rel = SyncPolicy._norm_rel(raw_rel)
            parts = Path(rel).parts
            if not rel or not parts or any(p in ("", ".", "..") for p in parts):
                raise TransferValidationError(f"unsafe relative path for hash: {raw_rel!r}")
            parent_parts, leaf = parts[:-1], parts[-1]
            try:
                parent_fd = _open_subdir_fd_readonly(root_fd, parent_parts, safe_root, exc_cls=TransferError)
            except (FileNotFoundError, TransferError):
                entries[rel] = {"kind": "missing"}
                continue
            try:
                try:
                    st = os.lstat(leaf, dir_fd=parent_fd)
                except FileNotFoundError:
                    entries[rel] = {"kind": "missing"}
                    continue
                if stat.S_ISLNK(st.st_mode):
                    entries[rel] = {"kind": "symlink", "target": os.readlink(leaf, dir_fd=parent_fd)}
                elif stat.S_ISREG(st.st_mode):
                    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                    fd = os.open(leaf, flags, dir_fd=parent_fd)
                    try:
                        fst = os.fstat(fd)
                        if not stat.S_ISREG(fst.st_mode):
                            entries[rel] = {"kind": "other"}
                            continue
                        hasher = hashlib.sha256()
                        size = 0
                        while True:
                            chunk = os.read(fd, _STREAM_CHUNK_SIZE)
                            if not chunk:
                                break
                            size += len(chunk)
                            hasher.update(chunk)
                        entries[rel] = {"kind": "file", "size": size, "sha256": hasher.hexdigest()}
                    finally:
                        os.close(fd)
                else:
                    entries[rel] = {"kind": "other"}
            finally:
                os.close(parent_fd)
    finally:
        os.close(root_fd)
    return entries


def compute_workspace_fingerprint(
    ws_path: Path,
    policy: SyncPolicy,
    *,
    git_bin: str = "git",
    allowed_abs_roots: Sequence[Path] = (),
    timeout_s: int = 30,
) -> Dict[str, Any]:
    """Compute a deterministic source workspace freshness fingerprint covering HEAD, refs, diffs, and all copied files."""
    safe_path = Path(validate_abs_path(str(ws_path), "ws_path"))
    classified = filter_sync_tree(
        safe_path,
        policy,
        git_bin=git_bin,
        allowed_abs_roots=allowed_abs_roots,
    )
    if (safe_path / ".git").exists():
        head = read_git_head(safe_path, git_bin=git_bin, timeout_s=timeout_s)
        _refs, refs_sha = read_git_refs(safe_path, git_bin=git_bin, timeout_s=timeout_s)
        tracked_files = _git_ls_files_in_repo(safe_path, git_bin=git_bin, timeout_s=timeout_s)
        st_proc = subprocess.run(
            [git_bin, "--no-optional-locks", "-C", str(safe_path), "status", "--porcelain=v1", "-z"],
            capture_output=True,
            check=False,
            timeout=timeout_s,
        )
        if st_proc.returncode != 0:
            detail = _sanitize_error_snippet((st_proc.stderr or st_proc.stdout).decode("utf-8", errors="replace"))
            raise TransferError(f"git status failed for {safe_path}: {detail}")
        diff_proc = subprocess.run(
            [git_bin, "--no-optional-locks", "-C", str(safe_path), "diff", "HEAD", "--binary"],
            capture_output=True,
            check=False,
            timeout=timeout_s,
        )
        if diff_proc.returncode != 0:
            detail = _sanitize_error_snippet((diff_proc.stderr or diff_proc.stdout).decode("utf-8", errors="replace"))
            raise TransferError(f"git diff HEAD failed for {safe_path}: {detail}")
        cached_proc = subprocess.run(
            [git_bin, "--no-optional-locks", "-C", str(safe_path), "diff", "--cached", "--binary"],
            capture_output=True,
            check=False,
            timeout=timeout_s,
        )
        if cached_proc.returncode != 0:
            detail = _sanitize_error_snippet((cached_proc.stderr or cached_proc.stdout).decode("utf-8", errors="replace"))
            raise TransferError(f"git diff --cached failed for {safe_path}: {detail}")

        # MED #2(c): Hash ALL non-.git, non-tracked files actually copied by filter_sync_tree,
        # including BOTH untracked non-ignored files AND copied gitignored non-cache files!
        extra_rel_paths = [
            rel
            for rel in sorted(classified["included"])
            if not _is_git_metadata_path(rel) and rel not in tracked_files
        ]
        extras_hashed = hash_relative_entries(safe_path, extra_rel_paths)
        extras_hasher = hashlib.sha256()
        for rel in sorted(extras_hashed):
            item = extras_hashed[rel]
            kind = item.get("kind")
            if kind == "symlink":
                extras_hasher.update(f"L:{rel}:{item.get('target', '')}\0".encode("utf-8", errors="surrogateescape"))
            elif kind == "file":
                extras_hasher.update(f"F:{rel}:{item.get('size', 0)}:{item.get('sha256', '')}\0".encode("utf-8", errors="surrogateescape"))
        return {
            "is_git": True,
            "head": head,
            "refs_sha256": refs_sha,
            "status_sha256": _sha256_bytes(st_proc.stdout),
            "diff_sha256": _sha256_bytes(diff_proc.stdout),
            "cached_diff_sha256": _sha256_bytes(cached_proc.stdout),
            "copied_extras_sha256": extras_hasher.hexdigest(),
        }

    included_hashed = hash_relative_entries(safe_path, classified["included"])
    tree_hasher = hashlib.sha256()
    for rel in sorted(included_hashed):
        item = included_hashed[rel]
        kind = item.get("kind")
        if kind == "symlink":
            tree_hasher.update(f"L:{rel}:{item.get('target', '')}\0".encode("utf-8", errors="surrogateescape"))
        elif kind == "file":
            tree_hasher.update(f"F:{rel}:{item.get('size', 0)}:{item.get('sha256', '')}\0".encode("utf-8", errors="surrogateescape"))
    return {
        "is_git": False,
        "tree_sha256": tree_hasher.hexdigest(),
    }


def verify_head_parity(
    source_repos: Mapping[str, Path],
    dest_repos: Mapping[str, Path],
    *,
    git_bin: str = "git",
    dest_head_reader: Optional[Callable[[str, Path], str]] = None,
    dest_tracked_reader: Optional[Callable[[str, Path], Dict[str, Any]]] = None,
    check_tracked: bool = True,
) -> Dict[str, Any]:
    """Verify exact ``HEAD``, tracked-file manifest, content diffs (`diff HEAD` + `diff --cached`), and ALL refs."""
    if not source_repos:
        raise TransferValidationError("verify_head_parity requires at least one repository/worktree")
    if set(source_repos.keys()) != set(dest_repos.keys()):
        raise TransferError("source and destination repo sets do not match")
    if check_tracked and dest_head_reader is not None and dest_tracked_reader is None:
        raise TransferValidationError(
            "refusing HEAD-only dest_head_reader when check_tracked=True; "
            "provide dest_tracked_reader or omit dest_head_reader for full tracked-file, diff, and ref parity"
        )

    results: Dict[str, Dict[str, Any]] = {}
    head_mismatches: List[Dict[str, str]] = []
    tracked_mismatches: List[str] = []
    ref_mismatches: List[str] = []

    for name in sorted(source_repos.keys()):
        if check_tracked:
            src_state = read_git_tracked_state(source_repos[name], git_bin=git_bin)
            dst_state = (
                dest_tracked_reader(name, dest_repos[name])
                if dest_tracked_reader is not None
                else read_git_tracked_state(dest_repos[name], git_bin=git_bin)
            )
            src_sha = str(src_state["head"])
            dst_sha = str(dst_state["head"])
            ls_ok = src_state["ls_files_sha256"] == dst_state["ls_files_sha256"]
            porcelain_ok = src_state["tracked_porcelain_sha256"] == dst_state["tracked_porcelain_sha256"]
            diff_head_ok = src_state["diff_head_sha256"] == dst_state.get("diff_head_sha256")
            diff_cached_ok = src_state["diff_cached_sha256"] == dst_state.get("diff_cached_sha256")
            tracked_ok = ls_ok and porcelain_ok and diff_head_ok and diff_cached_ok

            src_refs: Mapping[str, str] = src_state.get("refs") or {}
            dst_refs: Mapping[str, str] = dst_state.get("refs") or {}
            missing_refs = sorted(r for r in src_refs if r not in dst_refs)
            changed_refs = sorted(r for r in src_refs if r in dst_refs and dst_refs[r] != src_refs[r])
            refs_ok = (not missing_refs) and (not changed_refs)

            results[name] = {
                "source_head": src_sha,
                "dest_head": dst_sha,
                "source_tracked_count": src_state["tracked_count"],
                "dest_tracked_count": dst_state["tracked_count"],
                "source_refs_count": len(src_refs),
                "dest_refs_count": len(dst_refs),
                "tracked_parity_ok": tracked_ok,
                "diff_head_parity_ok": diff_head_ok,
                "diff_cached_parity_ok": diff_cached_ok,
                "refs_parity_ok": refs_ok,
            }
            if src_sha != dst_sha:
                head_mismatches.append({"name": name, "source_head": src_sha, "dest_head": dst_sha})
            elif not tracked_ok:
                reasons: List[str] = []
                if not ls_ok:
                    reasons.append(f"tracked_count {src_state['tracked_count']} vs {dst_state['tracked_count']}")
                if not porcelain_ok:
                    preview = ", ".join(dst_state.get("tracked_porcelain_preview") or ())[:120]
                    reasons.append(f"porcelain={preview or 'differs'}")
                if not diff_head_ok:
                    reasons.append("git diff HEAD content differs")
                if not diff_cached_ok:
                    reasons.append("git diff --cached content differs")
                tracked_mismatches.append(f"{name} ({'; '.join(reasons)})")
            if not refs_ok:
                parts_msg: List[str] = []
                if missing_refs:
                    parts_msg.append(f"missing refs={missing_refs[:5]}")
                if changed_refs:
                    parts_msg.append(f"mismatched refs={changed_refs[:5]}")
                ref_mismatches.append(f"{name} ({'; '.join(parts_msg)})")
        else:
            src_sha = read_git_head(source_repos[name], git_bin=git_bin)
            dst_sha = (
                dest_head_reader(name, dest_repos[name])
                if dest_head_reader is not None
                else read_git_head(dest_repos[name], git_bin=git_bin)
            )
            results[name] = {"source_head": src_sha, "dest_head": dst_sha}
            if src_sha != dst_sha:
                head_mismatches.append({"name": name, "source_head": src_sha, "dest_head": dst_sha})

    if head_mismatches:
        detail = ", ".join(f"{m['name']} ({m['source_head'][:12]} != {m['dest_head'][:12]})" for m in head_mismatches)
        raise TransferError(f"HEAD parity mismatch between source and destination: {detail}")
    if tracked_mismatches:
        raise TransferError(
            f"tracked-file/content parity mismatch between source and destination: {'; '.join(tracked_mismatches)}"
        )
    if ref_mismatches:
        raise TransferError(
            f"git ref parity mismatch between source and destination: {'; '.join(ref_mismatches)}"
        )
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


def _rewrite_transcript_jsonl_to_bytes(
    src_file: Path,
    old_cwd: str,
    new_cwd: str,
    *,
    old_root: Optional[str] = None,
    new_root: Optional[str] = None,
    path_mappings: Optional[Sequence[Tuple[str, str]]] = None,
) -> Tuple[bytes, Dict[str, Any]]:
    """Read source transcript via dir-FD O_NOFOLLOW, rewrite cwd fields, and return (payload_bytes, meta)."""
    src = Path(validate_abs_path(str(src_file), "src_file"))
    old_c = validate_abs_path(old_cwd, "old_cwd")
    new_c = validate_abs_path(new_cwd, "new_cwd")
    old_r = validate_abs_path(old_root, "old_root") if old_root else None
    new_r = validate_abs_path(new_root, "new_root") if new_root else None

    src_parent_fd, _ = _open_or_create_dir_fd_from_root(
        src.parent,
        create=False,
        label="source transcript dir",
        exc_cls=TransferValidationError,
    )
    try:
        try:
            raw_bytes, _ = _read_regular_file_in_dir_fd(
                src_parent_fd,
                src.name,
                max_bytes=64 * 1024 * 1024,
                display=str(src),
                exc_cls=TransferValidationError,
            )
        except TransferValidationError as exc:
            if "No such file" in str(exc):
                raise TransferError(f"source transcript not found: {src}") from exc
            raise
    finally:
        os.close(src_parent_fd)

    src_size = len(raw_bytes)
    src_sha256 = _sha256_bytes(raw_bytes)
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TransferError(f"source transcript {src} is not valid UTF-8: {exc}") from exc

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

    payload = ("\n".join(out_lines) + ("\n" if out_lines else "")).encode("utf-8")
    meta = {
        "src_file": str(src),
        "src_size": src_size,
        "src_sha256": src_sha256,
        "lines_total": lines_total,
        "lines_rewritten": lines_rewritten,
    }
    return payload, meta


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
    """Rewrite ``cwd`` fields in a provider JSONL transcript atomically via dir-FD + O_NOFOLLOW."""
    dst = Path(validate_abs_path(str(dest_file), "dest_file"))
    _assert_not_symlink(dst, "destination transcript")
    payload, meta = _rewrite_transcript_jsonl_to_bytes(
        src_file,
        old_cwd,
        new_cwd,
        old_root=old_root,
        new_root=new_root,
        path_mappings=path_mappings,
    )

    if not dry_run:
        dst_parent_fd, created_leaf = _open_or_create_dir_fd_from_root(
            dst.parent,
            mode=0o700,
            create=True,
            label="destination transcript dir",
            exc_cls=TransferValidationError,
        )
        try:
            if created_leaf:
                os.fchmod(dst_parent_fd, 0o700)
            _atomic_write_bytes_in_dir_fd(
                dst_parent_fd,
                dst.name,
                payload,
                mode=0o600,
                display=str(dst),
                refuse_existing_symlink=True,
                exc_cls=TransferValidationError,
            )
        finally:
            os.close(dst_parent_fd)

    return {
        **meta,
        "dest_file": str(dst),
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
    """Return environment for controller subprocesses with PASEO_AGENT_ID/CWD/WORKSPACE_ID unset (M5)."""
    env = dict(os.environ if base_env is None else base_env)
    env.pop("PASEO_AGENT_ID", None)
    env.pop("PASEO_AGENT_CWD", None)
    env.pop("PASEO_WORKSPACE_ID", None)
    return env


def _capture_caller_agent_id(base_env: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """Capture caller PASEO_AGENT_ID before child env scrubbing for the M5 self-archive guard."""
    source = os.environ if base_env is None else base_env
    raw = (source.get("PASEO_AGENT_ID") or "").strip()
    if not raw:
        return None
    return raw.lower()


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
    """Explicit transport for destination-local primitives (parity, rewrites, HEAD, transcript staging, transfer-rebind)."""

    kind: str  # "dest_cmd" | "ssh" | "local" | "none"
    dest_host: str
    tools: ToolPaths
    dest_cmd: Optional[str] = None
    dest_ssh: Optional[str] = None
    dest_ade_root: Optional[str] = None

    @property
    def is_configured(self) -> bool:
        return self.kind != "none"

    @property
    def ownership_identity(self) -> Optional[str]:
        if self.kind == "local":
            return "local"
        if self.kind == "ssh":
            if not self.dest_ssh:
                return None
            return f"ssh:{validate_host_or_server(self.dest_ssh, '--dest-ssh')}"
        if self.kind == "dest_cmd":
            if not self.dest_cmd or _has_control_chars(self.dest_cmd) or self.dest_cmd.strip() != self.dest_cmd:
                return None
            return f"dest_cmd:{self.dest_cmd}"
        return None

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


def _extract_inline_labels(info: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    for key in ("Labels", "labels"):
        val = info.get(key)
        if isinstance(val, dict):
            return dict(val)
    return None


def _is_retired_label_set(labels: Mapping[str, Any]) -> bool:
    return str(labels.get("ade.retired") or "").strip().lower() in ("1", "true", "yes")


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

_LIVE_DEST_STATUSES = frozenset({
    "idle",
    "running",
    "initializing",
    "closed",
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


def _check_quiet_report_blockers(qreport: Mapping[str, Any], *, context: str = "quiesce") -> None:
    for blocker_key in ("active", "running", "pending_permissions", "pending_questions", "unavailable_hosts"):
        val = qreport.get(blocker_key)
        if isinstance(val, list) and val:
            raise TransferError(f"{context} incomplete: non-empty {blocker_key} ({len(val)})")
        if isinstance(val, int) and val > 0:
            raise TransferError(f"{context} incomplete: {blocker_key}={val}")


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
    importer_handles_transcripts: bool = False
    allow_nonempty_dest: bool = False
    allow_archive_worktree_with_excluded: bool = False
    quiet_timeout_s: int = QUIET_TIMEOUT_S
    caller_agent_id: Optional[str] = None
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
    if cfg.dest_parity_report is not None:
        # Same threading the stage-2 planner call does: a pre-supplied destination
        # parity report binds the plan to the checked destination, in both stages.
        tplan_cmd.extend(["--dest-parity-report", str(cfg.dest_parity_report)])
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
                "checks": ["ade-host-parity", "transfer-plan", "fleet.sync_deny", "self_archive_guard"],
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
                    "git_tracked_preserve_and_cache_exclude",
                    "git_pointer_rewrite",
                    "hook_shebang_rewrite",
                    "symlink_rewrite",
                    "head_and_tracked_parity",
                    "source_workspace_fingerprint",
                ],
            },
            {
                "stage": "stage_transcripts_import",
                "commands": [_command_argv(cfg.tools.paseo_set_model, "get", "<agent_id>", "--json", "--host", cfg.dest_host)],
                "checks": [
                    "transcript_cwd_slug_rewrite",
                    "resumable_fenced_import",
                    "explicit_model_restore",
                    "permission_mode_verify",
                ],
            },
            {
                "stage": "rebind_labels_coord",
                "commands": [rebind_cmd, _command_argv(cfg.tools.ade_coord, "handoff", "transfer")],
                "checks": [
                    "transfer_rebind",
                    "live_dest_provenance_proof_before_handoff",
                    "resource_free_coord_handoff_per_role",
                ],
            },
            {
                "stage": "verify_retire_source",
                "commands": [
                    _command_argv(cfg.tools.ade_lead_of, "get", cfg.repo, "--json"),
                    _command_argv(cfg.tools.ade_tell_all_local, "quiet", "--reason", f"ade-transfer {cfg.transfer_id} pre-retire", "--json"),
                    _command_argv(cfg.tools.paseo_bin, "agent", "update", "<old_agent_id>", "--label", "ade.retired=1"),
                    _command_argv(cfg.tools.paseo_bin, "agent", "archive", "<old_agent_id>"),
                    _command_argv(cfg.tools.ade_send_guard, "<old_agent_id>"),
                ],
                "checks": [
                    "dest_live_and_lead_of_verify",
                    "source_quiesce_and_freshness_reverify",
                    "source_label_stamp_archive_and_readback",
                    "live_bidirectional_transfer_proof",
                    "send_guard_redirect_postcondition",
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

    def _resolve_ledger_artifact_path(self, raw_path: Any, label: str) -> Path:
        """Verify an artifact path loaded from the ledger sits strictly inside state_dir with no symlinks (L2)."""
        if not isinstance(raw_path, str) or not raw_path:
            raise TransferError(f"missing {label} in ledger artifacts")
        safe_dir = ensure_state_dir(self.cfg.state_dir)
        candidate = Path(validate_abs_path(raw_path, label))
        if candidate.parent != safe_dir:
            raise TransferValidationError(f"{label} escapes state_dir {safe_dir}: {candidate}")
        _assert_not_symlink(candidate, label)
        return candidate

    def _persist(self) -> None:
        save_ledger(self.ledger_path, self.ledger)

    def _stage_artifact(self, stage: str, key: str, default: Any = None) -> Any:
        return self.ledger.get("stages", {}).get(stage, {}).get("artifacts", {}).get(key, default)

    def _load_manifest(self) -> Dict[str, Any]:
        mpath = self._resolve_ledger_artifact_path(
            self._stage_artifact("preflight_parity", "manifest_path"),
            "manifest_path",
        )
        expected_sha = self._stage_artifact("preflight_parity", "manifest_sha256")
        if not isinstance(expected_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
            raise TransferValidationError("ledger missing valid manifest_sha256 binding from preflight_parity")
        _, actual_sha = _sha256_file_nofollow(mpath)
        if actual_sha != expected_sha:
            raise TransferValidationError(
                f"manifest SHA-256 mismatch for {mpath}: expected {expected_sha[:16]}, got {actual_sha[:16]}"
            )
        return read_private_json(mpath)

    def _collect_manifest_source_agent_ids(self, manifest: Mapping[str, Any]) -> List[str]:
        ids: set[str] = set()
        for lead in manifest.get("leads") or ():
            if isinstance(lead, str) and lead.strip():
                ids.add(validate_uuid(lead, "manifest lead"))
        for ws in manifest.get("workspaces") or ():
            if not isinstance(ws, dict):
                continue
            for row in ws.get("agents") or ():
                if isinstance(row, dict) and isinstance(row.get("old_agent_id"), str) and row["old_agent_id"].strip():
                    ids.add(validate_uuid(row["old_agent_id"], "old_agent_id"))
        return sorted(ids)

    def _check_self_archive_guard(self, source_agent_ids: Sequence[str]) -> None:
        caller = self.cfg.caller_agent_id
        if not caller:
            return
        moved = {str(x).strip().lower() for x in source_agent_ids if x}
        if caller in moved:
            raise TransferError(
                f"refusing self-transfer/self-archive: controller PASEO_AGENT_ID ({caller}) "
                "is in the moved source agent set; run ade-transfer outside the chains being moved"
            )

    def _inspect_source_agent(self, agent_id: str) -> Dict[str, Any]:
        aid = validate_uuid(agent_id, "source agent_id")
        proc = run_tool(
            _command_argv(self.cfg.tools.paseo_bin, "agent", "inspect", aid, "--json"),
            env=self.cfg.env,
        )
        if proc.returncode != 0:
            err = _sanitize_error_snippet(proc.stderr or proc.stdout)
            raise TransferError(f"source paseo agent inspect failed for {aid} (exit {proc.returncode}): {err}")
        info = _parse_json_stdout(proc, "paseo agent inspect (source)")
        if not isinstance(info, dict):
            raise TransferError(f"source paseo agent inspect returned non-object JSON for {aid}")
        return info

    def _inspect_dest_agent(self, agent_id: str) -> Dict[str, Any]:
        aid = validate_uuid(agent_id, "dest agent_id")
        if self.dest_transport.is_configured:
            remote_argv = _command_argv(
                self.dest_transport.resolve_tool("paseo"),
                "agent",
                "inspect",
                aid,
                "--json",
            )
            proc = self.dest_transport.run(
                remote_argv,
                operation="paseo agent inspect",
                env=self.cfg.env,
            )
        else:
            proc = run_tool(
                _command_argv(self.cfg.tools.paseo_bin, "--host", self.cfg.dest_host, "agent", "inspect", aid, "--json"),
                env=self.cfg.env,
            )
        if proc.returncode != 0:
            err = _sanitize_error_snippet(proc.stderr or proc.stdout)
            raise TransferError(f"destination paseo agent inspect failed for {aid} (exit {proc.returncode}): {err}")
        info = _parse_json_stdout(proc, "paseo agent inspect (destination)")
        if not isinstance(info, dict):
            raise TransferError(f"destination paseo agent inspect returned non-object JSON for {aid}")
        return info

    def _read_agent_labels(
        self,
        agent_id: str,
        info: Mapping[str, Any],
        *,
        on_dest: bool,
    ) -> Dict[str, Any]:
        """Read live agent labels from inspect output, falling back to `paseo ls -a -g --background --json`."""
        inline = _extract_inline_labels(info)
        if inline is not None:
            return inline
        if on_dest:
            remote_argv = _command_argv(
                self.dest_transport.resolve_tool("paseo"),
                "ls",
                "-a",
                "-g",
                "--background",
                "--json",
            )
            proc = self.dest_transport.run(remote_argv, operation="paseo ls (destination)", env=self.cfg.env)
        else:
            proc = run_tool(
                _command_argv(self.cfg.tools.paseo_bin, "ls", "-a", "-g", "--background", "--json"),
                env=self.cfg.env,
            )
        if proc.returncode != 0:
            side = "destination" if on_dest else "source"
            err = _sanitize_error_snippet(proc.stderr or proc.stdout)
            raise TransferError(f"{side} paseo ls label readback failed for {agent_id} (exit {proc.returncode}): {err}")
        rows = _parse_json_stdout(proc, "paseo ls")
        if isinstance(rows, list):
            matches = [r for r in rows if isinstance(r, dict) and str(r.get("id") or "").lower() == agent_id.lower()]
            if len(matches) == 1 and isinstance(matches[0].get("labels"), dict):
                return dict(matches[0]["labels"])
        side = "destination" if on_dest else "source"
        raise TransferError(f"unable to read live {side} labels for agent {agent_id}")

    def _stamp_source_retirement_labels(self, old_id: str, new_id: str, dest_server_id: str) -> Dict[str, Any]:
        """Stamp ade.transferred_to, ade.retired_to, ade.retired=1 on source agent and verify readback (H1)."""
        old_norm = validate_uuid(old_id, "old_agent_id")
        new_norm = validate_uuid(new_id, "new_agent_id")
        dst_srv = validate_host_or_server(dest_server_id, "dest_server_id")
        expected_to = f"{dst_srv}:{new_norm}"
        uproc = run_tool(
            _command_argv(
                self.cfg.tools.paseo_bin,
                "agent",
                "update",
                old_norm,
                "--label",
                f"ade.transferred_to={expected_to}",
                "--label",
                f"ade.retired_to={new_norm}",
                "--label",
                "ade.retired=1",
            ),
            env=self.cfg.env,
        )
        if uproc.returncode != 0:
            err = _sanitize_error_snippet(uproc.stderr or uproc.stdout)
            raise TransferError(f"paseo agent update (retirement labels) failed for {old_norm} (exit {uproc.returncode}): {err}")
        info = self._inspect_source_agent(old_norm)
        labels = self._read_agent_labels(old_norm, info, on_dest=False)
        if (
            labels.get("ade.transferred_to") != expected_to
            or labels.get("ade.retired_to") != new_norm
            or not _is_retired_label_set(labels)
        ):
            raise TransferError(
                f"source retirement label readback mismatch for {old_norm}: got {labels!r}"
            )
        return labels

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

    def _verify_source_agents_retired(
        self,
        agent_ids: Sequence[str],
        *,
        agent_map: Mapping[str, str],
        dest_server_id: str,
    ) -> Tuple[bool, List[Dict[str, Any]], List[str], Dict[str, Dict[str, Any]]]:
        """Verify EVERY moved source agent is Archived, non-active, AND carries valid retirement/transfer labels."""
        details: List[Dict[str, Any]] = []
        failed_reasons: List[str] = []
        source_labels_by_agent: Dict[str, Dict[str, Any]] = {}
        for old_id in sorted(set(agent_ids)):
            old_norm = validate_uuid(old_id, "old_agent_id")
            new_norm = validate_uuid(agent_map[old_norm], "new_agent_id")
            expected_to = f"{dest_server_id}:{new_norm}"
            info = self._inspect_source_agent(old_norm)
            assessed = _assess_source_retirement_state(info)
            labels = self._read_agent_labels(old_norm, info, on_dest=False)
            source_labels_by_agent[old_norm] = labels
            labels_ok = (
                _is_retired_label_set(labels)
                and labels.get("ade.transferred_to") == expected_to
                and labels.get("ade.retired_to") == new_norm
            )
            fully_retired = bool(assessed["retired"] and labels_ok)
            details.append({
                "agent_id": old_norm,
                **assessed,
                "labels_ok": labels_ok,
                "fully_retired": fully_retired,
            })
            if not assessed["retired"]:
                failed_reasons.append(f"{old_norm} (archived={assessed['archived']}, status={assessed['status']})")
            elif not labels_ok:
                failed_reasons.append(f"{old_norm} (missing/mismatched retirement labels)")
        return (len(failed_reasons) == 0), details, failed_reasons, source_labels_by_agent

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
                err = _sanitize_error_snippet(proc.stderr or proc.stdout)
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
            err = _sanitize_error_snippet(tproc.stderr or tproc.stdout)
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
        # M5: enforce self-archive guard immediately before Stage 2 quiet or any mutation.
        source_agent_ids = self._collect_manifest_source_agent_ids(manifest)
        self._check_self_archive_guard(source_agent_ids)

        atomic_write_json(manifest_path, manifest, mode=0o600)
        _, manifest_sha256 = _sha256_file_nofollow(manifest_path)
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
            "manifest_sha256": manifest_sha256,
            "source_server_id": src_srv,
            "dest_server_id": self.cfg.dest_server_id,
            "dest_transport": self.dest_transport.kind,
            "workspace_count": len(workspace_mappings),
            "agent_count": agent_count,
            "sync_deny_pattern_count": len(self.policy.all_deny_patterns),
        }
        return summary, artifacts

    # -- Stage 2: quiesce_fence --------------------------------------------

    def _run_source_quiet(self, manifest: Mapping[str, Any], *, reason: str, dry_run: bool) -> Dict[str, Any]:
        quiet_argv = _command_argv(self.cfg.tools.ade_tell_all_local, "quiet")
        for lead in self.cfg.leads or tuple(manifest.get("leads") or ()):
            quiet_argv.extend(["--lead", validate_uuid(str(lead), "lead")])
        if dry_run:
            quiet_argv.append("--dry-run")
        quiet_argv.extend(["--reason", reason, "--json"])
        proc = run_tool(quiet_argv, timeout_s=self.cfg.quiet_timeout_s, env=self.cfg.env)
        if proc.returncode != 0:
            err = _sanitize_error_snippet(proc.stderr or proc.stdout)
            raise TransferError(f"ade-tell-all-local quiet failed (exit {proc.returncode}): {err}")
        qreport = _parse_json_stdout(proc, "ade-tell-all-local quiet")
        if not isinstance(qreport, dict):
            raise TransferError("ade-tell-all-local quiet returned non-object JSON")
        return qreport

    def stage_quiesce_fence(self) -> Tuple[str, Dict[str, Any]]:
        manifest = self._load_manifest()
        self._check_self_archive_guard(self._collect_manifest_source_agent_ids(manifest))

        qreport = self._run_source_quiet(
            manifest,
            reason=f"ade-transfer {self.cfg.transfer_id}",
            dry_run=not self.cfg.apply,
        )
        if self.cfg.apply:
            _check_quiet_report_blockers(qreport, context="quiesce")

        quiet_at = utc_now_iso()
        source_agent_settings = self._capture_source_agent_settings(manifest)
        quiet_summary = {
            "status": str(qreport.get("status", "quiet")),
            "idle_count": int(qreport.get("idle_count", 0)) if isinstance(qreport.get("idle_count"), int) else 0,
            "active_count": len(qreport.get("active")) if isinstance(qreport.get("active"), list) else int(qreport.get("active") or 0),
            "quiet_at": quiet_at,
        }

        checkpoint = {
            "schema": CHECKPOINT_SCHEMA,
            "transfer_id": self.cfg.transfer_id,
            "repo": self.cfg.repo,
            "source_host": self.cfg.source_host,
            "dest_host": self.cfg.dest_host,
            "source_server_id": self.ledger.get("source_server_id"),
            "dest_server_id": self.cfg.dest_server_id,
            "captured_at": quiet_at,
            "mode": "apply" if self.cfg.apply else "dry-run",
            "manifest_path": self._stage_artifact("preflight_parity", "manifest_path"),
            "manifest_sha256": self._stage_artifact("preflight_parity", "manifest_sha256"),
            "leads": list(manifest.get("leads") or ()),
            "source_agent_settings": source_agent_settings,
            "quiet_summary": quiet_summary,
        }
        checkpoint_path = self._artifact_path("checkpoint.json")
        atomic_write_json(checkpoint_path, checkpoint, mode=0o600)
        _, checkpoint_sha256 = _sha256_file_nofollow(checkpoint_path)
        self.ledger["checkpoint"] = checkpoint
        summary = (
            f"quiesced source ({quiet_summary['status']}); "
            f"captured {len(source_agent_settings)} agent setting(s); checkpoint saved"
        )
        return summary, {
            "checkpoint_path": str(checkpoint_path),
            "checkpoint_sha256": checkpoint_sha256,
            "quiet_at": quiet_at,
            "quiet_summary": quiet_summary,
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
                    err = _sanitize_error_snippet(proc.stderr or proc.stdout)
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
                err = _sanitize_error_snippet(proc.stderr or proc.stdout)
                raise TransferError(f"destination git rev-parse HEAD failed for {name}: {err}")
            sha = proc.stdout.strip()
            if not re.fullmatch(r"[0-9a-fA-F]{40,64}", sha):
                raise TransferError(f"unexpected destination git HEAD output for {name}: {sha!r}")
            return sha.lower()

        return _read_via_transport

    def _make_dest_tracked_reader(self) -> Optional[Callable[[str, Path], Dict[str, Any]]]:
        if self.cfg.tools.dest_head_cmd:
            return None
        if self.dest_transport.kind == "local":
            return None

        git_bin = self.dest_transport.resolve_tool("git")

        def _read_tracked_via_transport(name: str, path: Path) -> Dict[str, Any]:
            safe_path = validate_abs_path(str(path), "dest_repo_path")
            hproc = self.dest_transport.run(
                [git_bin, "-C", safe_path, "rev-parse", "--verify", "HEAD"],
                operation=f"git rev-parse HEAD ({name})",
                env=self.cfg.env,
            )
            if hproc.returncode != 0:
                err = _sanitize_error_snippet(hproc.stderr or hproc.stdout)
                raise TransferError(f"destination git rev-parse HEAD failed for {name}: {err}")
            head = hproc.stdout.strip()
            if not re.fullmatch(r"[0-9a-fA-F]{40,64}", head):
                raise TransferError(f"unexpected destination git HEAD output for {name}: {head!r}")

            lproc = self.dest_transport.run(
                [git_bin, "-C", safe_path, "ls-files", "-z"],
                operation=f"git ls-files ({name})",
                env=self.cfg.env,
            )
            if lproc.returncode != 0:
                err = _sanitize_error_snippet(lproc.stderr or lproc.stdout)
                raise TransferError(f"destination git ls-files failed for {name}: {err}")
            tracked_entries = sorted(
                p.encode("utf-8", errors="surrogateescape")
                for p in (lproc.stdout or "").split("\x00")
                if p
            )
            ls_sha = _sha256_bytes(b"\x00".join(tracked_entries))

            sproc = self.dest_transport.run(
                [git_bin, "--no-optional-locks", "-C", safe_path, "status", "--porcelain=v1", "-z", "-uno"],
                operation=f"git status --porcelain ({name})",
                env=self.cfg.env,
            )
            if sproc.returncode != 0:
                err = _sanitize_error_snippet(sproc.stderr or sproc.stdout)
                raise TransferError(f"destination git status failed for {name}: {err}")
            porcelain_bytes = (sproc.stdout or "").encode("utf-8", errors="surrogateescape")
            porcelain_preview = [item for item in (sproc.stdout or "").split("\x00") if item][:10]

            dhproc = self.dest_transport.run(
                [git_bin, "--no-optional-locks", "-C", safe_path, "diff", "HEAD", "--binary"],
                operation=f"git diff HEAD ({name})",
                env=self.cfg.env,
            )
            if dhproc.returncode != 0:
                err = _sanitize_error_snippet(dhproc.stderr or dhproc.stdout)
                raise TransferError(f"destination git diff HEAD failed for {name}: {err}")
            diff_head_bytes = (dhproc.stdout or "").encode("utf-8", errors="surrogateescape")

            dcproc = self.dest_transport.run(
                [git_bin, "--no-optional-locks", "-C", safe_path, "diff", "--cached", "--binary"],
                operation=f"git diff --cached ({name})",
                env=self.cfg.env,
            )
            if dcproc.returncode != 0:
                err = _sanitize_error_snippet(dcproc.stderr or dcproc.stdout)
                raise TransferError(f"destination git diff --cached failed for {name}: {err}")
            diff_cached_bytes = (dcproc.stdout or "").encode("utf-8", errors="surrogateescape")

            rproc = self.dest_transport.run(
                [git_bin, "-C", safe_path, "for-each-ref", "--format=%(refname) %(objectname)"],
                operation=f"git for-each-ref ({name})",
                env=self.cfg.env,
            )
            if rproc.returncode != 0:
                err = _sanitize_error_snippet(rproc.stderr or rproc.stdout)
                raise TransferError(f"destination git for-each-ref failed for {name}: {err}")
            refs, refs_sha = _parse_for_each_ref_output(rproc.stdout or "")

            return {
                "head": head.lower(),
                "tracked_count": len(tracked_entries),
                "ls_files_sha256": ls_sha,
                "tracked_porcelain_sha256": _sha256_bytes(porcelain_bytes),
                "tracked_porcelain_preview": porcelain_preview,
                "diff_head_sha256": _sha256_bytes(diff_head_bytes),
                "diff_cached_sha256": _sha256_bytes(diff_cached_bytes),
                "refs": refs,
                "refs_sha256": refs_sha,
                "refs_count": len(refs),
            }

        return _read_tracked_via_transport

    def _check_dest_workspaces_empty_or_absent(
        self,
        workspace_mappings: Sequence[Mapping[str, str]],
        *,
        skip_paths: FrozenSet[str] = frozenset(),
    ) -> None:
        """L7 + LOW #3: Verify every unowned destination_cwd is absent or empty before copying/rsyncing."""
        if self.cfg.allow_nonempty_dest:
            return
        to_check = [ws for ws in workspace_mappings if ws["destination_cwd"] not in skip_paths]
        if not to_check:
            return
        if self.dest_transport.kind == "local":
            for ws in to_check:
                dst_ws = Path(ws["destination_cwd"])
                chk = _inspect_local_dest_empty_or_absent(dst_ws, label=f"destination workspace {ws['label']}")
                if not chk["empty"]:
                    raise TransferError(
                        f"destination workspace {ws['label']!r} ({dst_ws}) is non-empty "
                        f"({chk['entry_count']} entries); refusing to sync over stale files "
                        "(pass --allow-nonempty-dest to override)"
                    )
            return

        payload = {"paths": [ws["destination_cwd"] for ws in to_check]}
        remote_argv = _command_argv(
            self.dest_transport.resolve_tool("ade-transfer"),
            "check-dest-empty",
            "--paths-stdin",
            "--json",
        )
        proc = self.dest_transport.run(
            remote_argv,
            operation="ade-transfer check-dest-empty",
            stdin_text=json.dumps(payload),
            env=self.cfg.env,
        )
        if proc.returncode != 0:
            err = _sanitize_error_snippet(proc.stderr or proc.stdout)
            raise TransferError(f"destination empty-directory check failed (exit {proc.returncode}): {err}")
        parsed = _parse_json_stdout(proc, "ade-transfer check-dest-empty")
        results = parsed.get("results") if isinstance(parsed, dict) else None
        if not isinstance(results, list) or len(results) != len(to_check):
            raise TransferError(f"destination check-dest-empty returned invalid response: {parsed}")
        for idx, ws in enumerate(to_check):
            res = results[idx]
            if not isinstance(res, dict) or not res.get("empty"):
                cnt = res.get("entry_count", "?") if isinstance(res, dict) else "?"
                raise TransferError(
                    f"destination workspace {ws['label']!r} ({ws['destination_cwd']}) is non-empty "
                    f"({cnt} entries); refusing to sync over stale files "
                    "(pass --allow-nonempty-dest to override)"
                )

    def _verify_copied_extras_parity(
        self,
        workspace_mappings: Sequence[Mapping[str, str]],
        classified_by_label: Mapping[str, Mapping[str, Any]],
    ) -> Dict[str, Any]:
        """Verify byte parity (accounting only for deterministic metadata rewrites) and rewritten symlinks."""
        path_mappings = _ordered_path_mappings(
            workspace_mappings,
            source_root=self.cfg.source_root,
            dest_root=self.cfg.dest_root,
        )
        checked_counts: Dict[str, int] = {}
        for ws in workspace_mappings:
            label = ws["label"]
            src_ws = Path(ws["source_cwd"])
            dst_ws = Path(ws["destination_cwd"])
            classified = classified_by_label[label]
            is_git = (src_ws / ".git").exists()
            tracked = _git_ls_files_in_repo(src_ws, git_bin=self.cfg.tools.git_bin) if is_git else frozenset()
            extra_rel_paths = [
                rel
                for rel in sorted(classified["included"])
                if (not is_git or (not _is_git_metadata_path(rel) and rel not in tracked))
            ]
            checked_counts[label] = len(extra_rel_paths)
            if self.cfg.sync_mode == "local" and not self.cfg.allow_nonempty_dest:
                unexpected_dest = find_unexpected_dest_entries(
                    dst_ws,
                    classified["included"],
                    expected_dirs=classified.get("included_dirs"),
                    exclude_git_metadata=is_git,
                )
                if unexpected_dest:
                    preview = ", ".join(unexpected_dest[:10])
                    raise TransferError(
                        f"unexpected destination-only entries in {label} ({len(unexpected_dest)}): {preview}"
                    )
            if not extra_rel_paths:
                continue
            src_hashes = hash_relative_entries(src_ws, extra_rel_paths)
            if self.dest_transport.kind == "local":
                dst_hashes = hash_relative_entries(dst_ws, extra_rel_paths)
            else:
                remote_argv = _command_argv(
                    self.dest_transport.resolve_tool("ade-transfer"),
                    "hash-files",
                    "--root",
                    str(dst_ws),
                    "--paths-stdin",
                    "--json",
                )
                proc = self.dest_transport.run(
                    remote_argv,
                    operation=f"ade-transfer hash-files ({label})",
                    stdin_text=json.dumps({"paths": extra_rel_paths}),
                    env=self.cfg.env,
                )
                if proc.returncode != 0:
                    err = _sanitize_error_snippet(proc.stderr or proc.stdout)
                    raise TransferError(f"destination hash-files failed for {label} (exit {proc.returncode}): {err}")
                parsed = _parse_json_stdout(proc, "ade-transfer hash-files")
                dst_hashes = parsed.get("entries") if isinstance(parsed, dict) else None
                if not isinstance(dst_hashes, dict):
                    raise TransferError(f"destination hash-files returned invalid response for {label}")

            for rel in extra_rel_paths:
                s_item = src_hashes.get(rel) or {}
                d_item = dst_hashes.get(rel) or {}
                if s_item.get("kind") == "file":
                    rewritten_bytes = _expected_rewritten_extra_file_bytes(src_ws, rel, path_mappings)
                    if rewritten_bytes is not None:
                        exp_size = len(rewritten_bytes)
                        exp_sha = _sha256_bytes(rewritten_bytes)
                    else:
                        exp_size = s_item.get("size")
                        exp_sha = s_item.get("sha256")
                    if (
                        d_item.get("kind") != "file"
                        or d_item.get("size") != exp_size
                        or d_item.get("sha256") != exp_sha
                    ):
                        raise TransferError(
                            f"copied file content parity mismatch for {label}/{rel}: "
                            f"expected={exp_size}B/{str(exp_sha)[:12]} vs "
                            f"dest={d_item.get('kind')}/{d_item.get('size')}B/{str(d_item.get('sha256'))[:12]}"
                        )
                elif s_item.get("kind") == "symlink":
                    src_target = str(s_item.get("target") or "")
                    expected_target = _replace_prefix_mappings(src_target, path_mappings) if os.path.isabs(src_target) else None
                    exp = expected_target if expected_target is not None else src_target
                    if d_item.get("kind") != "symlink" or d_item.get("target") != exp:
                        raise TransferError(
                            f"copied symlink parity mismatch for {label}/{rel}: "
                            f"expected target {exp!r}, got {d_item!r}"
                        )
        return {"ok": True, "checked_files_by_workspace": checked_counts}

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
            err = _sanitize_error_snippet(proc.stderr or proc.stdout)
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

        # L1: Never silently downgrade parity to HEAD-only via --dest-head-cmd in --apply!
        if not dry_run and self.cfg.tools.dest_head_cmd:
            raise TransferError(
                "refusing --dest-head-cmd in --apply: HEAD-only checks omit tracked-file, content diff, and ref parity; "
                "use --dest-ssh, --dest-cmd, or --local-dest instead"
            )

        # L1: When --dest-cmd is used without --dest-ssh, refuse default plain-ssh rsync bypassing --dest-cmd.
        if (
            self.cfg.sync_mode == "rsync"
            and self.dest_transport.kind == "dest_cmd"
            and "rsync" not in self.cfg.tools.explicit_tools
        ):
            raise TransferError(
                "refusing --sync-mode rsync with --dest-cmd without explicit --rsync-bin or --dest-ssh: "
                "default rsync would use plain ssh to dest_host instead of the verified --dest-cmd transport"
            )

        total_copied = 0
        total_pruned = 0
        excluded_cache: List[str] = []
        excluded_secret: List[Dict[str, str]] = []
        workspace_exclusions: Dict[str, Dict[str, Any]] = {}
        classified_by_label: Dict[str, Dict[str, Any]] = {}
        rsync_invocations: List[List[str]] = []
        allowed_roots = (Path(self.cfg.source_root),)

        # LOW #3: If resuming Stage 3 from a prior failed/in_progress --apply run of THIS transfer_id,
        # destination_cwds already verified empty/absent and recorded as owned by this transfer_id may be
        # resumed without requiring --allow-nonempty-dest (unrelated pre-populated dirs still fail closed).
        stage_entry = self.ledger["stages"]["sync_repo_worktrees"]
        prior_status = stage_entry.get("status")
        prior_artifacts = stage_entry.get("artifacts") if isinstance(stage_entry.get("artifacts"), dict) else {}
        requires_local_dir_id = self.cfg.sync_mode == "local" or self.dest_transport.kind == "local"
        current_dest_transport = self.dest_transport.ownership_identity
        prior_sync_mode = prior_artifacts.get("owned_dest_sync_mode")
        prior_transport = prior_artifacts.get("owned_dest_transport")
        resumable_owned_cwds: set[str] = set()
        resumable_owned_dir_ids: Dict[str, Tuple[int, int]] = {}
        if (
            not dry_run
            and prior_status in (STAGE_STATUS_FAILED, STAGE_STATUS_IN_PROGRESS)
            and prior_artifacts.get("owned_dest_transfer_id") == self.cfg.transfer_id
            and prior_sync_mode in ("local", "rsync")
            and prior_sync_mode == self.cfg.sync_mode
            and current_dest_transport is not None
            and isinstance(prior_transport, str)
            and prior_transport == current_dest_transport
        ):
            raw_owned = prior_artifacts.get("owned_dest_cwds")
            raw_dir_ids = prior_artifacts.get("owned_dest_dir_ids")
            if isinstance(raw_owned, list):
                for raw_p in raw_owned:
                    if isinstance(raw_p, str) and raw_p:
                        norm_p = validate_abs_path(raw_p, "owned_dest_cwd")
                        if requires_local_dir_id:
                            if not isinstance(raw_dir_ids, dict):
                                continue
                            parsed_id = _parse_dest_dir_id(raw_dir_ids.get(norm_p))
                            if parsed_id is None:
                                continue
                            resumable_owned_dir_ids[norm_p] = parsed_id
                        resumable_owned_cwds.add(norm_p)

        # L7: Require every unowned destination_cwd to be absent or empty before copying/rsyncing (unless opted in).
        if not dry_run:
            self._check_dest_workspaces_empty_or_absent(
                workspace_mappings,
                skip_paths=frozenset(resumable_owned_cwds),
            )
            if not self.cfg.allow_nonempty_dest and requires_local_dir_id and resumable_owned_dir_ids:
                for ws in workspace_mappings:
                    expected_id = resumable_owned_dir_ids.get(ws["destination_cwd"])
                    if expected_id is not None:
                        fd = _open_and_verify_owned_local_dest_fd(
                            Path(ws["destination_cwd"]),
                            expected_id,
                            label=f"destination workspace {ws['label']}",
                        )
                        os.close(fd)

        # MED #2(a): Compute source workspace fingerprints BEFORE copying so edits during copy fail closed!
        pre_copy_fingerprints: Dict[str, Dict[str, Any]] = {}
        if not dry_run:
            for ws in workspace_mappings:
                pre_copy_fingerprints[ws["label"]] = {
                    "source_cwd": ws["source_cwd"],
                    **compute_workspace_fingerprint(
                        Path(ws["source_cwd"]),
                        self.policy,
                        git_bin=self.cfg.tools.git_bin,
                        allowed_abs_roots=allowed_roots,
                    ),
                }

        # Untyped legacy receipts and mismatched sync modes or transports are never carried forward.
        # Local destinations require per-workspace (st_dev, st_ino) claims captured after the empty check.
        owned_keys = (
            "owned_dest_transfer_id",
            "owned_dest_sync_mode",
            "owned_dest_transport",
            "owned_dest_cwds",
            "owned_dest_dir_ids",
        )
        owned_dest_cwds = set(resumable_owned_cwds)
        owned_dest_dir_ids: Dict[str, Dict[str, int]] = {
            p: {"st_dev": dev, "st_ino": ino}
            for p, (dev, ino) in resumable_owned_dir_ids.items()
        }
        in_prog_arts = dict(prior_artifacts)
        for k in owned_keys:
            in_prog_arts.pop(k, None)

        def _persist_dest_ownership() -> None:
            if owned_dest_cwds and current_dest_transport is not None:
                in_prog_arts["owned_dest_transfer_id"] = self.cfg.transfer_id
                in_prog_arts["owned_dest_sync_mode"] = self.cfg.sync_mode
                in_prog_arts["owned_dest_transport"] = current_dest_transport
                in_prog_arts["owned_dest_cwds"] = sorted(owned_dest_cwds)
                if owned_dest_dir_ids:
                    in_prog_arts["owned_dest_dir_ids"] = dict(sorted(owned_dest_dir_ids.items()))
                else:
                    in_prog_arts.pop("owned_dest_dir_ids", None)
            else:
                for k in owned_keys:
                    in_prog_arts.pop(k, None)
            stage_entry["artifacts"] = in_prog_arts
            self._persist()

        def _claim_local_dest(dst: Path, dir_id: Tuple[int, int]) -> None:
            dst_str = str(dst)
            owned_dest_cwds.add(dst_str)
            owned_dest_dir_ids[dst_str] = {"st_dev": int(dir_id[0]), "st_ino": int(dir_id[1])}
            _persist_dest_ownership()

        if not dry_run:
            stage_entry["status"] = STAGE_STATUS_IN_PROGRESS
            _persist_dest_ownership()

        def _record_ws_exclusions(ws: Mapping[str, str], classified: Mapping[str, Any]) -> None:
            src_ws = Path(ws["source_cwd"])
            ws_exc_secret = [str(item["path"]) for item in (classified.get("excluded_secret") or ())]
            ws_exc_cache = [str(p) for p in (classified.get("excluded_cache") or ())]
            ws_exc_ignored: List[str] = []
            if (src_ws / ".git").exists():
                ignored_all = _git_ls_ignored_in_repo(src_ws, git_bin=self.cfg.tools.git_bin)
                included_set = set(classified.get("included") or ())
                ws_exc_ignored = sorted(p for p in ignored_all if p not in included_set)
            workspace_exclusions[ws["source_cwd"]] = {
                "label": ws["label"],
                "excluded_secret_count": len(ws_exc_secret),
                "excluded_cache_count": len(ws_exc_cache),
                "excluded_gitignored_count": len(ws_exc_ignored),
                "excluded_secret_sample": ws_exc_secret[:10],
                "excluded_gitignored_sample": ws_exc_ignored[:10],
                "has_excluded_files": bool(ws_exc_secret or ws_exc_ignored),
            }

        if self.cfg.sync_mode == "rsync":
            classified_list: List[Tuple[Mapping[str, str], Dict[str, Any]]] = []
            for ws in workspace_mappings:
                src_ws = Path(ws["source_cwd"])
                classified = filter_sync_tree(
                    src_ws,
                    self.policy,
                    git_bin=self.cfg.tools.git_bin,
                    allowed_abs_roots=allowed_roots,
                )
                if classified["refused"]:
                    reasons = "; ".join(f"{r['path']}: {r['reason']}" for r in classified["refused"][:5])
                    raise TransferError(f"sync refused unsafe paths in {ws['label']}: {reasons}")
                classified_list.append((ws, classified))

            if not dry_run and self.dest_transport.kind == "ssh":
                mkdir_argv = ["mkdir", "-p", *(ws["destination_cwd"] for ws in workspace_mappings)]
                mproc = self.dest_transport.run(
                    mkdir_argv,
                    operation="prepare destination workspace directories",
                    env=self.cfg.env,
                )
                if mproc.returncode != 0:
                    err = _sanitize_error_snippet(mproc.stderr or mproc.stdout)
                    raise TransferError(f"failed to prepare destination directories (exit {mproc.returncode}): {err}")

            for ws, classified in classified_list:
                src_ws = Path(ws["source_cwd"])
                dst_ws = Path(ws["destination_cwd"])
                classified_by_label[ws["label"]] = classified
                _record_ws_exclusions(ws, classified)
                excluded_cache.extend(f"{ws['label']}/{p}" for p in classified["excluded_cache"])
                excluded_secret.extend(
                    {"path": f"{ws['label']}/{item['path']}", "pattern": item["pattern"]}
                    for item in classified["excluded_secret"]
                )
                if self.dest_transport.kind == "local":
                    if not dry_run:
                        expected_id = (
                            resumable_owned_dir_ids.get(ws["destination_cwd"])
                            if not self.cfg.allow_nonempty_dest
                            else None
                        )
                        if self.cfg.allow_nonempty_dest:
                            fd, _ = _open_or_create_dir_fd_from_root(dst_ws, mode=0o755, create=True, label="destination workspace")
                            os.close(fd)
                        elif expected_id is not None:
                            fd = _open_and_verify_owned_local_dest_fd(
                                dst_ws,
                                expected_id,
                                label=f"destination workspace {ws['label']}",
                            )
                            os.close(fd)
                        else:
                            fd, _ = _open_or_create_dir_fd_from_root(dst_ws, mode=0o755, create=True, label="destination workspace")
                            try:
                                entry_count = len(os.listdir(fd))
                                if entry_count:
                                    raise TransferError(
                                        f"destination workspace {ws['label']!r} ({dst_ws}) is non-empty "
                                        f"({entry_count} entries); refusing to sync over stale files "
                                        "(pass --allow-nonempty-dest to override)"
                                    )
                                dst_st = os.fstat(fd)
                                if not stat.S_ISDIR(dst_st.st_mode):
                                    raise TransferError(f"destination workspace {ws['label']!r} is not a directory: {dst_ws}")
                                _claim_local_dest(dst_ws, (int(dst_st.st_dev), int(dst_st.st_ino)))
                            finally:
                                os.close(fd)
                    dest_spec = f"{str(dst_ws).rstrip('/')}/"
                elif self.dest_transport.kind == "ssh":
                    if not dry_run and not self.cfg.allow_nonempty_dest:
                        owned_dest_cwds.add(ws["destination_cwd"])
                        _persist_dest_ownership()
                    dest_spec = f"{self.dest_transport.dest_ssh}:{str(dst_ws).rstrip('/')}/"
                else:
                    if not dry_run and not self.cfg.allow_nonempty_dest:
                        owned_dest_cwds.add(ws["destination_cwd"])
                        _persist_dest_ownership()
                    dest_spec = f"{self.cfg.dest_host}:{str(dst_ws).rstrip('/')}/"
                rsync_argv = build_rsync_args(
                    src_ws,
                    dest_spec,
                    self.policy,
                    rsync_bin=self.cfg.tools.rsync_bin,
                    ssh_bin=self.cfg.tools.ssh_bin,
                    git_bin=self.cfg.tools.git_bin,
                    dry_run=dry_run,
                    delete=True,
                )
                rsync_invocations.append(rsync_argv)
                if not dry_run:
                    proc = run_tool(rsync_argv, env=self.cfg.env)
                    if proc.returncode != 0:
                        err = _sanitize_error_snippet(proc.stderr or proc.stdout)
                        raise TransferError(f"rsync failed for {ws['label']} (exit {proc.returncode}): {err}")
                    total_copied += len(classified["included"])
        else:
            for ws in workspace_mappings:
                src_ws = Path(ws["source_cwd"])
                dst_ws = Path(ws["destination_cwd"])
                expected_dir_id = (
                    resumable_owned_dir_ids.get(ws["destination_cwd"])
                    if not self.cfg.allow_nonempty_dest
                    else None
                )
                res = copy_safe_tree(
                    src_ws,
                    dst_ws,
                    self.policy,
                    dry_run=dry_run,
                    allow_nonempty_dest=self.cfg.allow_nonempty_dest,
                    prune_extra=(self.cfg.allow_nonempty_dest or expected_dir_id is not None),
                    claim_empty_dest=_claim_local_dest,
                    expected_dest_dir_id=expected_dir_id,
                    git_bin=self.cfg.tools.git_bin,
                    allowed_abs_roots=allowed_roots,
                )
                classified_by_label[ws["label"]] = res
                _record_ws_exclusions(ws, res)
                total_copied += int(res.get("copied", 0))
                total_pruned += int(res.get("pruned", 0))
                excluded_cache.extend(f"{ws['label']}/{p}" for p in res.get("excluded_cache", []))
                excluded_secret.extend(
                    {"path": f"{ws['label']}/{item['path']}", "pattern": item["pattern"]}
                    for item in res.get("excluded_secret", [])
                )

        src_repos, dst_repos = self._collect_repo_pairs(workspace_mappings)
        head_report: Dict[str, Any] = {"ok": True, "repos": {}}
        extras_parity_report: Dict[str, Any] = {"ok": True, "checked_files_by_workspace": {}}
        ptr_report, hook_report, sym_report = self._run_dest_rewrites(workspace_mappings, dry_run=dry_run)
        if not dry_run:
            if src_repos:
                head_report = verify_head_parity(
                    src_repos,
                    dst_repos,
                    git_bin=self.cfg.tools.git_bin,
                    dest_head_reader=self._make_dest_head_reader(),
                    dest_tracked_reader=self._make_dest_tracked_reader(),
                    check_tracked=True,
                )
            extras_parity_report = self._verify_copied_extras_parity(
                workspace_mappings, classified_by_label,
            )

        # MED #2(a) + H3: Recompute source workspace fingerprints AFTER copy & parity, fail closed if modified during copy!
        source_workspace_fingerprints: Dict[str, Dict[str, Any]] = {}
        if not dry_run:
            for ws in workspace_mappings:
                post_fp = {
                    "source_cwd": ws["source_cwd"],
                    **compute_workspace_fingerprint(
                        Path(ws["source_cwd"]),
                        self.policy,
                        git_bin=self.cfg.tools.git_bin,
                        allowed_abs_roots=allowed_roots,
                    ),
                }
                if post_fp != pre_copy_fingerprints.get(ws["label"]):
                    raise TransferError(
                        f"source workspace {ws['label']!r} changed during Stage 3 copy (concurrent modification detected); "
                        "refusing to proceed"
                    )
                source_workspace_fingerprints[ws["label"]] = post_fp

        summary = (
            f"synced {len(workspace_mappings)} workspace(s) ({self.cfg.sync_mode}); "
            f"pointers_rewritten={len(ptr_report['rewritten'])}, "
            f"hooks_rewritten={len(hook_report['rewritten'])}, "
            f"symlinks_rewritten={len(sym_report['rewritten'])}, "
            f"heads_verified={len(head_report.get('repos', {}))}"
        )
        artifacts: Dict[str, Any] = {
            "sync": {
                "mode": self.cfg.sync_mode,
                "workspaces": workspace_mappings,
                "copied": total_copied,
                "pruned": total_pruned,
                "excluded_cache_count": len(excluded_cache),
                "excluded_secret_count": len(excluded_secret),
                "workspace_exclusions": workspace_exclusions,
                "rsync_invocations": rsync_invocations,
            },
            "pointers": ptr_report,
            "hooks": hook_report,
            "symlinks": sym_report,
            "head_parity": head_report,
            "extras_parity": extras_parity_report,
            "source_workspace_fingerprints": source_workspace_fingerprints,
        }
        if owned_dest_cwds and current_dest_transport is not None:
            artifacts["owned_dest_transfer_id"] = self.cfg.transfer_id
            artifacts["owned_dest_sync_mode"] = self.cfg.sync_mode
            artifacts["owned_dest_transport"] = current_dest_transport
            artifacts["owned_dest_cwds"] = sorted(owned_dest_cwds)
            if owned_dest_dir_ids:
                artifacts["owned_dest_dir_ids"] = dict(sorted(owned_dest_dir_ids.items()))
        return summary, artifacts

    # -- Stage 4: stage_transcripts_import ---------------------------------

    def _stage_claude_transcript_to_dest(
        self,
        *,
        session_id: str,
        old_cwd: str,
        new_cwd: str,
        path_mappings: Sequence[Tuple[str, str]],
        dry_run: bool,
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Rewrite Claude transcript locally, stage a local bundle, and place on destination via transport (M7)."""
        assert self.cfg.src_claude_dir is not None and self.cfg.dest_claude_dir is not None
        safe_sid = validate_transfer_id(session_id)
        old_slug = claude_project_slug(validate_abs_path(old_cwd, "old_cwd"))
        new_slug = claude_project_slug(validate_abs_path(new_cwd, "new_cwd"))
        src_file = self.cfg.src_claude_dir / "projects" / old_slug / f"{safe_sid}.jsonl"
        dst_file = self.cfg.dest_claude_dir / "projects" / new_slug / f"{safe_sid}.jsonl"

        payload, meta = _rewrite_transcript_jsonl_to_bytes(
            src_file,
            old_cwd,
            new_cwd,
            old_root=self.cfg.source_root,
            new_root=self.cfg.dest_root,
            path_mappings=path_mappings,
        )
        fingerprint = {
            "session_id": safe_sid,
            "src_file": meta["src_file"],
            "size": meta["src_size"],
            "sha256": meta["src_sha256"],
        }

        staged_dest_file = str(dst_file)
        delivery_method = "dry_run"
        if not dry_run:
            if self.dest_transport.kind == "local":
                dst_parent_fd, created_leaf = _open_or_create_dir_fd_from_root(
                    dst_file.parent,
                    mode=0o700,
                    create=True,
                    label="destination transcript dir",
                    exc_cls=TransferValidationError,
                )
                try:
                    if created_leaf:
                        os.fchmod(dst_parent_fd, 0o700)
                    _atomic_write_bytes_in_dir_fd(
                        dst_parent_fd,
                        dst_file.name,
                        payload,
                        mode=0o600,
                        display=str(dst_file),
                        refuse_existing_symlink=True,
                        exc_cls=TransferValidationError,
                    )
                finally:
                    os.close(dst_parent_fd)
                delivery_method = "local"
            else:
                bundle_path = self._artifact_path(f"transcript.{safe_sid}.jsonl")
                atomic_write_bytes(bundle_path, payload, mode=0o600)
                remote_argv = _command_argv(
                    self.dest_transport.resolve_tool("ade-transfer"),
                    "stage-transcript",
                    "--dest-claude-dir",
                    str(self.cfg.dest_claude_dir),
                    f"--new-slug={new_slug}",
                    "--session-id",
                    safe_sid,
                    "--json",
                )
                sproc = self.dest_transport.run(
                    remote_argv,
                    operation=f"ade-transfer stage-transcript ({safe_sid})",
                    stdin_text=payload.decode("utf-8"),
                    env=self.cfg.env,
                )
                if sproc.returncode != 0:
                    err = _sanitize_error_snippet(sproc.stderr or sproc.stdout)
                    raise TransferError(f"destination stage-transcript failed for {safe_sid} (exit {sproc.returncode}): {err}")
                sjson = _parse_json_stdout(sproc, "ade-transfer stage-transcript")
                if not isinstance(sjson, dict) or sjson.get("ok") is not True:
                    raise TransferError(f"destination stage-transcript returned failure for {safe_sid}: {sjson}")
                if isinstance(sjson.get("dest_file"), str):
                    staged_dest_file = validate_abs_path(sjson["dest_file"], "staged dest_file")
                delivery_method = f"transport:{self.dest_transport.kind}"

        staged_record = {
            **meta,
            "dest_file": staged_dest_file,
            "old_slug": old_slug,
            "new_slug": new_slug,
            "session_id": safe_sid,
            "delivery": delivery_method,
            "dry_run": dry_run,
        }
        return staged_record, fingerprint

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
            err = _sanitize_error_snippet(proc.stderr or proc.stdout)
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
                    err = _sanitize_error_snippet(sproc.stderr or sproc.stdout)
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

        stage_entry = self.ledger["stages"]["stage_transcripts_import"]
        # HIGH #1: Never carry dry-run stage artifacts into an --apply run!
        if not dry_run and stage_entry.get("status") == STAGE_STATUS_SKIPPED_DRY_RUN:
            prior_artifacts: Dict[str, Any] = {}
        else:
            prior_artifacts = dict(stage_entry.get("artifacts") or {})

        workspaces = manifest.get("workspaces") if isinstance(manifest.get("workspaces"), list) else []
        agent_specs: List[Dict[str, Any]] = []
        claude_specs: List[Tuple[Dict[str, Any], str, str]] = []
        for ws in workspaces:
            if not isinstance(ws, dict):
                continue
            old_cwd = str(ws.get("source_cwd") or ws.get("cwd") or self.cfg.source_root)
            new_cwd = str(ws.get("destination_cwd") or self.cfg.dest_root)
            for row in ws.get("agents") or ():
                if not isinstance(row, dict):
                    continue
                old_id = validate_uuid(str(row.get("old_agent_id") or ""), "old_agent_id")
                session_id = row.get("session_id")
                provider = row.get("provider")
                src_settings = captured_settings.get(old_id)
                if not isinstance(src_settings, dict):
                    raise TransferError(f"missing captured source model/permission settings for {old_id}")
                spec = {
                    "old_agent_id": old_id,
                    "session_id": session_id,
                    "provider": provider,
                    "model": src_settings["model"],
                    "permission_mode": src_settings["permission_mode"],
                    "capture_source": src_settings.get("capture_source", "paseo_inspect"),
                    "new_agent_id": row.get("new_agent_id"),
                }
                agent_specs.append(spec)
                if provider == "claude":
                    claude_specs.append((spec, old_cwd, new_cwd))

        # HIGH #1 + M7: Key staged transcripts & fingerprints by session_id (replacing on re-stage,
        # never carrying dry-run records into --apply, and never silently skipping Claude transcripts in --apply).
        staged_by_key: Dict[str, Dict[str, Any]] = {}
        for item in prior_artifacts.get("staged_transcripts") or ():
            if not isinstance(item, dict):
                continue
            if not dry_run and item.get("dry_run"):
                continue
            key = str(item.get("session_id") or item.get("src_file") or "")
            if key:
                staged_by_key[key] = dict(item)

        fp_by_key: Dict[str, Dict[str, Any]] = {}
        for item in prior_artifacts.get("source_transcript_fingerprints") or ():
            if not isinstance(item, dict):
                continue
            if not dry_run and item.get("dry_run"):
                continue
            key = str(item.get("session_id") or item.get("src_file") or "")
            if key and (dry_run or key in staged_by_key):
                fp_by_key[key] = dict(item)

        already_staged_sids = {
            str(item.get("session_id"))
            for item in staged_by_key.values()
            if item.get("session_id") and not item.get("dry_run")
        }

        if claude_specs:
            if not dry_run and not self.cfg.importer_handles_transcripts:
                if self.cfg.src_claude_dir is None or self.cfg.dest_claude_dir is None:
                    raise TransferError(
                        "claude-provider agent(s) require --src-claude-dir and --dest-claude-dir in --apply "
                        "(or explicit --importer-handles-transcripts with importer attestation); refusing silent 0-transcript skip"
                    )
            if (
                not self.cfg.importer_handles_transcripts
                and self.cfg.src_claude_dir is not None
                and self.cfg.dest_claude_dir is not None
            ):
                for spec, old_cwd, new_cwd in claude_specs:
                    sid = spec.get("session_id")
                    if not isinstance(sid, str) or not sid.strip():
                        if not dry_run:
                            raise TransferError(
                                f"claude agent {spec['old_agent_id']} missing session_id; cannot stage transcript"
                            )
                        continue
                    if not dry_run and sid in already_staged_sids:
                        continue
                    staged_rec, fp = self._stage_claude_transcript_to_dest(
                        session_id=sid,
                        old_cwd=old_cwd,
                        new_cwd=new_cwd,
                        path_mappings=path_mappings,
                        dry_run=dry_run,
                    )
                    fp_entry = {**fp, "dry_run": dry_run}
                    key = str(staged_rec.get("session_id") or staged_rec.get("src_file") or sid)
                    staged_by_key[key] = staged_rec
                    fp_by_key[key] = fp_entry

        staged_transcripts: List[Dict[str, Any]] = [staged_by_key[k] for k in sorted(staged_by_key)]
        source_transcript_fingerprints: List[Dict[str, Any]] = [fp_by_key[k] for k in sorted(fp_by_key)]

        # M1: Resumable import — reuse persisted agent_map if prior import already completed!
        imported_map: Dict[str, str] = {}
        prior_map = prior_artifacts.get("agent_map")
        prior_import_done = bool(prior_artifacts.get("import_completed")) and isinstance(prior_map, dict) and bool(prior_map)
        importer_attested_transcripts = bool(prior_artifacts.get("importer_attested_transcripts"))

        manifest_path = self._resolve_ledger_artifact_path(
            self._stage_artifact("preflight_parity", "manifest_path"),
            "manifest_path",
        )
        if not dry_run and prior_import_done:
            for k, v in prior_map.items():
                imported_map[validate_uuid(str(k), "old_agent_id")] = validate_uuid(str(v), "new_agent_id")
        elif self.cfg.tools.import_cmd:
            imp_argv = _command_argv(
                self.cfg.tools.import_cmd,
                "--transfer-id",
                self.cfg.transfer_id,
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
                err = _sanitize_error_snippet(iproc.stderr or iproc.stdout)
                raise TransferError(f"fenced session import failed (exit {iproc.returncode}): {err}")
            imp_json = _parse_json_stdout(iproc, "import-cmd")
            if not isinstance(imp_json, dict):
                raise TransferError("import-cmd returned non-object JSON")
            raw_map = imp_json.get("imported") or imp_json.get("agent_map") or {}
            if not isinstance(raw_map, dict):
                raise TransferError("import-cmd returned invalid agent_map")
            for k, v in raw_map.items():
                imported_map[validate_uuid(str(k), "old_agent_id")] = validate_uuid(str(v), "new_agent_id")
            importer_attested_transcripts = imp_json.get("transcripts_handled") is True
            if not dry_run and claude_specs and self.cfg.importer_handles_transcripts and not importer_attested_transcripts:
                raise TransferError(
                    "--importer-handles-transcripts was set but --import-cmd did not attest transcripts_handled=true"
                )
            # M1: Persist sub-checkpoint IMMEDIATELY after import succeeds, BEFORE model/mode verification!
            if not dry_run:
                stage_entry["artifacts"] = {
                    **prior_artifacts,
                    "staged_transcripts": staged_transcripts,
                    "source_transcript_fingerprints": source_transcript_fingerprints,
                    "agent_map": imported_map,
                    "import_completed": True,
                    "importer_attested_transcripts": importer_attested_transcripts,
                    "source_agent_settings": captured_settings,
                    "fenced": True,
                }
                self._persist()
        else:
            if not dry_run and claude_specs and self.cfg.importer_handles_transcripts:
                raise TransferError("--importer-handles-transcripts requires --import-cmd with transcripts_handled=true attestation")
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
            "source_transcript_fingerprints": source_transcript_fingerprints,
            "agent_map": imported_map,
            "import_completed": not dry_run,
            "importer_attested_transcripts": importer_attested_transcripts,
            "source_agent_settings": captured_settings,
            "model_checks": model_checks,
            "fenced": True,
        }
        return summary, artifacts

    # -- Stage 5: rebind_labels_coord --------------------------------------

    def _stage_manifest_on_dest(self, local_manifest_path: Path) -> str:
        """Return manifest path usable by destination-side transfer-rebind (stage for any non-local transport, L4)."""
        if self.dest_transport.kind == "local":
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
            err = _sanitize_error_snippet(sproc.stderr or sproc.stdout)
            raise TransferError(f"failed to stage manifest on destination (exit {sproc.returncode}): {err}")
        sjson = _parse_json_stdout(sproc, "ade-transfer stage-manifest")
        if not isinstance(sjson, dict) or sjson.get("ok") is not True or not isinstance(sjson.get("manifest_path"), str):
            raise TransferError(f"destination stage-manifest returned invalid response: {sjson}")
        return validate_abs_path(sjson["manifest_path"], "staged_manifest_path")

    def _verify_live_dest_provenance_and_source_consistency(
        self,
        *,
        src_srv: str,
        agent_map: Mapping[str, str],
    ) -> Dict[str, Any]:
        """M2: Read LIVE destination & source labels via Paseo daemons (never self-attested or file-forged)."""
        if not agent_map:
            raise TransferError("live provenance verification requires at least one mapped agent")
        verified: List[Dict[str, str]] = []
        for old_id, new_id in sorted(agent_map.items()):
            old_norm = validate_uuid(old_id, "old_agent_id")
            new_norm = validate_uuid(new_id, "new_agent_id")
            if old_norm == new_norm:
                raise TransferError(f"source and destination agent IDs must differ: {old_norm}")

            dst_info = self._inspect_dest_agent(new_norm)
            dst_reported_id = str(dst_info.get("Id") or dst_info.get("id") or new_norm).lower()
            if dst_reported_id != new_norm:
                raise TransferError(f"destination inspect returned different agent ID: {dst_reported_id!r} != {new_norm!r}")
            dst_state = _assess_source_retirement_state(dst_info)
            if dst_state["archived"]:
                raise TransferError(f"destination agent {new_norm} is archived; refusing coordination handoff")
            dst_labels = self._read_agent_labels(new_norm, dst_info, on_dest=True)
            if _is_retired_label_set(dst_labels):
                raise TransferError(f"destination agent {new_norm} carries ade.retired; refusing coordination handoff")
            expected_from = f"{src_srv}:{old_norm}"
            actual_from = dst_labels.get("ade.transferred_from")
            if actual_from != expected_from:
                raise TransferError(
                    f"live destination agent {new_norm} ade.transferred_from mismatch: "
                    f"expected {expected_from!r}, got {actual_from!r}"
                )

            # Read live source agent to ensure it exists and has no conflicting ade.transferred_to / ade.retired_to.
            src_info = self._inspect_source_agent(old_norm)
            src_labels = self._read_agent_labels(old_norm, src_info, on_dest=False)
            expected_to = f"{self.cfg.dest_server_id}:{new_norm}"
            actual_to = src_labels.get("ade.transferred_to")
            if actual_to is not None and actual_to != expected_to:
                raise TransferError(
                    f"live source agent {old_norm} ade.transferred_to mismatch: "
                    f"expected {expected_to!r}, got {actual_to!r}"
                )
            retired_to = src_labels.get("ade.retired_to")
            if retired_to is not None and retired_to != new_norm:
                raise TransferError(
                    f"live source agent {old_norm} ade.retired_to mismatch: "
                    f"expected {new_norm!r}, got {retired_to!r}"
                )

            verified.append({
                "old_agent_id": old_norm,
                "new_agent_id": new_norm,
                "transferred_from": expected_from,
                "dest_status": dst_state["status"],
            })
        return {"ok": True, "source": "live_paseo_inspect", "verified": verified}

    def stage_rebind_labels_coord(self) -> Tuple[str, Dict[str, Any]]:
        manifest_path = self._resolve_ledger_artifact_path(
            self._stage_artifact("preflight_parity", "manifest_path"),
            "manifest_path",
        )
        checkpoint_path = self._resolve_ledger_artifact_path(
            self._stage_artifact("quiesce_fence", "checkpoint_path"),
            "checkpoint_path",
        )
        if not self.dest_transport.is_configured:
            raise TransferError(
                f"refusing to run destination-local transfer-rebind on source host for remote destination "
                f"{self.cfg.dest_host!r}: configure --dest-ssh, --dest-cmd, or --local-dest"
            )

        # L4: Never write a staged manifest onto any remote destination (ssh or dest_cmd) during --dry-run!
        if not self.cfg.apply and self.dest_transport.kind != "local":
            agent_map = dict(self._stage_artifact("stage_transcripts_import", "agent_map", {}) or {})
            return (
                f"dry-run: skipped remote stage-manifest and transfer-rebind over {self.dest_transport.kind} (no destination file mutations)",
                {
                    "agent_map": agent_map,
                    "lead_ids": {},
                    "workspace_ids": {},
                    "coord_results": [],
                    "dest_provenance_proof": {"ok": False, "dry_run": True},
                    "dest_transport": self.dest_transport.kind,
                    "skipped_remote_stage_manifest": True,
                },
            )

        dest_manifest_path = (
            self._stage_manifest_on_dest(manifest_path) if self.cfg.apply else str(manifest_path)
        )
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
            err = _sanitize_error_snippet(rproc.stderr or rproc.stdout)
            raise TransferError(f"ade-tell-all-local transfer-rebind failed (exit {rproc.returncode}): {err}")
        rebind_res = _parse_json_stdout(rproc, "transfer-rebind")
        if not isinstance(rebind_res, dict):
            raise TransferError("transfer-rebind returned non-object JSON")
        blockers = rebind_res.get("blockers")
        if isinstance(blockers, list) and blockers:
            raise TransferError(f"transfer-rebind reported blockers: {_sanitize_error_snippet(json.dumps(blockers))}")

        # Build validated agent_map and lead_ids from Stage 4 + transfer-rebind output.
        agent_map: Dict[str, str] = {}
        for k, v in (self._stage_artifact("stage_transcripts_import", "agent_map", {}) or {}).items():
            agent_map[validate_uuid(str(k), "old_agent_id")] = validate_uuid(str(v), "new_agent_id")
        for upd in rebind_res.get("label_updates") or ():
            if not isinstance(upd, dict):
                continue
            old_id = upd.get("old_agent_id")
            new_id = upd.get("new_agent_id")
            if isinstance(old_id, str) and isinstance(new_id, str):
                agent_map[validate_uuid(old_id, "old_agent_id")] = validate_uuid(new_id, "new_agent_id")

        lead_ids_raw = rebind_res.get("lead_ids") if isinstance(rebind_res.get("lead_ids"), dict) else {}
        lead_ids = {
            validate_uuid(str(k), "old_lead_id"): validate_uuid(str(v), "new_lead_id")
            for k, v in lead_ids_raw.items()
        }

        # M2 + M3: Verify LIVE destination provenance & source consistency BEFORE any ade-coord handoff transfer!
        # --source-proof is strictly advisory/ignored in apply mode (never trusted over live daemon inspect).
        dest_proof: Dict[str, Any] = {"ok": False, "dry_run": not self.cfg.apply, "verified": []}
        if self.cfg.apply:
            src_srv = self.ledger.get("source_server_id")
            if not isinstance(src_srv, str) or not src_srv:
                raise TransferError("source_server_id unavailable for live provenance proof check")
            dest_proof = self._verify_live_dest_provenance_and_source_consistency(
                src_srv=src_srv,
                agent_map=agent_map,
            )

        # M3: Drive ade-coord handoff transfer ONLY AFTER live proof succeeds, persisting each role incrementally!
        stage_entry = self.ledger["stages"]["rebind_labels_coord"]
        prior_artifacts = dict(stage_entry.get("artifacts") or {})
        completed_by_role: Dict[str, Dict[str, Any]] = {}
        for prev in prior_artifacts.get("coord_results") or ():
            if isinstance(prev, dict) and prev.get("status") == "transferred" and isinstance(prev.get("role_id"), str):
                completed_by_role[prev["role_id"]] = dict(prev)

        coord_results: List[Dict[str, Any]] = list(completed_by_role.values())
        coord_actions = rebind_res.get("coordination_actions") or []
        if not isinstance(coord_actions, list):
            raise TransferError("transfer-rebind returned invalid coordination_actions")

        # Persist verified agent_map + dest_proof before starting coordination mutations.
        if self.cfg.apply:
            stage_entry["artifacts"] = {
                **prior_artifacts,
                "agent_map": agent_map,
                "lead_ids": lead_ids,
                "workspace_ids": rebind_res.get("workspace_ids", {}),
                "dest_provenance_proof": dest_proof,
                "coord_results": coord_results,
                "dest_transport": self.dest_transport.kind,
                "source_proof_ignored": self.cfg.source_proof_path is not None,
            }
            self._persist()

        for action in coord_actions:
            if not isinstance(action, dict):
                continue
            role_id = action.get("role_id")
            if not isinstance(role_id, str) or not role_id:
                raise TransferError("coordination action missing role_id")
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
                "checkpoint_path": str(checkpoint_path),
                "bind_successor_alias": True,
                "resource_free": True,
            }
            if self.cfg.apply:
                if role_id in completed_by_role:
                    continue
                cproc = run_tool(
                    _command_argv(self.cfg.tools.ade_coord, "handoff", "transfer"),
                    stdin_text=json.dumps(req_payload),
                    env=self.cfg.env,
                )
                if cproc.returncode != 0:
                    err = _sanitize_error_snippet(cproc.stderr or cproc.stdout)
                    raise TransferError(f"ade-coord handoff transfer failed for {role_id!r} (exit {cproc.returncode}): {err}")
                cjson = _parse_json_stdout(cproc, "ade-coord handoff transfer")
                if not isinstance(cjson, dict) or cjson.get("ok") is not True:
                    raise TransferError(f"ade-coord handoff transfer rejected {role_id!r}: {cjson}")
                role_rec = {
                    "role_id": role_id,
                    "attempt_id": req_payload["attempt_id"],
                    "status": "transferred",
                    "response": cjson.get("result"),
                }
                completed_by_role[role_id] = role_rec
                coord_results.append(role_rec)
                # M3: Persist each role handoff immediately so resume never re-issues completed roles.
                stage_entry["artifacts"]["coord_results"] = list(coord_results)
                self._persist()
            else:
                coord_results.append({"role_id": role_id, "status": "planned_dry_run", "request": req_payload})

        summary = (
            f"rebound {len(agent_map)} agents, "
            f"live_dest_proof={'ok' if dest_proof.get('ok') else 'dry-run'}, "
            f"coord_handoffs={len(coord_results)}"
        )
        artifacts = {
            "agent_map": agent_map,
            "lead_ids": lead_ids,
            "workspace_ids": rebind_res.get("workspace_ids", {}),
            "coord_results": coord_results,
            "dest_provenance_proof": dest_proof,
            "dest_transport": self.dest_transport.kind,
            "source_proof_ignored": self.cfg.source_proof_path is not None,
        }
        return summary, artifacts

    # -- Stage 6: verify_retire_source -------------------------------------

    def _post_drift_recovery_guidance(self) -> str:
        """LOW #4: Return accurate, safe recovery instructions without referencing nonexistent flags."""
        stage5_done = (
            self.ledger.get("stages", {}).get("rebind_labels_coord", {}).get("status") == STAGE_STATUS_DONE
        )
        if stage5_done:
            return (
                "Stage 5 (rebind_labels_coord) has already moved destination labels/coordination ownership; "
                "do not blindly re-sync over the live destination — inspect and manually reconcile "
                "source/destination commits, worktree changes, and transcripts (or roll back/archive the "
                "destination transfer and start a fresh transfer ID) before retiring source agents"
            )
        return (
            "Stage 5 has not completed yet — start a fresh transfer ID (or reset the ledger with "
            "`ade-transfer plan --write-ledger --force` and run a fresh `--apply` into a clean destination) "
            "to re-sync cleanly"
        )

    def _reverify_source_freshness_before_retire(self, manifest: Mapping[str, Any]) -> Dict[str, Any]:
        """H3 + MED #3: Re-run source quiet, verify source workspaces & transcripts did not advance,
        and verify every source git ref still exists with identical SHA on destination before retiring source."""
        qreport = self._run_source_quiet(
            manifest,
            reason=f"ade-transfer {self.cfg.transfer_id} pre-retire",
            dry_run=False,
        )
        _check_quiet_report_blockers(qreport, context="pre-retire quiesce")

        allowed_roots = (Path(self.cfg.source_root),)
        recorded_ws = self._stage_artifact("sync_repo_worktrees", "source_workspace_fingerprints")
        if not isinstance(recorded_ws, dict) or not recorded_ws:
            raise TransferError(
                f"missing Stage 3 source_workspace_fingerprints; refusing source retirement — "
                f"{self._post_drift_recovery_guidance()}"
            )
        for label, expected in sorted(recorded_ws.items()):
            if not isinstance(expected, dict) or not isinstance(expected.get("source_cwd"), str):
                raise TransferError(f"corrupt workspace fingerprint for {label!r}; refusing source retirement")
            src_ws = Path(validate_abs_path(expected["source_cwd"], "source_cwd"))
            current = {
                "source_cwd": str(src_ws),
                **compute_workspace_fingerprint(
                    src_ws,
                    self.policy,
                    git_bin=self.cfg.tools.git_bin,
                    allowed_abs_roots=allowed_roots,
                ),
            }
            if current != expected:
                raise TransferError(
                    f"source workspace {label!r} changed after Stage 3 sync (worktree/HEAD drift detected); "
                    f"refusing source retirement — {self._post_drift_recovery_guidance()}"
                )

        # MED #3: Verify every source git ref exists on destination with identical object hash before retiring!
        workspace_mappings = collect_workspace_mappings(manifest, self.cfg.dest_root)
        src_repos, dst_repos = self._collect_repo_pairs(workspace_mappings)
        refs_verified_repos = 0
        if src_repos:
            verify_head_parity(
                src_repos,
                dst_repos,
                git_bin=self.cfg.tools.git_bin,
                dest_head_reader=self._make_dest_head_reader(),
                dest_tracked_reader=self._make_dest_tracked_reader(),
                check_tracked=True,
            )
            refs_verified_repos = len(src_repos)

        recorded_tx = self._stage_artifact("stage_transcripts_import", "source_transcript_fingerprints")
        checked_tx = 0
        if isinstance(recorded_tx, list):
            for entry in recorded_tx:
                if not isinstance(entry, dict) or not isinstance(entry.get("src_file"), str):
                    continue
                if entry.get("dry_run"):
                    continue
                tx_path = Path(validate_abs_path(entry["src_file"], "source transcript"))
                cur_size, cur_sha = _sha256_file_nofollow(tx_path)
                checked_tx += 1
                if cur_size != entry.get("size") or cur_sha != entry.get("sha256"):
                    raise TransferError(
                        f"source transcript {tx_path} changed after Stage 4 staging "
                        f"(size {entry.get('size')} -> {cur_size}); refusing source retirement — "
                        f"{self._post_drift_recovery_guidance()}"
                    )

        return {
            "quiet_status": str(qreport.get("status", "quiet")),
            "workspaces_checked": len(recorded_ws),
            "refs_verified_repos": refs_verified_repos,
            "transcripts_checked": checked_tx,
            "verified_at": utc_now_iso(),
        }

    def _check_managed_worktree_retirement_safety(
        self,
        manifest: Mapping[str, Any],
    ) -> set[str]:
        """MED #5: Refuse retiring managed worktree sources holding excluded files unless explicitly opted in.

        Returns the set of managed worktree ``source_cwd`` paths.
        """
        sync_art = self._stage_artifact("sync_repo_worktrees", "sync") or {}
        ws_exclusions = sync_art.get("workspace_exclusions") if isinstance(sync_art, dict) else {}
        if not isinstance(ws_exclusions, dict):
            ws_exclusions = {}

        managed_worktree_cwds: set[str] = set()
        workspaces = manifest.get("workspaces") if isinstance(manifest.get("workspaces"), list) else []
        for idx, ws in enumerate(workspaces):
            if not isinstance(ws, dict):
                continue
            src_raw = ws.get("source_cwd") or ws.get("cwd")
            if not isinstance(src_raw, str) or not src_raw:
                continue
            src_cwd = validate_abs_path(src_raw, "source_cwd")
            label = str(ws.get("source_workspace_id") or ws.get("repo") or f"ws-{idx}")

            isolation = str(ws.get("source_isolation") or ws.get("isolation") or "").strip().lower()
            is_managed_wt = isolation == "worktree"

            ws_agents = ws.get("agents") if isinstance(ws.get("agents"), list) else []
            if not is_managed_wt and ws_agents:
                for row in ws_agents:
                    if not isinstance(row, dict):
                        continue
                    aid_raw = row.get("old_agent_id")
                    if not isinstance(aid_raw, str) or not aid_raw.strip():
                        continue
                    info = self._inspect_source_agent(validate_uuid(aid_raw, "old_agent_id"))
                    nested_ws = info.get("workspace") if isinstance(info.get("workspace"), Mapping) else {}
                    agent_iso = str(
                        info.get("source_isolation")
                        or info.get("isolation")
                        or nested_ws.get("isolation")
                        or nested_ws.get("source_isolation")
                        or ""
                    ).strip().lower()
                    if agent_iso == "worktree" or info.get("worktree") is True:
                        is_managed_wt = True
                        break

            if not is_managed_wt:
                continue
            managed_worktree_cwds.add(src_cwd)

            if not ws_agents:
                continue

            exc_rec = ws_exclusions.get(src_cwd)
            if isinstance(exc_rec, Mapping):
                has_excluded = bool(exc_rec.get("has_excluded_files"))
                sample = list(exc_rec.get("excluded_secret_sample") or ()) + list(exc_rec.get("excluded_gitignored_sample") or ())
            else:
                classified = filter_sync_tree(
                    Path(src_cwd),
                    self.policy,
                    git_bin=self.cfg.tools.git_bin,
                    allowed_abs_roots=(Path(self.cfg.source_root),),
                )
                sample = [str(item["path"]) for item in (classified.get("excluded_secret") or ())]
                has_excluded = bool(sample)
                if not has_excluded and (Path(src_cwd) / ".git").exists():
                    ignored_all = _git_ls_ignored_in_repo(Path(src_cwd), git_bin=self.cfg.tools.git_bin)
                    included_set = set(classified.get("included") or ())
                    exc_ign = sorted(p for p in ignored_all if p not in included_set)
                    if exc_ign:
                        has_excluded = True
                        sample = exc_ign[:5]

            if has_excluded and not self.cfg.allow_archive_worktree_with_excluded:
                preview = ", ".join(sample[:5]) or "excluded files"
                raise TransferError(
                    f"refusing to archive managed worktree workspace {label!r} ({src_cwd}) holding excluded file(s) "
                    f"({preview}): archiving a source_isolation=worktree agent may delete the directory and lose "
                    "excluded secrets/ignored files (pass --allow-archive-worktree-with-excluded to override)"
                )
        return managed_worktree_cwds

    def _assert_source_cwds_survive_archive(
        self,
        manifest: Mapping[str, Any],
        managed_worktree_cwds: set[str],
    ) -> None:
        """MED #5: Assert every source_cwd still exists after archiving source agents (unless managed teardown allowed)."""
        workspaces = manifest.get("workspaces") if isinstance(manifest.get("workspaces"), list) else []
        for ws in workspaces:
            if not isinstance(ws, dict):
                continue
            src_raw = ws.get("source_cwd") or ws.get("cwd")
            if not isinstance(src_raw, str) or not src_raw:
                continue
            src_cwd = validate_abs_path(src_raw, "source_cwd")
            if not Path(src_cwd).is_dir():
                if src_cwd in managed_worktree_cwds and self.cfg.allow_archive_worktree_with_excluded:
                    continue
                raise TransferError(
                    f"source_cwd unexpectedly disappeared after archiving source agent(s): {src_cwd!r}"
                )

    def stage_verify_retire_source(self) -> Tuple[str, Dict[str, Any]]:
        rebind_artifacts = self.ledger.get("stages", {}).get("rebind_labels_coord", {}).get("artifacts", {})
        raw_lead_ids = rebind_artifacts.get("lead_ids") or {}
        raw_agent_map = rebind_artifacts.get("agent_map") or {}
        # L2: Re-validate all UUIDs loaded from ledger before passing any to subprocess argv!
        lead_ids: Dict[str, str] = {
            validate_uuid(str(k), "old_lead_id"): validate_uuid(str(v), "new_lead_id")
            for k, v in (raw_lead_ids.items() if isinstance(raw_lead_ids, dict) else ())
        }
        agent_map: Dict[str, str] = {
            validate_uuid(str(k), "old_agent_id"): validate_uuid(str(v), "new_agent_id")
            for k, v in (raw_agent_map.items() if isinstance(raw_agent_map, dict) else ())
        }
        if not agent_map and lead_ids:
            agent_map = dict(lead_ids)
        if not lead_ids and agent_map:
            lead_ids = dict(agent_map)

        if not self.cfg.apply:
            return (
                "dry-run: skipped live ade-lead-of / source freshness / retirement / ade-send-guard verification",
                {"source_retired": False, "verified_destination": False},
            )

        if not lead_ids or not agent_map:
            raise TransferError("no rebound lead_ids/agent_map available for destination verification; refusing source retirement")

        src_srv = self.ledger.get("source_server_id")
        if not isinstance(src_srv, str) or not src_srv:
            raise TransferError("source_server_id unavailable in Stage 6; refusing source retirement")
        source_agent_ids = sorted(set(agent_map.keys()) | set(lead_ids.keys()))
        # M5: Self-archive guard check immediately before any source retirement action.
        self._check_self_archive_guard(source_agent_ids)

        # 6.1 Verify destination live state (ade-lead-of get --json + live destination paseo agent inspect).
        lead_proc = run_tool(
            _command_argv(self.cfg.tools.ade_lead_of, "get", self.cfg.repo, "--json"),
            env=self.cfg.env,
        )
        if lead_proc.returncode != 0:
            err = _sanitize_error_snippet(lead_proc.stderr or lead_proc.stdout)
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

        dest_labels_by_agent: Dict[str, Dict[str, Any]] = {}
        for old_id, new_id in sorted(agent_map.items()):
            dst_info = self._inspect_dest_agent(new_id)
            dst_state = _assess_source_retirement_state(dst_info)
            if dst_state["archived"] or dst_state["status"] not in _LIVE_DEST_STATUSES:
                raise TransferError(
                    f"destination agent {new_id} is not live (archived={dst_state['archived']}, "
                    f"status={dst_state['status']}); refusing source retirement"
                )
            dst_labels = self._read_agent_labels(new_id, dst_info, on_dest=True)
            expected_from = f"{src_srv}:{old_id}"
            if _is_retired_label_set(dst_labels) or dst_labels.get("ade.transferred_from") != expected_from:
                raise TransferError(
                    f"destination agent {new_id} live provenance mismatch (expected ade.transferred_from={expected_from!r}); "
                    "refusing source retirement"
                )
            dest_labels_by_agent[new_id] = dst_labels

        # 6.2 H3 + MED #3: Re-verify source quiescence, workspace/transcript freshness, AND destination refs BEFORE retiring!
        manifest = self._load_manifest()
        freshness_check = self._reverify_source_freshness_before_retire(manifest)

        # 6.2b MED #5: Refuse archiving managed worktree sources holding excluded files unless explicitly opted in.
        managed_worktree_cwds = self._check_managed_worktree_retirement_safety(manifest)

        # 6.3 H1 + M4 + L5: Stamp source transfer/retirement labels and archive/retire source agents + ALWAYS read back!
        retirement_labels_by_agent = {
            old_id: {
                "ade.transferred_to": f"{self.cfg.dest_server_id}:{agent_map[old_id]}",
                "ade.retired_to": agent_map[old_id],
                "ade.retired": "1",
            }
            for old_id in source_agent_ids
        }
        stage6_entry = self.ledger["stages"]["verify_retire_source"]
        prior_stage6_artifacts = dict(stage6_entry.get("artifacts") or {})
        retirement_receipt: Dict[str, Any]
        if self.cfg.tools.retire_cmd:
            retire_payload = {
                "transfer_id": self.cfg.transfer_id,
                "source_host": self.cfg.source_host,
                "source_server_id": src_srv,
                "dest_host": self.cfg.dest_host,
                "dest_server_id": self.cfg.dest_server_id,
                "agent_map": agent_map,
                "retirement_labels": retirement_labels_by_agent,
            }
            rproc = run_tool(
                _command_argv(self.cfg.tools.retire_cmd, "--json"),
                stdin_text=json.dumps(retire_payload),
                env=self.cfg.env,
            )
            if rproc.returncode != 0:
                err = _sanitize_error_snippet(rproc.stderr or rproc.stdout)
                raise TransferError(f"source retirement command failed (exit {rproc.returncode}): {err}")
            rjson = _parse_json_stdout(rproc, "retire-cmd")
            if not isinstance(rjson, dict) or rjson.get("ok") is not True:
                raise TransferError(f"source retirement command returned failure: {rjson}")
            reported_retired = rjson.get("retired")
            if not isinstance(reported_retired, list) or not reported_retired:
                raise TransferError(
                    "source retirement command response must include a non-empty 'retired' list of agent IDs"
                )
            reported_set = {validate_uuid(str(x), "retired agent_id") for x in reported_retired}
            missing_retired = [aid for aid in source_agent_ids if aid not in reported_set]
            if missing_retired:
                raise TransferError(
                    f"source retirement command did not report all transferred agents retired: {missing_retired}"
                )
            # M4: ALWAYS verify actual source archive + retirement labels via source paseo inspect (never skip!).
            all_retired, verified_details, failures, source_labels_by_agent = self._verify_source_agents_retired(
                source_agent_ids,
                agent_map=agent_map,
                dest_server_id=self.cfg.dest_server_id,
            )
            if not all_retired:
                raise TransferError(
                    f"source retirement readback failed after --retire-cmd: {'; '.join(failures)}"
                )
            # MED #5: Assert source_cwd still exists after archiving unless explicitly allowed.
            self._assert_source_cwds_survive_archive(manifest, managed_worktree_cwds)
            retirement_receipt = {
                "method": "retire_cmd",
                "retired_agents": source_agent_ids,
                "response": rjson,
                "source_inventory_checks": verified_details,
            }
        elif self.cfg.retire_via_paseo_archive:
            # L5: Persist per-agent label & archive progress immediately so resume skips completed agents!
            labeled_set = {
                validate_uuid(str(x), "labeled agent_id")
                for x in (prior_stage6_artifacts.get("labeled_agents") or ())
                if isinstance(x, str) and x.strip()
            }
            archived_set = {
                validate_uuid(str(x), "archived agent_id")
                for x in (prior_stage6_artifacts.get("archived_agents") or ())
                if isinstance(x, str) and x.strip()
            }
            for old_id in source_agent_ids:
                new_id = agent_map[old_id]
                if old_id not in labeled_set:
                    self._stamp_source_retirement_labels(old_id, new_id, self.cfg.dest_server_id)
                    labeled_set.add(old_id)
                    stage6_entry["artifacts"] = {
                        **prior_stage6_artifacts,
                        "labeled_agents": sorted(labeled_set),
                        "archived_agents": sorted(archived_set),
                    }
                    self._persist()
                if old_id not in archived_set:
                    pre_state = _assess_source_retirement_state(self._inspect_source_agent(old_id))
                    if not pre_state["retired"]:
                        aproc = run_tool(
                            _command_argv(self.cfg.tools.paseo_bin, "agent", "archive", old_id),
                            env=self.cfg.env,
                        )
                        if aproc.returncode != 0:
                            err = _sanitize_error_snippet(aproc.stderr or aproc.stdout)
                            raise TransferError(f"paseo agent archive failed for {old_id} (exit {aproc.returncode}): {err}")
                    archived_set.add(old_id)
                    stage6_entry["artifacts"] = {
                        **prior_stage6_artifacts,
                        "labeled_agents": sorted(labeled_set),
                        "archived_agents": sorted(archived_set),
                    }
                    self._persist()
            all_retired, verified_details, failures, source_labels_by_agent = self._verify_source_agents_retired(
                source_agent_ids,
                agent_map=agent_map,
                dest_server_id=self.cfg.dest_server_id,
            )
            if not all_retired:
                raise TransferError(
                    f"source retirement readback failed after paseo label+archive: {'; '.join(failures)}"
                )
            # MED #5: Assert source_cwd still exists after archiving unless explicitly allowed.
            self._assert_source_cwds_survive_archive(manifest, managed_worktree_cwds)
            retirement_receipt = {
                "method": "paseo_label_and_archive",
                "labeled_agents": sorted(labeled_set),
                "archived_agents": sorted(archived_set),
                "retired_agents": source_agent_ids,
                "source_inventory_checks": verified_details,
            }
        else:
            all_retired, verified_details, failures, source_labels_by_agent = self._verify_source_agents_retired(
                source_agent_ids,
                agent_map=agent_map,
                dest_server_id=self.cfg.dest_server_id,
            )
            if not all_retired:
                raise TransferError(
                    "refusing to mark source retired: --retire-cmd omitted and source agent(s) are not "
                    f"archived with retirement labels ({'; '.join(failures)}); pass --retire-cmd, "
                    "pass --retire-via-paseo-archive, or stamp labels and archive source agents before resuming"
                )
            retirement_receipt = {
                "method": "verified_already_retired",
                "retired_agents": source_agent_ids,
                "source_inventory_checks": verified_details,
            }

        # 6.4 Verify full live bidirectional proof from both daemons' live inspect labels!
        bidirectional_proof = verify_bidirectional_transfer_proof(
            source_server_id=src_srv,
            dest_server_id=self.cfg.dest_server_id,
            agent_map=agent_map,
            source_labels_by_agent=source_labels_by_agent,
            dest_labels_by_agent=dest_labels_by_agent,
        )

        # 6.5 H1: Post-condition readback via real ade-send-guard verifying redirect to destination!
        guard_checks: List[Dict[str, Any]] = []
        for old_id, expected_new_id in sorted(lead_ids.items()):
            gproc = run_tool(
                _command_argv(self.cfg.tools.ade_send_guard, old_id),
                env=self.cfg.env,
            )
            if gproc.returncode != SEND_GUARD_EXIT_REDIRECT:
                err = _sanitize_error_snippet(gproc.stderr or gproc.stdout)
                raise TransferError(
                    f"ade-send-guard post-retirement redirect check failed for {old_id} (exit {gproc.returncode}): {err}"
                )
            decision = _parse_json_stdout(gproc, "ade-send-guard")
            if not isinstance(decision, dict):
                raise TransferError(f"ade-send-guard returned non-object JSON for {old_id}")
            if decision.get("action") != "redirect":
                raise TransferError(
                    f"ade-send-guard action for {old_id} was {decision.get('action')!r}, expected 'redirect'"
                )
            target_id = str(decision.get("target") or "").lower()
            target_srv = decision.get("target_server_id") or decision.get("server_id")
            if target_id != expected_new_id:
                raise TransferError(
                    f"ade-send-guard target mismatch for {old_id}: expected {expected_new_id!r}, got {target_id!r}"
                )
            if target_srv != self.cfg.dest_server_id:
                raise TransferError(
                    f"ade-send-guard server mismatch for {old_id}: expected {self.cfg.dest_server_id!r}, got {target_srv!r}"
                )
            guard_checks.append({
                "old_agent_id": old_id,
                "target": target_id,
                "target_server_id": target_srv,
                "action": "redirect",
            })

        summary = (
            f"verified ade-lead-of ({resolved_host}/{resolved_server}), re-verified source freshness, "
            f"retired source ({retirement_receipt['method']}), and confirmed {len(guard_checks)} ade-send-guard redirect(s)"
        )
        artifacts = {
            "verified_destination": True,
            "lead_of": {
                "lead": resolved_lead,
                "host": resolved_host,
                "server_id": resolved_server,
                "verified": True,
            },
            "freshness_recheck": freshness_check,
            "source_retired": True,
            "retirement": retirement_receipt,
            "labeled_agents": retirement_receipt.get("labeled_agents", source_agent_ids),
            "archived_agents": retirement_receipt.get("archived_agents", source_agent_ids),
            "bidirectional_proof": bidirectional_proof,
            "send_guard": guard_checks,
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
        # HIGH #1: When entering --apply, NEVER carry dry-run stage artifacts or dry-run checkpoints forward!
        if self.cfg.apply:
            if isinstance(self.ledger.get("checkpoint"), dict) and self.ledger["checkpoint"].get("mode") == "dry-run":
                self.ledger["checkpoint"] = {}
            for st_name in STAGES:
                st_entry = self.ledger["stages"][st_name]
                if st_entry.get("status") == STAGE_STATUS_SKIPPED_DRY_RUN:
                    st_entry["status"] = STAGE_STATUS_PENDING
                    st_entry["artifacts"] = {}
                    st_entry["summary"] = ""
                    st_entry["error"] = None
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
            except Exception as exc:  # noqa: BLE001 - record sanitized failure atomically in ledger before re-raising
                entry["status"] = STAGE_STATUS_FAILED
                entry["finished_at"] = utc_now_iso()
                entry["error"] = _sanitize_error_snippet(str(exc), limit=400)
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
        help="Stamp retirement labels and archive live source agents via `paseo` in Stage 6 when --retire-cmd is omitted",
    )
    parser.add_argument(
        "--allow-nonempty-dest",
        action="store_true",
        help="Explicitly allow copying/rsyncing into a pre-populated destination workspace (pruning destination-only entries in both local and rsync --delete modes)",
    )
    parser.add_argument(
        "--allow-archive-worktree-with-excluded",
        action="store_true",
        help="Explicitly allow archiving a source_isolation=worktree agent whose workspace holds excluded secret/ignored files",
    )
    parser.add_argument(
        "--quiet-timeout",
        type=int,
        default=QUIET_TIMEOUT_S,
        help=f"Timeout in seconds for `ade-tell-all-local quiet` (default: {QUIET_TIMEOUT_S})",
    )
    parser.add_argument("--fleet-config", default=None, help="Path to config/fleet.toml")
    parser.add_argument(
        "--secret-deny-policy",
        default=None,
        help=(
            "Path to config/secret_deny_policy.json (tracked-file checks are a best-effort guardrail; "
            "already-committed content travels in top-level .git/objects)"
        ),
    )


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
    parser.add_argument(
        "--importer-handles-transcripts",
        action="store_true",
        help="Explicit opt-in when --import-cmd handles Claude transcripts and returns transcripts_handled=true",
    )
    parser.add_argument("--sync-mode", choices=("local", "rsync"), default="local", help="Workspace sync transport (default: local)")
    parser.add_argument("--dest-parity-report", type=Path, default=None, help="Pre-collected ade-host-parity JSON report")
    parser.add_argument(
        "--source-proof",
        type=Path,
        default=None,
        help="Deprecated/advisory only (ignored during --apply; live Paseo daemon inspect is authoritative)",
    )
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
    p_plan.add_argument("--write-ledger", action="store_true", help="Initialize a pending ledger in --state-dir (refuses overwrite unless --force)")
    p_plan.add_argument("--force", action="store_true", help="With --write-ledger, back up existing ledger to a 0600 .bak file before replacing")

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

    p_stage_tx = sub.add_parser(
        "stage-transcript",
        help="Atomically place a rewritten private 0600 Claude transcript JSONL from stdin onto the destination host",
    )
    p_stage_tx.add_argument("--dest-claude-dir", type=Path, required=True, help="Destination Claude config directory")
    p_stage_tx.add_argument("--new-slug", required=True, help="Sanitized destination Claude project slug")
    p_stage_tx.add_argument("--session-id", required=True, help="Claude session ID")
    p_stage_tx.add_argument("--json", action="store_true", help="Emit structured JSON output")

    p_check_empty = sub.add_parser(
        "check-dest-empty",
        help="Read-only check verifying destination workspace paths are absent or empty directories",
    )
    p_check_empty.add_argument("--path", action="append", default=[], help="Absolute destination directory path to check")
    p_check_empty.add_argument("--paths-stdin", action="store_true", help="Read JSON {\"paths\": [...]} from stdin")
    p_check_empty.add_argument("--json", action="store_true", help="Emit structured JSON output")

    p_hash_files = sub.add_parser(
        "hash-files",
        help="Read-only O_NOFOLLOW content/symlink hash reader for cross-host parity checks",
    )
    p_hash_files.add_argument("--root", type=Path, required=True, help="Absolute root directory")
    p_hash_files.add_argument("--paths-stdin", action="store_true", help="Read JSON {\"paths\": [...]} relative paths from stdin")
    p_hash_files.add_argument("--json", action="store_true", help="Emit structured JSON output")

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

    quiet_timeout_raw = getattr(args, "quiet_timeout", QUIET_TIMEOUT_S)
    if not isinstance(quiet_timeout_raw, int) or quiet_timeout_raw <= 0:
        raise TransferValidationError(f"--quiet-timeout must be a positive integer, got {quiet_timeout_raw!r}")

    tools = resolve_tool_paths(args, env=env)
    leads = tuple(validate_uuid(x, "--lead") for x in (args.lead or ()))
    caller_agent_id = _capture_caller_agent_id(env)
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
        importer_handles_transcripts=bool(getattr(args, "importer_handles_transcripts", False)),
        allow_nonempty_dest=bool(getattr(args, "allow_nonempty_dest", False)),
        allow_archive_worktree_with_excluded=bool(getattr(args, "allow_archive_worktree_with_excluded", False)),
        quiet_timeout_s=quiet_timeout_raw,
        caller_agent_id=caller_agent_id,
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
        parent_fd, _ = _open_or_create_dir_fd_from_root(p.parent, create=False, label="--mapping-json parent", exc_cls=TransferValidationError)
        try:
            raw_bytes, _ = _read_regular_file_in_dir_fd(parent_fd, p.name, max_bytes=4 * 1024 * 1024, display=str(p), exc_cls=TransferValidationError)
        finally:
            os.close(parent_fd)
        try:
            doc = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TransferValidationError(f"failed to read --mapping-json {p}: {exc}") from exc
    else:
        p = Path(validate_abs_path(str(args.manifest), "--manifest"))
        parent_fd, _ = _open_or_create_dir_fd_from_root(p.parent, create=False, label="--manifest parent", exc_cls=TransferValidationError)
        try:
            raw_bytes, _ = _read_regular_file_in_dir_fd(parent_fd, p.name, max_bytes=4 * 1024 * 1024, display=str(p), exc_cls=TransferValidationError)
        finally:
            os.close(parent_fd)
        try:
            doc = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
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


def _cmd_stage_transcript(args: argparse.Namespace) -> int:
    dest_claude_dir = Path(validate_abs_path(str(args.dest_claude_dir), "--dest-claude-dir"))
    new_slug = str(args.new_slug or "")
    if not _CLAUDE_SLUG_RE.fullmatch(new_slug):
        raise TransferValidationError(f"invalid --new-slug: {new_slug!r}")
    safe_sid = validate_transfer_id(str(args.session_id))
    max_bytes = 64 * 1024 * 1024
    raw = sys.stdin.read(max_bytes + 1)
    encoded = raw.encode("utf-8")
    if len(encoded) > max_bytes:
        raise TransferValidationError(f"transcript on stdin exceeds {max_bytes} byte limit")
    for idx, line in enumerate(raw.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            raise TransferValidationError(f"malformed JSON in staged transcript line {idx}: {exc}") from exc
        if not isinstance(rec, dict):
            raise TransferValidationError(f"staged transcript line {idx} must be a JSON object")

    target_dir = dest_claude_dir / "projects" / new_slug
    target_file = target_dir / f"{safe_sid}.jsonl"
    parent_fd, created_leaf = _open_or_create_dir_fd_from_root(
        target_dir,
        mode=0o700,
        create=True,
        label="destination transcript dir",
        exc_cls=TransferValidationError,
    )
    try:
        if created_leaf:
            os.fchmod(parent_fd, 0o700)
        _atomic_write_bytes_in_dir_fd(
            parent_fd,
            target_file.name,
            encoded,
            mode=0o600,
            display=str(target_file),
            refuse_existing_symlink=True,
            exc_cls=TransferValidationError,
        )
    finally:
        os.close(parent_fd)

    payload = {"ok": True, "dest_file": str(target_file), "bytes": len(encoded)}
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True))
    else:
        print(str(target_file))
    return EXIT_OK


def _cmd_check_dest_empty(args: argparse.Namespace) -> int:
    paths: List[str] = [validate_abs_path(p, "--path") for p in (args.path or ())]
    if args.paths_stdin:
        raw = sys.stdin.read(4 * 1024 * 1024 + 1)
        if len(raw) > 4 * 1024 * 1024:
            raise TransferValidationError("paths JSON on stdin exceeds 4 MiB limit")
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise TransferValidationError(f"invalid paths JSON on stdin: {exc}") from exc
        raw_paths = doc.get("paths") if isinstance(doc, dict) else None
        if not isinstance(raw_paths, list) or not all(isinstance(p, str) and p for p in raw_paths):
            raise TransferValidationError("check-dest-empty stdin JSON must contain a 'paths' list of strings")
        paths.extend(validate_abs_path(p, "path") for p in raw_paths)
    if not paths:
        raise TransferValidationError("check-dest-empty requires --path or --paths-stdin")
    results = [_inspect_local_dest_empty_or_absent(Path(p), label="destination workspace") for p in paths]
    payload = {"ok": all(r["empty"] for r in results), "results": results}
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True))
    else:
        for r in results:
            print(f"{r['path']}: {r['status']} (entries={r['entry_count']})")
    return EXIT_OK


def _cmd_hash_files(args: argparse.Namespace) -> int:
    root = Path(validate_abs_path(str(args.root), "--root"))
    paths: List[str] = []
    if args.paths_stdin:
        raw = sys.stdin.read(4 * 1024 * 1024 + 1)
        if len(raw) > 4 * 1024 * 1024:
            raise TransferValidationError("paths JSON on stdin exceeds 4 MiB limit")
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise TransferValidationError(f"invalid paths JSON on stdin: {exc}") from exc
        raw_paths = doc.get("paths") if isinstance(doc, dict) else None
        if not isinstance(raw_paths, list) or not all(isinstance(p, str) and p for p in raw_paths):
            raise TransferValidationError("hash-files stdin JSON must contain a 'paths' list of strings")
        paths = list(raw_paths)
    entries = hash_relative_entries(root, paths)
    payload = {"ok": True, "root": str(root), "entries": entries}
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True))
    else:
        print(f"hash-files: hashed {len(entries)} entries under {root}")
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

        if args.command == "stage-transcript":
            return _cmd_stage_transcript(args)

        if args.command == "check-dest-empty":
            return _cmd_check_dest_empty(args)

        if args.command == "hash-files":
            return _cmd_hash_files(args)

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
                lpath = ledger_path_for(cfg.state_dir, cfg.transfer_id)
                with transfer_lock_for_ledger(lpath):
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
                    backup_path = create_new_ledger(lpath, ledger, force=bool(getattr(args, "force", False)))
                    plan["ledger_path"] = str(lpath)
                    if backup_path is not None:
                        plan["backup_path"] = str(backup_path)
            if args.json:
                print(json.dumps(plan, indent=2, sort_keys=True, ensure_ascii=True))
            else:
                print(_format_plan_human(plan))
            return EXIT_OK

        # command == "run"
        # L3: Acquire flock derived from the resolved ledger path FIRST, BEFORE calling load_ledger!
        apply_mode = bool(args.apply)
        if args.ledger is not None:
            lpath = Path(validate_abs_path(str(args.ledger), "--ledger"))
            with transfer_lock_for_ledger(lpath):
                existing_ledger = load_ledger(lpath)
                if args.state_dir is None:
                    args.state_dir = lpath.parent
                cfg = _resolve_config_from_args(args, existing_ledger=existing_ledger, apply=apply_mode, env=env)
                controller = TransferController(cfg, lpath, existing_ledger)
                result = controller.run_all()
        elif args.resume:
            sdir = args.state_dir if args.state_dir is not None else default_state_dir(env)
            lpath = ledger_path_for(sdir, args.resume)
            with transfer_lock_for_ledger(lpath):
                existing_ledger = load_ledger(lpath)
                cfg = _resolve_config_from_args(args, existing_ledger=existing_ledger, apply=apply_mode, env=env)
                controller = TransferController(cfg, lpath, existing_ledger)
                result = controller.run_all()
        else:
            cfg = _resolve_config_from_args(args, existing_ledger=None, apply=apply_mode, env=env)
            lpath = ledger_path_for(cfg.state_dir, cfg.transfer_id)
            with transfer_lock_for_ledger(lpath):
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
                create_new_ledger(lpath, ledger, force=False)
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
