"""Item-24 signed agent-message and operator-approval core (Phase 0).

Implements docs/signed-agent-message.md:
- Strict UTF-8 (no BOM, no replacement) + RFC 8785 JCS integer-only profile
- Domain-separated Ed25519 signing/verification via trusted Node 22+ lib/ade-sign/cli.js
  (no ambient PATH fallback; fixed public error mapping)
- Split key registry serialized by per-store authoritative flock files:
  static TOML (~/.config/djbclark-ade/sign-keys.toml) +
  dynamic SQLite session registry (~/.local/state/djbclark-ade/sign-keys/session-keys.sqlite)
- Shared host-local SQLite WAL replay + single-use spent-approval + durable audit store
- Fail-closed payload-free JSONL audit mirror (~/.local/state/djbclark-ade/sign-audit/verify.jsonl)
"""

from __future__ import annotations

import contextlib
import copy
import datetime as dt
import fcntl
import glob
import hashlib
import hmac
import json
import os
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile
import tomllib
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
SIGN_CLI_JS = REPO_ROOT / "lib" / "ade-sign" / "cli.js"

MSG_TYPE = "ade-agent-message"
APPROVAL_TYPE = "ade-operator-approval"
FLEET_EXEC_TYPE = "ade-fleet-exec"
CLIP_TYPE = "ade-clip"
CONTRACT_VERSION = 1
ALLOWED_ALGS = ("ed25519",)
ALLOWED_PROVENANCE = ("mac-local", "cloud", "operator", "relay")
ALLOWED_OWNER_TYPES = ("agent", "operator")
ALLOWED_KINDS = ("live", "report")

MAX_SAFE_INT = (1 << 53) - 1
MAX_DEPTH = 64
DEFAULT_SKEW_SEC = 60
MAX_SKEW_SEC = 3600
MIN_REPLAY_RETENTION_SEC = 90000  # 25 hours
MAX_STDIN_BYTES = 1024 * 1024  # 1 MiB bounded CLI stdin cap
MIN_NODE_MAJOR = 22
NODE_TIMEOUT_SEC = 30

KEY_ID_RE = re.compile(r"[A-Za-z0-9._:-]{1,128}")
NONCE_RE = re.compile(r"[A-Za-z0-9._:-]{8,128}")
ISO_UTC_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
ID_STR_RE = re.compile(r"[^\x00-\x1f\x7f]{1,200}")
ACTION_TYPE_RE = re.compile(r"[A-Za-z0-9._:/-]{1,128}")
SIG_B64_RE = re.compile(r"[A-Za-z0-9+/]{85}[AQgw]==")

# (default_ttl_sec, max_ttl_sec) per (provenance, kind)
TTL_LIMITS: dict[tuple[str, str], tuple[int, int]] = {
    ("operator", "live"): (300, 900),
    ("operator", "report"): (300, 900),
    ("cloud", "live"): (600, 3600),
    ("cloud", "report"): (43200, 86400),
    ("mac-local", "live"): (600, 86400),
    ("mac-local", "report"): (600, 86400),
    ("relay", "live"): (600, 3600),
    ("relay", "report"): (600, 3600),
}

APPROVAL_DEFAULT_TTL_SEC = 300
APPROVAL_MAX_TTL_SEC = 900

MSG_ALLOWED_KEYS = frozenset(
    {
        "type",
        "v",
        "alg",
        "from",
        "provenance",
        "kind",
        "to",
        "iat",
        "exp",
        "nonce",
        "payload_hash",
        "payload",
        "sig",
    }
)
MSG_REQUIRED_KEYS = frozenset(
    {
        "type",
        "v",
        "alg",
        "from",
        "provenance",
        "to",
        "iat",
        "exp",
        "nonce",
        "payload_hash",
        "payload",
        "sig",
    }
)
APPROVAL_KEYS = frozenset(
    {
        "type",
        "v",
        "alg",
        "key_id",
        "action_type",
        "action_digest",
        "iat",
        "exp",
        "nonce",
        "sig",
    }
)

TRUSTED_NODE_PATHS = (
    "/opt/homebrew/bin/node",
    "/usr/local/bin/node",
    "/usr/bin/node",
    "/run/current-system/sw/bin/node",
)
TRUSTED_HOSTED_NODE_GLOBS = (
    "/opt/hostedtoolcache/node/*/x64/bin/node",
    "/opt/hostedtoolcache/node/*/arm64/bin/node",
)

_NODE_ERROR_REASONS: dict[str, tuple[str, str]] = {
    "parse": ("version", "invalid JSON input"),
    "canonicalize": ("version", "canonicalization failed"),
    "key": ("key", "cryptographic key rejected"),
    "version": ("version", "unsupported signed object type"),
    "signature": ("signature", "cryptographic operation failed"),
    "usage": ("signature", "invalid cryptographic core invocation"),
}


class SignError(Exception):
    def __init__(self, failure_class: str, message: str) -> None:
        super().__init__(message)
        self.failure_class = failure_class
        self.message = message


@dataclass(frozen=True)
class KeyRecord:
    key_id: str
    public_key: str
    owner_type: str
    owner_id: str
    provenance: str
    created: str
    expires: str
    revoked: bool
    source: str  # "static" | "session"


# ---------------------------------------------------------------------------
# Paths, strict UTF-8, & fail-closed ancestor/filesystem helpers
# ---------------------------------------------------------------------------


def default_static_keys_path() -> Path:
    env = os.environ.get("ADE_SIGN_KEYS_TOML", "").strip()
    if env:
        return Path(env)
    return Path.home() / ".config" / "djbclark-ade" / "signing" / "sign-keys.toml"


def read_bounded_stdin(max_bytes: int = MAX_STDIN_BYTES) -> str:
    """Read strict UTF-8 stdin up to max_bytes + 1 so oversized streams fail closed without OOM."""
    data = sys.stdin.buffer.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise SignError("version", "input exceeds maximum allowed size")
    return decode_strict_utf8(data)


def default_session_keys_db() -> Path:
    env = os.environ.get("ADE_SIGN_SESSION_KEYS_DB", "").strip()
    if env:
        return Path(env)
    return Path.home() / ".local" / "state" / "djbclark-ade" / "sign-keys" / "session-keys.sqlite"


def default_replay_db() -> Path:
    env = os.environ.get("ADE_SIGN_REPLAY_DB", "").strip()
    if env:
        return Path(env)
    return Path.home() / ".local" / "state" / "djbclark-ade" / "sign-replay" / "replay.sqlite"


def default_audit_log() -> Path:
    env = os.environ.get("ADE_SIGN_AUDIT_LOG", "").strip()
    if env:
        return Path(env)
    return Path.home() / ".local" / "state" / "djbclark-ade" / "sign-audit" / "verify.jsonl"


def decode_strict_utf8(raw_bytes: bytes) -> str:
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise SignError("version", "UTF-8 BOM rejected")
    try:
        return raw_bytes.decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        raise SignError("version", "invalid UTF-8 byte sequence") from exc


_MACOS_OS_SYMLINKS: dict[str, str] = {
    "/var": "/private/var",
    "/tmp": "/private/tmp",
    "/etc": "/private/etc",
}


def _check_dir_stat(st: os.stat_result, *, euid: int, failure_class: str) -> None:
    if not stat.S_ISDIR(st.st_mode):
        raise SignError(failure_class, "ancestor path component is not a directory")
    if st.st_uid not in (0, euid):
        raise SignError(failure_class, "ancestor directory owner untrusted")
    mode = stat.S_IMODE(st.st_mode)
    if (mode & 0o022) != 0 and not (bool(mode & stat.S_ISVTX) and st.st_uid == 0):
        raise SignError(failure_class, "ancestor directory is group/world writable")


def _validate_ancestors(target: Path, *, failure_class: str, allow_missing_tail: bool = False) -> None:
    """Validate every existing ancestor component from root down to target.parent.

    Rejects '..' path components, user-owned or non-OS intermediate symlinks, and
    non-sticky group/world-writable directories. On macOS, permits only the exact
    root-owned OS symlinks (/var -> /private/var, /tmp -> /private/tmp, /etc -> /private/etc)
    and validates their resolved target chain as well.
    """
    if ".." in target.parts:
        raise SignError(failure_class, "parent traversal component '..' rejected")
    euid = os.geteuid()
    abs_path = Path(os.path.abspath(str(target)))
    ancestors = list(reversed(abs_path.parents))
    for anc in ancestors:
        try:
            st = os.lstat(anc)
        except FileNotFoundError as exc:
            if allow_missing_tail:
                break
            raise SignError(failure_class, "ancestor directory missing") from exc
        except OSError as exc:
            raise SignError(failure_class, "ancestor directory unreadable") from exc

        if stat.S_ISLNK(st.st_mode):
            expected_target = _MACOS_OS_SYMLINKS.get(str(anc)) if sys.platform == "darwin" else None
            if expected_target is None or st.st_uid != 0:
                raise SignError(failure_class, "untrusted intermediate symlink rejected")
            resolved = os.path.realpath(anc)
            if resolved != expected_target:
                raise SignError(failure_class, "unexpected OS symlink target rejected")
            resolved_path = Path(resolved)
            for r_anc in [*reversed(resolved_path.parents), resolved_path]:
                try:
                    rst = os.lstat(r_anc)
                except OSError as exc:
                    raise SignError(failure_class, "resolved OS symlink target unreadable") from exc
                if stat.S_ISLNK(rst.st_mode):
                    raise SignError(failure_class, "chained symlink rejected")
                _check_dir_stat(rst, euid=euid, failure_class=failure_class)
            continue

        _check_dir_stat(st, euid=euid, failure_class=failure_class)


def _ensure_trusted_dir(path: Path, failure_class: str = "key") -> Path:
    """Ensure a non-symlink, owner-only (0700) state directory under trusted ancestors."""
    if ".." in path.parts:
        raise SignError(failure_class, "parent traversal component '..' rejected")
    euid = os.geteuid()
    abs_dir = Path(os.path.abspath(str(path)))
    _validate_ancestors(abs_dir, failure_class=failure_class, allow_missing_tail=True)

    # Create any missing tail components strictly with mode 0700
    missing: list[Path] = []
    cur = abs_dir
    while True:
        try:
            os.lstat(cur)
            break
        except FileNotFoundError:
            missing.append(cur)
            if cur.parent == cur:
                raise SignError(failure_class, "cannot locate filesystem root") from None
            cur = cur.parent
        except OSError as exc:
            raise SignError(failure_class, "state directory stat failed") from exc

    for to_create in reversed(missing):
        try:
            os.mkdir(to_create, 0o700)
            os.chmod(to_create, 0o700)
        except FileExistsError:
            pass
        except OSError as exc:
            raise SignError(failure_class, "state directory creation failed") from exc

    # Re-validate all ancestors now that the chain exists
    _validate_ancestors(abs_dir, failure_class=failure_class, allow_missing_tail=False)

    try:
        st = os.lstat(abs_dir)
    except OSError as exc:
        raise SignError(failure_class, "state directory unavailable") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise SignError(failure_class, "state directory must be a non-symlink directory")
    if st.st_uid != euid:
        raise SignError(failure_class, "state directory owner mismatch")
    if (stat.S_IMODE(st.st_mode) & 0o077) != 0:
        raise SignError(failure_class, "state directory permissions too broad")
    return Path(os.path.realpath(abs_dir))


def _validate_existing_private_file(path: Path, failure_class: str) -> None:
    """Verify an existing file is a non-symlink regular file owned by euid with 0600-subset mode."""
    euid = os.geteuid()
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise SignError(failure_class, "state file stat failed") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise SignError(failure_class, "state file must be a regular non-symlink file")
    if st.st_uid != euid:
        raise SignError(failure_class, "state file owner mismatch")
    if (stat.S_IMODE(st.st_mode) & 0o077) != 0:
        raise SignError(failure_class, "state file permissions too broad")


def _resolve_trusted_file(path: Path, *, failure_class: str = "key") -> tuple[Path, Path]:
    """Validate no traversal components and resolve a leaf file inside a trusted 0700 directory."""
    if ".." in path.parts or not path.name or path.name in (".", ".."):
        raise SignError(failure_class, "unsafe file path rejected")
    trusted_dir = _ensure_trusted_dir(path.parent, failure_class=failure_class)
    return trusted_dir, trusted_dir / path.name


def _read_regular_nofollow(
    path: Path,
    *,
    require_private_mode: bool = False,
    require_owner: bool = False,
    require_trusted_ancestors: bool = False,
    failure_class: str = "key",
) -> str:
    open_target = path
    if require_trusted_ancestors:
        _, open_target = _resolve_trusted_file(path, failure_class=failure_class)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(open_target), flags)
    except OSError as exc:
        raise SignError(failure_class, "failed to open regular file") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SignError(failure_class, "path is not a regular file")
        if require_owner and st.st_uid != os.geteuid():
            raise SignError(failure_class, "file owner mismatch")
        if require_private_mode and (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            raise SignError(failure_class, "file permissions too broad")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read()
        return decode_strict_utf8(data)
    finally:
        if fd >= 0:
            os.close(fd)


def _atomic_write_private(path: Path, text: str, *, failure_class: str = "key") -> None:
    trusted_dir, real_target = _resolve_trusted_file(path, failure_class=failure_class)
    _validate_existing_private_file(real_target, failure_class=failure_class)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{real_target.name}.", dir=str(trusted_dir))
    try:
        os.chmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, real_target)
    except Exception:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _create_exclusive_private(path: Path, text: str, *, failure_class: str = "key") -> None:
    """Create a brand-new 0600 regular file without clobbering any existing entry."""
    _, real_target = _resolve_trusted_file(path, failure_class=failure_class)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(real_target), flags, 0o600)
    except FileExistsError as exc:
        raise SignError(failure_class, "refusing to overwrite existing file") from exc
    except OSError as exc:
        raise SignError(failure_class, "failed to create private file") from exc
    try:
        os.chmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
    except Exception:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(real_target)
        except OSError:
            pass
        raise


def _prepare_sqlite_file(db_path: Path, *, failure_class: str) -> Path:
    """Validate trusted directory + sidecars and pre-create DB 0600 without mutating process umask."""
    _, real_db = _resolve_trusted_file(db_path, failure_class=failure_class)
    for suffix in ("", "-wal", "-shm"):
        _validate_existing_private_file(Path(str(real_db) + suffix), failure_class=failure_class)
    if not real_db.exists():
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(real_db), flags, 0o600)
            try:
                os.chmod(fd, 0o600)
            finally:
                os.close(fd)
        except FileExistsError:
            _validate_existing_private_file(real_db, failure_class=failure_class)
        except OSError as exc:
            raise SignError(failure_class, "failed to create sqlite database") from exc
    return real_db


def _harden_sqlite_sidecars(real_db: Path, *, failure_class: str) -> None:
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(real_db) + suffix)
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise SignError(failure_class, "sqlite sidecar stat failed") from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            raise SignError(failure_class, "sqlite sidecar unsafe")
        if (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            try:
                os.chmod(p, 0o600)
            except OSError as exc:
                raise SignError(failure_class, "sqlite sidecar chmod failed") from exc


@contextlib.contextmanager
def _acquire_store_locks(static_path: Path, session_db: Path) -> Iterator[None]:
    """Acquire authoritative per-store flock files ordered strictly by filesystem (st_dev, st_ino).

    Deduplicates and orders by (st_dev, st_ino) rather than path text so case-insensitive
    volumes (macOS APFS) cannot deadlock when two callers use different case aliases.
    """
    static_dir, static_target = _resolve_trusted_file(static_path, failure_class="key")
    session_dir, session_target = _resolve_trusted_file(session_db, failure_class="key")
    candidates = [
        static_dir / f"{static_target.name}.lock",
        session_dir / f"{session_target.name}.lock",
    ]
    opened: dict[tuple[int, int], int] = {}
    locked_fds: list[int] = []
    try:
        for lp in candidates:
            _validate_existing_private_file(lp, failure_class="key")
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(str(lp), flags, 0o600)
            except OSError as exc:
                raise SignError("key", "registry lock unavailable") from exc
            try:
                os.chmod(fd, 0o600)
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & 0o077) != 0:
                    raise SignError("key", "registry lock file unsafe")
            except Exception:
                os.close(fd)
                raise
            dev_ino = (st.st_dev, st.st_ino)
            if dev_ino in opened:
                os.close(fd)
            else:
                opened[dev_ino] = fd

        for dev_ino in sorted(opened.keys()):
            fd = opened[dev_ino]
            fcntl.flock(fd, fcntl.LOCK_EX)
            locked_fds.append(fd)
        yield
    finally:
        for fd in reversed(locked_fds):
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        for fd in opened.values():
            try:
                os.close(fd)
            except OSError:
                pass


def _safe_meta(val: Any, max_len: int) -> str | None:
    if not isinstance(val, str) or len(val) > max_len:
        return None
    if not KEY_ID_RE.fullmatch(val):
        return None
    return val


def preflight_audit(audit_path: Path) -> Path:
    """Verify the audit log path can be opened safely for append before committing state."""
    _, real_audit = _resolve_trusted_file(audit_path, failure_class="audit")
    _validate_existing_private_file(real_audit, failure_class="audit")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(real_audit), flags, 0o600)
    except OSError as exc:
        raise SignError("audit", "audit log unavailable") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            raise SignError("audit", "audit log file unsafe")
    finally:
        os.close(fd)
    return real_audit


def append_audit(
    audit_path: Path,
    *,
    op: str,
    ok: bool,
    failure_class: str | None,
    claimed_key_id: str | None = None,
    claimed_provenance: str | None = None,
    verified_key_id: str | None = None,
    verified_provenance: str | None = None,
    nonce: str | None = None,
    receiver_scope: str | None = None,
) -> None:
    """Write strictly payload-free metadata to the protected verification audit log."""
    real_audit = preflight_audit(audit_path)
    row = {
        "ts": format_utc(int(dt.datetime.now(dt.timezone.utc).timestamp())),
        "op": op,
        "ok": ok,
        "failure_class": failure_class,
        "claimed_key_id": _safe_meta(claimed_key_id, 128),
        "claimed_provenance": claimed_provenance if claimed_provenance in ALLOWED_PROVENANCE else None,
        "verified_key_id": _safe_meta(verified_key_id, 128),
        "verified_provenance": verified_provenance if verified_provenance in ALLOWED_PROVENANCE else None,
        "nonce": _safe_meta(nonce, 128),
        "receiver_scope": _safe_meta(receiver_scope, 128),
    }
    payload = (json.dumps(row, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(real_audit), flags, 0o600)
    except OSError as exc:
        raise SignError("audit", "audit log unavailable") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            raise SignError("audit", "audit log file unsafe")
        view = memoryview(payload)
        written = 0
        while written < len(payload):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise SignError("audit", "short write to audit log")
            written += n
        os.fsync(fd)
    except SignError:
        raise
    except OSError as exc:
        raise SignError("audit", "audit log write failed") from exc
    finally:
        os.close(fd)


# ---------------------------------------------------------------------------
# Strict RFC 8785 integer-only JCS (Python parity with lib/ade-sign/index.js)
# ---------------------------------------------------------------------------


def _check_no_lone_surrogates(s: str) -> None:
    try:
        s.encode("utf-8", "strict")
    except UnicodeEncodeError as exc:
        raise SignError("version", "lone UTF-16 surrogate rejected") from exc


def _check_depth(val: Any, depth: int = 0, *, max_depth: int = MAX_DEPTH) -> None:
    if depth > max_depth:
        raise SignError("version", "nesting depth exceeded")
    if isinstance(val, dict):
        for k, v in val.items():
            _check_no_lone_surrogates(k)
            _check_depth(v, depth + 1, max_depth=max_depth)
    elif isinstance(val, list):
        for item in val:
            _check_depth(item, depth + 1, max_depth=max_depth)
    elif isinstance(val, str):
        _check_no_lone_surrogates(val)


def parse_strict_json(raw: str, *, max_depth: int = MAX_DEPTH) -> Any:
    if not isinstance(raw, str):
        raise SignError("version", "input must be a string")
    if raw.startswith("\ufeff"):
        raise SignError("version", "UTF-8 BOM rejected")

    def reject_float(_tok: str) -> Any:
        raise SignError("version", "non-integer number rejected by JCS profile")

    def parse_safe_int(tok: str) -> int:
        if tok == "-0":
            raise SignError("version", "negative zero rejected")
        val = int(tok)
        if val < -MAX_SAFE_INT or val > MAX_SAFE_INT:
            raise SignError("version", "integer outside IEEE-754 safe integer range")
        return val

    def reject_constant(_tok: str) -> Any:
        raise SignError("version", "non-JSON constant rejected")

    def no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise SignError("version", "duplicate object key rejected")
            out[k] = v
        return out

    try:
        val = json.loads(
            raw,
            parse_float=reject_float,
            parse_int=parse_safe_int,
            parse_constant=reject_constant,
            object_pairs_hook=no_dup_pairs,
        )
    except SignError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise SignError("version", "invalid JSON input") from exc

    _check_depth(val, 0, max_depth=max_depth)
    return val


def canonicalize_jcs(value: Any, depth: int = 0) -> str:
    if depth > MAX_DEPTH:
        raise SignError("version", "nesting depth exceeded")
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if value < -MAX_SAFE_INT or value > MAX_SAFE_INT:
            raise SignError("version", "integer outside IEEE-754 safe integer range")
        return str(value)
    if isinstance(value, float):
        raise SignError("version", "floating-point number rejected by JCS profile")
    if isinstance(value, str):
        _check_no_lone_surrogates(value)
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(canonicalize_jcs(item, depth + 1) for item in value) + "]"
    if isinstance(value, dict):
        items: list[str] = []
        for k in sorted(value.keys(), key=lambda s: s.encode("utf-16-be")):
            if not isinstance(k, str):
                raise SignError("version", "object key must be a string")
            _check_no_lone_surrogates(k)
            items.append(
                f"{json.dumps(k, ensure_ascii=False)}:{canonicalize_jcs(value[k], depth + 1)}"
            )
        return "{" + ",".join(items) + "}"
    raise SignError("version", "unsupported JSON value type")


def sha256_digest(canonical: str) -> str:
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Timestamps
# ---------------------------------------------------------------------------


def parse_utc(ts: Any) -> int:
    if not isinstance(ts, str) or not ISO_UTC_RE.fullmatch(ts):
        raise SignError("expiry", "timestamp must be UTC ISO-8601 YYYY-MM-DDTHH:MM:SSZ")
    try:
        parsed = dt.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    except ValueError as exc:
        raise SignError("expiry", "invalid UTC timestamp") from exc
    return int(parsed.timestamp())


def format_utc(epoch: int) -> str:
    return dt.datetime.fromtimestamp(int(epoch), tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Trusted Node Ed25519 bridge (NO ambient PATH fallback)
# ---------------------------------------------------------------------------


_HOMEBREW_ROOT = Path("/opt/homebrew")
_NIX_STORE_ROOT = Path("/nix/store")


def _is_macos_homebrew_admin_dir(anc: Path, ast: os.stat_result) -> bool:
    """Narrow exception: macOS Homebrew /opt/homebrew subtree owned by user/root with admin group (gid 80)."""
    if sys.platform != "darwin" or ast.st_gid != 80:
        return False
    return anc == _HOMEBREW_ROOT or _HOMEBREW_ROOT in anc.parents


def _is_nix_store_dir(anc: Path, ast: os.stat_result) -> bool:
    """Narrow exception: root-owned sticky /nix/store directory (01775 root:nixbld) on Nix/NixOS hosts."""
    return (
        anc == _NIX_STORE_ROOT
        and ast.st_uid == 0
        and (stat.S_IMODE(ast.st_mode) & stat.S_ISVTX) != 0
        and (stat.S_IMODE(ast.st_mode) & 0o002) == 0
    )


def _is_trusted_executable(candidate: str) -> str | None:
    euid = os.geteuid()
    try:
        real = Path(os.path.realpath(candidate))
        st = os.stat(real)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    if not os.access(str(real), os.X_OK):
        return None
    if (stat.S_IMODE(st.st_mode) & 0o022) != 0:
        return None
    if st.st_uid not in (0, euid):
        return None
    # Reject all group/world-writable ancestors by default; allow only macOS Homebrew /opt/homebrew admin (gid 80).
    for anc in reversed(real.parents):
        try:
            ast = os.lstat(anc)
        except OSError:
            return None
        if stat.S_ISLNK(ast.st_mode):
            return None
        if not stat.S_ISDIR(ast.st_mode) or ast.st_uid not in (0, euid):
            return None
        amode = stat.S_IMODE(ast.st_mode)
        if (amode & 0o002) != 0:
            return None
        if (amode & 0o020) != 0 and not (
            _is_macos_homebrew_admin_dir(anc, ast) or _is_nix_store_dir(anc, ast)
        ):
            return None
    return str(real)


_NODE_VERSION_CACHE: dict[str, bool] = {}


def _node_meets_min_version(node_bin: str) -> bool:
    cached = _NODE_VERSION_CACHE.get(node_bin)
    if cached is not None:
        return cached
    try:
        proc = subprocess.run(
            [node_bin, "-p", "process.versions.node"],
            capture_output=True,
            text=True,
            timeout=5,
            env={"HOME": os.environ.get("HOME", "")},
            check=False,
        )
        ok = False
        if proc.returncode == 0:
            major_str = proc.stdout.strip().split(".", 1)[0]
            ok = major_str.isdigit() and int(major_str) >= MIN_NODE_MAJOR
    except (OSError, subprocess.TimeoutExpired):
        ok = False
    _NODE_VERSION_CACHE[node_bin] = ok
    return ok


def resolve_trusted_node() -> str:
    """Resolve Node >= 22 from explicit ADE_SIGN_NODE_BIN or fixed system paths (never ambient PATH)."""
    explicit = os.environ.get("ADE_SIGN_NODE_BIN", "").strip()
    if explicit:
        resolved = _is_trusted_executable(explicit)
        if resolved is None:
            raise SignError("signature", "ADE_SIGN_NODE_BIN is not a trusted executable")
        if not _node_meets_min_version(resolved):
            raise SignError("signature", f"ADE_SIGN_NODE_BIN must be Node >= {MIN_NODE_MAJOR}")
        return resolved

    candidates: list[str] = list(TRUSTED_NODE_PATHS)
    for pattern in TRUSTED_HOSTED_NODE_GLOBS:
        candidates.extend(sorted(glob.glob(pattern), reverse=True))

    for path in candidates:
        resolved = _is_trusted_executable(path)
        if resolved is not None and _node_meets_min_version(resolved):
            return resolved
    raise SignError("signature", f"no trusted node >= {MIN_NODE_MAJOR} executable found; set ADE_SIGN_NODE_BIN")


def _run_node_core(
    op: str,
    stdin_text: str = "",
    *,
    private_key_pem: str | None = None,
) -> dict[str, Any]:
    if not SIGN_CLI_JS.is_file():
        raise SignError("key", "signing core script missing")
    node_bin = resolve_trusted_node()
    env = {"HOME": os.environ.get("HOME", "")}
    if private_key_pem is not None:
        if op != "sign":
            raise SignError("key", "private key only permitted for sign operation")
        env["ADE_SIGN_PRIVATE_KEY_PEM"] = private_key_pem
    try:
        proc = subprocess.run(
            [node_bin, str(SIGN_CLI_JS), op],
            input=stdin_text.encode("utf-8"),
            capture_output=True,
            timeout=NODE_TIMEOUT_SEC,
            env=env,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SignError("signature", "node signing core execution failed") from exc
    raw_out = proc.stdout.strip()
    if not raw_out:
        raise SignError("signature", "node signing core returned empty output")
    try:
        text_out = decode_strict_utf8(raw_out)
        data = json.loads(text_out)
    except (SignError, json.JSONDecodeError) as exc:
        raise SignError("signature", "node signing core returned malformed JSON") from exc
    if not isinstance(data, dict) or type(data.get("ok")) is not bool:
        raise SignError("signature", "node signing core returned malformed envelope")
    if proc.returncode != 0 or data["ok"] is not True:
        raw_code = data.get("error_code")
        mapped_cls, mapped_msg = _NODE_ERROR_REASONS.get(
            str(raw_code), ("signature", "cryptographic core rejected input")
        )
        raise SignError(mapped_cls, mapped_msg)
    return data


def generate_keypair() -> dict[str, str]:
    res = _run_node_core("keygen")
    for field in ("public_key_pem", "private_key_pem", "public_key_b64"):
        if not isinstance(res.get(field), str) or not res[field]:
            raise SignError("key", "keygen returned malformed output")
    return {
        "public_key_pem": res["public_key_pem"],
        "private_key_pem": res["private_key_pem"],
        "public_key_b64": res["public_key_b64"],
    }


def _normalize_public_key_pem(pub_text: str) -> str:
    if not isinstance(pub_text, str) or not pub_text.strip():
        raise SignError("key", "public key is empty")
    if "PRIVATE KEY" in pub_text:
        raise SignError("key", "private key material refused in public key registry")
    req = canonicalize_jcs({"public_key": pub_text.strip()})
    res = _run_node_core("normalize-pubkey", req)
    canonical_pem = res.get("public_key_pem")
    if not isinstance(canonical_pem, str) or not canonical_pem.startswith("-----BEGIN PUBLIC KEY-----"):
        raise SignError("key", "invalid SPKI PEM public key")
    return canonical_pem


# ---------------------------------------------------------------------------
# Split Key Registry (Static TOML + Dynamic SQLite, per-store flock-serialized)
# ---------------------------------------------------------------------------


def _validate_key_fields(
    *,
    key_id: str,
    owner_type: str,
    owner_id: str,
    provenance: str,
    created: str,
    expires: str,
    revoked: bool,
    source: str,
) -> None:
    if not isinstance(key_id, str) or not KEY_ID_RE.fullmatch(key_id):
        raise SignError("key", "invalid key_id")
    if owner_type not in ALLOWED_OWNER_TYPES:
        raise SignError("key", "invalid owner_type")
    if not isinstance(owner_id, str) or not ID_STR_RE.fullmatch(owner_id):
        raise SignError("key", "invalid owner_id")
    if provenance not in ALLOWED_PROVENANCE:
        raise SignError("key", "invalid provenance")
    if source == "session" and (provenance == "operator" or owner_type == "operator"):
        raise SignError("key", "operator keys are forbidden in dynamic session-keys registry")
    if provenance == "operator" and owner_type != "operator":
        raise SignError("key", "operator provenance requires owner_type='operator'")
    if owner_type == "operator" and provenance != "operator":
        raise SignError("key", "owner_type='operator' requires provenance='operator'")
    c_ts = parse_utc(created)
    e_ts = parse_utc(expires)
    if e_ts <= c_ts:
        raise SignError("key", "key expires must be after created")
    if type(revoked) is not bool:
        raise SignError("key", "revoked must be boolean")


def _toml_quote(val: str) -> str:
    """Serialize a TOML basic string safely, escaping control characters and DEL (0x7f)."""
    encoded = json.dumps(val, ensure_ascii=False)
    return encoded.replace("\x7f", "\\u007f")


def load_static_registry(path: Path) -> dict[str, KeyRecord]:
    if not path.exists() and not path.is_symlink():
        return {}
    raw = _read_regular_nofollow(
        path,
        require_private_mode=True,
        require_owner=True,
        require_trusted_ancestors=True,
        failure_class="key",
    )
    try:
        doc = tomllib.loads(raw)
    except tomllib.TOMLDecodeError as exc:
        raise SignError("key", "malformed static key registry") from exc
    keys_table = doc.get("keys", {})
    if not isinstance(keys_table, dict):
        raise SignError("key", "static key registry [keys] must be a table")
    out: dict[str, KeyRecord] = {}
    for key_id, entry in keys_table.items():
        if not isinstance(entry, dict):
            raise SignError("key", "malformed static key entry")
        rev_raw = entry.get("revoked", False)
        if type(rev_raw) is not bool:
            raise SignError("key", "revoked must be boolean")
        pub_raw = entry.get("public_key", "")
        if not isinstance(pub_raw, str) or not pub_raw.strip() or "PRIVATE KEY" in pub_raw:
            raise SignError("key", "invalid public_key in static registry")
        rec = KeyRecord(
            key_id=str(key_id),
            public_key=pub_raw.strip() + "\n",
            owner_type=str(entry.get("owner_type", "")),
            owner_id=str(entry.get("owner_id", "")),
            provenance=str(entry.get("provenance", "")),
            created=str(entry.get("created", "")),
            expires=str(entry.get("expires", "")),
            revoked=rev_raw,
            source="static",
        )
        _validate_key_fields(
            key_id=rec.key_id,
            owner_type=rec.owner_type,
            owner_id=rec.owner_id,
            provenance=rec.provenance,
            created=rec.created,
            expires=rec.expires,
            revoked=rec.revoked,
            source="static",
        )
        out[rec.key_id] = rec
    return out


def save_static_registry(path: Path, records: dict[str, KeyRecord]) -> None:
    lines = ["# ADE item-24 static public-key registry (no private keys)\n"]
    for key_id in sorted(records.keys()):
        r = records[key_id]
        lines.append(f"\n[keys.{_toml_quote(r.key_id)}]\n")
        lines.append(f"owner_type = {_toml_quote(r.owner_type)}\n")
        lines.append(f"owner_id = {_toml_quote(r.owner_id)}\n")
        lines.append(f"provenance = {_toml_quote(r.provenance)}\n")
        lines.append(f"public_key = {_toml_quote(r.public_key)}\n")
        lines.append(f"created = {_toml_quote(r.created)}\n")
        lines.append(f"expires = {_toml_quote(r.expires)}\n")
        lines.append(f"revoked = {'true' if r.revoked else 'false'}\n")
    _atomic_write_private(path, "".join(lines), failure_class="key")


def _open_session_keys_db(db_path: Path) -> sqlite3.Connection:
    real_db = _prepare_sqlite_file(db_path, failure_class="key")
    try:
        conn = sqlite3.connect(str(real_db), timeout=5.0, isolation_level=None)
    except sqlite3.Error as exc:
        raise SignError("key", "session key store unavailable") from exc
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS session_keys (
                key_id TEXT PRIMARY KEY,
                public_key TEXT NOT NULL,
                owner_type TEXT NOT NULL CHECK (owner_type = 'agent'),
                owner_id TEXT NOT NULL,
                provenance TEXT NOT NULL CHECK (provenance IN ('cloud', 'mac-local', 'relay')),
                created TEXT NOT NULL,
                expires TEXT NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1))
            )
            """
        )
        _harden_sqlite_sidecars(real_db, failure_class="key")
        return conn
    except (OSError, sqlite3.Error, SignError) as exc:
        conn.close()
        if isinstance(exc, SignError):
            raise
        raise SignError("key", "session key store initialization failed") from exc


def load_session_registry(db_path: Path) -> dict[str, KeyRecord]:
    if not db_path.exists() and not db_path.is_symlink():
        return {}
    conn = _open_session_keys_db(db_path)
    try:
        rows = conn.execute(
            "SELECT key_id, public_key, owner_type, owner_id, provenance, created, expires, revoked "
            "FROM session_keys"
        ).fetchall()
    except sqlite3.Error as exc:
        raise SignError("key", "session key store unreadable") from exc
    finally:
        conn.close()

    out: dict[str, KeyRecord] = {}
    for row in rows:
        pub_raw = str(row[1]).strip()
        if not pub_raw or "PRIVATE KEY" in pub_raw:
            raise SignError("key", "invalid session public_key")
        rec = KeyRecord(
            key_id=str(row[0]),
            public_key=pub_raw + "\n",
            owner_type=str(row[2]),
            owner_id=str(row[3]),
            provenance=str(row[4]),
            created=str(row[5]),
            expires=str(row[6]),
            revoked=bool(row[7]),
            source="session",
        )
        _validate_key_fields(
            key_id=rec.key_id,
            owner_type=rec.owner_type,
            owner_id=rec.owner_id,
            provenance=rec.provenance,
            created=rec.created,
            expires=rec.expires,
            revoked=rec.revoked,
            source="session",
        )
        out[rec.key_id] = rec
    return out


def add_key(
    *,
    key_id: str,
    owner_type: str,
    owner_id: str,
    provenance: str,
    public_key: str,
    expires: str,
    store: str = "static",
    static_path: Path | None = None,
    session_db: Path | None = None,
    now_epoch: int | None = None,
) -> KeyRecord:
    if store not in ("static", "session"):
        raise SignError("key", "invalid key store")
    pub_canonical = _normalize_public_key_pem(public_key)
    now = int(dt.datetime.now(dt.timezone.utc).timestamp()) if now_epoch is None else int(now_epoch)
    created = format_utc(now)
    _validate_key_fields(
        key_id=key_id,
        owner_type=owner_type,
        owner_id=owner_id,
        provenance=provenance,
        created=created,
        expires=expires,
        revoked=False,
        source=store,
    )
    sp = static_path or default_static_keys_path()
    sdb = session_db or default_session_keys_db()

    with _acquire_store_locks(sp, sdb):
        static_map = load_static_registry(sp)
        session_map = load_session_registry(sdb)
        if key_id in static_map or key_id in session_map:
            raise SignError("key", "key_id already registered")

        rec = KeyRecord(
            key_id=key_id,
            public_key=pub_canonical,
            owner_type=owner_type,
            owner_id=owner_id,
            provenance=provenance,
            created=created,
            expires=expires,
            revoked=False,
            source=store,
        )
        if store == "static":
            static_map[key_id] = rec
            save_static_registry(sp, static_map)
        else:
            conn = _open_session_keys_db(sdb)
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "INSERT INTO session_keys "
                    "(key_id, public_key, owner_type, owner_id, provenance, created, expires, revoked) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
                    (
                        rec.key_id,
                        rec.public_key,
                        rec.owner_type,
                        rec.owner_id,
                        rec.provenance,
                        rec.created,
                        rec.expires,
                    ),
                )
                conn.execute("COMMIT")
            except sqlite3.Error as exc:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise SignError("key", "failed to insert session key") from exc
            finally:
                conn.close()
        return rec


def revoke_key(
    key_id: str,
    *,
    static_path: Path | None = None,
    session_db: Path | None = None,
) -> KeyRecord:
    if not isinstance(key_id, str) or not KEY_ID_RE.fullmatch(key_id):
        raise SignError("key", "invalid key_id")
    sp = static_path or default_static_keys_path()
    sdb = session_db or default_session_keys_db()

    with _acquire_store_locks(sp, sdb):
        static_map = load_static_registry(sp)
        session_map = load_session_registry(sdb)
        if key_id in static_map and key_id in session_map:
            raise SignError("key", "conflicting key_id across static and session stores")
        if key_id in static_map:
            old = static_map[key_id]
            updated = KeyRecord(
                key_id=old.key_id,
                public_key=old.public_key,
                owner_type=old.owner_type,
                owner_id=old.owner_id,
                provenance=old.provenance,
                created=old.created,
                expires=old.expires,
                revoked=True,
                source="static",
            )
            static_map[key_id] = updated
            save_static_registry(sp, static_map)
            return updated
        if key_id in session_map:
            old = session_map[key_id]
            conn = _open_session_keys_db(sdb)
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("UPDATE session_keys SET revoked = 1 WHERE key_id = ?", (key_id,))
                conn.execute("COMMIT")
            except sqlite3.Error as exc:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise SignError("key", "failed to revoke session key") from exc
            finally:
                conn.close()
            return KeyRecord(
                key_id=old.key_id,
                public_key=old.public_key,
                owner_type=old.owner_type,
                owner_id=old.owner_id,
                provenance=old.provenance,
                created=old.created,
                expires=old.expires,
                revoked=True,
                source="session",
            )
        raise SignError("key", "unknown key_id")


def lookup_key(
    key_id: str,
    *,
    static_path: Path | None = None,
    session_db: Path | None = None,
    static_only: bool = False,
) -> KeyRecord:
    if not isinstance(key_id, str) or not KEY_ID_RE.fullmatch(key_id):
        raise SignError("key", "invalid key_id")
    sp = static_path or default_static_keys_path()
    sdb = session_db or default_session_keys_db()
    static_map = load_static_registry(sp)
    if static_only:
        rec = static_map.get(key_id)
        if rec is None:
            raise SignError("key", "unknown static key_id")
        return rec
    session_map = load_session_registry(sdb)
    in_static = key_id in static_map
    in_session = key_id in session_map
    if in_static and in_session:
        raise SignError("key", "ambiguous key_id across static and session stores")
    if in_static:
        return static_map[key_id]
    if in_session:
        return session_map[key_id]
    raise SignError("key", "unknown key_id")


def list_keys(
    *,
    static_path: Path | None = None,
    session_db: Path | None = None,
) -> list[dict[str, Any]]:
    sp = static_path or default_static_keys_path()
    sdb = session_db or default_session_keys_db()
    static_map = load_static_registry(sp)
    session_map = load_session_registry(sdb)
    if set(static_map.keys()) & set(session_map.keys()):
        raise SignError("key", "conflicting key_ids across static and session stores")
    merged = list(static_map.values()) + list(session_map.values())
    merged.sort(key=lambda r: (r.source, r.key_id))
    return [
        {
            "key_id": r.key_id,
            "owner_type": r.owner_type,
            "owner_id": r.owner_id,
            "provenance": r.provenance,
            "created": r.created,
            "expires": r.expires,
            "revoked": r.revoked,
            "source": r.source,
        }
        for r in merged
    ]


# ---------------------------------------------------------------------------
# Durable SQLite Replay, Spent-Approval & Atomic Audit Store
# ---------------------------------------------------------------------------


class ReplayStore:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def _connect(self) -> sqlite3.Connection:
        real_db = _prepare_sqlite_file(self.db_path, failure_class="replay")
        try:
            conn = sqlite3.connect(str(real_db), timeout=5.0, isolation_level=None)
        except sqlite3.Error as exc:
            raise SignError("replay", "replay store unavailable") from exc
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS seen_nonces (
                    receiver_scope TEXT NOT NULL,
                    key_id TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    exp_unix INTEGER NOT NULL,
                    recorded_at INTEGER NOT NULL,
                    PRIMARY KEY (receiver_scope, key_id, nonce)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS spent_approvals (
                    key_id TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    action_digest TEXT NOT NULL,
                    exp_unix INTEGER NOT NULL,
                    spent_at INTEGER NOT NULL,
                    PRIMARY KEY (key_id, nonce)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    op TEXT NOT NULL,
                    ok INTEGER NOT NULL,
                    verified_key_id TEXT,
                    verified_provenance TEXT,
                    nonce TEXT,
                    receiver_scope TEXT
                )
                """
            )
            _harden_sqlite_sidecars(real_db, failure_class="replay")
            return conn
        except (OSError, sqlite3.Error, SignError) as exc:
            conn.close()
            if isinstance(exc, SignError):
                raise
            raise SignError("replay", "replay store initialization failed") from exc

    def has_nonce(self, receiver_scope: str, key_id: str, nonce: str) -> bool:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT 1 FROM seen_nonces WHERE receiver_scope = ? AND key_id = ? AND nonce = ?",
                (receiver_scope, key_id, nonce),
            ).fetchone()
            return row is not None
        except sqlite3.Error as exc:
            raise SignError("replay", "replay lookup failed") from exc
        finally:
            conn.close()

    def record_nonce_and_audit(
        self,
        receiver_scope: str,
        key_id: str,
        provenance: str,
        nonce: str,
        exp_unix: int,
        now_epoch: int,
        skew_sec: int = DEFAULT_SKEW_SEC,
        extra_sql_hook: Any | None = None,
    ) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO seen_nonces (receiver_scope, key_id, nonce, exp_unix, recorded_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (receiver_scope, key_id, nonce, int(exp_unix), int(now_epoch)),
            )
            conn.execute(
                "INSERT INTO audit_events (ts, op, ok, verified_key_id, verified_provenance, nonce, receiver_scope) "
                "VALUES (?, 'verify-message', 1, ?, ?, ?, ?)",
                (format_utc(now_epoch), key_id, provenance, nonce, receiver_scope),
            )
            conn.execute(
                "DELETE FROM seen_nonces WHERE exp_unix < ? AND recorded_at < ?",
                (int(now_epoch) - max(int(skew_sec), MAX_SKEW_SEC), int(now_epoch) - MIN_REPLAY_RETENTION_SEC),
            )
            if extra_sql_hook is not None:
                extra_sql_hook(conn)
            conn.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise SignError("replay", "duplicate (key_id, nonce) replay detected") from exc
        except sqlite3.Error as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise SignError("replay", "replay persist failed") from exc
        except Exception as exc:  # noqa: BLE001
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise SignError("replay", f"atomic post-verify persist failed: {exc}") from exc
        finally:
            conn.close()

    def has_spent_approval(self, key_id: str, nonce: str) -> bool:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT 1 FROM spent_approvals WHERE key_id = ? AND nonce = ?",
                (key_id, nonce),
            ).fetchone()
            return row is not None
        except sqlite3.Error as exc:
            raise SignError("replay", "spent-approval lookup failed") from exc
        finally:
            conn.close()

    def spend_approval_and_audit(
        self,
        key_id: str,
        nonce: str,
        action_digest: str,
        exp_unix: int,
        now_epoch: int,
    ) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO spent_approvals (key_id, nonce, action_digest, exp_unix, spent_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (key_id, nonce, action_digest, int(exp_unix), int(now_epoch)),
            )
            conn.execute(
                "INSERT INTO audit_events (ts, op, ok, verified_key_id, verified_provenance, nonce, receiver_scope) "
                "VALUES (?, 'check-approval', 1, ?, 'operator', ?, NULL)",
                (format_utc(now_epoch), key_id, nonce),
            )
            conn.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise SignError("replay", "operator approval already spent") from exc
        except sqlite3.Error as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise SignError("replay", "spent-approval persist failed") from exc
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# Sign & Verify Agent Message
# ---------------------------------------------------------------------------


def _load_private_key(
    *,
    private_key_env: str | None = None,
    private_key_file: Path | None = None,
) -> str:
    if private_key_file is not None:
        pem = _read_regular_nofollow(
            private_key_file,
            require_private_mode=True,
            require_owner=True,
            require_trusted_ancestors=True,
            failure_class="key",
        ).strip()
        if not pem:
            raise SignError("key", "empty private key file")
        return pem
    env_name = private_key_env or "ADE_SIGN_PRIVATE_KEY_PEM"
    pem = os.environ.get(env_name, "").strip()
    if not pem:
        raise SignError("key", "private key not available in environment")
    return pem


def sign_message(
    raw_fields_json: str,
    *,
    key_id: str,
    exp_seconds: int | None = None,
    kind: str | None = None,
    private_key_env: str | None = None,
    private_key_file: Path | None = None,
    static_path: Path | None = None,
    session_db: Path | None = None,
    now_epoch: int | None = None,
) -> dict[str, Any]:
    now = int(dt.datetime.now(dt.timezone.utc).timestamp()) if now_epoch is None else int(now_epoch)
    rec = lookup_key(key_id, static_path=static_path, session_db=session_db)
    if rec.revoked:
        raise SignError("key", "cannot sign with revoked key")
    if parse_utc(rec.expires) <= now:
        raise SignError("key", "cannot sign with expired key")

    fields = parse_strict_json(raw_fields_json)
    if not isinstance(fields, dict):
        raise SignError("version", "input JSON must be an object")
    to_obj = fields.get("to")
    if not isinstance(to_obj, dict) or not isinstance(to_obj.get("id"), str) or not ID_STR_RE.fullmatch(to_obj["id"]):
        raise SignError("version", "to.id must be a non-empty string")
    if set(to_obj.keys()) - {"id", "inbox"}:
        raise SignError("version", "unexpected field in to")
    if "inbox" in to_obj and (not isinstance(to_obj["inbox"], str) or not ID_STR_RE.fullmatch(to_obj["inbox"])):
        raise SignError("version", "to.inbox must be a non-empty string")

    if "payload" not in fields:
        raise SignError("version", "payload is required")
    payload = fields["payload"]
    if not isinstance(payload, (dict, str)):
        raise SignError("version", "payload must be an object or string")

    msg_kind = kind or fields.get("kind") or "live"
    if msg_kind not in ALLOWED_KINDS:
        raise SignError("version", "invalid message kind")

    default_ttl, max_ttl = TTL_LIMITS[(rec.provenance, msg_kind)]
    ttl = default_ttl if exp_seconds is None else int(exp_seconds)
    if ttl <= 0 or ttl > max_ttl:
        raise SignError("expiry", "validity window out of allowed range")

    nonce = fields.get("nonce") or f"msg-{uuid.uuid4().hex}"
    if not isinstance(nonce, str) or not NONCE_RE.fullmatch(nonce):
        raise SignError("version", "invalid nonce")

    payload_canon = canonicalize_jcs(payload)
    unsigned: dict[str, Any] = {
        "type": MSG_TYPE,
        "v": CONTRACT_VERSION,
        "alg": "ed25519",
        "from": {
            "type": rec.owner_type,
            "id": rec.owner_id,
            "key_id": rec.key_id,
        },
        "provenance": rec.provenance,
        "kind": msg_kind,
        "to": to_obj,
        "iat": format_utc(now),
        "exp": format_utc(now + ttl),
        "nonce": nonce,
        "payload_hash": sha256_digest(payload_canon),
        "payload": payload,
    }
    priv_pem = _load_private_key(private_key_env=private_key_env, private_key_file=private_key_file)
    req = canonicalize_jcs({"raw_object": canonicalize_jcs(unsigned)})
    res = _run_node_core("sign", req, private_key_pem=priv_pem)
    signed = res.get("signed")
    if not isinstance(signed, dict):
        raise SignError("signature", "signing core returned invalid envelope")
    encoded_len = len((json.dumps(signed, ensure_ascii=True, sort_keys=True) + "\n").encode("utf-8"))
    if encoded_len > MAX_STDIN_BYTES:
        raise SignError("version", "signed envelope exceeds maximum allowed size")
    vreq = canonicalize_jcs({"raw_object": canonicalize_jcs(signed), "public_key": rec.public_key})
    vres = _run_node_core("verify", vreq)
    if vres.get("verified") is not True:
        raise SignError("key", "private key does not match registered key_id")
    return signed


def _derive_replay_scope(expected_to: str) -> str:
    """Stable transport-neutral replay scope derived from the trusted receiving identity."""
    return "to:" + hashlib.sha256(expected_to.encode("utf-8")).hexdigest()[:32]


def verify_message(
    raw_envelope_json: str,
    *,
    expected_to: str,
    expected_inbox: str | None = None,
    static_path: Path | None = None,
    session_db: Path | None = None,
    replay_db: Path | None = None,
    audit_log: Path | None = None,
    now_epoch: int | None = None,
    skew_sec: int = DEFAULT_SKEW_SEC,
    include_payload: bool = True,
    payload_validator: Callable[[Any, KeyRecord], None] | None = None,
    extra_sql_hook: Any | None = None,
) -> tuple[bool, dict[str, Any]]:
    now = int(dt.datetime.now(dt.timezone.utc).timestamp()) if now_epoch is None else int(now_epoch)
    audit_path = audit_log or default_audit_log()
    claimed_key_id: str | None = None
    claimed_prov: str | None = None
    nonce_meta: str | None = None
    replay_scope: str | None = None

    def fail(fclass: str, reason: str, *, consumed: bool = False) -> tuple[bool, dict[str, Any]]:
        try:
            append_audit(
                audit_path,
                op="verify-message",
                ok=False,
                failure_class=fclass,
                claimed_key_id=claimed_key_id,
                claimed_provenance=claimed_prov,
                nonce=nonce_meta,
                receiver_scope=replay_scope,
            )
        except SignError:
            fclass = "audit"
            reason = "audit log unavailable"
        return (
            False,
            {
                "ok": False,
                "failure_class": fclass,
                "reason": reason,
                "consumed": consumed,
                "claimed_key_id": _safe_meta(claimed_key_id, 128),
                "claimed_provenance": claimed_prov if claimed_prov in ALLOWED_PROVENANCE else None,
                "nonce": _safe_meta(nonce_meta, 128),
            },
        )

    # Validate trusted receiver configuration through the audited fail path (LOW-8)
    if not isinstance(skew_sec, int) or isinstance(skew_sec, bool) or skew_sec < 0 or skew_sec > MAX_SKEW_SEC:
        return fail("expiry", f"skew_sec must be between 0 and {MAX_SKEW_SEC}")
    if not isinstance(expected_to, str) or not ID_STR_RE.fullmatch(expected_to):
        return fail("recipient", "expected_to receiver identity is required")
    if expected_inbox is not None and (not isinstance(expected_inbox, str) or not ID_STR_RE.fullmatch(expected_inbox)):
        return fail("recipient", "invalid expected_inbox")
    replay_scope = _derive_replay_scope(expected_to)

    # Step 1: Envelope parses strictly; type, major version, and schema fields match
    try:
        obj = parse_strict_json(raw_envelope_json)
    except SignError as exc:
        return fail("version", exc.message)
    if not isinstance(obj, dict):
        return fail("version", "envelope must be a JSON object")

    from_raw = obj.get("from")
    if isinstance(from_raw, dict) and isinstance(from_raw.get("key_id"), str):
        claimed_key_id = from_raw["key_id"]
    if isinstance(obj.get("provenance"), str):
        claimed_prov = obj["provenance"]
    if isinstance(obj.get("nonce"), str):
        nonce_meta = obj["nonce"]

    if obj.get("type") != MSG_TYPE:
        return fail("version", "unsupported message type")
    if type(obj.get("v")) is not int or obj["v"] != CONTRACT_VERSION:
        return fail("version", "unsupported contract version")
    if (MSG_REQUIRED_KEYS - set(obj.keys())) or (set(obj.keys()) - MSG_ALLOWED_KEYS):
        return fail("version", "envelope fields do not match v1 schema")

    if not isinstance(from_raw, dict) or set(from_raw.keys()) != {"type", "id", "key_id"}:
        return fail("version", "malformed from object")
    if from_raw["type"] not in ALLOWED_OWNER_TYPES:
        return fail("version", "invalid from.type")
    if not isinstance(from_raw["id"], str) or not ID_STR_RE.fullmatch(from_raw["id"]):
        return fail("version", "invalid from.id")
    if not isinstance(from_raw["key_id"], str) or not KEY_ID_RE.fullmatch(from_raw["key_id"]):
        return fail("version", "invalid from.key_id")

    to_obj = obj.get("to")
    if not isinstance(to_obj, dict) or not isinstance(to_obj.get("id"), str) or not ID_STR_RE.fullmatch(to_obj["id"]):
        return fail("version", "invalid to.id")
    if set(to_obj.keys()) - {"id", "inbox"}:
        return fail("version", "unexpected field in to")
    if "inbox" in to_obj and (not isinstance(to_obj["inbox"], str) or not ID_STR_RE.fullmatch(to_obj["inbox"])):
        return fail("version", "invalid to.inbox")

    nonce = obj.get("nonce")
    if not isinstance(nonce, str) or not NONCE_RE.fullmatch(nonce):
        return fail("version", "invalid nonce")
    msg_kind = obj.get("kind", "live")
    if msg_kind not in ALLOWED_KINDS:
        return fail("version", "invalid kind")
    payload_hash = obj.get("payload_hash")
    if not isinstance(payload_hash, str) or not DIGEST_RE.fullmatch(payload_hash):
        return fail("version", "invalid payload_hash format")
    payload = obj.get("payload")
    if not isinstance(payload, (dict, str)):
        return fail("version", "payload must be an object or string")
    if not isinstance(obj.get("sig"), str) or not SIG_B64_RE.fullmatch(obj["sig"]):
        return fail("version", "invalid signature encoding")

    # Step 2: Algorithm allow-list
    if obj.get("alg") not in ALLOWED_ALGS:
        return fail("alg", "disallowed signature algorithm")

    # Step 3: Key exists, unexpired, unrevoked
    try:
        rec = lookup_key(from_raw["key_id"], static_path=static_path, session_db=session_db)
    except SignError as exc:
        return fail("key", exc.message)
    if rec.revoked:
        return fail("key", "signing key revoked")
    try:
        key_exp = parse_utc(rec.expires)
    except SignError as exc:
        return fail("key", exc.message)
    if key_exp <= now:
        return fail("key", "signing key expired")

    # Step 3b: Provenance & sender identity match registered key record
    if obj.get("provenance") != rec.provenance:
        return fail("provenance", "envelope provenance does not match registered key provenance")
    if from_raw["type"] != rec.owner_type or from_raw["id"] != rec.owner_id:
        return fail("provenance", "envelope sender identity does not match registered key owner")

    # Step 3c: Receiving endpoint binding
    if to_obj["id"] != expected_to:
        return fail("recipient", "envelope recipient does not match expected receiver")
    if expected_inbox is not None and to_obj.get("inbox") != expected_inbox:
        return fail("recipient", "envelope inbox does not match expected inbox")

    # Step 4: Expiry & validity window checks
    try:
        iat_unix = parse_utc(obj.get("iat"))
        exp_unix = parse_utc(obj.get("exp"))
    except SignError as exc:
        return fail("expiry", exc.message)
    if exp_unix <= iat_unix:
        return fail("expiry", "exp must be strictly after iat")
    _, max_window = TTL_LIMITS[(rec.provenance, msg_kind)]
    if (exp_unix - iat_unix) > max_window:
        return fail("expiry", "validity window exceeds maximum for provenance/kind")
    if iat_unix > now + skew_sec:
        return fail("expiry", "iat is in the future beyond clock skew")
    if exp_unix <= now - skew_sec:
        return fail("expiry", "envelope is expired")

    # Step 5: Replay pre-check (transport-neutral receiver scope)
    store = ReplayStore(replay_db or default_replay_db())
    try:
        if store.has_nonce(replay_scope, rec.key_id, nonce):
            return fail("replay", "nonce already seen")
    except SignError as exc:
        return fail("replay", exc.message)

    # Step 6: Payload hash verification
    try:
        computed_hash = sha256_digest(canonicalize_jcs(payload))
    except SignError as exc:
        return fail("hash", exc.message)
    if not hmac.compare_digest(computed_hash, payload_hash):
        return fail("hash", "payload_hash mismatch")

    # Step 7: Ed25519 signature verification (domain-separated; strict bool check)
    try:
        req = canonicalize_jcs({"raw_object": canonicalize_jcs(obj), "public_key": rec.public_key})
        res = _run_node_core("verify", req)
        verified = res.get("verified")
    except SignError as exc:
        return fail("signature", exc.message)
    if type(verified) is not bool or verified is not True:
        return fail("signature", "Ed25519 signature verification failed")

    # Step 7b: Optional caller policy validation AFTER Ed25519 signature verification
    # and BEFORE Step 8/9 audit & atomic replay-nonce consumption so context-mismatched
    # deliveries never consume a legitimate envelope's nonce or log a false acceptance.
    if payload_validator is not None:
        try:
            payload_validator(copy.deepcopy(payload), rec)
        except SignError as exc:
            return fail(exc.failure_class, exc.message)
        except ValueError as exc:
            return fail("policy", str(exc))
    # Step 8: Pre-flight JSONL audit path BEFORE consuming nonce (MEDIUM-5)
    try:
        preflight_audit(audit_path)
    except SignError:
        return (
            False,
            {
                "ok": False,
                "failure_class": "audit",
                "reason": "audit log unavailable",
                "consumed": False,
                "claimed_key_id": rec.key_id,
                "claimed_provenance": rec.provenance,
                "nonce": nonce,
            },
        )

    # Step 9: Recheck live expiry right before commit, then atomically record replay nonce + audit
    now_commit = int(dt.datetime.now(dt.timezone.utc).timestamp()) if now_epoch is None else now
    if key_exp <= now_commit:
        return fail("key", "signing key expired before commit")
    if exp_unix <= now_commit - skew_sec:
        return fail("expiry", "envelope expired before commit")
    verified_snapshot: dict[str, Any] = {
        "type": MSG_TYPE,
        "v": CONTRACT_VERSION,
        "from": from_raw,
        "provenance": rec.provenance,
        "kind": msg_kind,
        "to": to_obj,
        "iat": obj["iat"],
        "exp": obj["exp"],
        "nonce": nonce,
        "payload_hash": payload_hash,
        "payload": payload,
        "receiver_scope": replay_scope,
        "received_at": now_commit,
    }
    bound_hook = (lambda conn: extra_sql_hook(conn, verified_snapshot)) if extra_sql_hook is not None else None
    try:
        store.record_nonce_and_audit(
            replay_scope,
            rec.key_id,
            rec.provenance,
            nonce,
            exp_unix,
            now_commit,
            skew_sec=skew_sec,
            extra_sql_hook=bound_hook,
        )
    except SignError as exc:
        return fail("replay", exc.message)

    # Step 10: Mirror committed acceptance to JSONL audit log (report consumed=True on post-commit I/O error)
    try:
        append_audit(
            audit_path,
            op="verify-message",
            ok=True,
            failure_class=None,
            verified_key_id=rec.key_id,
            verified_provenance=rec.provenance,
            nonce=nonce,
            receiver_scope=replay_scope,
        )
    except SignError:
        return (
            False,
            {
                "ok": False,
                "failure_class": "audit",
                "reason": "audit mirror write failed after durable commit",
                "consumed": True,
                "claimed_key_id": rec.key_id,
                "claimed_provenance": rec.provenance,
                "nonce": nonce,
            },
        )

    out: dict[str, Any] = {
        "ok": True,
        "type": MSG_TYPE,
        "v": CONTRACT_VERSION,
        "from": from_raw,
        "provenance": rec.provenance,
        "kind": msg_kind,
        "to": to_obj,
        "iat": obj["iat"],
        "exp": obj["exp"],
        "nonce": nonce,
        "payload_hash": payload_hash,
        "operator_approval": False,
    }
    if include_payload:
        out["payload"] = payload
    return True, out


# ---------------------------------------------------------------------------
# Sign & Check Operator Approval Assertion
# ---------------------------------------------------------------------------


def sign_approval(
    raw_action_json: str,
    *,
    key_id: str,
    action_type: str | None = None,
    exp_seconds: int = APPROVAL_DEFAULT_TTL_SEC,
    private_key_env: str | None = None,
    private_key_file: Path | None = None,
    static_path: Path | None = None,
    now_epoch: int | None = None,
) -> dict[str, Any]:
    now = int(dt.datetime.now(dt.timezone.utc).timestamp()) if now_epoch is None else int(now_epoch)
    rec = lookup_key(key_id, static_path=static_path, static_only=True)
    if rec.provenance != "operator" or rec.owner_type != "operator":
        raise SignError("provenance", "key is not an operator key")
    if rec.revoked:
        raise SignError("key", "operator key revoked")
    if parse_utc(rec.expires) <= now:
        raise SignError("key", "operator key expired")

    ttl = int(exp_seconds)
    if ttl <= 0 or ttl > APPROVAL_MAX_TTL_SEC:
        raise SignError("expiry", "approval validity window out of allowed range")

    action_obj = parse_strict_json(raw_action_json)
    if not isinstance(action_obj, dict):
        raise SignError("version", "canonical action request must be a JSON object")
    req_atype = action_obj.get("action_type")
    if not isinstance(req_atype, str) or not ACTION_TYPE_RE.fullmatch(req_atype):
        raise SignError("version", "canonical action request must include valid action_type")
    if action_type is not None and action_type != req_atype:
        raise SignError("version", "action_type flag disagrees with action request")

    action_digest = sha256_digest(canonicalize_jcs(action_obj))
    unsigned = {
        "type": APPROVAL_TYPE,
        "v": CONTRACT_VERSION,
        "alg": "ed25519",
        "key_id": rec.key_id,
        "action_type": req_atype,
        "action_digest": action_digest,
        "iat": format_utc(now),
        "exp": format_utc(now + ttl),
        "nonce": f"appr-{uuid.uuid4().hex}",
    }
    priv_pem = _load_private_key(
        private_key_env=private_key_env or "ADE_OPERATOR_APPROVAL_PRIVATE_KEY_PEM",
        private_key_file=private_key_file,
    )
    req = canonicalize_jcs({"raw_object": canonicalize_jcs(unsigned)})
    res = _run_node_core("sign", req, private_key_pem=priv_pem)
    signed = res.get("signed")
    if not isinstance(signed, dict):
        raise SignError("signature", "signing core returned invalid approval")
    vreq = canonicalize_jcs({"raw_object": canonicalize_jcs(signed), "public_key": rec.public_key})
    vres = _run_node_core("verify", vreq)
    if vres.get("verified") is not True:
        raise SignError("key", "private key does not match registered key_id")
    return signed


def check_approval(
    raw_assertion_json: str,
    raw_action_json: str,
    *,
    expected_action_type: str,
    static_path: Path | None = None,
    replay_db: Path | None = None,
    audit_log: Path | None = None,
    now_epoch: int | None = None,
    skew_sec: int = DEFAULT_SKEW_SEC,
) -> tuple[bool, dict[str, Any]]:
    now = int(dt.datetime.now(dt.timezone.utc).timestamp()) if now_epoch is None else int(now_epoch)
    audit_path = audit_log or default_audit_log()
    claimed_key_id: str | None = None
    nonce_meta: str | None = None

    def fail(fclass: str, reason: str, *, consumed: bool = False) -> tuple[bool, dict[str, Any]]:
        try:
            append_audit(
                audit_path,
                op="check-approval",
                ok=False,
                failure_class=fclass,
                claimed_key_id=claimed_key_id,
                claimed_provenance="operator",
                nonce=nonce_meta,
            )
        except SignError:
            fclass = "audit"
            reason = "audit log unavailable"
        return (
            False,
            {
                "ok": False,
                "failure_class": fclass,
                "reason": reason,
                "consumed": consumed,
                "claimed_key_id": _safe_meta(claimed_key_id, 128),
                "nonce": _safe_meta(nonce_meta, 128),
            },
        )

    if not isinstance(expected_action_type, str) or not ACTION_TYPE_RE.fullmatch(expected_action_type):
        return fail("version", "expected_action_type is required")
    if not isinstance(skew_sec, int) or isinstance(skew_sec, bool) or skew_sec < 0 or skew_sec > MAX_SKEW_SEC:
        return fail("expiry", f"skew_sec must be between 0 and {MAX_SKEW_SEC}")

    try:
        obj = parse_strict_json(raw_assertion_json)
    except SignError as exc:
        return fail("version", exc.message)
    if not isinstance(obj, dict):
        return fail("version", "approval assertion must be a JSON object")

    if isinstance(obj.get("key_id"), str):
        claimed_key_id = obj["key_id"]
    if isinstance(obj.get("nonce"), str):
        nonce_meta = obj["nonce"]

    if obj.get("type") != APPROVAL_TYPE:
        return fail("version", "unsupported approval type")
    if type(obj.get("v")) is not int or obj["v"] != CONTRACT_VERSION:
        return fail("version", "unsupported approval version")
    if set(obj.keys()) != APPROVAL_KEYS:
        return fail("version", "approval fields do not match v1 schema")
    if not isinstance(obj["key_id"], str) or not KEY_ID_RE.fullmatch(obj["key_id"]):
        return fail("version", "invalid key_id")
    if not isinstance(obj["action_type"], str) or not ACTION_TYPE_RE.fullmatch(obj["action_type"]):
        return fail("version", "invalid action_type")
    if not isinstance(obj["action_digest"], str) or not DIGEST_RE.fullmatch(obj["action_digest"]):
        return fail("version", "invalid action_digest")
    if not isinstance(obj["nonce"], str) or not NONCE_RE.fullmatch(obj["nonce"]):
        return fail("version", "invalid nonce")
    if not isinstance(obj["sig"], str) or not SIG_B64_RE.fullmatch(obj["sig"]):
        return fail("version", "invalid signature encoding")

    # Step 2: alg
    if obj.get("alg") not in ALLOWED_ALGS:
        return fail("alg", "disallowed signature algorithm")

    # Step 3 & 3b: Operator-only static key lookup
    try:
        rec = lookup_key(obj["key_id"], static_path=static_path, static_only=True)
    except SignError as exc:
        return fail("key", exc.message)
    if rec.provenance != "operator" or rec.owner_type != "operator":
        return fail("provenance", "approval key is not an operator key")
    if rec.revoked:
        return fail("key", "operator key revoked")
    try:
        key_exp = parse_utc(rec.expires)
    except SignError as exc:
        return fail("key", exc.message)
    if key_exp <= now:
        return fail("key", "operator key expired")

    # Step 4: Expiry (short window: <= 900s)
    try:
        iat_unix = parse_utc(obj["iat"])
        exp_unix = parse_utc(obj["exp"])
    except SignError as exc:
        return fail("expiry", exc.message)
    if exp_unix <= iat_unix:
        return fail("expiry", "exp must be strictly after iat")
    if (exp_unix - iat_unix) > APPROVAL_MAX_TTL_SEC:
        return fail("expiry", "approval validity window exceeds maximum")
    if iat_unix > now + skew_sec:
        return fail("expiry", "iat is in the future beyond clock skew")
    if exp_unix <= now - skew_sec:
        return fail("expiry", "approval is expired")

    # Step 5: Pre-check spent store
    store = ReplayStore(replay_db or default_replay_db())
    try:
        if store.has_spent_approval(rec.key_id, obj["nonce"]):
            return fail("replay", "operator approval already spent")
    except SignError as exc:
        return fail("replay", exc.message)

    # Step 6: Mandatory operation discriminator + canonical action request digest binding
    if obj["action_type"] != expected_action_type:
        return fail("hash", "assertion action_type does not match expected operation")
    try:
        action_obj = parse_strict_json(raw_action_json)
        if not isinstance(action_obj, dict):
            return fail("hash", "canonical action request must be a JSON object")
        req_atype = action_obj.get("action_type")
        if not isinstance(req_atype, str) or req_atype != expected_action_type:
            return fail("hash", "action request action_type missing or mismatched")
        computed = sha256_digest(canonicalize_jcs(action_obj))
    except SignError as exc:
        return fail("hash", exc.message)
    if not hmac.compare_digest(computed, obj["action_digest"]):
        return fail("hash", "action_digest mismatch")

    # Step 7: Domain-separated Ed25519 signature verification
    try:
        req = canonicalize_jcs({"raw_object": canonicalize_jcs(obj), "public_key": rec.public_key})
        res = _run_node_core("verify", req)
        verified = res.get("verified")
    except SignError as exc:
        return fail("signature", exc.message)
    if type(verified) is not bool or verified is not True:
        return fail("signature", "Ed25519 signature verification failed")

    # Step 8: Pre-flight JSONL audit path BEFORE spending the approval (MEDIUM-5)
    try:
        preflight_audit(audit_path)
    except SignError:
        return (
            False,
            {
                "ok": False,
                "failure_class": "audit",
                "reason": "audit log unavailable",
                "consumed": False,
                "claimed_key_id": rec.key_id,
                "nonce": obj["nonce"],
            },
        )

    # Step 9: Recheck live expiry right before commit, then atomically spend approval + audit
    now_commit = int(dt.datetime.now(dt.timezone.utc).timestamp()) if now_epoch is None else now
    if key_exp <= now_commit:
        return fail("key", "operator key expired before commit")
    if exp_unix <= now_commit - skew_sec:
        return fail("expiry", "approval expired before commit")
    try:
        store.spend_approval_and_audit(rec.key_id, obj["nonce"], obj["action_digest"], exp_unix, now_commit)
    except SignError as exc:
        return fail("replay", exc.message)

    # Step 10: Mirror committed acceptance to JSONL audit log
    try:
        append_audit(
            audit_path,
            op="check-approval",
            ok=True,
            failure_class=None,
            verified_key_id=rec.key_id,
            verified_provenance="operator",
            nonce=obj["nonce"],
        )
    except SignError:
        return (
            False,
            {
                "ok": False,
                "failure_class": "audit",
                "reason": "audit mirror write failed after durable commit",
                "consumed": True,
                "claimed_key_id": rec.key_id,
                "nonce": obj["nonce"],
            },
        )

    return (
        True,
        {
            "ok": True,
            "type": APPROVAL_TYPE,
            "v": CONTRACT_VERSION,
            "key_id": rec.key_id,
            "action_type": obj["action_type"],
            "action_digest": obj["action_digest"],
            "iat": obj["iat"],
            "exp": obj["exp"],
            "nonce": obj["nonce"],
            "spent": True,
        },
    )


def emit_json(obj: dict[str, Any], exit_code: int = 0) -> int:
    # ensure_ascii=True produces valid ASCII JSON with lossless \uXXXX escapes regardless of PYTHONIOENCODING.
    sys.stdout.write(json.dumps(obj, ensure_ascii=True, sort_keys=True) + "\n")
    return exit_code
