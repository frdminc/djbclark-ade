"""ade_fleet_state: authoritative interactive-host state manager, NATS coord.sock hook, and beacon validator.

Manages the local mirror at ``~/.local/state/djbclark-ade/fleet/interactive-host.json``
(mode ``0600``, atomic temp-beside + ``os.replace``, ``0700`` parent directory,
overridable via ``ADE_FLEET_STATE_DIR``), enforces strict total-order conflict
resolution by ``(hlc_ms, nats_seq, writer_host)``, provides an optional
``coord.sock`` NATS adapter with graceful degradation when NATS is unavailable,
and validates host health beacons against staleness and clock-skew bounds.
"""
from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import math
import os
import re
import socket
import stat
import sys
import threading
import time
import unicodedata
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

import ade_fleet_config as fleet_cfg


SCHEMA_VERSION = 1
INTERACTIVE_FILENAME = "interactive-host.json"
MAX_STATE_BYTES = 64 * 1024
MAX_BEACON_BYTES = 512 * 1024
MAX_IPC_BYTES = 4 * 1024 * 1024
MAX_TIMEOUT_S = 86_400.0
MAX_IPC_ERROR_CODE_LEN = 64
MAX_JSON_DEPTH = 64

_HOST_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_LEASE_HOST_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}\Z")
_LEASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
_UNSAFE_UNICODE_CATS = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)

LEASE_TTL_MS = 45_000
LEASE_RENEW_INTERVAL_S = 15.0
BEACON_CENSUS_SKEW_MS = 2_000
LEASE_PHASES = frozenset({"launching", "spawned", "released"})


class FleetStateError(ValueError):
    """Raised on malformed, unsafe, or invalid interactive-host state."""


class FleetStateConflictError(FleetStateError):
    """Raised when a NATS CAS update conflicts with a newer remote revision."""


def _has_unsafe_chars(text: str) -> bool:
    return any(ch == "\x00" or unicodedata.category(ch) in _UNSAFE_UNICODE_CATS for ch in text)


def _strip_unsafe_chars(text: str) -> str:
    return "".join(
        ch for ch in text if ch != "\x00" and unicodedata.category(ch) not in _UNSAFE_UNICODE_CATS
    )


def _sanitize_ipc_code(raw: Any, max_len: int = MAX_IPC_ERROR_CODE_LEN) -> str:
    if not isinstance(raw, str):
        return "UNKNOWN"
    cleaned = _strip_unsafe_chars(raw).strip()
    if not cleaned:
        return "UNKNOWN"
    return cleaned[:max_len]


def _validate_path_str(raw: Any, label: str, *, require_abs: bool = True) -> str:
    if not isinstance(raw, str):
        raise FleetStateError(f"{label} must be a string path")
    if not raw or raw != raw.strip():
        raise FleetStateError(f"{label} must be non-empty without outer whitespace")
    if _has_unsafe_chars(raw):
        raise FleetStateError(f"{label} contains unsafe control or invisible characters")
    if require_abs and not os.path.isabs(raw):
        raise FleetStateError(f"{label} must be an absolute path")
    return raw


def _safe_home(
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> Path:
    if home is not None:
        if not isinstance(home, (str, Path)):
            raise FleetStateError("home must be a Path or str")
        raw = _validate_path_str(str(home), "home", require_abs=True)
        return Path(raw)
    env = environ if environ is not None else os.environ
    raw_env = env.get("HOME")
    if not isinstance(raw_env, str):
        raise FleetStateError("HOME is unset")
    raw = _validate_path_str(raw_env, "HOME", require_abs=True)
    return Path(raw)


def _expand_user_path(
    raw: Any,
    *,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
    label: str = "path",
) -> Path:
    text = _validate_path_str(raw, label, require_abs=False)
    if text == "~":
        return _safe_home(home=home, environ=environ)
    if text.startswith("~/"):
        rest = text[2:]
        if not rest or rest.startswith("/"):
            raise FleetStateError(f"{label} contains malformed home prefix")
        return _safe_home(home=home, environ=environ) / rest
    if text.startswith("~"):
        raise FleetStateError(f"{label} must not use ~user expansion")
    if not os.path.isabs(text):
        raise FleetStateError(f"{label} must be an absolute path")
    return Path(text)


def _check_no_lone_surrogates(obj: Any, label: str) -> None:
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in cur):
                raise FleetStateError(f"{label}: string contains lone surrogate")
        elif isinstance(cur, dict):
            for k, v in cur.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)


def _check_json_depth(text: str, label: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > max_depth:
                raise FleetStateError(f"{label}: JSON nesting exceeds maximum depth ({max_depth})")
        elif ch in "]}":
            depth = max(0, depth - 1)


def _loads_strict_json(raw: bytes | str, *, max_bytes: int, label: str = "JSON") -> Any:
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1:
        raise FleetStateError(f"{label}: invalid max_bytes {max_bytes!r}")
    if isinstance(raw, (bytes, bytearray)):
        raw_bytes = bytes(raw)
        if len(raw_bytes) > max_bytes:
            raise FleetStateError(f"{label}: exceeds maximum size ({max_bytes} bytes)")
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise FleetStateError(f"{label}: invalid UTF-8 ({exc})") from exc
    elif isinstance(raw, str):
        try:
            raw_bytes = raw.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise FleetStateError(f"{label}: invalid UTF-8 ({exc})") from exc
        if len(raw_bytes) > max_bytes:
            raise FleetStateError(f"{label}: exceeds maximum size ({max_bytes} bytes)")
        text = raw
    else:
        raise FleetStateError(f"{label}: expected bytes or str")

    _check_json_depth(text, label)

    def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                raise FleetStateError(f"{label}: duplicate JSON key {key!r}")
            out[key] = value
        return out

    def _reject_constant(token: str) -> Any:
        raise FleetStateError(f"{label}: non-finite JSON constant {token!r}")

    def _parse_strict_float(token: str) -> float:
        try:
            val = float(token)
        except OverflowError as exc:
            raise FleetStateError(f"{label}: non-finite JSON number {token!r}") from exc
        if not math.isfinite(val):
            raise FleetStateError(f"{label}: non-finite JSON number {token!r}")
        return val

    try:
        obj = json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_constant,
            parse_float=_parse_strict_float,
        )
    except FleetStateError:
        raise
    except (ValueError, RecursionError) as exc:
        raise FleetStateError(f"{label}: invalid JSON ({exc})") from exc

    _check_no_lone_surrogates(obj, label)
    return obj


def _safe_close(fd: int | None) -> None:
    if fd is None:
        return
    with contextlib.suppress(OSError):
        os.close(fd)


def _is_macos_system_root_symlink(path: Path) -> bool:
    if sys.platform != "darwin" or str(path) not in ("/var", "/tmp", "/etc"):
        return False
    try:
        st = os.lstat(path)
        return (
            stat.S_ISLNK(st.st_mode)
            and st.st_uid == 0
            and os.readlink(path) == f"private{path}"
        )
    except OSError:
        return False


def _reject_symlink_ancestors(path: Path, label: str, *, allow_missing: bool = False) -> None:
    if not path.is_absolute():
        raise FleetStateError(f"{label}: path must be absolute")
    cur = Path(path.anchor)
    for part in path.parts[1:]:
        if part in ("", "."):
            continue
        if part == "..":
            raise FleetStateError(f"{label}: path must not contain '..'")
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            if allow_missing:
                return
            raise
        except OSError as exc:
            raise FleetStateError(f"{label}: {exc.strerror or exc}") from exc
        if stat.S_ISLNK(st.st_mode) and not _is_macos_system_root_symlink(cur):
            raise FleetStateError(f"{label}: refusing symlink component {cur}")


def _step_dir_fd(cur_fd: int, cur_path: Path, part: str, label: str, *, create: bool) -> tuple[int, Path]:
    dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    next_path = cur_path / part

    def _is_symlink_entry() -> bool:
        try:
            return stat.S_ISLNK(os.lstat(part, dir_fd=cur_fd).st_mode)
        except OSError:
            return False

    try:
        return os.open(part, dir_flags, dir_fd=cur_fd), next_path
    except FileNotFoundError:
        if not create:
            raise
        try:
            os.mkdir(part, 0o700, dir_fd=cur_fd)
        except FileExistsError:
            pass
        except OSError as exc:
            raise FleetStateError(f"{label}: cannot create directory: {exc.strerror or exc}") from exc
        try:
            return os.open(part, dir_flags, dir_fd=cur_fd), next_path
        except OSError as exc:
            if exc.errno == errno.ELOOP or (exc.errno == errno.ENOTDIR and _is_symlink_entry()):
                raise FleetStateError(
                    f"{label}: state directory must be a real directory, not a symlink"
                ) from exc
            raise FleetStateError(f"{label}: {exc.strerror or exc}") from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP or (exc.errno == errno.ENOTDIR and _is_symlink_entry()):
            if cur_path == Path("/") and _is_macos_system_root_symlink(next_path):
                priv_fd = os.open("private", dir_flags, dir_fd=cur_fd)
                try:
                    sub_fd = os.open(part, dir_flags, dir_fd=priv_fd)
                finally:
                    _safe_close(priv_fd)
                return sub_fd, Path("/private") / part
            raise FleetStateError(
                f"{label}: state directory must be a real directory, not a symlink"
            ) from exc
        raise FleetStateError(f"{label}: {exc.strerror or exc}") from exc


def _open_dir_nofollow(
    path: Path,
    label: str,
    *,
    create: bool = False,
    check_owner: bool = False,
    chmod_private: bool = False,
) -> int:
    if not isinstance(path, (str, Path)):
        raise FleetStateError(f"{label}: directory must be a Path or str")
    raw = _validate_path_str(str(path), label, require_abs=True)
    target = Path(raw)
    if create:
        _reject_symlink_ancestors(target, label, allow_missing=True)
    cur_fd = os.open("/", os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC)
    cur_path = Path("/")
    try:
        for part in target.parts[1:]:
            if part in ("", "."):
                continue
            if part == "..":
                raise FleetStateError(f"{label}: path must not contain '..'")
            next_fd, next_path = _step_dir_fd(cur_fd, cur_path, part, label, create=create)
            _safe_close(cur_fd)
            cur_fd = next_fd
            cur_path = next_path
        st = os.fstat(cur_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise FleetStateError(f"{label}: state directory must be a real directory, not a symlink")
        if check_owner:
            uid = os.geteuid()
            if st.st_uid != uid:
                raise FleetStateError(f"{label}: state directory owned by uid {st.st_uid} (expected {uid})")
        if chmod_private and (st.st_mode & 0o077):
            os.fchmod(cur_fd, 0o700)
        return cur_fd
    except BaseException:
        _safe_close(cur_fd)
        raise


def _validate_timeout_s(timeout_s: Any) -> float:
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)):
        raise FleetStateError(f"timeout_s must be a finite positive number, got {timeout_s!r}")
    try:
        val = float(timeout_s)
    except OverflowError as exc:
        raise FleetStateError(f"timeout_s overflows float: {timeout_s!r}") from exc
    if not math.isfinite(val) or val <= 0.0 or val > MAX_TIMEOUT_S:
        raise FleetStateError(f"timeout_s must be in (0, {MAX_TIMEOUT_S}], got {timeout_s!r}")
    return val


def _coerce_nonneg_finite_float(val: Any, label: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise FleetStateError(f"{label} must be a non-negative finite number, got {val!r}")
    try:
        f = float(val)
    except OverflowError as exc:
        raise FleetStateError(f"{label} overflows float: {val!r}") from exc
    if not math.isfinite(f) or f < 0.0:
        raise FleetStateError(f"{label} must be a non-negative finite number, got {val!r}")
    return f


def default_state_dir(
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> Path:
    env = environ if environ is not None else os.environ
    explicit = env.get("ADE_FLEET_STATE_DIR")
    if explicit is not None and explicit != "":
        return _expand_user_path(explicit, home=home, environ=env, label="ADE_FLEET_STATE_DIR")
    return _safe_home(home=home, environ=env) / ".local" / "state" / "djbclark-ade" / "fleet"


def default_lw_state_dir(
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> Path:
    env = environ if environ is not None else os.environ
    explicit = env.get("LW_STATE_DIR")
    if explicit is not None and explicit != "":
        return _expand_user_path(explicit, home=home, environ=env, label="LW_STATE_DIR")
    return _safe_home(home=home, environ=env) / ".local" / "state" / "load-watch"


def mirror_path(
    state_dir: Path | None = None,
    *,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> Path:
    base = state_dir if state_dir is not None else default_state_dir(home=home, environ=environ)
    return Path(base) / INTERACTIVE_FILENAME


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def format_utc_ts(dt: datetime | None = None) -> str:
    cur = dt if dt is not None else utc_now()
    if cur.tzinfo is None:
        cur = cur.replace(tzinfo=timezone.utc)
    else:
        cur = cur.astimezone(timezone.utc)
    return cur.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc_ts(raw: Any) -> datetime:
    """Parse an ISO-8601 timezone-aware timestamp into a UTC datetime."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("timestamp must be a non-empty string")
    if _has_unsafe_chars(raw):
        raise ValueError("timestamp contains unsafe characters")
    if len(raw) > 128:
        raise ValueError("timestamp exceeds maximum length")
    text = raw.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except (ValueError, OverflowError) as exc:
        raise ValueError(f"invalid timestamp: {exc}") from exc
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("timestamp must include a timezone offset or 'Z'")
    try:
        return dt.astimezone(timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise ValueError(f"timestamp out of range: {exc}") from exc


def _is_nonneg_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def _require_nonneg_int(v: Any, label: str) -> int:
    if not _is_nonneg_int(v):
        raise FleetStateError(f"{label} must be a non-negative integer, got {v!r}")
    return v


def _finite_ms(val: Any) -> int | None:
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        if not math.isfinite(val):
            return None
        try:
            return int(val)
        except (OverflowError, ValueError):
            return None
    return None


def next_hlc_ms(prev_hlc_ms: int = 0, wall_ms: int | None = None) -> int:
    """Monotonic hybrid logical clock millisecond timestamp: max(wall_ms, prev + 1)."""
    if not _is_nonneg_int(prev_hlc_ms):
        raise FleetStateError(f"prev_hlc_ms must be a non-negative integer, got {prev_hlc_ms!r}")
    if wall_ms is None:
        now_ms = int(time.time() * 1000)
    else:
        now_ms = _require_nonneg_int(wall_ms, "wall_ms")
    return max(now_ms, prev_hlc_ms + 1)


def validate_state_record(rec: Any) -> dict[str, Any]:
    """Validate and normalize an interactive-host state record (schema_version = 1)."""
    if not isinstance(rec, dict):
        raise FleetStateError("state record must be a JSON object")

    ver = rec.get("schema_version")
    if isinstance(ver, bool) or not isinstance(ver, int) or ver != SCHEMA_VERSION:
        raise FleetStateError(f"unsupported schema_version {ver!r} (expected {SCHEMA_VERSION})")

    interactive_host = rec.get("interactive_host")
    if not isinstance(interactive_host, str) or not interactive_host.strip():
        raise FleetStateError("interactive_host must be a non-empty string")
    if interactive_host != "none" and not _HOST_TOKEN_RE.fullmatch(interactive_host):
        raise FleetStateError(f"invalid interactive_host {interactive_host!r}")

    previous_host = rec.get("previous_host", "none")
    if previous_host is None:
        previous_host = "none"
    if not isinstance(previous_host, str):
        raise FleetStateError("previous_host must be a string")
    if previous_host != "none" and not _HOST_TOKEN_RE.fullmatch(previous_host):
        raise FleetStateError(f"invalid previous_host {previous_host!r}")

    nats_seq = rec.get("nats_seq")
    if not _is_nonneg_int(nats_seq):
        raise FleetStateError(f"nats_seq must be an integer >= 0, got {nats_seq!r}")

    hlc_ms = rec.get("hlc_ms")
    if not _is_nonneg_int(hlc_ms):
        raise FleetStateError(f"hlc_ms must be an integer >= 0, got {hlc_ms!r}")

    writer_host = rec.get("writer_host")
    if not isinstance(writer_host, str) or not writer_host.strip():
        raise FleetStateError("writer_host must be a non-empty string")
    if not _HOST_TOKEN_RE.fullmatch(writer_host):
        raise FleetStateError(f"invalid writer_host {writer_host!r}")

    updated_at = rec.get("updated_at")
    try:
        parse_utc_ts(updated_at)
    except ValueError as exc:
        raise FleetStateError(f"invalid updated_at: {exc}") from exc

    updated_by = rec.get("updated_by", "")
    if not isinstance(updated_by, str):
        raise FleetStateError("updated_by must be a string")
    if _has_unsafe_chars(updated_by):
        raise FleetStateError("updated_by contains unsafe characters")

    reason = rec.get("reason", "")
    if not isinstance(reason, str):
        raise FleetStateError("reason must be a string")
    if _has_unsafe_chars(reason):
        raise FleetStateError("reason contains unsafe characters")

    return {
        "schema_version": SCHEMA_VERSION,
        "interactive_host": interactive_host,
        "previous_host": previous_host,
        "nats_seq": nats_seq,
        "hlc_ms": hlc_ms,
        "writer_host": writer_host,
        "updated_at": updated_at,
        "updated_by": updated_by,
        "reason": reason,
    }


def state_order_key(rec: dict[str, Any]) -> tuple[int, int, str]:
    """Total-order HLC-first tuple ``(hlc_ms, nats_seq, writer_host)`` for conflict resolution.

    Ordering by ``hlc_ms`` first ensures an offline manual switch (``nats_seq = 0`` with
    advanced ``hlc_ms``) supersedes an older online record on ``_apply-mirror``; when
    re-anchored online preserving ``hlc_ms``, ``nats_seq > 0`` strictly dominates ``0``.
    """
    norm = validate_state_record(rec)
    return (norm["hlc_ms"], norm["nats_seq"], norm["writer_host"])


def is_newer(candidate: dict[str, Any], current: dict[str, Any] | None) -> bool:
    """Return True iff candidate strictly outranks current under total ordering."""
    cand_key = state_order_key(candidate)
    if current is None:
        return True
    return cand_key > state_order_key(current)


def validate_interactive_target(
    target: str,
    config: fleet_cfg.FleetConfig | None = None,
) -> str:
    """Validate that ``target`` is 'none' or a configured interactive_candidate."""
    if not isinstance(target, str) or not target.strip():
        raise FleetStateError("interactive_host target must be a non-empty string")
    if target == "none":
        return "none"
    if not _HOST_TOKEN_RE.fullmatch(target):
        raise FleetStateError(f"invalid interactive_host target {target!r}")
    if config is not None:
        candidates = config.interactive_candidates()
        if target not in candidates:
            allowed = ", ".join([*candidates, "none"]) if candidates else "none"
            raise FleetStateError(
                f"target {target!r} is not an interactive_candidate (allowed: {allowed})"
            )
    return target


def _ensure_private_dir(path: Path) -> Path:
    fd = _open_dir_nofollow(path, str(path), create=True, check_owner=True, chmod_private=True)
    _safe_close(fd)
    return Path(path)


def _read_private_json_at(
    dir_fd: int,
    name: str,
    *,
    label: str,
    max_bytes: int,
    check_mode: bool = True,
) -> dict[str, Any] | None:
    if not name or name in (".", "..") or "/" in name or _has_unsafe_chars(name):
        raise FleetStateError(f"{label}: invalid file name")
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    fd: int | None = None
    try:
        try:
            fd = os.open(name, flags, dir_fd=dir_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise FleetStateError(f"{label}: refusing symlink (ELOOP)") from exc
            raise FleetStateError(f"{label}: {exc.strerror or exc}") from exc
        st = os.fstat(fd)
        if stat.S_ISLNK(st.st_mode):
            raise FleetStateError(f"{label}: refusing symlink")
        if not stat.S_ISREG(st.st_mode):
            raise FleetStateError(f"{label}: not a regular file")
        if check_mode:
            if st.st_uid != os.geteuid():
                raise FleetStateError(f"{label}: unsafe owner uid {st.st_uid}")
            if st.st_mode & 0o022:
                raise FleetStateError(
                    f"{label}: unsafe permissions {stat.S_IMODE(st.st_mode):04o}"
                )
        chunks: list[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
    except FleetStateError:
        raise
    except OSError as exc:
        raise FleetStateError(f"{label}: read failed: {exc.strerror or exc}") from exc
    finally:
        _safe_close(fd)

    if len(raw) > max_bytes:
        raise FleetStateError(f"{label}: exceeds maximum size ({max_bytes} bytes)")
    obj = _loads_strict_json(raw, max_bytes=max_bytes, label=label)
    if not isinstance(obj, dict):
        raise FleetStateError(f"{label}: expected JSON object")
    return obj


def _read_private_json(path: Path, *, max_bytes: int, check_mode: bool = True) -> dict[str, Any] | None:
    if not isinstance(path, (str, Path)):
        raise FleetStateError("path must be a Path or str")
    target = Path(_validate_path_str(str(path), str(path), require_abs=True))
    name = target.name
    if not name or name in (".", "..") or "/" in name:
        raise FleetStateError(f"{target}: invalid file name")
    dir_fd: int | None = None
    try:
        try:
            dir_fd = _open_dir_nofollow(target.parent, str(target), create=False, check_owner=check_mode)
        except FileNotFoundError:
            return None
        return _read_private_json_at(
            dir_fd,
            name,
            label=str(target),
            max_bytes=max_bytes,
            check_mode=check_mode,
        )
    finally:
        _safe_close(dir_fd)


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    if not isinstance(path, (str, Path)):
        raise FleetStateError("path must be a Path or str")
    target = Path(_validate_path_str(str(path), str(path), require_abs=True))
    name = target.name
    if not name or name in (".", "..") or "/" in name:
        raise FleetStateError(f"{target}: invalid target filename")
    _check_no_lone_surrogates(data, str(target))
    try:
        payload = (json.dumps(data, indent=2, sort_keys=False, allow_nan=False) + "\n").encode("utf-8")
    except (TypeError, ValueError, OverflowError, RecursionError, UnicodeEncodeError) as exc:
        raise FleetStateError(f"{target}: cannot serialize JSON ({exc})") from exc

    dir_fd = _open_dir_nofollow(target.parent, str(target.parent), create=True, check_owner=True, chmod_private=True)
    tmp_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | _O_NOFOLLOW | _O_CLOEXEC
    fd: int | None = None
    tmp_name = ""
    try:
        for _ in range(16):
            candidate_name = f".{name}.{os.getpid()}.{uuid.uuid4().hex[:16]}.tmp"
            try:
                fd = os.open(candidate_name, tmp_flags, 0o600, dir_fd=dir_fd)
                tmp_name = candidate_name
                break
            except FileExistsError:
                continue
        if fd is None:
            raise FleetStateError(f"{target}: could not allocate unique temp file")

        os.fchmod(fd, 0o600)
        view = memoryview(payload)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise FleetStateError(f"{target}: short write")
            written += n
        os.fsync(fd)
        close_fd = fd
        fd = None
        os.close(close_fd)
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_name = ""
        os.fsync(dir_fd)
    except BaseException:
        _safe_close(fd)
        if tmp_name:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name, dir_fd=dir_fd)
        raise
    finally:
        _safe_close(dir_fd)


@contextlib.contextmanager
def _state_lock(state_dir: Path) -> Iterator[None]:
    if not isinstance(state_dir, (str, Path)):
        raise FleetStateError("state_dir must be a Path or str")
    sdir = Path(_validate_path_str(str(state_dir), str(state_dir), require_abs=True))
    dir_fd = _open_dir_nofollow(sdir, str(sdir), create=True, check_owner=True, chmod_private=True)
    lock_name = ".interactive-host.lock"
    lock_path = sdir / lock_name
    lock_flags = os.O_RDWR | os.O_CREAT | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    fd: int | None = None
    locked = False
    try:
        try:
            fd = os.open(lock_name, lock_flags, 0o600, dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise FleetStateError(f"{lock_path}: refusing symlink lockfile (ELOOP)") from exc
            raise FleetStateError(f"{lock_path}: cannot open lock: {exc.strerror or exc}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise FleetStateError(f"{lock_path}: lockfile is not a regular file")
            if st.st_uid != os.geteuid():
                raise FleetStateError(f"{lock_path}: unsafe lockfile owner uid {st.st_uid}")
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            locked = True
        except FleetStateError:
            raise
        except OSError as exc:
            raise FleetStateError(f"{lock_path}: cannot lock: {exc.strerror or exc}") from exc
        yield
    finally:
        if locked and fd is not None:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
        _safe_close(fd)
        _safe_close(dir_fd)


def read_mirror(
    state_dir: Path | None = None,
    *,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> dict[str, Any] | None:
    """Read and validate local ``interactive-host.json``; return None if absent."""
    path = mirror_path(state_dir=state_dir, home=home, environ=environ)
    raw = _read_private_json(path, max_bytes=MAX_STATE_BYTES, check_mode=True)
    if raw is None:
        return None
    return validate_state_record(raw)


def apply_mirror(
    candidate: dict[str, Any],
    *,
    config: fleet_cfg.FleetConfig | None = None,
    state_dir: Path | None = None,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Validate and atomically apply a candidate interactive-host mirror record.

    Refuses older or equal ``(hlc_ms, nats_seq, writer_host)`` records unless
    ``force=True``. Validates ``interactive_host`` against ``config`` candidates
    (or ``"none"``).
    """
    norm = validate_state_record(candidate)
    validate_interactive_target(norm["interactive_host"], config=config)

    sdir = Path(state_dir) if state_dir is not None else default_state_dir(home=home, environ=environ)
    target_path = sdir / INTERACTIVE_FILENAME

    with _state_lock(sdir):
        current = read_mirror(state_dir=sdir)
        if current is not None and not force:
            cand_key = state_order_key(norm)
            curr_key = state_order_key(current)
            if cand_key == curr_key:
                return {
                    "applied": False,
                    "status": "already_current",
                    "current": current,
                    "candidate": norm,
                }
            if cand_key < curr_key:
                return {
                    "applied": False,
                    "status": "stale",
                    "current": current,
                    "candidate": norm,
                }
        _atomic_write_json(target_path, norm)
        return {
            "applied": True,
            "status": "applied",
            "current": norm,
            "previous": current,
        }


def build_state_record(
    *,
    interactive_host: str,
    previous_host: str,
    writer_host: str,
    updated_by: str,
    reason: str = "",
    nats_seq: int = 0,
    prev_hlc_ms: int = 0,
    wall_ms: int | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Construct a validated schema_version=1 interactive-host state record."""
    rec = {
        "schema_version": SCHEMA_VERSION,
        "interactive_host": interactive_host,
        "previous_host": previous_host,
        "nats_seq": nats_seq,
        "hlc_ms": next_hlc_ms(prev_hlc_ms, wall_ms=wall_ms),
        "writer_host": writer_host,
        "updated_at": format_utc_ts(now_utc),
        "updated_by": updated_by,
        "reason": reason,
    }
    return validate_state_record(rec)


# ---------------------------------------------------------------------------
# Optional NATS coord.sock adapter (graceful degradation when unavailable)
# ---------------------------------------------------------------------------

def _read_coord_config(
    *,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> tuple[dict[str, Any] | None, Path | None, bool]:
    """Return (coord_config_dict_or_None, resolved_home_or_None, had_explicit_config)."""
    env = environ if environ is not None else os.environ
    cfg_raw = env.get("ADE_COORD_CONFIG")
    cfg_path: Path | None = None
    resolved_home: Path | None = None
    had_explicit_config = cfg_raw is not None and cfg_raw != ""
    if had_explicit_config:
        cfg_path = _expand_user_path(cfg_raw, home=home, environ=env, label="ADE_COORD_CONFIG")
    else:
        marker_raw = env.get("ADE_COORD_ENROLLMENT_MARKER")
        if marker_raw is not None and marker_raw != "":
            marker_path = _expand_user_path(
                marker_raw, home=home, environ=env, label="ADE_COORD_ENROLLMENT_MARKER"
            )
        else:
            resolved_home = _safe_home(home=home, environ=env)
            marker_path = resolved_home / ".local" / "state" / "ade-coord" / "enrollment.json"
        try:
            marker_data = _read_private_json(marker_path, max_bytes=MAX_STATE_BYTES, check_mode=False)
        except FleetStateError:
            marker_data = None
        raw_cfg = marker_data.get("config") if marker_data is not None else None
        if isinstance(raw_cfg, str) and raw_cfg:
            try:
                cfg_path = _expand_user_path(raw_cfg, home=home, environ=env, label="enrollment.config")
            except FleetStateError:
                cfg_path = None
    if cfg_path is None:
        return None, resolved_home, had_explicit_config
    try:
        cfg_data = _read_private_json(cfg_path, max_bytes=MAX_STATE_BYTES, check_mode=False)
    except FleetStateError:
        return None, resolved_home, had_explicit_config
    return cfg_data, resolved_home, had_explicit_config


def resolve_coord_sock(
    *,
    sock_path: Path | None = None,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> Path | None:
    if sock_path is not None:
        if not isinstance(sock_path, (str, Path)):
            raise FleetStateError("sock_path must be a Path or str")
        return _expand_user_path(str(sock_path), home=home, environ=environ, label="sock_path")
    env = environ if environ is not None else os.environ
    explicit = env.get("ADE_FLEET_COORD_SOCK")
    if explicit is not None and explicit != "":
        return _expand_user_path(explicit, home=home, environ=env, label="ADE_FLEET_COORD_SOCK")
    cfg_data, resolved_home, had_explicit_config = _read_coord_config(home=home, environ=env)
    if cfg_data is not None:
        st_dir = cfg_data.get("state_dir")
        if isinstance(st_dir, str) and st_dir:
            try:
                valid_st_dir = _validate_path_str(st_dir, "coord.state_dir", require_abs=True)
                return Path(valid_st_dir) / "coord.sock"
            except FleetStateError:
                pass
    if had_explicit_config:
        return None
    if resolved_home is None:
        resolved_home = _safe_home(home=home, environ=env)
    default_sock = resolved_home / ".local" / "state" / "ade-coord" / "coord.sock"
    try:
        os.lstat(default_sock)
        return default_sock
    except OSError:
        return None


def _resolve_coord_generation(
    *,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> str | int | None:
    cfg_data, _resolved_home, _had_explicit_config = _read_coord_config(home=home, environ=environ)
    if cfg_data is None:
        return None
    gen = cfg_data.get("generation")
    if isinstance(gen, str):
        if gen and gen == gen.strip() and not _has_unsafe_chars(gen) and len(gen) <= 128:
            return gen
        return None
    if isinstance(gen, int) and not isinstance(gen, bool):
        return gen
    return None


class CoordFleetClient:
    """Lightweight client for optional fleet state/health verbs over ``coord.sock``."""

    def __init__(
        self,
        sock_path: Path | None = None,
        *,
        timeout_s: float = 5.0,
        home: Path | None = None,
        environ: dict[str, str] | None = None,
    ) -> None:
        self._explicit_sock = sock_path
        self._timeout_s = _validate_timeout_s(timeout_s)
        self._home = home
        self._environ = environ

    def _call(self, command: str, body: dict[str, Any]) -> tuple[Any, str | None]:
        timeout_s = _validate_timeout_s(self._timeout_s)
        sock_path = resolve_coord_sock(
            sock_path=self._explicit_sock, home=self._home, environ=self._environ
        )
        if sock_path is None:
            return None, "coord_unavailable"
        parent_fd: int | None = None
        try:
            parent_fd = _open_dir_nofollow(sock_path.parent, str(sock_path.parent), check_owner=True)
            sock_name = sock_path.name
            if not sock_name or sock_name in (".", "..") or "/" in sock_name or _has_unsafe_chars(sock_name):
                return None, "coord_socket_untrusted"
            sst = os.lstat(sock_name, dir_fd=parent_fd)
            if stat.S_ISLNK(sst.st_mode) or not stat.S_ISSOCK(sst.st_mode) or sst.st_uid != os.geteuid():
                return None, "coord_socket_untrusted"
        except FileNotFoundError:
            return None, "coord_unavailable"
        except (FleetStateError, OSError):
            return None, "coord_socket_untrusted"
        finally:
            _safe_close(parent_fd)

        req_input = dict(body)
        if "generation" not in req_input:
            gen = _resolve_coord_generation(home=self._home, environ=self._environ)
            if gen is not None:
                req_input["generation"] = gen
        envelope = {"command": command, "input": req_input}
        try:
            _check_no_lone_surrogates(envelope, "coord request")
            encoded = (json.dumps(envelope, allow_nan=False) + "\n").encode("utf-8")
        except (TypeError, ValueError, OverflowError, RecursionError):
            return None, "coord_error"
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout_s)
            sock.connect(str(sock_path))
            sock.sendall(encoded)
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_IPC_BYTES:
                    return None, "coord_response_too_large"
                chunks.append(chunk)
                if b"\n" in chunk:
                    break
            raw = b"".join(chunks)
            if not raw.endswith(b"\n"):
                return None, "coord_bad_response"
            line, rest = raw.split(b"\n", 1)
            if not line or rest:
                return None, "coord_bad_response"
            try:
                data = _loads_strict_json(line, max_bytes=MAX_IPC_BYTES, label="coord response")
            except FleetStateError:
                return None, "coord_bad_response"
            if not isinstance(data, dict) or not isinstance(data.get("ok"), bool):
                return None, "coord_bad_response"
            if not data["ok"]:
                err_obj = data.get("error")
                raw_code = err_obj.get("code") if isinstance(err_obj, dict) else None
                code = _sanitize_ipc_code(raw_code)
                if code in ("CAS_CONFLICT", "WRONG_LAST_SEQUENCE", "CONFLICT"):
                    raise FleetStateConflictError(f"NATS CAS conflict ({code})")
                return None, f"coord_error:{code}"
            return data.get("result"), None
        except FleetStateConflictError:
            raise
        except (FileNotFoundError, ConnectionRefusedError, TimeoutError):
            return None, "coord_unavailable"
        except (OSError, ValueError, RecursionError, OverflowError):
            return None, "coord_error"
        finally:
            with contextlib.suppress(OSError):
                sock.close()

    def daemon_available(self) -> bool:
        """Probe a local-only daemon verb without depending on broker health."""
        result, error = self._call("daemon stats", {})
        return error is None and isinstance(result, dict) and result.get("running") is True

    def get_interactive_state(
        self,
        *,
        nats_prefix: str = "ade.fleet.v1",
    ) -> tuple[dict[str, Any] | None, str | None]:
        _ = nats_prefix  # CoordDaemon derives subject strictly from `key` (PR #1367).
        res, err = self._call("fleet state get", {"key": "interactive"})
        if err is not None:
            return None, err
        if not res:
            return None, None
        raw = res.get("record") if isinstance(res, dict) and "record" in res else res
        if not isinstance(raw, dict):
            return None, None
        merged = dict(raw)
        if isinstance(res, dict) and _is_nonneg_int(res.get("nats_seq")):
            merged["nats_seq"] = res["nats_seq"]
        elif isinstance(res, dict) and _is_nonneg_int(res.get("seq")):
            merged["nats_seq"] = res["seq"]
        try:
            return validate_state_record(merged), None
        except FleetStateError as exc:
            return None, f"coord_invalid_record:{exc}"

    def cas_interactive_state(
        self,
        record: dict[str, Any],
        *,
        expected_seq: int | None = None,
        nats_prefix: str = "ade.fleet.v1",
    ) -> tuple[dict[str, Any] | None, str | None]:
        _ = nats_prefix  # CoordDaemon derives subject strictly from `key` (PR #1367).
        norm = validate_state_record(record)
        req: dict[str, Any] = {
            "key": "interactive",
            "expected_seq": 0 if expected_seq is None else expected_seq,
            "record": norm,
        }
        res, err = self._call("fleet state cas", req)
        if err is not None:
            return None, err
        if not isinstance(res, dict):
            return None, "coord_bad_response"
        updated = dict(norm)
        seq = res.get("nats_seq", res.get("seq"))
        if _is_nonneg_int(seq):
            updated["nats_seq"] = seq
        return validate_state_record(updated), None

    def list_beacons(
        self,
        *,
        nats_prefix: str = "ade.fleet.v1",
    ) -> tuple[dict[str, dict[str, Any]] | None, str | None]:
        _ = nats_prefix
        res, err = self._call("fleet health list", {})
        if err is not None:
            return None, err
        if isinstance(res, dict):
            raw = res.get("beacons", res)
            if isinstance(raw, dict):
                out_map: dict[str, dict[str, Any]] = {}
                for k, v in raw.items():
                    if not isinstance(v, dict):
                        continue
                    # Unwrap CoordDaemon `{seq, beacon}` envelope when present (PR #1367).
                    inner = v.get("beacon") if isinstance(v.get("beacon"), dict) else v
                    out_map[str(k)] = inner
                return out_map, None
            if isinstance(raw, list):
                out: dict[str, dict[str, Any]] = {}
                for item in raw:
                    if isinstance(item, dict) and isinstance(item.get("host"), str):
                        out[item["host"]] = item
                return out, None
        return None, "coord_bad_response"

    def publish_lease(
        self,
        *,
        host: str,
        caller_host: str,
        lease_id: str,
        lease: dict[str, Any],
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Publish one two-phase anti-herd lease record onto disjoint `ADE_FLEET_LEASES_V1`."""
        res, err = self._call(
            "fleet lease publish",
            {
                "host": host,
                "caller_host": caller_host,
                "lease_id": lease_id,
                "lease": lease,
            },
        )
        if err is not None:
            return None, err
        if isinstance(res, dict):
            return res, None
        return None, "coord_bad_response"

    def list_leases(
        self,
        *,
        host: str | None = None,
    ) -> tuple[list[dict[str, Any]] | None, str | None]:
        """List active/recent two-phase anti-herd leases from `ADE_FLEET_LEASES_V1`."""
        body: dict[str, Any] = {}
        if host is not None:
            body["host"] = host
        res, err = self._call("fleet lease list", body)
        if err is not None:
            return None, err
        if isinstance(res, dict) and isinstance(res.get("leases"), list):
            out: list[dict[str, Any]] = []
            for item in res["leases"]:
                if not isinstance(item, dict):
                    continue
                inner = item.get("lease") if isinstance(item.get("lease"), dict) else item
                if isinstance(inner, dict):
                    out.append(inner)
            return out, None
        return None, "coord_bad_response"


def read_effective_interactive_state(
    *,
    config: fleet_cfg.FleetConfig | None = None,
    state_dir: Path | None = None,
    coord_client: Any = None,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Read authoritative interactive state from NATS (if available) and local mirror.

    Returns ``{"record": dict | None, "source": str, "nats_error": str | None,
    "local_record": dict | None, "nats_record": dict | None}``.
    """
    local_rec = read_mirror(state_dir=state_dir, home=home, environ=environ)
    client = coord_client if coord_client is not None else CoordFleetClient(home=home, environ=environ)
    nats_prefix = config.nats_prefix if config is not None else "ade.fleet.v1"
    nats_rec, nats_err = client.get_interactive_state(nats_prefix=nats_prefix)

    chosen: dict[str, Any] | None = None
    source = "none"
    if nats_rec is not None and local_rec is not None:
        if is_newer(nats_rec, local_rec):
            chosen = nats_rec
            source = "nats"
        elif is_newer(local_rec, nats_rec):
            chosen = local_rec
            source = "local"
        else:
            chosen = nats_rec
            source = "nats+local"
    elif nats_rec is not None:
        chosen = nats_rec
        source = "nats"
    elif local_rec is not None:
        chosen = local_rec
        source = "local"
    elif config is not None and config.default_interactive is not None:
        source = "default"

    return {
        "record": chosen,
        "source": source,
        "nats_error": nats_err,
        "local_record": local_rec,
        "nats_record": nats_rec,
    }


# ---------------------------------------------------------------------------
# Shared beacon reader & validator
# ---------------------------------------------------------------------------

def validate_beacon(
    beacon: Any,
    now_utc: datetime,
    stale_s: float = 90.0,
    skew_s: float = 10.0,
) -> tuple[bool, str]:
    """Validate a host health beacon against staleness and clock-skew bounds.

    Valid iff ``-skew_s <= (now_utc - beacon.ts) <= stale_s`` (default ``-10 s`` to ``90 s``).
    Returns ``(ok, reason)`` where reason is ``"ok"``, ``"invalid_beacon"``,
    ``"missing_ts"``, ``"invalid_ts"``, ``"clock_skew"``, or ``"stale_beacon"``.
    """
    stale_limit = _coerce_nonneg_finite_float(stale_s, "stale_s")
    skew_limit = _coerce_nonneg_finite_float(skew_s, "skew_s")
    if not isinstance(beacon, dict):
        return False, "invalid_beacon"
    if "host" in beacon:
        b_host = beacon.get("host")
        if not isinstance(b_host, str) or _has_unsafe_chars(b_host) or not _HOST_TOKEN_RE.fullmatch(b_host):
            return False, "invalid_beacon"
    raw_ts = beacon.get("ts")
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        return False, "missing_ts"
    try:
        ts_dt = parse_utc_ts(raw_ts)
    except ValueError:
        return False, "invalid_ts"
    if not isinstance(now_utc, datetime):
        return False, "invalid_ts"
    try:
        ref = now_utc.replace(tzinfo=timezone.utc) if now_utc.tzinfo is None else now_utc.astimezone(timezone.utc)
        age_s = (ref - ts_dt).total_seconds()
    except (ValueError, OverflowError):
        return False, "invalid_ts"
    if not math.isfinite(age_s):
        return False, "invalid_ts"
    if age_s < -skew_limit:
        return False, "clock_skew"
    if age_s > stale_limit:
        return False, "stale_beacon"
    return True, "ok"


def beacon_age_seconds(beacon: Any, now_utc: datetime) -> float | None:
    if not isinstance(beacon, dict) or not isinstance(now_utc, datetime):
        return None
    if "host" in beacon:
        b_host = beacon.get("host")
        if not isinstance(b_host, str) or _has_unsafe_chars(b_host) or not _HOST_TOKEN_RE.fullmatch(b_host):
            return None
    try:
        ts_dt = parse_utc_ts(beacon.get("ts"))
        ref = now_utc.replace(tzinfo=timezone.utc) if now_utc.tzinfo is None else now_utc.astimezone(timezone.utc)
        age = round((ref - ts_dt).total_seconds(), 2)
    except (ValueError, OverflowError):
        return None
    return age if math.isfinite(age) else None


def read_local_beacon(
    lw_state_dir: Path | None = None,
    *,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> dict[str, Any] | None:
    """Read local ``load-watch/beacon.json`` safely; return None if absent or invalid."""
    base = lw_state_dir if lw_state_dir is not None else default_lw_state_dir(home=home, environ=environ)
    path = Path(base) / "beacon.json"
    try:
        return _read_private_json(path, max_bytes=MAX_BEACON_BYTES, check_mode=False)
    except FleetStateError:
        return None


def beacons_cache_dir(
    state_dir: Path | None = None,
    *,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> Path:
    base = state_dir if state_dir is not None else default_state_dir(home=home, environ=environ)
    return Path(base) / "beacons"


def write_cached_beacon(
    host: str,
    beacon: dict[str, Any],
    *,
    state_dir: Path | None = None,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> Path:
    if not isinstance(host, str) or not _HOST_TOKEN_RE.fullmatch(host):
        raise FleetStateError(f"invalid host name for beacon cache: {host!r}")
    if not isinstance(beacon, dict):
        raise FleetStateError("beacon must be a JSON object")
    cdir = _ensure_private_dir(beacons_cache_dir(state_dir=state_dir, home=home, environ=environ))
    target = cdir / f"{host}.json"
    _atomic_write_json(target, beacon)
    return target


def read_cached_beacons(
    *,
    state_dir: Path | None = None,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> dict[str, dict[str, Any]]:
    cdir = beacons_cache_dir(state_dir=state_dir, home=home, environ=environ)
    dir_fd: int | None = None
    out: dict[str, dict[str, Any]] = {}
    try:
        try:
            dir_fd = _open_dir_nofollow(cdir, str(cdir), create=False, check_owner=True)
        except (FileNotFoundError, FleetStateError, OSError):
            return {}
        try:
            names = sorted(os.listdir(dir_fd))
        except OSError:
            return {}
        for name in names:
            if not name.endswith(".json") or name.startswith(".") or _has_unsafe_chars(name):
                continue
            host = name[:-5]
            if not _HOST_TOKEN_RE.fullmatch(host):
                continue
            try:
                obj = _read_private_json_at(
                    dir_fd,
                    name,
                    label=str(cdir / name),
                    max_bytes=MAX_BEACON_BYTES,
                    check_mode=True,
                )
            except FleetStateError:
                continue
            if obj is None:
                continue
            if "host" in obj:
                b_host = obj.get("host")
                if not isinstance(b_host, str) or _has_unsafe_chars(b_host) or not _HOST_TOKEN_RE.fullmatch(b_host):
                    continue
            out[host] = obj
        return out
    finally:
        _safe_close(dir_fd)


# ---------------------------------------------------------------------------
# Phase 2C: Disjoint two-phase anti-herd leases (docs/fleet-load-distribution.md §XII.C.2)
# ---------------------------------------------------------------------------

def build_lease_record(
    *,
    lease_id: str,
    host: str,
    caller_host: str,
    slice_name: str,
    phase: str,
    now_ms: int | None = None,
    created_at_ms: int | None = None,
    spawned_at_ms: int | None = None,
    agent_id: str | None = None,
    admit_reservation_id: str | None = None,
    ttl_ms: int = LEASE_TTL_MS,
) -> dict[str, Any]:
    """Build and validate a canonical two-phase anti-herd lease payload."""
    if not isinstance(host, str) or not _LEASE_HOST_RE.fullmatch(host):
        raise FleetStateError(f"invalid lease target host: {host!r}")
    if not isinstance(caller_host, str) or not _LEASE_HOST_RE.fullmatch(caller_host):
        raise FleetStateError(f"invalid lease caller_host: {caller_host!r}")
    if not isinstance(lease_id, str) or not _LEASE_ID_RE.fullmatch(lease_id):
        raise FleetStateError(f"invalid lease_id: {lease_id!r}")
    if not isinstance(phase, str) or phase not in LEASE_PHASES:
        raise FleetStateError(f"invalid lease phase: {phase!r}")
    if not isinstance(slice_name, str):
        raise FleetStateError("slice_name must be a string")
    if _has_unsafe_chars(slice_name):
        raise FleetStateError("slice_name contains unsafe characters")
    t_ms = int(time.time() * 1000) if now_ms is None else _require_nonneg_int(now_ms, "now_ms")
    created = t_ms if created_at_ms is None else _require_nonneg_int(created_at_ms, "created_at_ms")
    spawned = None if spawned_at_ms is None else _require_nonneg_int(spawned_at_ms, "spawned_at_ms")
    ttl = _require_nonneg_int(ttl_ms, "ttl_ms")
    expires = t_ms if phase == "released" else t_ms + max(1_000, ttl)

    norm_agent_id: str | None = None
    if agent_id is not None:
        if not isinstance(agent_id, str):
            raise FleetStateError("agent_id must be a string or None")
        if _has_unsafe_chars(agent_id):
            raise FleetStateError("agent_id contains unsafe characters")
        if len(agent_id) > 128:
            raise FleetStateError("agent_id exceeds maximum length")
        if agent_id.strip():
            if agent_id != agent_id.strip():
                raise FleetStateError("agent_id must not have outer whitespace")
            norm_agent_id = agent_id

    rec: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "lease_id": lease_id,
        "host": host,
        "caller_host": caller_host,
        "slice": slice_name[:128],
        "phase": phase,
        "created_at_ms": created,
        "spawned_at_ms": spawned,
        "agent_id": norm_agent_id,
        "expires_at_ms": expires,
    }
    if admit_reservation_id is not None:
        if not isinstance(admit_reservation_id, str):
            raise FleetStateError("admit_reservation_id must be a string or None")
        if _has_unsafe_chars(admit_reservation_id):
            raise FleetStateError("admit_reservation_id contains unsafe characters")
        if len(admit_reservation_id) > 128:
            raise FleetStateError("admit_reservation_id exceeds maximum length")
        if admit_reservation_id.strip():
            if admit_reservation_id != admit_reservation_id.strip():
                raise FleetStateError("admit_reservation_id must not have outer whitespace")
            rec["admit_reservation_id"] = admit_reservation_id
    return rec


def lease_counts_against_host(
    lease: Any,
    beacon: dict[str, Any] | None,
    now_ms: int | None = None,
    *,
    skew_ms: int = BEACON_CENSUS_SKEW_MS,
) -> bool:
    """Return True iff `lease` must still be added to `extra_reserved_by_host` for its target host.

    Exact deduplication rule (`docs/fleet-load-distribution.md` §XII.C.2):
    count iff `phase in ("launching", "spawned")`, `now_ms <= expires_at_ms`, AND NOT
    (`phase == "spawned"` AND (`agent_id in beacon.running_agent_ids` OR
     `beacon.agent_census_ts_ms >= spawned_at_ms + skew_ms`)).
    """
    skew_i = _require_nonneg_int(skew_ms, "skew_ms")
    t_ms = int(time.time() * 1000) if now_ms is None else _require_nonneg_int(now_ms, "now_ms")
    if not isinstance(lease, dict):
        return False
    phase = lease.get("phase")
    if not isinstance(phase, str) or phase not in ("launching", "spawned"):
        return False
    if "host" in lease:
        lh = lease.get("host")
        if not isinstance(lh, str) or not _LEASE_HOST_RE.fullmatch(lh):
            return False
    if "caller_host" in lease:
        lc = lease.get("caller_host")
        if not isinstance(lc, str) or not _LEASE_HOST_RE.fullmatch(lc):
            return False
    if "lease_id" in lease:
        lid = lease.get("lease_id")
        if not isinstance(lid, str) or not _LEASE_ID_RE.fullmatch(lid):
            return False
    exp_ms = _finite_ms(lease.get("expires_at_ms"))
    if exp_ms is None:
        return False
    if t_ms > exp_ms:
        return False
    if phase == "launching" and isinstance(beacon, dict):
        admit_rid = lease.get("admit_reservation_id")
        res_ids = beacon.get("reserved_reservation_ids")
        if (
            isinstance(admit_rid, str)
            and admit_rid
            and not _has_unsafe_chars(admit_rid)
            and isinstance(res_ids, list)
            and admit_rid in res_ids
        ):
            return False
    if phase == "spawned" and isinstance(beacon, dict):
        aid = lease.get("agent_id")
        running_ids = beacon.get("running_agent_ids")
        if (
            isinstance(aid, str)
            and aid
            and not _has_unsafe_chars(aid)
            and isinstance(running_ids, list)
            and aid in running_ids
        ):
            return False
        census_ms = _finite_ms(beacon.get("agent_census_ts_ms"))
        spawned_ms = _finite_ms(lease.get("spawned_at_ms"))
        if census_ms is not None and spawned_ms is not None and census_ms >= spawned_ms + skew_i:
            return False
    return True


def count_active_pending_leases(
    leases: list[dict[str, Any]] | None,
    beacons: dict[str, dict[str, Any]] | None,
    *,
    now_ms: int | None = None,
    skew_ms: int = BEACON_CENSUS_SKEW_MS,
) -> dict[str, int]:
    """Sum deduplicated active pending leases per host for `ade_fleet_router.select_host_for_slice`."""
    skew_i = _require_nonneg_int(skew_ms, "skew_ms")
    t_ms = int(time.time() * 1000) if now_ms is None else _require_nonneg_int(now_ms, "now_ms")
    if not leases:
        return {}
    bmap = beacons or {}
    # Deduplicate by (host, caller_host, lease_id), keeping the latest record if duplicates appear.
    by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    for item in leases:
        if not isinstance(item, dict):
            continue
        h = item.get("host")
        c = item.get("caller_host")
        lid = item.get("lease_id")
        if not (
            isinstance(h, str)
            and _LEASE_HOST_RE.fullmatch(h)
            and isinstance(c, str)
            and _LEASE_HOST_RE.fullmatch(c)
            and isinstance(lid, str)
            and _LEASE_ID_RE.fullmatch(lid)
        ):
            continue
        by_key[(h, c, lid)] = item
    counts: dict[str, int] = {}
    for (host, _caller, _lid), rec in by_key.items():
        if lease_counts_against_host(rec, bmap.get(host), t_ms, skew_ms=skew_i):
            counts[host] = counts.get(host, 0) + 1
    return counts


def load_active_pending_leases(
    beacons: dict[str, dict[str, Any]] | None,
    *,
    coord_client: Any = None,
    now_ms: int | None = None,
    timeout_s: float = 1.0,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> dict[str, int]:
    """Best-effort bounded read of active pending leases from `coord.sock`, deduplicated against `beacons`.

    Returns `{}` when NATS/`coord.sock` is unavailable or `ADE_FLEET_LEASES_V1` is not yet provisioned.
    """
    env_map = os.environ if environ is None else environ
    if env_map.get("ADE_FLEET_DISABLE_LEASES", "").strip() == "1":
        return {}
    client = (
        coord_client
        if coord_client is not None
        else CoordFleetClient(timeout_s=timeout_s, home=home, environ=environ)
    )
    try:
        leases, err = client.list_leases()
    except Exception:  # noqa: BLE001 - anti-herd lease reads must never break route_agent planning
        return {}
    if err is not None or not leases:
        return {}
    return count_active_pending_leases(leases, beacons, now_ms=now_ms)


class ActiveLaunchLease:
    """Two-phase launch lease lifecycle helper for `ade-worker-run` (local & remote launches).

    - `start()` publishes `phase="launching"` (`expires_at_ms = now + ttl_ms`) and starts a daemon
      renewal thread refreshing every `renew_interval_s` (15 s) while launch is in progress.
    - `mark_spawned(agent_id, spawned_at_ms=...)` stops renewal and transitions to `phase="spawned"`.
    - `release_pre_spawn()` stops renewal and publishes `phase="released"` ONLY on definite pre-spawn failure.
    - `stop_uncertain()` stops renewal WITHOUT publishing `released`, retaining the lease until reconciled or TTL.
    """

    def __init__(
        self,
        *,
        host: str,
        caller_host: str,
        slice_name: str,
        lease_id: str | None = None,
        coord_client: Any = None,
        ttl_ms: int = LEASE_TTL_MS,
        renew_interval_s: float = LEASE_RENEW_INTERVAL_S,
        home: Path | None = None,
        environ: dict[str, str] | None = None,
    ) -> None:
        self.host = host
        self.caller_host = caller_host
        self.slice_name = slice_name
        self.lease_id = lease_id or f"ls-{uuid.uuid4().hex[:16]}"
        self.ttl_ms = int(ttl_ms)
        self.renew_interval_s = float(renew_interval_s)
        self._env = os.environ if environ is None else environ
        self._client = (
            coord_client
            if coord_client is not None
            else CoordFleetClient(timeout_s=1.5, home=home, environ=environ)
        )
        self._created_at_ms = int(time.time() * 1000)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._terminal = False
        self._active = False
        self._admit_reservation_id: str | None = None

    def _valid_hosts(self) -> bool:
        return (
            self._env.get("ADE_FLEET_DISABLE_LEASES", "").strip() != "1"
            and isinstance(self.host, str)
            and bool(_LEASE_HOST_RE.fullmatch(self.host))
            and isinstance(self.caller_host, str)
            and bool(_LEASE_HOST_RE.fullmatch(self.caller_host))
        )

    def _publish(
        self,
        phase: str,
        *,
        agent_id: str | None = None,
        spawned_at_ms: int | None = None,
    ) -> bool:
        if not self._valid_hosts():
            return False
        try:
            rec = build_lease_record(
                lease_id=self.lease_id,
                host=self.host,
                caller_host=self.caller_host,
                slice_name=self.slice_name,
                phase=phase,
                created_at_ms=self._created_at_ms,
                spawned_at_ms=spawned_at_ms,
                agent_id=agent_id,
                admit_reservation_id=self._admit_reservation_id if phase == "launching" else None,
                ttl_ms=self.ttl_ms,
            )
            res, err = self._client.publish_lease(
                host=self.host,
                caller_host=self.caller_host,
                lease_id=self.lease_id,
                lease=rec,
            )
            return err is None and res is not None
        except Exception:  # noqa: BLE001 - anti-herd lease publishing is best-effort
            return False

    def _renew_loop(self) -> None:
        while not self._stop.wait(self.renew_interval_s):
            with self._lock:
                if self._terminal:
                    return
                self._publish("launching")

    def start(self) -> bool:
        """Publish initial `launching` lease and start periodic renewal while launch is in flight."""
        if not self._valid_hosts():
            return False
        with self._lock:
            if self._terminal:
                return False
            self._created_at_ms = int(time.time() * 1000)
            ok = self._publish("launching")
            self._active = ok
            if ok and self.renew_interval_s > 0:
                t = threading.Thread(target=self._renew_loop, name=f"ade-lease-{self.lease_id}", daemon=True)
                self._thread = t
                t.start()
            return ok

    def _halt_renewer(self) -> None:
        self._stop.set()
        t = self._thread
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=0.5)
        self._thread = None

    def bind_admit_reservation(self, admit_reservation_id: str | None) -> bool:
        """Attach target `load-watch admit` reservation ID onto an active `launching` lease so beacons never double-count it."""
        if not isinstance(admit_reservation_id, str) or not admit_reservation_id.strip():
            return False
        with self._lock:
            if self._terminal or not self._active:
                return False
            self._admit_reservation_id = admit_reservation_id.strip()
            return self._publish("launching")

    def mark_spawned(self, agent_id: str, *, spawned_at_ms: int | None = None) -> bool:
        """Transition lease to `spawned` (retained until beacon census deduplicates or TTL expires)."""
        with self._lock:
            if self._terminal:
                return False
            self._terminal = True
            self._stop.set()
            was_active = self._active
        self._halt_renewer()
        if not was_active:
            return False
        t_spawn = int(time.time() * 1000) if spawned_at_ms is None else int(spawned_at_ms)
        return self._publish("spawned", agent_id=agent_id, spawned_at_ms=t_spawn)

    def release_pre_spawn(self) -> bool:
        """Mark lease `released` ONLY after a definite pre-spawn failure (never after spawn may have started)."""
        with self._lock:
            if self._terminal:
                return False
            self._terminal = True
            self._stop.set()
            was_active = self._active
        self._halt_renewer()
        if not was_active:
            return False
        return self._publish("released")

    def stop_uncertain(self) -> None:
        """Stop renewing on an uncertain launch outcome while RETAINING the `launching` lease until TTL/reconcile."""
        with self._lock:
            self._terminal = True
            self._stop.set()
        self._halt_renewer()
