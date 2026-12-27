#!/usr/bin/env -S python3 -I
"""ade_no_report: launch receipts and the NO-REPORT watcher (issue #1287; docs/no-report-detector.md).

A worker launched by `bin/ade-worker-run` that ends its first turn without ever touching its reserved report stub (a text-only
"BLOCKED" answer with no tool call, observed 2026-12-04) leaves the lead's `wait-file` on the done marker with nothing to see. This module
closes that gap in two halves:

* `write_receipt` (called by ade-worker-run right after the launch): one JSON file per launch holding the worker id, lead, cwd,
  report and done-marker paths and the identity of the reserved stub.
* `scan` (the `bin/ade-no-report-watch` command, a one-shot pass run on an interval): joins every pending receipt to the worker's
  live state. When the worker is idle, has ended a turn, has no pending permission or question, and for the whole grace period
  its stub stayed untouched with no done marker, it rechecks all of that once more and then (1) writes the done marker
  exclusively with a first line `NO-REPORT: ...` so a waiter on the marker wakes and reads the outcome, and (2) sends the lead
  exactly one machine-generated notice. It never retries the worker, never archives it, never touches or deletes the stub.

State lives in the receipt, so a restart, or a watcher that attaches after the turn ended, replays the same decision from disk.
At-most-once notice: the receipt records `sending` before the send and a later run never repeats an unconfirmed one."""
from __future__ import annotations

import argparse
import errno
import fcntl
import json
import math
import os
import re
import selectors
import signal
import stat
import subprocess
import sys
import time
import unicodedata
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_BIN_DIR = str(Path(__file__).resolve().parent)
if _BIN_DIR not in sys.path:
    sys.path.insert(0, _BIN_DIR)
_RESOLVED_PARENTS = Path(__file__).resolve().parents
_LIB_DIR = str(_RESOLVED_PARENTS[1] / "lib") if len(_RESOLVED_PARENTS) > 1 else ""
if _LIB_DIR and Path(_LIB_DIR, "ade_diag_redact.py").is_file() and _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

_FALLBACK_ANSI_RE = re.compile(r"\x1b\[[0-?]{0,64}[ -/]{0,16}[@-~]")
_FALLBACK_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]"
)
_FALLBACK_URL_USERINFO_RE = re.compile(r"(?i)(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{0,15}://)[^/\s?#]+@")
_FALLBACK_MASKED_RE = re.compile(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{16,})")
_FALLBACK_PREFIX_RE = re.compile(
    r"""(?i)(?:Bearer[ \t]+|(?<![A-Za-z0-9_])(?:token|secret|password|api[-_]?key)(?:\\"|["'])?[ \t]*[:=][ \t]*)"""
)


def _scan_fallback_redacted_span(text: str, pos: int, *, stop_chars: str) -> tuple[str, int]:
    """Scan one Bearer/KV value in O(len) time without regex backtracking."""
    n = len(text)
    if pos >= n or text[pos] == "\n":
        return "", pos
    if text.startswith('\\"', pos):
        i = pos + 2
        while i < n and text[i] != "\n":
            if text.startswith("\\\\", i):
                i += 2
                continue
            if text.startswith('\\"', i):
                return '\\"[REDACTED]\\"', i + 2
            i += 1
        return '\\"[REDACTED]\\"', i
    if text[pos] in ('"', "'"):
        q = text[pos]
        i = pos + 1
        while i < n and text[i] != "\n":
            if text[i] == "\\":
                if i + 1 < n and text[i + 1] != "\n":
                    i += 2
                    continue
                i += 1
                break
            if text[i] == q:
                return f"{q}[REDACTED]{q}", i + 1
            i += 1
        return f"{q}[REDACTED]{q}", i
    i = pos
    if text.startswith("[REDACTED]", pos):
        end = pos + len("[REDACTED]")
        if end == n or text[end].isspace() or text[end] in stop_chars:
            return "[REDACTED]", end
        i = end
    while i < n and not text[i].isspace() and text[i] not in stop_chars:
        i += 1
    if i == pos:
        return "", pos
    return "[REDACTED]", i


def _avoid_split_redacted(text: str | bytes, cut: int) -> int:
    if cut <= 0:
        return 0
    if isinstance(text, bytes):
        marker_b = b"[REDACTED]"
        lo = max(0, cut - len(marker_b) + 1)
        start = text.rfind(b"[", lo, cut)
        while start != -1:
            if text.startswith(marker_b, start) and start + len(marker_b) > cut:
                return start
            if start <= lo:
                break
            start = text.rfind(b"[", lo, start)
        return cut
    marker_s = "[REDACTED]"
    lo = max(0, cut - len(marker_s) + 1)
    start = text.rfind("[", lo, cut)
    while start != -1:
        if text.startswith(marker_s, start) and start + len(marker_s) > cut:
            return start
        if start <= lo:
            break
        start = text.rfind("[", lo, start)
    return cut


def _fallback_sanitize_diagnostic(
    text: object,
    *,
    max_len: int | None = None,
    max_bytes: int | None = None,
    single_line: bool = True,
) -> str:
    """Compact linear-time fallback sanitizer when copied without lib/ade_diag_redact.py."""
    if isinstance(max_len, bool) or (max_len is not None and not isinstance(max_len, int)):
        raise TypeError("max_len must be an int or None")
    if isinstance(max_bytes, bool) or (max_bytes is not None and not isinstance(max_bytes, int)):
        raise TypeError("max_bytes must be an int or None")
    if (max_len is not None and max_len <= 0) or (max_bytes is not None and max_bytes <= 0):
        return ""
    if text is None:
        return ""
    s = bytes(text).decode("utf-8", errors="replace") if isinstance(text, (bytes, bytearray)) else str(text)
    s = _FALLBACK_ANSI_RE.sub("", s)
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    s = _FALLBACK_CTRL_RE.sub("", s)
    if "://" in s and "@" in s:
        s = _FALLBACK_URL_USERINFO_RE.sub(r"\1[REDACTED]@", s)
    s = _FALLBACK_MASKED_RE.sub("[REDACTED]", s)
    out: list[str] = []
    pos = 0
    while True:
        match = _FALLBACK_PREFIX_RE.search(s, pos)
        if match is None:
            out.append(s[pos:])
            break
        out.append(s[pos : match.end()])
        is_bearer = match.group(0).lower().startswith("bearer")
        repl, end = _scan_fallback_redacted_span(s, match.end(), stop_chars="" if is_bearer else ",;}\"'\\]")
        if repl:
            out.append(repl)
            pos = end
        else:
            pos = match.end()
    s = "".join(out)
    if single_line:
        s = re.sub(r"\s+", " ", s).strip()
    if max_len is not None and len(s) > max_len:
        if max_len >= 3:
            s = s[: _avoid_split_redacted(s, max_len - 3)] + "..."
        else:
            s = s[: _avoid_split_redacted(s, max_len)]
    if max_bytes is not None:
        raw = s.encode("utf-8")
        if len(raw) > max_bytes:
            if max_bytes <= 3:
                cut = _avoid_split_redacted(raw, max_bytes)
                s = raw[:cut].decode("utf-8", errors="ignore")
            else:
                cut = max_bytes - 3
                while cut > 0 and (raw[cut] & 0xC0) == 0x80:
                    cut -= 1
                cut = _avoid_split_redacted(raw, cut)
                s = raw[:cut].decode("utf-8", errors="ignore") + "..."
    return s


try:
    from ade_diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic  # noqa: E402
except ImportError:
    _shared_sanitize_diagnostic = _fallback_sanitize_diagnostic

SCHEMA = 1
MAX_RECEIPT_BYTES = 64 * 1024
MAX_JSON_BYTES = 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_PATH_CHARS = 4096
MAX_WORKSPACE_ID_CHARS = 256
MAX_LAUNCH_ID_CHARS = 128
MAX_MARKER_BYTES = 16 * 1024
MAX_SUBPROCESS_OUTPUT_BYTES = 1024 * 1024
SUBPROCESS_TIMEOUT_S = 30.0
STUB_TEXT = "STATUS: working\n"           # ade-worker-run's reservation, byte for byte
_STUB_BYTES = STUB_TEXT.encode("utf-8")
SLICE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
AGENT_ID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
DEFAULT_GRACE_S = 90.0
DEFAULT_MAX_AGE_H = 48.0
DEFAULT_UNACKED_DONE_S = 1800.0           # 30 minutes: report `.done` with no `.done.ack` (issue #1836)
TURN_ITEM_TYPES = frozenset({"assistant_message", "reasoning", "error", "todo", "compaction"})   # what a zero-tool turn can leave

# receipt states: `pending` is the only one that is judged again; the rest are outcomes.
PENDING = "pending"
MARKED = "marked"                # done marker written, the lead's notice still owed (lead busy, archived or handed off)
SENDING = "sending"              # a send was started and not confirmed: never repeated (at-most-once)
NOTIFIED = "notified"
REPORTED = "reported"            # the worker wrote the stub or the marker itself: nothing to say
RACED = "raced"                  # a report appeared while the marker was being written: marker emptied, no notice
ARCHIVED = "archived"            # somebody archived the worker: the lead already handled it
EXPIRED = "expired"
TERMINAL = frozenset({NOTIFIED, REPORTED, RACED, ARCHIVED, EXPIRED})
VALID_STATES = frozenset({PENDING, MARKED, SENDING, NOTIFIED, REPORTED, RACED, ARCHIVED, EXPIRED})

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp", "Cs"})
_MACOS_OS_ALIAS_NAMES = frozenset({"var", "tmp", "etc"})


class NoReportError(Exception):
    """A usage or environment error (exit 2)."""


class ProbeError(Exception):
    """The daemon could not say; the receipt is left as it was."""


def _has_unsafe_chars(value: str, *, allow_newline: bool = False) -> bool:
    if "\x00" in value:
        return True
    for ch in value:
        if allow_newline and ch == "\n":
            continue
        if unicodedata.category(ch) in _UNSAFE_CATEGORIES:
            return True
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return True
    return False


def sanitize_diagnostic(text: object, limit: int | None = None) -> str:
    """Delegate diagnostic redaction and sanitization to shared linear-time `lib/ade_diag_redact.py`."""
    if limit is not None:
        if isinstance(limit, bool):
            raise TypeError("limit must be int or None, not bool")
        cap = max(0, int(limit))
        if cap == 0:
            return ""
        return _shared_sanitize_diagnostic(text, max_len=cap, single_line=True)
    return _shared_sanitize_diagnostic(text, max_len=None, single_line=True)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {token}")


def _parse_finite_float(literal: str) -> float:
    value = float(literal)
    if not math.isfinite(value):
        raise ValueError("non-finite JSON number")
    return value


def _json_exceeds_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> bool:
    """Linear O(N) JSON nesting-depth guard that ignores brackets inside JSON strings."""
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
                return True
        elif ch in "]}":
            if depth > 0:
                depth -= 1
    return False


def _loads_json_strict(raw: bytes | str, *, max_bytes: int, max_depth: int = MAX_JSON_DEPTH) -> Any:
    """Parse JSON with byte cap, NUL/UTF-8/surrogate rejection, depth cap, and NaN/Infinity rejection."""
    if isinstance(raw, bytes):
        if len(raw) > max_bytes or b"\x00" in raw:
            raise ValueError("JSON payload exceeds size limit or contains NUL")
        text = raw.decode("utf-8", errors="strict")
    elif isinstance(raw, str):
        for ch in raw:
            if ch in ("\n", "\r", "\t"):
                continue
            if ch == "\x00" or unicodedata.category(ch) in _UNSAFE_CATEGORIES:
                raise ValueError("JSON payload contains unsafe control or surrogate character")
        try:
            encoded = raw.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError("JSON payload contains invalid UTF-8 surrogate") from exc
        if len(encoded) > max_bytes:
            raise ValueError("JSON payload exceeds size limit")
        text = raw
    else:
        raise ValueError("JSON payload must be bytes or str")
    if _json_exceeds_depth(text, max_depth=max_depth):
        raise ValueError("JSON nesting depth exceeded")
    return json.loads(text, parse_constant=_reject_json_constant, parse_float=_parse_finite_float)


def _fsync_dir_fd(dir_fd: int) -> None:
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.EROFS, errno.EBADF):
            raise


def _open_dir_nofollow(path: Path | str, *, check_owner: bool = False, create: bool = False) -> int:
    raw = os.fspath(path)
    if not raw or _has_unsafe_chars(raw):
        raise OSError(errno.EINVAL, "invalid directory path")
    flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    is_abs = raw.startswith("/")
    parts = [p for p in raw.split("/") if p and p != "."]
    if any(p == ".." for p in parts):
        raise OSError(errno.EINVAL, "directory path traversal rejected")
    cur_fd = os.open("/" if is_abs else ".", flags)
    try:
        for idx, part in enumerate(parts):
            try:
                nxt = os.open(part, flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                created = False
                try:
                    os.mkdir(part, 0o700, dir_fd=cur_fd)
                    created = True
                except FileExistsError:
                    pass
                _fsync_dir_fd(cur_fd)
                nxt = os.open(part, flags, dir_fd=cur_fd)
                if created:
                    st_new = os.fstat(nxt)
                    if st_new.st_mode & 0o077:
                        os.fchmod(nxt, 0o700)       # only a directory this call made: never re-mode one the operator pointed at
            except OSError as exc:
                if (
                    exc.errno == errno.ELOOP
                    and is_abs
                    and sys.platform == "darwin"
                    and idx == 0
                    and part in _MACOS_OS_ALIAS_NAMES
                ):
                    lst = os.lstat(part, dir_fd=cur_fd)
                    lt = os.readlink(part, dir_fd=cur_fd) if stat.S_ISLNK(lst.st_mode) else ""
                    if stat.S_ISLNK(lst.st_mode) and lst.st_uid == 0 and lt in (f"private/{part}", f"/private/{part}"):
                        priv_fd = os.open("private", flags, dir_fd=cur_fd)
                        try:
                            priv_st = os.fstat(priv_fd)
                            if not stat.S_ISDIR(priv_st.st_mode) or priv_st.st_uid != 0:
                                raise OSError(errno.ELOOP, f"untrusted /private target for /{part}") from exc
                            nxt = os.open(part, flags, dir_fd=priv_fd)
                        finally:
                            os.close(priv_fd)
                    else:
                        raise
                else:
                    raise
            os.close(cur_fd)
            cur_fd = nxt
        st = os.fstat(cur_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise NoReportError(f"{path} is not a directory")
        if check_owner and st.st_uid != os.getuid():
            raise NoReportError(f"{path} is not a directory of yours (a symlink or another user's)")
    except BaseException:
        os.close(cur_fd)
        raise
    return cur_fd


def _open_read_regular_nofollow(
    path: Path | str,
    *,
    dir_fd: int | None = None,
) -> tuple[int, os.stat_result] | None:
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    if dir_fd is None:
        fd = os.open(path, flags)
    else:
        fd = os.open(path, flags, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            return None
    except BaseException:
        os.close(fd)
        raise
    return fd, st


def _read_bounded_fd(fd: int, max_bytes: int) -> bytes | None:
    """Read at most `max_bytes + 1` bytes from `fd`; returns None if larger than `max_bytes`."""
    chunks: list[bytes] = []
    total = 0
    limit = max_bytes + 1
    while total < limit:
        chunk = os.read(fd, min(65536, limit - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    if total > max_bytes:
        return None
    return b"".join(chunks)


def _write_all_fd(fd: int, payload: bytes) -> None:
    view = memoryview(payload)
    written = 0
    while written < len(view):
        written += os.write(fd, view[written:])


def default_state_dir(home: Path | None = None) -> Path:
    env = os.environ.get("ADE_NO_REPORT_DIR")
    if env:
        if _bad_path(env):
            raise NoReportError("ADE_NO_REPORT_DIR must be an absolute path without control characters")
        return Path(env)
    return (home or Path.home()) / ".local/state/djbclark-ade/no-report"


def _bad_path(p: Any, *, is_file: bool = False) -> bool:
    if not isinstance(p, str) or not p.startswith("/") or len(p) > MAX_PATH_CHARS:
        return True
    if _has_unsafe_chars(p):
        return True
    parts = p.split("/")
    if any(part == ".." for part in parts):
        return True
    if is_file and os.path.basename(p) in ("", ".", ".."):
        return True
    return False


def _write_atomic(path: Path, data: dict) -> None:
    payload = json.dumps(data, indent=1, sort_keys=True, allow_nan=False).encode("utf-8") + b"\n"
    if len(payload) > MAX_RECEIPT_BYTES:
        raise NoReportError(f"receipt exceeds maximum size ({MAX_RECEIPT_BYTES} bytes)")
    parent = path.parent
    name = path.name
    if not name or name in (".", "..") or "/" in name or _has_unsafe_chars(name):
        raise NoReportError(f"unusable receipt file name {name!r}")
    dir_fd = _open_dir_nofollow(parent, check_owner=True)
    tmp_name = ""
    fd = -1
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
        for _ in range(16):
            candidate = f".{name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
            try:
                fd = os.open(candidate, flags, 0o600, dir_fd=dir_fd)
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if fd < 0:
            raise OSError(errno.EEXIST, "could not create unique temporary receipt file")
        try:
            os.fchmod(fd, 0o600)
            _write_all_fd(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
            fd = -1
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_name = ""
        _fsync_dir_fd(dir_fd)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        raise
    finally:
        os.close(dir_fd)


def _ensure_dir(d: Path) -> None:
    try:
        dir_fd = _open_dir_nofollow(d, check_owner=True, create=True)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise NoReportError(f"{d} is not a directory of yours (a symlink or another user's)") from exc
        raise
    os.close(dir_fd)


def receipts_dir(state_dir: Path) -> Path:
    return state_dir / "receipts"


def receipt_path(state_dir: Path, agent_id: str) -> Path:
    if not isinstance(agent_id, str) or not AGENT_ID_RE.fullmatch(agent_id):
        raise NoReportError(f"unusable agent id {agent_id!r}")
    return receipts_dir(state_dir) / f"{agent_id}.json"


def stub_identity(report: str) -> dict | None:
    """The identity of the report file as it is now when it is exactly the reserved stub, else None (no stub: absent or not ours)."""
    if _bad_path(report, is_file=True):
        return None
    try:
        opened = _open_read_regular_nofollow(report)
        if opened is None:
            return None
        fd, st = opened
        try:
            body = _read_bounded_fd(fd, len(_STUB_BYTES))
        finally:
            os.close(fd)
        if body != _STUB_BYTES:
            return None
        return {"dev": st.st_dev, "ino": st.st_ino, "size": st.st_size}
    except OSError:
        return None


def _is_valid_stub(stub: Any) -> bool:
    return (
        isinstance(stub, dict)
        and all(type(stub.get(k)) is int and stub[k] >= 0 for k in ("dev", "ino", "size"))
    )


def _is_valid_int_list(value: Any, *, expected_len: int | None = None) -> bool:
    if not isinstance(value, list):
        return False
    if expected_len is not None and len(value) != expected_len:
        return False
    return all(type(item) is int and item >= 0 for item in value)


def _is_finite_number(value: Any) -> bool:
    if type(value) not in (int, float):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def write_receipt(*, agent_id: str, lead: str, cwd: str, report: str, done: str, slice_name: str = "", workspace_id: str = "",
                  stub: dict | None, state_dir: Path | None = None, now: float | None = None) -> Path:
    """Record one launch. `stub` is the reserved stub's identity (dev, ino, size) or None when the report did not exist at launch
    (a brief-labelled path): then "untouched" means the report is still absent. Raises NoReportError/OSError; the caller treats a failure
    as a warning, never as a failed launch (the worker already exists)."""
    if not isinstance(agent_id, str) or not isinstance(lead, str) or not AGENT_ID_RE.fullmatch(agent_id) or not AGENT_ID_RE.fullmatch(lead):
        raise NoReportError("agent and lead must be Paseo UUIDs")
    for label, p, is_file in (("cwd", cwd, False), ("report", report, True), ("done", done, True)):
        if _bad_path(p, is_file=is_file):
            raise NoReportError(f"{label} path {p!r} is not absolute or holds a control character")
    if os.path.dirname(done) != os.path.dirname(report) or done == report:
        raise NoReportError("the done marker is not beside the report")
    if not isinstance(slice_name, str) or (slice_name and not SLICE_RE.fullmatch(slice_name)):
        raise NoReportError(f"unusable slice name {slice_name!r}")
    if not isinstance(workspace_id, str) or len(workspace_id) > MAX_WORKSPACE_ID_CHARS or _has_unsafe_chars(workspace_id):
        raise NoReportError(f"unusable workspace id {workspace_id!r}")
    if stub is not None and not _is_valid_stub(stub):
        raise NoReportError("invalid stub identity")
    if now is not None and not _is_finite_number(now):
        raise NoReportError("receipt timestamp must be a finite number")
    sd = Path(state_dir) if state_dir else default_state_dir()
    if _has_unsafe_chars(str(sd)):
        raise NoReportError("state directory holds a control character")
    _ensure_dir(sd)
    _ensure_dir(receipts_dir(sd))
    rec = {"version": SCHEMA, "launch_id": str(uuid.uuid4()), "agent_id": agent_id, "lead": lead, "cwd": cwd, "slice": slice_name,
           "workspace_id": workspace_id, "report": report, "done": done, "stub": stub, "created_at": now if now is not None else time.time(),
           "state": PENDING, "idle_since": None, "idle_updated_at": None}
    path = receipt_path(sd, agent_id)
    _write_atomic(path, rec)
    return path


def load_receipt(path: Path) -> dict | None:
    try:
        if _has_unsafe_chars(str(path)):
            return None
        opened = _open_read_regular_nofollow(path)
        if opened is None:
            return None
        fd, _st = opened
        try:
            data = _read_bounded_fd(fd, MAX_RECEIPT_BYTES)
        finally:
            os.close(fd)
        if data is None:
            return None
        rec = _loads_json_strict(data, max_bytes=MAX_RECEIPT_BYTES, max_depth=MAX_JSON_DEPTH)
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(rec, dict) or type(rec.get("version")) is not int or rec.get("version") != SCHEMA:
        return None
    if not (isinstance(rec.get("agent_id"), str) and AGENT_ID_RE.fullmatch(rec["agent_id"])
            and isinstance(rec.get("lead"), str) and AGENT_ID_RE.fullmatch(rec["lead"])):
        return None
    if _bad_path(rec.get("report"), is_file=True) or _bad_path(rec.get("done"), is_file=True):
        return None
    if os.path.dirname(rec["done"]) != os.path.dirname(rec["report"]) or rec["done"] == rec["report"]:
        return None                                   # the marker sits beside its report, never elsewhere
    if "cwd" in rec and _bad_path(rec.get("cwd")):
        return None
    if not isinstance(rec.get("slice", ""), str) or (rec.get("slice") and not SLICE_RE.fullmatch(rec["slice"])):
        return None
    ws_id = rec.get("workspace_id", "")
    if not isinstance(ws_id, str) or len(ws_id) > MAX_WORKSPACE_ID_CHARS or _has_unsafe_chars(ws_id):
        return None
    if "launch_id" in rec:
        lid = rec["launch_id"]
        if not isinstance(lid, str) or len(lid) > MAX_LAUNCH_ID_CHARS or _has_unsafe_chars(lid):
            return None
    if "state" in rec and (not isinstance(rec["state"], str) or rec["state"] not in VALID_STATES):
        return None
    if path.name != rec["agent_id"] + ".json":       # a receipt only ever speaks for its own file name
        return None
    stub = rec.get("stub")
    if stub is not None and not _is_valid_stub(stub):
        return None
    for num_key in ("idle_since", "unacked_done_since", "reported_at", "marked_at", "send_started_at", "notified_at", "unacked_done_send_started_at", "unacked_done_notified_at"):
        val = rec.get(num_key)
        if val is not None and not _is_finite_number(val):
            return None
    for str_key in ("idle_updated_at", "marker", "marker_error", "notice", "unacked_done_state", "unacked_done_notice"):
        val = rec.get(str_key)
        if val is not None and (not isinstance(val, str) or len(val) > 512 or _has_unsafe_chars(val)):
            return None
    marker_text_val = rec.get("marker_text")
    if marker_text_val is not None and (
        not isinstance(marker_text_val, str)
        or len(marker_text_val.encode("utf-8", errors="ignore")) > MAX_MARKER_BYTES
        or _has_unsafe_chars(marker_text_val, allow_newline=True)
    ):
        return None
    if rec.get("marker_stat") is not None and not _is_valid_int_list(rec["marker_stat"], expected_len=2):
        return None
    for key_field in ("unacked_done_key", "unacked_done_notified_key"):
        if rec.get(key_field) is not None and not _is_valid_int_list(rec[key_field], expected_len=3):
            return None
    if "pi_cap_handled" in rec and not isinstance(rec["pi_cap_handled"], bool):
        return None
    return rec


# ---------------------------------------------------------------- subprocess helpers

def _validate_argv(argv: Sequence[str], *, allow_newline_after_exe: bool = True) -> list[str]:
    if not isinstance(argv, Sequence) or isinstance(argv, (str, bytes)) or not argv:
        raise ValueError("subprocess argv must be a non-empty sequence of strings")
    out: list[str] = []
    for idx, arg in enumerate(argv):
        if not isinstance(arg, str):
            raise ValueError("subprocess argv entries must be strings")
        if idx == 0:
            if not arg or _bad_path(arg, is_file=True):
                raise ValueError("subprocess executable path must be absolute and free of control characters")
        else:
            if "\x00" in arg:
                raise ValueError("subprocess argument contains NUL")
            if _has_unsafe_chars(arg, allow_newline=allow_newline_after_exe):
                raise ValueError("subprocess argument contains unsafe control or surrogate character")
        out.append(arg)
    return out


def _is_real_stalls_fn(fn: Any, st_module: Any, name: str) -> bool:
    return (
        callable(fn)
        and getattr(fn, "__module__", None) == st_module.__name__
        and getattr(fn, "__qualname__", None) == name
    )


def _terminate_process_group(proc: subprocess.Popen[bytes], *, grace_s: float = 2.0) -> None:
    """Terminate and reap a child's process group, escalating to SIGKILL if any member survives SIGTERM."""
    pid = proc.pid
    use_pg = hasattr(os, "killpg") and pid > 0
    if use_pg:
        try:
            os.killpg(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except OSError:
            try:
                proc.terminate()
            except OSError:
                pass
    else:
        try:
            proc.terminate()
        except OSError:
            pass

    term_deadline = time.monotonic() + max(0.0, grace_s)
    group_alive = True
    while True:
        proc.poll()
        if use_pg:
            try:
                os.killpg(pid, 0)
            except ProcessLookupError:
                group_alive = False
                break
            except PermissionError:
                group_alive = True
            except OSError:
                group_alive = proc.poll() is None
        elif proc.poll() is not None:
            group_alive = False
            break
        remaining = term_deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(0.02, remaining))

    if group_alive or proc.poll() is None:
        if use_pg:
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass
        else:
            try:
                proc.kill()
            except OSError:
                pass

    if proc.poll() is None:
        try:
            proc.wait(timeout=5.0)
        except (subprocess.TimeoutExpired, OSError):
            pass


def _run_bounded(
    argv: Sequence[str],
    warnings: list[str],
    *,
    env: Mapping[str, str] | None = None,
    timeout: float = SUBPROCESS_TIMEOUT_S,
    max_output_bytes: int = MAX_SUBPROCESS_OUTPUT_BYTES,
) -> subprocess.CompletedProcess[str] | None:
    """Run a subprocess safely with DEVNULL stdin, timeout, bounded output, and UTF-8 replacement decoding."""
    try:
        validated = _validate_argv(argv)
    except ValueError as exc:
        warnings.append(f"invalid command rejected: {sanitize_diagnostic(exc, limit=160)}")
        return None
    proc: subprocess.Popen[bytes] | None = None
    sel: selectors.BaseSelector | None = None
    try:
        proc = subprocess.Popen(
            validated,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=dict(env) if env is not None else None,
            shell=False,
            close_fds=True,
            start_new_session=hasattr(os, "killpg"),
        )
        sel = selectors.DefaultSelector()
        buffers: dict[int, bytearray] = {}
        pipe_out = proc.stdout
        pipe_err = proc.stderr
        if pipe_out is not None:
            os.set_blocking(pipe_out.fileno(), False)
            sel.register(pipe_out, selectors.EVENT_READ, data="stdout")
            buffers[pipe_out.fileno()] = bytearray()
        if pipe_err is not None:
            os.set_blocking(pipe_err.fileno(), False)
            sel.register(pipe_err, selectors.EVENT_READ, data="stderr")
            buffers[pipe_err.fileno()] = bytearray()
        deadline = time.monotonic() + timeout
        out_fd = pipe_out.fileno() if pipe_out is not None else -1
        err_fd = pipe_err.fileno() if pipe_err is not None else -1
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _terminate_process_group(proc)
                warnings.append(f"{sanitize_diagnostic(validated[0], limit=120)} timed out")
                return None
            events = sel.select(timeout=remaining)
            for key, _mask in events:
                buf = buffers[key.fd]
                to_read = min(65536, max_output_bytes + 1 - len(buf))
                try:
                    chunk = os.read(key.fd, to_read)
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    key.fileobj.close()
                    continue
                buf.extend(chunk)
                if len(buf) > max_output_bytes:
                    _terminate_process_group(proc)
                    warnings.append(f"{sanitize_diagnostic(validated[0], limit=120)} output exceeded limit")
                    return None
        remaining = max(0.0, deadline - time.monotonic())
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            _terminate_process_group(proc)
            warnings.append(f"{sanitize_diagnostic(validated[0], limit=120)} timed out")
            return None
        stdout_text = buffers.get(out_fd, bytearray()).decode("utf-8", errors="replace")
        stderr_text = buffers.get(err_fd, bytearray()).decode("utf-8", errors="replace")
        return subprocess.CompletedProcess(validated, rc, stdout_text, stderr_text)
    except (OSError, subprocess.SubprocessError) as exc:
        if proc is not None:
            _terminate_process_group(proc)
        warnings.append(f"{sanitize_diagnostic(validated[0], limit=120)} failed: {sanitize_diagnostic(exc, limit=160)}")
        return None
    except BaseException:
        if proc is not None:
            _terminate_process_group(proc)
        raise
    finally:
        if sel is not None:
            sel.close()
        if proc is not None:
            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None and not pipe.closed:
                    try:
                        pipe.close()
                    except OSError:
                        pass


def _decode_proc_text(value: Any, *, max_bytes: int = MAX_SUBPROCESS_OUTPUT_BYTES) -> str:
    if isinstance(value, bytes):
        return value[:max_bytes].decode("utf-8", errors="replace")
    if isinstance(value, str):
        return value[:max_bytes]
    return ""


# ---------------------------------------------------------------- the worker's live state

@dataclass
class Snapshot:
    status: str
    archived: bool
    pending_permissions: int
    turn_ended: bool                 # eligible: the whole timeline is the launch brief, no tool call, and at least one answer or error
    updated_at: str


class DaemonProbe:
    """Reads one worker through the loopback daemon API (read only): `inspect` for status, archive flag, pending permission/question
    cards and `updatedAt`; the timeline for 'a turn has ended'."""

    def __init__(self, client: Any = None, url: str | None = None):
        if client is None:
            import ade_paseo_client as pc
            client = pc.PaseoClient(url=url, timeout=20.0)
        self.client = client

    def snapshot(self, agent_id: str) -> Snapshot | None:
        import ade_paseo_client as pc
        if not isinstance(agent_id, str) or not AGENT_ID_RE.fullmatch(agent_id):
            raise ProbeError("invalid agent id")
        try:
            info = self.client.inspect_agent(agent_id, cli_shape=True)
        except pc.AgentNotFoundError:
            return None
        except pc.DaemonError as exc:
            raise ProbeError(sanitize_diagnostic(exc, limit=240)) from exc
        if not isinstance(info, dict):
            raise ProbeError("inspect returned no object")
        raw_status = info.get("Status")
        status = raw_status.lower() if isinstance(raw_status, str) and not _has_unsafe_chars(raw_status) else ""
        perms = info.get("PendingPermissions")
        raw_updated = info.get("UpdatedAt")
        updated_at = raw_updated if isinstance(raw_updated, str) and len(raw_updated) <= 128 and not _has_unsafe_chars(raw_updated) else ""
        snap = Snapshot(
            status=status,
            archived=info.get("Archived") is True,
            pending_permissions=len(perms) if isinstance(perms, list) else 0,
            turn_ended=False,
            updated_at=updated_at,
        )
        if status == "idle" and not snap.archived:
            snap.turn_ended = self._turn_ended(agent_id)
        return snap

    def _turn_ended(self, agent_id: str) -> bool:
        """True only for the case a footer cannot cover: the whole timeline is the launch brief (exactly one user message), no tool call
        at all, and the worker answered (assistant text, an error ...). A turn that called a tool, a second user message (a re-task, a
        lead's message), or a history longer than one page is not this case and is never flagged: such a worker may be waiting on a
        background job or on its lead, and the stalls and deadline tools judge it."""
        import ade_paseo_client as pc
        try:
            for entries, _mode, has_older in self.client.iter_agent_timeline_pages(agent_id, limit=200):
                if has_older or not isinstance(entries, list):
                    return False
                kinds = []
                for e in entries:
                    if not isinstance(e, dict):
                        return False
                    item = e.get("item") if isinstance(e.get("item"), dict) else e
                    kinds.append(item.get("type") if isinstance(item, dict) else None)
                return (kinds.count("user_message") == 1 and "tool_call" not in kinds and kinds[0:1] == ["user_message"]
                        and any(k in TURN_ITEM_TYPES for k in kinds[1:]))
        except pc.DaemonError as exc:
            raise ProbeError(sanitize_diagnostic(exc, limit=240)) from exc
        return False


# ---------------------------------------------------------------- the decision

@dataclass
class Config:
    state_dir: Path
    grace_s: float = DEFAULT_GRACE_S
    max_age_h: float = DEFAULT_MAX_AGE_H
    unacked_done_s: float = DEFAULT_UNACKED_DONE_S
    now: Callable[[], float] = time.time
    dry_run: bool = False
    prune_days: float = 14.0
    probe: Any = None                                  # .snapshot(agent_id) -> Snapshot | None; default DaemonProbe
    sender: Callable[[str, str], str] | None = None    # (lead, text) -> "sent" | "later" | "unknown" | "refused"; default: the stalls helpers
    warnings: list[str] = field(default_factory=list)
    events: list[str] = field(default_factory=list)


def report_state(rec: dict, *, check_done: bool = True) -> str:
    """`untouched` | `written` | `done`: what the worker has done with its report since the launch. `check_done=False` judges the stub
    alone (after the watcher wrote the marker itself)."""
    if check_done and os.path.lexists(rec["done"]):
        return "done"
    stub = rec.get("stub")
    try:
        opened = _open_read_regular_nofollow(rec["report"])
    except FileNotFoundError:
        return "untouched" if stub is None else "written"      # a stub that is gone was removed by someone: not ours to judge
    except OSError:
        return "written"
    if stub is None:
        if opened is not None:
            os.close(opened[0])
        return "written"                                       # a report appeared where there was none
    if opened is None:
        return "written"
    fd, st = opened
    try:
        if (st.st_dev, st.st_ino) != (stub["dev"], stub["ino"]):
            return "written"
        body = _read_bounded_fd(fd, len(_STUB_BYTES))
    except OSError:
        return "written"
    finally:
        os.close(fd)
    return "untouched" if body == _STUB_BYTES else "written"


def _settled(snap: Snapshot | None) -> bool:
    return snap is not None and snap.status == "idle" and not snap.archived and snap.pending_permissions == 0 and snap.turn_ended


def marker_text(rec: dict, now: float) -> str:
    when = datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return (f"NO-REPORT: worker {rec['agent_id']} ended its first turn without calling any tool, with its report untouched and no done marker "
            f"(machine-generated by ade-no-report-watch at {when}; launch {rec.get('launch_id', '?')}). "
            + (f"The stub {rec['report']} is kept as it was.\n" if rec.get("stub") else f"No report file {rec['report']} exists.\n"))


def notice_text(rec: dict, now: float) -> str:
    sl = f" ({rec['slice']})" if rec.get("slice") else ""
    return (f"NO-REPORT (machine-generated by ade-no-report-watch, one per launch): worker {rec['agent_id']}{sl} ended its first turn "
            f"without calling any tool and no done marker existed. "
            + (f"Report {rec['report']} still reads `STATUS: working` (the stub is untouched); " if rec.get("stub")
               else f"Report {rec['report']} does not exist; ")
            + (f"the done marker {rec['done']} now starts with `NO-REPORT:` so a wait on it wakes. "
                                       if rec.get("marker") != "failed" else f"the done marker could not be written ({rec.get('marker_error', '?')}). ")
            + "Nothing was retried or archived: re-task the worker with `paseo send`, relaunch the slice, or archive it yourself.")


def _create_marker(rec: dict, text: str) -> list | None:
    """Exclusive create of the done marker (never follows a symlink). None when it already exists: the worker or someone else won.
    Otherwise [inode, mtime_ns] as written, so a later `touch` by the worker is told apart from our own file. Any other OSError
    propagates (the caller records it)."""
    done_path = rec["done"]
    if _bad_path(done_path, is_file=True):
        raise OSError(errno.EINVAL, "invalid done marker path")
    payload = text.encode("utf-8", errors="strict")
    parent = os.path.dirname(done_path)
    name = os.path.basename(done_path)
    dir_fd = _open_dir_nofollow(parent)
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
        try:
            fd = os.open(name, flags, 0o600, dir_fd=dir_fd)
        except FileExistsError:
            return None
        try:
            os.fchmod(fd, 0o600)
            _write_all_fd(fd, payload)
            os.fsync(fd)
            st = os.fstat(fd)
        finally:
            os.close(fd)
        _fsync_dir_fd(dir_fd)
        return [st.st_ino, st.st_mtime_ns]
    finally:
        os.close(dir_fd)


def _neutralize_marker(rec: dict, text: str, ident: list) -> None:
    """A report appeared while the marker was written. Our marker is removed when the worker has not touched it (same inode, same
    mtime, same text): no `.done` may exist while its report is half-written. When the worker's own `touch` already claimed it (the
    mtime moved), it is emptied instead, an ordinary done marker. A marker with other text is never touched."""
    done_path = rec["done"]
    if _bad_path(done_path, is_file=True) or not _is_valid_int_list(ident, expected_len=2):
        return
    expected = text.encode("utf-8", errors="strict")
    parent = os.path.dirname(done_path)
    name = os.path.basename(done_path)
    try:
        dir_fd = _open_dir_nofollow(parent)
    except OSError:
        return
    try:
        flags = os.O_RDWR | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
        try:
            fd = os.open(name, flags, dir_fd=dir_fd)
        except OSError:
            return
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_ino != ident[0]:
                return
            body = _read_bounded_fd(fd, len(expected))
            if body != expected:
                return
            if st.st_mtime_ns == ident[1]:
                os.unlink(name, dir_fd=dir_fd)
                _fsync_dir_fd(dir_fd)
            else:
                os.lseek(fd, 0, os.SEEK_SET)
                os.ftruncate(fd, 0)
                os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def _save(cfg: Config, path: Path, rec: dict) -> None:
    if not cfg.dry_run:
        _write_atomic(path, rec)


def _done_identity(done_path: str) -> list[int] | None:
    """Return `[dev, ino, mtime_ns]` for a worker's regular `.done` marker, or None if absent, symlink, or NO-REPORT."""
    if _bad_path(done_path, is_file=True):
        return None
    try:
        opened = _open_read_regular_nofollow(done_path)
        if opened is None:
            return None
        fd, st = opened
        try:
            head = os.read(fd, 16)
        finally:
            os.close(fd)
        if head.startswith(b"NO-REPORT:"):
            return None
        return [st.st_dev, st.st_ino, st.st_mtime_ns]
    except OSError:
        return None


def unacked_done_notice_text(rec: dict, now: float, age_s: float) -> str:
    sl = f" ({rec['slice']})" if rec.get("slice") else ""
    mins = max(1, int(age_s // 60))
    return (
        f"UNACKED-DONE (machine-generated by ade-no-report-watch, one per .done): worker {rec['agent_id']}{sl} "
        f"has {rec['done']} present with no {rec['done']}.ack for {mins}m. "
        f"Report: {rec['report']}. Inspect the report and acknowledge it (`bin/completion-notice --lead-ack`) "
        "or archive the worker."
    )


def _record_initial_done(rec: dict, now: float) -> None:
    if os.path.lexists(rec["done"] + ".ack"):
        return
    key = _done_identity(rec["done"])
    if key is not None:
        rec["unacked_done_key"] = key
        rec["unacked_done_since"] = now
        rec["unacked_done_state"] = PENDING


def _judge_unacked_done(cfg: Config, path: Path, rec: dict, now: float) -> str:
    """Report a finished `.done` with no `.done.ack` for more than `cfg.unacked_done_s` (at most once per `.done`)."""
    created = rec.get("created_at")
    if not _is_finite_number(created):
        return REPORTED
    if now - float(created) > cfg.max_age_h * 3600.0:
        return REPORTED
    if os.path.lexists(rec["done"] + ".ack"):
        return REPORTED
    key = _done_identity(rec["done"])
    if key is None:
        return REPORTED
    if rec.get("unacked_done_notified_key") == key:
        return REPORTED
    if rec.get("unacked_done_state") == SENDING and rec.get("unacked_done_key") == key:
        rec["unacked_done_notified_key"] = key
        rec["unacked_done_state"] = NOTIFIED
        rec["unacked_done_notice"] = "unconfirmed"
        _save(cfg, path, rec)
        cfg.events.append(f"{rec['agent_id']}: an earlier unacked-done notice send was never confirmed; not repeated")
        return "unacked-done-notified"
    if rec.get("unacked_done_key") != key or rec.get("unacked_done_since") is None:
        rec["unacked_done_key"] = key
        rec["unacked_done_since"] = now
        rec["unacked_done_state"] = PENDING
        _save(cfg, path, rec)
        return REPORTED
    age_s = now - float(rec["unacked_done_since"])
    if age_s < cfg.unacked_done_s:
        return REPORTED
    try:
        snap = cfg.probe.snapshot(rec["agent_id"])
    except ProbeError as exc:
        cfg.warnings.append(f"{rec['agent_id']}: daemon unreadable during unacked-done check ({sanitize_diagnostic(exc, limit=200)}); judged again next run")
        return "probe-error"
    if snap is not None and snap.archived:
        rec["unacked_done_notified_key"] = key
        rec["unacked_done_state"] = ARCHIVED
        _save(cfg, path, rec)
        return REPORTED
    if os.path.lexists(rec["done"] + ".ack"):
        return REPORTED
    if cfg.dry_run:
        cfg.events.append(f"dry-run: would notify {rec['lead']} for unacked {rec['done']} (worker {rec['agent_id']})")
        return "would-notify-unacked-done"
    rec["unacked_done_state"] = SENDING
    rec["unacked_done_send_started_at"] = now
    _save(cfg, path, rec)
    try:
        outcome = cfg.sender(rec["lead"], unacked_done_notice_text(rec, now, age_s))
    except Exception as exc:  # noqa: BLE001
        cfg.warnings.append(f"{rec['agent_id']}: unacked-done notice send failed: {type(exc).__name__}: {sanitize_diagnostic(exc, limit=200)}")
        outcome = "later"
    if outcome in ("sent", "unknown", "refused"):
        rec["unacked_done_notified_key"] = key
        rec["unacked_done_state"] = NOTIFIED
        rec["unacked_done_notified_at"] = now
        rec["unacked_done_notice"] = {"sent": "sent", "unknown": "unconfirmed", "refused": "refused-by-guard"}[outcome]
        _save(cfg, path, rec)
        return "unacked-done-notified"
    rec["unacked_done_state"] = PENDING
    rec.pop("unacked_done_send_started_at", None)
    _save(cfg, path, rec)
    return "unacked-done-later"


def _created_timestamp(rec: dict, fallback: float) -> float:
    raw = rec.get("created_at", fallback)
    if not _is_finite_number(raw):
        raise ValueError("invalid created_at timestamp")
    return float(raw)


def judge(cfg: Config, path: Path, rec: dict) -> str:
    """One pass over one receipt; returns an event word. Mutates and saves `rec`."""
    now = cfg.now()
    state = rec.get("state", PENDING)
    if state == REPORTED:
        return _judge_unacked_done(cfg, path, rec, now)
    if state in TERMINAL:
        return state
    if state in (MARKED, SENDING):
        return _notify(cfg, path, rec, now)
    if now - _created_timestamp(rec, now) > cfg.max_age_h * 3600.0:
        rec["state"] = EXPIRED
        _save(cfg, path, rec)
        return EXPIRED
    rs = report_state(rec)
    if rs != "untouched":
        rec["state"] = REPORTED
        rec["reported_at"] = now
        _record_initial_done(rec, now)
        _save(cfg, path, rec)
        return REPORTED
    try:
        snap = cfg.probe.snapshot(rec["agent_id"])
    except ProbeError as exc:
        cfg.warnings.append(f"{rec['agent_id']}: daemon unreadable ({sanitize_diagnostic(exc, limit=200)}); judged again next run")
        return "probe-error"
    if snap is None or snap.archived:
        # gone (not found) is left pending until expiry: a daemon that lost the agent is not proof the lead handled it;
        # an archive is the lead's own act
        if snap is not None and snap.archived:
            rec["state"] = ARCHIVED
            _save(cfg, path, rec)
            return ARCHIVED
        return "not-found"
    if not _settled(snap):
        if rec.get("idle_since") is not None:
            rec["idle_since"] = None
            rec["idle_updated_at"] = None
            _save(cfg, path, rec)
        return "busy"
    if rec.get("idle_since") is None or rec.get("idle_updated_at") != snap.updated_at:
        rec["idle_since"] = now
        rec["idle_updated_at"] = snap.updated_at
        _save(cfg, path, rec)
        return "grace-started"
    if now - float(rec["idle_since"]) < cfg.grace_s:
        return "grace-waiting"
    # grace over: look at everything once more, fresh, before saying anything
    if report_state(rec) != "untouched":
        rec["state"] = REPORTED
        rec["reported_at"] = now
        _save(cfg, path, rec)
        return REPORTED
    try:
        again = cfg.probe.snapshot(rec["agent_id"])
    except ProbeError as exc:
        cfg.warnings.append(f"{rec['agent_id']}: recheck failed ({sanitize_diagnostic(exc, limit=200)}); judged again next run")
        return "probe-error"
    if not _settled(again) or again.updated_at != snap.updated_at:
        rec["idle_since"] = None
        rec["idle_updated_at"] = None
        _save(cfg, path, rec)
        return "busy"
    if cfg.dry_run:
        cfg.events.append(f"dry-run: would write {rec['done']} and notify {rec['lead']} for worker {rec['agent_id']}")
        return "would-notify"
    text = marker_text(rec, now)
    try:
        ident = _create_marker(rec, text)
    except OSError as exc:                  # a missing or unwritable directory: the lead still hears of it, in the notice
        rec["marker"] = "failed"
        rec["marker_error"] = sanitize_diagnostic(f"{type(exc).__name__}: {exc.strerror or exc}", limit=120)
        cfg.warnings.append(f"{rec['agent_id']}: done marker not written: {rec['marker_error']}")
        ident = "failed"
    if ident is None:
        rec["state"] = REPORTED
        rec["reported_at"] = now
        _save(cfg, path, rec)
        return REPORTED
    if ident != "failed":
        rec["marker"] = "written"
        rec["marker_text"] = text
        rec["marker_stat"] = ident
        if report_state(rec, check_done=False) != "untouched":   # the marker is ours: look at the stub alone
            _neutralize_marker(rec, text, ident)
            rec["state"] = RACED
            _save(cfg, path, rec)
            return RACED
    rec["state"] = MARKED
    rec["marked_at"] = now
    _save(cfg, path, rec)
    return _notify(cfg, path, rec, now)


def _marker_changed(rec: dict) -> bool:
    expected_text = rec.get("marker_text")
    done_path = rec.get("done")
    if not isinstance(expected_text, str) or _bad_path(done_path, is_file=True):
        return True
    expected = expected_text.encode("utf-8", errors="strict")
    try:
        opened = _open_read_regular_nofollow(done_path)
        if opened is None:
            return True
        fd, _st = opened
        try:
            body = _read_bounded_fd(fd, len(expected))
        finally:
            os.close(fd)
        return body != expected
    except OSError:
        return True


def _notify(cfg: Config, path: Path, rec: dict, now: float) -> str:
    if rec.get("state") == SENDING:
        # a send was begun and never confirmed: at-most-once, so it is not repeated; the marker already woke any waiter
        rec["state"] = NOTIFIED
        rec["notice"] = "unconfirmed"
        _save(cfg, path, rec)
        cfg.events.append(f"{rec['agent_id']}: an earlier notice send was never confirmed; not repeated")
        return NOTIFIED
    if now - _created_timestamp(rec, now) > cfg.max_age_h * 3600.0:
        rec["state"] = EXPIRED
        rec["notice"] = "never-sent"
        _save(cfg, path, rec)
        return EXPIRED
    if report_state(rec, check_done=False) != "untouched" or (rec.get("marker") == "written" and _marker_changed(rec)):
        rec["state"] = REPORTED                  # the worker reported while the notice waited: it would now be false
        rec["notice"] = "skipped-late-report"
        if not cfg.dry_run and rec.get("marker") == "written" and rec.get("marker_text") and rec.get("marker_stat"):
            _neutralize_marker(rec, rec["marker_text"], rec["marker_stat"])   # our NO-REPORT text must not outlive the report
        _save(cfg, path, rec)
        return REPORTED
    if cfg.dry_run:
        cfg.events.append(f"dry-run: would notify {rec['lead']} for worker {rec['agent_id']}")
        return "would-notify"
    rec["state"] = SENDING
    rec["send_started_at"] = now
    _save(cfg, path, rec)
    try:
        outcome = cfg.sender(rec["lead"], notice_text(rec, now))
    except Exception as exc:  # noqa: BLE001 - a failed send is retried by the next run, never a traceback
        cfg.warnings.append(f"{rec['agent_id']}: notice send failed: {type(exc).__name__}: {sanitize_diagnostic(exc, limit=200)}")
        outcome = "later"
    if outcome in ("sent", "unknown", "refused"):
        # "unknown": a send was attempted and its result is not known (a timeout): at most once, so it is not repeated.
        # "refused": the guard will never let this send through: stop probing every run.
        rec["state"] = NOTIFIED
        rec["notified_at"] = now
        rec["notice"] = {"sent": "sent", "unknown": "unconfirmed", "refused": "refused-by-guard"}[outcome]
        _save(cfg, path, rec)
        return NOTIFIED
    rec["state"] = MARKED                  # nothing went out: the lead was busy, archived or handed off; try again next run
    rec.pop("send_started_at", None)
    _save(cfg, path, rec)
    return "notice-later"


# ---------------------------------------------------------------- the real sender (reuses the stalls notifier's guarded send)

def _has_open_card(st: Any, scfg: Any, agent_id: str, warnings: list[str]) -> bool:
    """True when `agent_id` has a pending permission or question card, or Paseo cannot say (fail closed): a sourceless
    `paseo send` answers an open card with its text."""
    if not isinstance(agent_id, str) or not AGENT_ID_RE.fullmatch(agent_id):
        warnings.append("refused card check for invalid agent id; notice waits")
        return True
    try:
        daemon = st._daemon_client(scfg)
        if daemon is not None:
            info = daemon.inspect_agent(agent_id, cli_shape=True)
        else:
            argv = _validate_argv([str(scfg.paseo), "agent", "inspect", "--json", "--", agent_id])
            if _is_real_stalls_fn(st._run, st, "_run"):
                proc = _run_bounded(argv, warnings)
            else:
                proc = st._run(argv, warnings)
            if proc is None or proc.returncode != 0:
                return True
            raw_out = proc.stdout
            if isinstance(raw_out, (bytes, str)):
                info = _loads_json_strict(raw_out, max_bytes=MAX_JSON_BYTES, max_depth=MAX_JSON_DEPTH)
            else:
                return True
    except Exception as exc:  # noqa: BLE001 - unreadable means "do not send"
        warnings.append(f"cannot read {agent_id}'s pending cards ({type(exc).__name__}); notice waits")
        return True
    perms = info.get("PendingPermissions") if isinstance(info, dict) else None
    return not isinstance(perms, list) or bool(perms)


def make_sender(home: Path, *, paseo: Path | None, paseo_guard: Path | None, daemon_url: str | None, warnings: list[str]):
    import ade_subagent_stalls as st
    over: dict[str, Any] = {"paseo": paseo or home / ".local/bin/paseo", "paseo_guard": paseo_guard or st.GUARD_SHIM}
    if daemon_url:
        if not isinstance(daemon_url, str) or _has_unsafe_chars(daemon_url):
            raise NoReportError("daemon URL holds a control character")
        over.update(paseo_url=daemon_url, use_daemon=True)
    elif paseo is None and st.paseo_client.transport_mode() == "daemon":
        over["use_daemon"] = True
    scfg = st.make_config(home, **over)

    def send(lead: str, text: str) -> str:
        if not isinstance(lead, str) or not AGENT_ID_RE.fullmatch(lead):
            warnings.append("refused send to invalid lead id")
            return "refused"
        run_state: dict = {"down": False, "inspects": 0}
        target = st.handed_off_to(scfg, lead, warnings, run_state)
        if run_state["down"]:
            return "later"
        if target == lead:
            warnings.append(f"send guard refuses a send to {lead}: no notice; the done marker is the outcome")
            return "refused"
        if target is not None and (not isinstance(target, str) or not AGENT_ID_RE.fullmatch(target)):
            warnings.append(f"refused send due to invalid handoff target for {lead}")
            return "later"
        if not st.parent_idle(scfg, target or lead, warnings, run_state):
            return "later"                    # a busy lead is never interrupted, an archived one never woken
        for who in {lead, target or lead}:
            if _has_open_card(st, scfg, who, warnings):
                return "later"                # a sourceless send would answer an open permission or question card
        argv, env = st._send_argv_env(scfg, lead, text)
        try:
            argv = _validate_argv(argv)
        except ValueError as exc:
            warnings.append(f"refused send command for {lead}: {sanitize_diagnostic(exc, limit=160)}")
            return "later"
        if _is_real_stalls_fn(st._run_env, st, "_run_env"):
            proc = _run_bounded(argv, warnings, env=env)
        else:
            proc = st._run_env(argv, env, warnings)
        if proc is None:
            return "unknown"                  # a timeout or exec failure after the send began: it may have been delivered
        if proc.returncode in (0, 5):         # 5: queued agent-to-agent message (AGENTS.md order 10)
            return "sent"
        err_text = _decode_proc_text(getattr(proc, "stderr", ""))
        warnings.append(f"send to {lead} rc={proc.returncode}: {sanitize_diagnostic(err_text, limit=200).strip()}")
        return "later" if proc.returncode == 2 else "unknown"      # 2: not delivered (order 10); anything else may have been
    return send


# ---------------------------------------------------------------- the scan

def _prune(cfg: Config, rd: Path) -> None:
    """Receipts in a terminal state and created more than cfg.prune_days ago are removed (a pending one is never pruned here: it expires first)."""
    cutoff = cfg.now() - cfg.prune_days * 86400.0
    try:
        rd_fd = _open_dir_nofollow(rd, check_owner=True)
    except OSError:
        return
    try:
        for p in rd.glob("*.json"):
            rec = load_receipt(p)
            try:
                created = rec.get("created_at", cutoff) if rec else None
                if rec and rec.get("state") in TERMINAL and _is_finite_number(created) and float(created) < cutoff:
                    os.unlink(p.name, dir_fd=rd_fd)
            except Exception:  # noqa: BLE001 - a corrupt terminal receipt must not stop the pass
                pass
    finally:
        os.close(rd_fd)


def _latch_worker_cap(cfg: Config, path: Path, rec: dict, snapshot: dict) -> None:
    created = rec.get("created_at")
    if (rec.get("pi_cap_handled") or snapshot.get("provider") != "pi"
            or snapshot.get("status") != "error"
            or not _is_finite_number(created)
            or cfg.now() - float(created) > cfg.max_age_h * 3600):
        return
    from pi_defaults import latch_from_snapshot

    result = latch_from_snapshot(snapshot, rec["agent_id"], dry_run=cfg.dry_run)
    if isinstance(result, dict) and result.get("outcome") in ("latched", "would_latch"):
        rec["pi_cap_handled"] = True
        _save(cfg, path, rec)
        cfg.events.append(f"{result['outcome']} {result['service']} ({result['reason']})")


def scan(cfg: Config, *, list_agents: Callable[[], list[dict]] | None = None,
         latch_only: bool = False) -> dict[str, str]:
    """One pass over every receipt under cfg.state_dir; returns {agent_id: event word}. One run at a time (an advisory lock)."""
    rd = receipts_dir(cfg.state_dir)
    if not os.path.lexists(rd):
        return {}
    _ensure_dir(cfg.state_dir)
    _ensure_dir(rd)
    sd_fd = _open_dir_nofollow(cfg.state_dir, check_owner=True)
    try:
        lock_fd = os.open("watch.lock", os.O_WRONLY | os.O_CREAT | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC, 0o600, dir_fd=sd_fd)
    finally:
        os.close(sd_fd)
    lock_st = os.fstat(lock_fd)
    if not stat.S_ISREG(lock_st.st_mode) or lock_st.st_uid != os.getuid():
        os.close(lock_fd)
        raise NoReportError(f"{cfg.state_dir / 'watch.lock'} is not a regular file of yours")
    if lock_st.st_mode & 0o077:
        os.fchmod(lock_fd, 0o600)
    lock = os.fdopen(lock_fd, "w")
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            cfg.events.append("another scan holds the lock; skipped")
            return {}
        out: dict[str, str] = {}
        if not cfg.dry_run and not latch_only:
            _prune(cfg, rd)
        paths = sorted(rd.glob("*.json"))
        agents: dict[str, dict] = {}
        if paths and list_agents is not None:
            from ade_paseo_client import DaemonError

            try:
                raw_agents = list_agents()
                if isinstance(raw_agents, list):
                    agents = {
                        a["id"]: a for a in raw_agents
                        if isinstance(a, dict) and isinstance(a.get("id"), str) and AGENT_ID_RE.fullmatch(a["id"])
                    }
                else:
                    cfg.warnings.append("could not read agent snapshots for Pi cap detection")
            except (DaemonError, OSError, ValueError):
                cfg.warnings.append("could not read agent snapshots for Pi cap detection")
        cutoff = cfg.now() - cfg.max_age_h * 3600
        for p in paths:
            if latch_only:
                snapshot = agents.get(p.stem)
                if snapshot is None or snapshot.get("provider") != "pi" or snapshot.get("status") != "error":
                    continue
                try:
                    st = p.lstat()
                    if not stat.S_ISREG(st.st_mode) or st.st_mtime < cutoff:
                        continue
                except OSError:
                    continue
            rec = load_receipt(p)
            if rec is None:
                cfg.warnings.append(f"{sanitize_diagnostic(p.name, limit=120)}: unreadable or malformed receipt; ignored")
                continue
            snapshot = agents.get(rec["agent_id"])
            if snapshot is not None:
                try:
                    _latch_worker_cap(cfg, p, rec, snapshot)
                except Exception:  # noqa: BLE001 - latch failures cannot prevent report judgment
                    cfg.warnings.append("could not record confirmed Pi cap")
            if latch_only:
                continue
            try:
                res = judge(cfg, p, rec)
            except Exception as exc:  # noqa: BLE001 - one bad receipt must never stop the pass over the others
                cfg.warnings.append(f"{sanitize_diagnostic(p.name, limit=120)}: judging failed: {type(exc).__name__}: {sanitize_diagnostic(exc, limit=200)}")
                continue
            out[rec["agent_id"]] = res
            if res in (NOTIFIED, MARKED, "notice-later", RACED, "unacked-done-notified", "unacked-done-later"):
                cfg.events.append(f"{rec['agent_id']}: {res}")
        return out
    finally:
        lock.close()


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="ade-no-report-watch", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("scan", help="one pass over every pending receipt (the default when only options are given)")
    sc.add_argument("--state-dir", type=Path, help="default: $ADE_NO_REPORT_DIR or ~/.local/state/djbclark-ade/no-report")
    sc.add_argument("--grace-s", type=float, default=DEFAULT_GRACE_S,
                    help="the worker must stay settled and untouched this long before the recheck (default 90)")
    sc.add_argument("--max-age-h", type=float, default=DEFAULT_MAX_AGE_H, help="stop judging a receipt this old (default 48)")
    sc.add_argument("--unacked-done-s", type=float, default=DEFAULT_UNACKED_DONE_S,
                    help="notify the lead once when a worker .done has no .done.ack for this many seconds (default 1800)")
    sc.add_argument("--prune-days", type=float, default=14.0, help="remove receipts in a final state this old (default 14)")
    sc.add_argument("--dry-run", action="store_true", help="judge and print; write no marker, no notice, no receipt change")
    sc.add_argument("--json", action="store_true")
    sc.add_argument("--verbose", action="store_true", help="also print a line per receipt that is not in a final state")
    sc.add_argument("--daemon-url")
    sc.add_argument("--paseo", type=Path)
    sc.add_argument("--paseo-guard", type=Path)
    sc.add_argument("--home", type=Path, help=argparse.SUPPRESS)
    ls = sub.add_parser("list", help="show every receipt and its state")
    ls.add_argument("--state-dir", type=Path)
    ls.add_argument("--json", action="store_true")
    return ap


def main(argv: list[str] | None = None) -> int:
    try:
        argv = list(sys.argv[1:] if argv is None else argv)
        if argv and argv[0].startswith("-") and argv[0] not in ("-h", "--help"):
            argv = ["scan", *argv]                     # `ade-no-report-watch --dry-run`: options alone mean a scan
        elif not argv:
            argv = ["scan"]
        args = build_parser().parse_args(argv)
        home = getattr(args, "home", None) or Path.home()
        sd = args.state_dir or default_state_dir(home)
        if _has_unsafe_chars(str(sd)):
            print("ade-no-report-watch: state dir holds a control character", file=sys.stderr)
            return 2
        if args.cmd == "list":
            rows = []
            rd = receipts_dir(sd)
            if os.path.lexists(rd):
                dir_fd = _open_dir_nofollow(sd, check_owner=True)
                os.close(dir_fd)
                rd_fd = _open_dir_nofollow(rd, check_owner=True)
                os.close(rd_fd)
                for p in sorted(rd.glob("*.json")):
                    rec = load_receipt(p)
                    if rec:
                        rows.append({k: rec.get(k) for k in ("agent_id", "lead", "slice", "state", "report", "done", "created_at", "notice")})
            if args.json:
                print(json.dumps(rows, indent=1, allow_nan=False))
            else:
                for r in rows:
                    print(f"{r['state']:9} {r['agent_id']} lead {r['lead']} {r['report']}")
            return 0
        for opt in ("grace_s", "max_age_h", "unacked_done_s", "prune_days"):
            val = getattr(args, opt)
            if not math.isfinite(val) or val < 0:
                print(f"ade-no-report-watch: --{opt.replace('_', '-')} must be a non-negative finite number", file=sys.stderr)
                return 2
        for tool in (args.paseo, args.paseo_guard):
            if tool is not None and _bad_path(str(tool), is_file=True):
                print(f"ade-no-report-watch: {sanitize_diagnostic(tool, limit=160)}: tool paths must be absolute", file=sys.stderr)
                return 2
        if args.daemon_url is not None and _has_unsafe_chars(args.daemon_url):
            print("ade-no-report-watch: --daemon-url holds a control character", file=sys.stderr)
            return 2
        cfg = Config(
            state_dir=sd,
            grace_s=args.grace_s,
            max_age_h=args.max_age_h,
            unacked_done_s=args.unacked_done_s,
            dry_run=args.dry_run,
            prune_days=args.prune_days,
        )
        cfg.probe = DaemonProbe(url=args.daemon_url)
        cfg.sender = make_sender(home, paseo=args.paseo, paseo_guard=args.paseo_guard, daemon_url=args.daemon_url, warnings=cfg.warnings)
        results = scan(cfg, list_agents=cfg.probe.client.list_agents)
        for line in cfg.warnings + cfg.events:
            print(f"ade-no-report-watch: {sanitize_diagnostic(line, limit=512)}", file=sys.stderr)
        if args.json:
            print(json.dumps(results, indent=1, allow_nan=False))
        else:
            for aid, res in results.items():
                if args.verbose and res not in TERMINAL:
                    print(f"{res:14} {aid}")
        return 0
    except KeyboardInterrupt:
        print("ade-no-report-watch: interrupted", file=sys.stderr)
        return 130
    except (NoReportError, OSError, ValueError) as exc:
        print(f"ade-no-report-watch: {sanitize_diagnostic(exc, limit=240)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
