"""Opt-in S7 browser-task records; only authoritative GET readbacks prove completion.

Supported completion readbacks (W22, 2026-11-12): ``pr-access`` and
``issue-access`` via ``GET repos/{owner}/{repo}``, ``github-app-create`` via
``GET apps/{app_slug}`` plus the operator-visible installation list and its
repository list. Every readback is a bounded ``gh api`` GET bound to
``github.com``; sends, receipts and deadline registrations never prove
completion. ``poll`` runs a bounded foreground verify loop; it is not a
scheduler.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import math
import os
import re
import stat
import subprocess
import sys
import time
import unicodedata
import uuid
from collections.abc import Callable
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import ade_browser_task as tasks

NAME = re.compile(r"\A[a-z][a-z0-9-]{0,47}\Z")
NOTIFY_OWNER = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:-]{0,99}\Z")
DEADLINE = Path(__file__).resolve().parent / "deadline"
API_VERSION = "2026-03-10"  # Match S6's shipped repository-policy readback.
Runner = Callable[[list[str]], subprocess.CompletedProcess[str]]

# Task templates with a supported completion readback (W22, 2026-11-12).
SUPPORTED_TASKS: tuple[str, ...] = ("pr-access", "issue-access", "github-app-create")
APP_NAME = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9-]{0,62}\Z")
_OWNER_REPO_STRICT = re.compile(r"\A[A-Za-z0-9._-]+\Z")
_SHA256_HEX = re.compile(r"\A[0-9a-f]{64}\Z")
_REG_ID_HEX = re.compile(r"\A[0-9a-f]{32}\Z")
_API_PATH_RE = re.compile(r"\A[A-Za-z0-9._/-]+\Z")
_API_QUERY_RE = re.compile(r"\A[A-Za-z0-9._=&-]+\Z")
# Enum values GitHub documents for *-creation policy fields; anything else is
# recorded as "unknown" and never matches.
POLICY_VALUES: tuple[str, ...] = ("all", "collaborators_only")
# Sources named in persisted observations (per task kind).
SOURCE_REPOSITORY = "github-rest-repository"
SOURCE_APP_INSTALL = "github-rest-app-and-installations"

# poll loop bounds: interval 5-3600 s, total wait 1-86400 s (as track deadlines).
POLL_INTERVAL_BOUNDS = (5, 3600)
POLL_MAX_WAIT_BOUNDS = (1, 86400)
POLL_HARD_CAP = 20000  # only reachable when the injected clock stands still

# Resource and parser bounds for state files and gh API JSON responses.
_MAX_JSON_BYTES = 4 * 1024 * 1024
_MAX_JSON_DEPTH = 64
_MAX_JSON_NODES = 10_000
_MAX_INT_DIGITS = 4300
_RUN_TIMEOUT_SECONDS = 30
_MAX_DIAGNOSTIC_SCAN = 65_536
_UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_DARWIN_SYSTEM_SYMLINKS: dict[str, str] = {
    "var": "private/var",
    "tmp": "private/tmp",
    "etc": "private/etc",
}
_URL_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_URL_STOP_CHARS = frozenset(" \t\r\n\f\v,;\"'`<>()")
_IPV6_HOST_CHARS = frozenset("0123456789abcdefABCDEF:.")
_HOST_LABEL_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_SECRET_QUERY_KEYS = frozenset({
    "access_token",
    "api_key",
    "apikey",
    "auth",
    "auth_token",
    "authorization",
    "client_secret",
    "id_token",
    "key",
    "passwd",
    "password",
    "private_token",
    "refresh_token",
    "secret",
    "session",
    "session_id",
    "sig",
    "signature",
    "token",
    "x_amz_credential",
    "x_amz_security_token",
    "x_amz_signature",
    "x_goog_credential",
    "x_goog_signature",
})


def _strip_ansi(text: str) -> str:
    """Strip ANSI CSI/OSC/DCS/SOS/PM/APC, C1 controls, and ESC sequences in O(n)."""
    out: list[str] = []
    n = len(text)
    i = 0
    plain_start = 0
    while i < n:
        ch = text[i]
        code = ord(ch)
        if ch == "\x1b":
            if plain_start < i:
                out.append(text[plain_start:i])
            if i + 1 >= n:
                i += 1
                plain_start = i
                break
            nxt = text[i + 1]
            nxt_code = ord(nxt)
            if nxt == "[":
                j = i + 2
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
            elif nxt == "]":
                j = i + 2
                while j < n:
                    c = text[j]
                    if c == "\x07" or c == "\x9c":
                        j += 1
                        break
                    if c == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                i = j
            elif nxt in ("P", "X", "^", "_"):
                j = i + 2
                while j < n:
                    c = text[j]
                    if c == "\x9c":
                        j += 1
                        break
                    if c == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                i = j
            elif 0x20 <= nxt_code <= 0x2F:
                j = i + 2
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
            elif 0x30 <= nxt_code <= 0x5F:
                i += 2
            else:
                i += 1
            plain_start = i
            continue
        if 0x80 <= code <= 0x9F:
            if plain_start < i:
                out.append(text[plain_start:i])
            if ch == "\x9b":
                j = i + 1
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
            elif ch == "\x9d":
                j = i + 1
                while j < n:
                    c = text[j]
                    if c == "\x07" or c == "\x9c":
                        j += 1
                        break
                    if c == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                i = j
            elif ch in ("\x90", "\x98", "\x9e", "\x9f"):
                j = i + 1
                while j < n:
                    c = text[j]
                    if c == "\x9c":
                        j += 1
                        break
                    if c == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                i = j
            else:
                i += 1
            plain_start = i
            continue
        i += 1
    if plain_start < n:
        out.append(text[plain_start:])
    return "".join(out)


def _is_valid_port(port: str) -> bool:
    return (
        bool(port)
        and port.isascii()
        and port.isdigit()
        and not port.startswith("0")
        and len(port) <= 5
        and 1 <= int(port) <= 65535
    )


def _parse_host_port(seg: str) -> tuple[bool, bool]:
    """Return ``(is_clean_host, has_port)`` for an authority candidate."""
    if not seg:
        return False, False
    if seg.startswith("["):
        close = seg.find("]")
        if close == -1:
            return False, False
        ipv6 = seg[1:close]
        if (
            not ipv6
            or ":" not in ipv6
            or "..." in ipv6
            or not all(ch in _IPV6_HOST_CHARS for ch in ipv6)
        ):
            return False, False
        rest = seg[close + 1:]
        if not rest:
            return True, False
        if rest.startswith(":") and _is_valid_port(rest[1:]):
            return True, True
        return False, False
    if seg.count(":") > 1:
        return False, False
    if ":" in seg:
        host, port = seg.split(":", 1)
        if not _is_valid_port(port):
            return False, True
        has_port = True
    else:
        host = seg
        has_port = False
    if not host or not host.isascii() or ".." in host:
        return False, has_port
    labels = host.split(".")
    if not all(_HOST_LABEL_RE.fullmatch(label) for label in labels):
        return False, has_port
    if len(labels) > 1 or has_port or host.casefold() == "localhost":
        return True, has_port
    return False, False


def _looks_like_host(seg: str) -> bool:
    return bool(seg) and (
        "." in seg or ":" in seg or seg.startswith("[") or seg.casefold() == "localhost"
    )


def _scrub_query_string(query: str) -> str:
    if not query or "=" not in query:
        return query
    parts = query.split("&")
    changed = False
    for idx, part in enumerate(parts):
        if "=" not in part:
            continue
        raw_key, _eq, _val = part.partition("=")
        norm = raw_key
        for _ in range(2):
            decoded = unquote(norm)
            if decoded == norm:
                break
            norm = decoded
        if norm.strip().casefold().replace("-", "_") in _SECRET_QUERY_KEYS:
            parts[idx] = raw_key + "=<redacted>"
            changed = True
    return "&".join(parts) if changed else query


def _scrub_query_and_fragment(qf_part: str) -> str:
    if not qf_part:
        return qf_part
    segments = qf_part.split("#")
    first = segments[0]
    if first.startswith("?"):
        segments[0] = "?" + _scrub_query_string(first[1:])
    for idx in range(1, len(segments)):
        frag = segments[idx]
        q_idx = frag.find("?")
        if q_idx != -1:
            segments[idx] = frag[:q_idx + 1] + _scrub_query_string(frag[q_idx + 1:])
    return "#".join(segments)


def _advance_userinfo_at(before_qf: str, cur_at: int) -> int:
    while True:
        next_at = before_qf.find("@", cur_at + 1)
        if next_at == -1:
            return cur_at
        if before_qf[next_at - 1] == "/":
            slash_pos = before_qf.find("/", cur_at + 1)
            cur_host = before_qf[cur_at + 1:] if slash_pos == -1 else before_qf[cur_at + 1:slash_pos]
            is_clean, _has_port = _parse_host_port(cur_host)
            after_end = before_qf.find("/", next_at + 1)
            after_seg = before_qf[next_at + 1:] if after_end == -1 else before_qf[next_at + 1:after_end]
            if is_clean and not _looks_like_host(after_seg):
                return cur_at
        cur_at = next_at


def _scrub_url_segment(
    scheme: str,
    rest: str,
    *,
    inherit_query: bool = False,
    truncated: bool = False,
) -> str:
    q_idx = rest.find("?")
    h_idx = rest.find("#")
    if q_idx == -1 and h_idx == -1:
        before_qf = rest
        qf_part = ""
    elif q_idx == -1:
        before_qf = rest[:h_idx]
        qf_part = rest[h_idx:]
    elif h_idx == -1:
        before_qf = rest[:q_idx]
        qf_part = rest[q_idx:]
    else:
        cut = q_idx if q_idx < h_idx else h_idx
        before_qf = rest[:cut]
        qf_part = rest[cut:]

    inherited_q = ""
    if inherit_query:
        amp_idx = before_qf.find("&")
        if amp_idx != -1:
            inherited_q = "&" + _scrub_query_string(before_qf[amp_idx + 1:])
            before_qf = before_qf[:amp_idx]

    at_idx = before_qf.find("@")
    if at_idx == -1:
        if truncated and not qf_part and not inherited_q:
            return scheme + "://<redacted>"
        return scheme + "://" + before_qf + inherited_q + _scrub_query_and_fragment(qf_part)

    slash_idx = before_qf.find("/")
    if slash_idx == -1 or at_idx < slash_idx:
        redacted_at = _advance_userinfo_at(before_qf, at_idx)
        cleaned_before = "<redacted>" + before_qf[redacted_at:]
    else:
        first_seg = before_qf[:slash_idx]
        is_clean, has_port = _parse_host_port(first_seg)
        after_end = before_qf.find("/", at_idx + 1)
        after_seg = before_qf[at_idx + 1:] if after_end == -1 else before_qf[at_idx + 1:after_end]
        host_after_at = _looks_like_host(after_seg)
        if not is_clean:
            redact = True
        elif before_qf[at_idx - 1] != "/":
            redact = host_after_at
        else:
            redact = has_port and host_after_at
        if redact:
            redacted_at = _advance_userinfo_at(before_qf, at_idx)
            cleaned_before = "<redacted>" + before_qf[redacted_at:]
        else:
            cleaned_before = before_qf
    return scheme + "://" + cleaned_before + inherited_q + _scrub_query_and_fragment(qf_part)


def _find_scheme_start(text: str, sep: int, lower_bound: int) -> int:
    start = sep
    while start > lower_bound and text[start - 1] in _URL_SCHEME_CHARS:
        start -= 1
    while start < sep and not (text[start].isascii() and text[start].isalpha()):
        start += 1
    return start


def _scrub_url_credentials(text: str, *, truncated_at_end: bool = False) -> str:
    """Redact RFC userinfo, slash-bearing passwords, and secret query keys in O(n)."""
    out: list[str] = []
    n = len(text)
    pos = 0
    while pos < n:
        sep = text.find("://", pos)
        if sep == -1:
            out.append(text[pos:])
            break
        scheme_start = _find_scheme_start(text, sep, pos)
        if scheme_start >= sep:
            out.append(text[pos:sep + 3])
            pos = sep + 3
            continue
        out.append(text[pos:scheme_start])
        chunk_end = sep + 3
        while chunk_end < n and text[chunk_end] not in _URL_STOP_CHARS:
            chunk_end += 1

        # Collect nested "://" occurrences in this contiguous token in one linear pass.
        entries: list[tuple[int, int]] = [(scheme_start, sep)]
        scan = sep + 3
        while scan < chunk_end:
            nested_sep = text.find("://", scan, chunk_end)
            if nested_sep == -1:
                break
            prev_sep = entries[-1][1]
            nested_start = _find_scheme_start(text, nested_sep, prev_sep + 3)
            if nested_start < nested_sep and nested_start > prev_sep + 3:
                between = text[prev_sep + 3:nested_start]
                prev_char = text[nested_start - 1]
                if prev_char != ":" or any(ch in between for ch in "/?#&=@"):
                    entries.append((nested_start, nested_sep))
            scan = nested_sep + 3

        inherit_query = False
        last_index = len(entries) - 1
        for idx, (s_start, s_sep) in enumerate(entries):
            scheme = text[s_start:s_sep]
            rest_end = entries[idx + 1][0] if idx < last_index else chunk_end
            rest = text[s_sep + 3:rest_end]
            is_tail_truncated = truncated_at_end and idx == last_index and chunk_end == n
            out.append(
                _scrub_url_segment(
                    scheme,
                    rest,
                    inherit_query=inherit_query,
                    truncated=is_tail_truncated,
                )
            )
            if "?" in rest:
                last_q = rest.rfind("?")
                last_h = rest.rfind("#")
                inherit_query = last_q > last_h
        pos = chunk_end
    return "".join(out)


def _has_surrogate(text: str) -> bool:
    return any("\ud800" <= ch <= "\udfff" for ch in text)


def _has_unsafe_char(text: str) -> bool:
    return any(ch == "\x00" or unicodedata.category(ch) in _UNSAFE_CATEGORIES for ch in text)


def _sanitize_diagnostic(text: str, *, limit: int = 512) -> str:
    """Strip ANSI/C1/unsafe Unicode controls and redact URL credentials."""
    if type(text) is not str:
        text = str(text)
    truncated_scan = len(text) > _MAX_DIAGNOSTIC_SCAN
    sample = text[:_MAX_DIAGNOSTIC_SCAN]
    sample = _strip_ansi(sample)
    chars: list[str] = []
    for ch in sample:
        if ch in ("\r", "\n", "\t", "\u2028", "\u2029"):
            chars.append(" ")
        elif ch == "\x00" or unicodedata.category(ch) in _UNSAFE_CATEGORIES:
            continue
        else:
            chars.append(ch)
    cleaned = _scrub_url_credentials("".join(chars), truncated_at_end=truncated_scan)
    if len(cleaned) > limit:
        cleaned = cleaned[:limit]
    return cleaned


def _validate_home_str(raw: str, *, label: str = "HOME") -> Path:
    if not isinstance(raw, str) or not raw:
        raise tasks.BrowserTaskError(f"invalid {label}: empty path")
    if raw != raw.strip():
        raise tasks.BrowserTaskError(f"invalid {label}: outer whitespace not allowed")
    if _has_unsafe_char(raw):
        raise tasks.BrowserTaskError(f"invalid {label}: control or surrogate character not allowed")
    if not raw.startswith("/"):
        raise tasks.BrowserTaskError(f"invalid {label}: must be an absolute path")
    if any(part == ".." for part in re.split(r"[/\\]", raw)):
        raise tasks.BrowserTaskError(f"invalid {label}: parent traversal not allowed")
    return Path(raw)


def _validated_home() -> Path:
    if "HOME" in os.environ:
        return _validate_home_str(os.environ["HOME"], label="HOME")
    try:
        resolved = Path.home()
    except (RuntimeError, KeyError, ValueError, OSError) as error:
        raise tasks.BrowserTaskError("HOME is unavailable") from error
    return _validate_home_str(os.fspath(resolved), label="HOME")


def _validate_user_path(value: Path | str, *, label: str) -> Path:
    if not isinstance(value, (Path, str)):
        raise tasks.BrowserTaskError(f"invalid {label}: expected path")
    raw = os.fspath(value)
    if not isinstance(raw, str) or not raw:
        raise tasks.BrowserTaskError(f"invalid {label}: empty path")
    if raw != raw.strip():
        raise tasks.BrowserTaskError(f"invalid {label}: outer whitespace not allowed")
    if _has_unsafe_char(raw):
        raise tasks.BrowserTaskError(f"invalid {label}: control or surrogate character not allowed")
    if raw.startswith("~"):
        if raw.startswith("~//") or raw.startswith("~/\\"):
            raise tasks.BrowserTaskError(f"invalid {label}: malformed tilde path")
        if raw != "~" and not raw.startswith("~/"):
            raise tasks.BrowserTaskError(f"invalid {label}: ~user paths are not supported")
        rest = raw[2:] if raw.startswith("~/") else ""
        if any(part == ".." for part in re.split(r"[/\\]", rest)):
            raise tasks.BrowserTaskError(f"invalid {label}: parent traversal not allowed")
        home = _validated_home()
        return home / rest if rest else home
    if any(part == ".." for part in re.split(r"[/\\]", raw)):
        raise tasks.BrowserTaskError(f"invalid {label}: parent traversal not allowed")
    return Path(raw)


def _resolve_state_dir(directory: Path | str | None) -> Path:
    if directory is None:
        return state_directory()
    return _validate_user_path(directory, label="state directory")


def _abs_path(path: Path) -> Path:
    raw = os.fspath(path)
    if path.is_absolute():
        return Path(os.path.normpath(raw))
    cwd = _validate_home_str(os.getcwd(), label="working directory")
    return Path(os.path.normpath(os.path.join(os.fspath(cwd), raw)))


def _validate_filename(filename: str, *, label: str) -> str:
    if (not isinstance(filename, str) or not filename
            or filename != filename.strip()
            or _has_unsafe_char(filename)
            or "/" in filename or "\\" in filename
            or filename in (".", "..")):
        raise tasks.BrowserTaskError(f"invalid {label}")
    return filename


def _validate_owner_repo(value: Any, *, kind: str) -> str:
    if (not isinstance(value, str) or not value
            or _has_unsafe_char(value)
            or value.startswith("-")
            or value in (".", "..")
            or ".." in value
            or not _OWNER_REPO_STRICT.fullmatch(value)):
        raise tasks.BrowserTaskError(f"invalid {kind}")
    return tasks.validate_owner_repo(value, kind=kind)


def _is_positive_int(value: Any) -> bool:
    return type(value) is int and value >= 1


def _open_dir_nofollow(path: Path, *, create: bool = False, mode: int = 0o700) -> int:
    """Walk an absolute directory path with dir_fd + O_NOFOLLOW.

    On macOS, permits only root-owned ``/var``, ``/tmp``, and ``/etc`` symlinks
    targeting ``private/<name>`` (followed component-wise with O_NOFOLLOW).
    """
    raw_input = os.fspath(path)
    if (type(raw_input) is not str or not raw_input
            or _has_unsafe_char(raw_input)
            or any(part == ".." for part in re.split(r"[/\\]", raw_input))):
        raise tasks.BrowserTaskError("invalid directory path")
    abs_path = _abs_path(path)
    raw = os.fspath(abs_path)
    if _has_unsafe_char(raw) or any(part == ".." for part in re.split(r"[/\\]", raw)):
        raise tasks.BrowserTaskError("invalid directory path")
    parts = [part for part in raw.split("/") if part and part != "."]
    try:
        fd = os.open("/", _DIR_OPEN_FLAGS)
    except OSError as error:
        raise tasks.BrowserTaskError(
            "cannot open root directory: " + _sanitize_diagnostic(str(error))
        ) from None
    try:
        for index, part in enumerate(parts):
            if (index == 0 and sys.platform == "darwin"
                    and part in _DARWIN_SYSTEM_SYMLINKS):
                try:
                    entry = os.lstat(part, dir_fd=fd)
                except FileNotFoundError:
                    entry = None
                if entry is not None and stat.S_ISLNK(entry.st_mode):
                    expected_target = _DARWIN_SYSTEM_SYMLINKS[part]
                    target = os.readlink(part, dir_fd=fd)
                    if entry.st_uid != 0 or target not in (expected_target, "/" + expected_target):
                        raise tasks.BrowserTaskError("refusing untrusted system symlink")
                    for sub in expected_target.split("/"):
                        next_fd = os.open(sub, _DIR_OPEN_FLAGS, dir_fd=fd)
                        sub_stat = os.fstat(next_fd)
                        if sub_stat.st_uid != 0:
                            os.close(next_fd)
                            raise tasks.BrowserTaskError("refusing untrusted system directory")
                        os.close(fd)
                        fd = next_fd
                    continue
            created_now = False
            try:
                next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise tasks.BrowserTaskError("state directory missing") from None
                try:
                    os.mkdir(part, mode, dir_fd=fd)
                    created_now = True
                except FileExistsError:
                    pass
                next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=fd)
            if created_now:
                try:
                    os.fchmod(next_fd, mode)
                    os.fsync(fd)
                except OSError:
                    os.close(next_fd)
                    raise
            os.close(fd)
            fd = next_fd
        return fd
    except tasks.BrowserTaskError:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    except OSError as error:
        try:
            os.close(fd)
        except OSError:
            pass
        raise tasks.BrowserTaskError(
            "refusing unsafe or inaccessible directory: " + _sanitize_diagnostic(str(error))
        ) from None


def _path_entry_exists(path: Path) -> bool:
    """Return True if path exists (including dangling symlinks) via dir_fd lstat."""
    filename = _validate_filename(path.name, label="record filename")
    dir_fd = _open_dir_nofollow(path.parent, create=False)
    try:
        os.lstat(filename, dir_fd=dir_fd)
        return True
    except FileNotFoundError:
        return False
    finally:
        try:
            os.close(dir_fd)
        except OSError:
            pass


def _read_bytes_nofollow(path: Path, *, max_bytes: int = _MAX_JSON_BYTES) -> bytes:
    """Read a regular file via dir_fd + O_NOFOLLOW + O_NONBLOCK with a hard byte cap."""
    filename = _validate_filename(path.name, label="record filename")
    dir_fd = _open_dir_nofollow(path.parent, create=False)
    fd = -1
    try:
        fd = os.open(
            filename,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=dir_fd,
        )
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise tasks.BrowserTaskError("task record missing or unreadable")
        if st.st_size > max_bytes:
            raise tasks.BrowserTaskError("task record missing or unreadable")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise tasks.BrowserTaskError("task record missing or unreadable")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.close(dir_fd)
        except OSError:
            pass


def _prescan_json_bounds(text: str, *, max_depth: int, max_nodes: int) -> None:
    """Reject excess container depth, node count, or integer digits before json.loads()."""
    n = len(text)
    i = 0
    depth = 0
    nodes = 0
    while i < n:
        ch = text[i]
        if ch in " \t\r\n,:":
            i += 1
            continue
        if ch == "{" or ch == "[":
            depth += 1
            if depth > max_depth:
                raise ValueError("JSON nesting limit exceeded")
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node limit exceeded")
            i += 1
            continue
        if ch == "}" or ch == "]":
            if depth > 0:
                depth -= 1
            i += 1
            continue
        if ch == '"':
            i += 1
            while i < n:
                quote = text.find('"', i)
                if quote == -1:
                    i = n
                    break
                bs = 0
                k = quote - 1
                while k >= i and text[k] == "\\":
                    bs += 1
                    k -= 1
                i = quote + 1
                if bs % 2 == 0:
                    break
            while i < n and text[i] in " \t\r\n":
                i += 1
            if i < n and text[i] == ":":
                i += 1
                continue
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node limit exceeded")
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            num_start = i + 1 if ch == "-" else i
            j = num_start
            while j < n and "0" <= text[j] <= "9":
                j += 1
            int_digits = j - num_start
            is_float = j < n and text[j] in ".eE"
            if is_float:
                if text[j] == ".":
                    j += 1
                    while j < n and "0" <= text[j] <= "9":
                        j += 1
                if j < n and text[j] in "eE":
                    j += 1
                    if j < n and text[j] in "+-":
                        j += 1
                    while j < n and "0" <= text[j] <= "9":
                        j += 1
            elif int_digits > _MAX_INT_DIGITS:
                raise ValueError("JSON integer exceeds digit limit")
            i = j if j > i else i + 1
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node limit exceeded")
            continue
        if text.startswith("true", i):
            i += 4
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node limit exceeded")
            continue
        if text.startswith("false", i):
            i += 5
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node limit exceeded")
            continue
        if text.startswith("null", i):
            i += 4
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node limit exceeded")
            continue
        break


def _strict_json_loads(
    raw: bytes | str,
    *,
    max_bytes: int = _MAX_JSON_BYTES,
    max_depth: int = _MAX_JSON_DEPTH,
    max_nodes: int = _MAX_JSON_NODES,
) -> Any:
    """Parse JSON strictly, rejecting non-finite numbers, dup keys, surrogates, and DoS shapes."""
    if type(raw) is bytes:
        if len(raw) > max_bytes:
            raise ValueError("JSON payload exceeds byte cap")
        text = raw.decode("utf-8", errors="strict")
    elif type(raw) is str:
        if _has_surrogate(raw):
            raise ValueError("lone surrogate in JSON text")
        if len(raw) > max_bytes or len(raw.encode("utf-8", errors="strict")) > max_bytes:
            raise ValueError("JSON payload exceeds byte cap")
        text = raw
    else:
        raise TypeError("JSON payload must be str or bytes")

    _prescan_json_bounds(text, max_depth=max_depth, max_nodes=max_nodes)

    pair_count = 0

    def _reject_constant(token: str) -> Any:
        raise ValueError("non-finite JSON constant: " + token)

    def _strict_float(token: str) -> float:
        value = float(token)
        if not math.isfinite(value):
            raise ValueError("non-finite JSON float")
        return value

    def _strict_int(token: str) -> int:
        digits = token[1:] if token.startswith("-") else token
        if len(digits) > _MAX_INT_DIGITS:
            raise ValueError("JSON integer exceeds digit limit")
        return int(token)

    def _strict_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        nonlocal pair_count
        obj: dict[str, Any] = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError("duplicate key in JSON object")
            pair_count += 1
            if pair_count > max_nodes:
                raise ValueError("JSON node limit exceeded")
            if type(key) is str and _has_surrogate(key):
                raise ValueError("lone surrogate in JSON key")
            obj[key] = value
        return obj

    try:
        data = json.loads(
            text,
            parse_constant=_reject_constant,
            parse_float=_strict_float,
            parse_int=_strict_int,
            object_pairs_hook=_strict_object_pairs,
        )
    except RecursionError as error:
        raise ValueError("JSON nesting limit exceeded") from error

    stack: list[tuple[Any, int]] = [(data, 1 if type(data) in (dict, list) else 0)]
    nodes = 0
    while stack:
        item, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes:
            raise ValueError("JSON node limit exceeded")
        if depth > max_depth:
            raise ValueError("JSON nesting limit exceeded")
        if type(item) is str:
            if _has_surrogate(item):
                raise ValueError("lone surrogate in JSON string")
        elif type(item) is dict:
            for key, value in item.items():
                if type(key) is str and _has_surrogate(key):
                    raise ValueError("lone surrogate in JSON key")
                if nodes + len(stack) >= max_nodes:
                    raise ValueError("JSON node limit exceeded")
                next_depth = depth + 1 if type(value) in (dict, list) else depth
                stack.append((value, next_depth))
        elif type(item) is list:
            for value in item:
                if nodes + len(stack) >= max_nodes:
                    raise ValueError("JSON node limit exceeded")
                next_depth = depth + 1 if type(value) in (dict, list) else depth
                stack.append((value, next_depth))
    return data


def _check_no_surrogates(
    value: Any,
    *,
    _seen: set[int] | None = None,
    _depth: int = 0,
) -> None:
    if _depth > _MAX_JSON_DEPTH:
        raise tasks.BrowserTaskError("task record nesting limit exceeded")
    if isinstance(value, str):
        if _has_surrogate(value):
            raise tasks.BrowserTaskError("task record contains lone surrogate")
        return
    if isinstance(value, dict):
        seen = _seen if _seen is not None else set()
        obj_id = id(value)
        if obj_id in seen:
            raise tasks.BrowserTaskError("task record contains cyclic reference")
        seen.add(obj_id)
        try:
            for key, item in value.items():
                if isinstance(key, str):
                    _check_no_surrogates(key, _seen=seen, _depth=_depth + 1)
                _check_no_surrogates(item, _seen=seen, _depth=_depth + 1)
        finally:
            seen.discard(obj_id)
        return
    if isinstance(value, (list, tuple)):
        seen = _seen if _seen is not None else set()
        obj_id = id(value)
        if obj_id in seen:
            raise tasks.BrowserTaskError("task record contains cyclic reference")
        seen.add(obj_id)
        try:
            for item in value:
                _check_no_surrogates(item, _seen=seen, _depth=_depth + 1)
        finally:
            seen.discard(obj_id)


def _same_login(left: Any, right: Any) -> bool:
    """GitHub logins compare case-insensitively (API full_name already does)."""
    return isinstance(left, str) and isinstance(right, str) and left.casefold() == right.casefold()


def validate_app_name(name: Any) -> str:
    if not isinstance(name, str) or _has_unsafe_char(name) or not APP_NAME.fullmatch(name):
        raise tasks.BrowserTaskError(
            "app-name must match " + APP_NAME.pattern + " (GitHub App slug)"
        )
    return name


def _api_argv(path: str, jq: str | None = None) -> list[str]:
    if (not isinstance(path, str) or not path
            or path != path.strip()
            or _has_unsafe_char(path)
            or path.startswith("-")
            or path.startswith("/")
            or "//" in path
            or "\\" in path
            or "#" in path
            or ":" in path
            or any(ch.isspace() for ch in path)):
        raise tasks.BrowserTaskError("invalid GitHub API path")
    if path.count("?") > 1:
        raise tasks.BrowserTaskError("invalid GitHub API path")
    endpoint, sep, query = path.partition("?")
    segments = endpoint.split("/")
    if (not endpoint or not _API_PATH_RE.fullmatch(endpoint)
            or any(not seg or seg in (".", "..") or ".." in seg or seg.startswith("-") for seg in segments)):
        raise tasks.BrowserTaskError("invalid GitHub API path")
    if sep and (not query or ".." in query or not _API_QUERY_RE.fullmatch(query)):
        raise tasks.BrowserTaskError("invalid GitHub API query")
    argv = ["gh", "api", "--hostname", "github.com", "--method", "GET",
            "-H", "X-GitHub-Api-Version: " + API_VERSION, path]
    if jq is not None:
        if not isinstance(jq, str) or not jq or _has_unsafe_char(jq) or jq.startswith("-"):
            raise tasks.BrowserTaskError("invalid jq expression")
        argv.extend(["--jq", jq])
    return argv


def _installations_argv() -> list[str]:
    # Same user-visible installation probe as S8's ade-github-setup: the
    # operator's gh credentials, never an App JWT and never the private key.
    return _api_argv(
        "user/installations?per_page=100",
        "[.installations[] | {id, app_id, app_slug, account: .account.login, "
        "repository_selection}]",
    )


def _installation_repos_argv(installation_id: int) -> list[str]:
    if not _is_positive_int(installation_id):
        raise tasks.BrowserTaskError("installation id must be a positive integer")
    return _api_argv(
        "user/installations/" + str(installation_id) + "/repositories?per_page=100",
        "[.repositories[].full_name]",
    )


def validate_name(name: str) -> str:
    if not isinstance(name, str) or _has_unsafe_char(name) or not NAME.fullmatch(name):
        raise tasks.BrowserTaskError("name must match [a-z][a-z0-9-]{0,47}")
    return name


def state_directory() -> Path:
    return _validated_home() / ".local/state/ade/browser-tasks"


def _run(
    argv: list[str],
    *,
    timeout: int | float = _RUN_TIMEOUT_SECONDS,
) -> subprocess.CompletedProcess[str]:
    if not _finite_time(timeout) or timeout <= 0:
        raise tasks.BrowserTaskError("subprocess timeout must be a positive finite number")
    if (not isinstance(argv, (list, tuple)) or not argv
            or not all(type(arg) is str and not _has_unsafe_char(arg) for arg in argv)
            or not argv[0]):
        raise tasks.BrowserTaskError("subprocess argv must be non-empty strings without control characters")
    cmd = list(argv)
    safe_cmd = [_sanitize_diagnostic(arg, limit=128) for arg in cmd]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            stdin=subprocess.DEVNULL,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as error:
        raw_stderr = (
            error.stderr.decode("utf-8", errors="replace")
            if type(error.stderr) is bytes
            else (error.stderr or "")
        )
        raise subprocess.TimeoutExpired(
            safe_cmd,
            timeout,
            output=None,
            stderr=_sanitize_diagnostic(raw_stderr),
        ) from None
    except OSError as error:
        detail = error.strerror or str(error)
        if type(error.filename) is str and error.filename:
            detail = detail + ": " + error.filename
        raise OSError(error.errno, _sanitize_diagnostic(detail)) from None
    return subprocess.CompletedProcess(
        safe_cmd,
        proc.returncode,
        proc.stdout,
        _sanitize_diagnostic(proc.stderr or ""),
    )


def _write(path: Path, record: dict[str, Any]) -> None:
    _check_no_surrogates(record)
    try:
        payload = (json.dumps(record, sort_keys=True, indent=2, allow_nan=False) + "\n").encode(
            "utf-8", errors="strict"
        )
    except (TypeError, ValueError, RecursionError) as error:
        raise tasks.BrowserTaskError("task record is not strictly JSON-serializable") from error
    if len(payload) > _MAX_JSON_BYTES:
        raise tasks.BrowserTaskError("task record exceeds maximum size")
    filename = _validate_filename(path.name, label="record filename")
    dir_fd = _open_dir_nofollow(path.parent, create=True, mode=0o700)
    tmp_name = ""
    fd = -1
    replaced = False
    try:
        for _ in range(16):
            candidate = "." + filename + "." + uuid.uuid4().hex + ".tmp"
            try:
                fd = os.open(
                    candidate,
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o600,
                    dir_fd=dir_fd,
                )
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if fd < 0:
            raise tasks.BrowserTaskError("failed to allocate temporary task record")
        view = memoryview(payload)
        written = 0
        while written < len(view):
            count = os.write(fd, view[written:])
            if count <= 0:
                raise OSError("short write made no progress")
            written += count
        os.fchmod(fd, 0o600)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        os.fsync(dir_fd)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
            fd = -1
        if tmp_name and not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        raise
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.close(dir_fd)
        except OSError:
            pass


@contextmanager
def _locked(path: Path):
    _validate_filename(path.name, label="record filename")
    lock_name = _validate_filename(path.with_suffix(".lock").name, label="lock filename")
    dir_fd = _open_dir_nofollow(path.parent, create=True, mode=0o700)
    lock_fd = -1
    locked = False
    try:
        try:
            lock_fd = os.open(
                lock_name,
                os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                0o600,
                dir_fd=dir_fd,
            )
        except OSError as error:
            raise tasks.BrowserTaskError(
                "refusing unsafe lock file: " + _sanitize_diagnostic(str(error))
            ) from None
        st = os.fstat(lock_fd)
        if not stat.S_ISREG(st.st_mode):
            raise tasks.BrowserTaskError("lock file is not a regular file")
        if st.st_nlink != 1:
            raise tasks.BrowserTaskError("lock file has unexpected hard links")
        os.fchmod(lock_fd, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        locked = True
        yield
    finally:
        if locked and lock_fd >= 0:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
        if lock_fd >= 0:
            try:
                os.close(lock_fd)
            except OSError:
                pass
        try:
            os.close(dir_fd)
        except OSError:
            pass


def _render(root: Path, owner: str, repo: str, *, task_id: str = "pr-access",
            app_name: str | None = None) -> tasks.Rendered:
    _validate_owner_repo(owner, kind="owner")
    _validate_owner_repo(repo, kind="repo")
    validated_root = _validate_user_path(root, label="root")
    if task_id not in SUPPORTED_TASKS:
        raise tasks.BrowserTaskError("task " + repr(task_id) + " has no completion readback")
    # Pin the App slug the template was rendered with (W22: app-setup binding).
    extra = {"app_name": app_name} if app_name is not None else None
    return tasks.render_task(validated_root.resolve(), task_id, owner=owner, repo=repo,
                             extra=extra)


def _digest(rendered: tasks.Rendered) -> str:
    # Bind URL as well as the actual prompt; never persist either prompt or reply.
    return hashlib.sha256(((rendered.url or "") + "\n" + rendered.text).encode()).hexdigest()


def _finite_time(value: Any) -> bool:
    if type(value) not in (int, float):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _read(path: Path, name: str) -> dict[str, Any]:
    try:
        raw = _read_bytes_nofollow(path)
    except OSError as error:
        raise tasks.BrowserTaskError("task record missing or unreadable") from error
    try:
        record = _strict_json_loads(raw)
    except (ValueError, TypeError) as error:
        raise tasks.BrowserTaskError(
            "task record missing or unreadable: invalid JSON (no completion proof)"
        ) from error
    schema_version = record.get("schema_version") if type(record) is dict else None
    if (type(record) is not dict
            or type(schema_version) is not int
            or schema_version != 1
            or record.get("name") != name):
        raise tasks.BrowserTaskError("invalid task record identity/schema")
    if (type(record.get("task_id")) is not str or record.get("task_id") not in SUPPORTED_TASKS
            or record.get("state") not in ("pending", "completed", "expired")):
        raise tasks.BrowserTaskError("unsupported task/state in record")
    if record["task_id"] == "github-app-create":
        validate_app_name(record.get("app_name"))
    for key in ("owner", "repo"):
        _validate_owner_repo(record.get(key), kind=key)
    if "notify_owner" in record:
        notify_owner = record["notify_owner"]
        if (type(notify_owner) is not str or _has_unsafe_char(notify_owner)
                or ".." in notify_owner or not NOTIFY_OWNER.fullmatch(notify_owner)):
            raise tasks.BrowserTaskError("invalid notify-owner ID")
    for key in ("created_at", "deadline_at"):
        value = record.get(key)
        if not _finite_time(value):
            raise tasks.BrowserTaskError("invalid task timestamps")
    if record["deadline_at"] <= record["created_at"]:
        raise tasks.BrowserTaskError("invalid task deadline")
    root_value = record.get("root")
    if type(root_value) is not str:
        raise tasks.BrowserTaskError("invalid task root")
    root_path = _validate_user_path(root_value, label="task root")
    if not root_path.is_absolute() or root_value.startswith("~"):
        raise tasks.BrowserTaskError("invalid task root")
    if (type(record.get("template_sha256")) is not str
            or not _SHA256_HEX.fullmatch(record["template_sha256"])):
        raise tasks.BrowserTaskError("invalid template binding")
    deadline_re = re.compile(r"\Abrowser-task-" + re.escape(name) + r"-[0-9a-f]{16}\Z")
    if type(record.get("deadline_name")) is not str or not deadline_re.fullmatch(record["deadline_name"]):
        raise tasks.BrowserTaskError("invalid deadline binding")
    if record.get("state") == "completed":
        completed = record.get("completed_at")
        observation = record.get("observation")
        if (not _finite_time(completed)
                or not record["created_at"] <= completed < record["deadline_at"]
                or type(observation) is not dict):
            raise tasks.BrowserTaskError("completed task lacks valid bound API observation proof")
        if not _completed_observation_ok(record, observation, completed):
            raise tasks.BrowserTaskError("completed task lacks valid bound API observation proof")
    return record


def _completed_observation_ok(record: dict[str, Any], observation: dict[str, Any],
                              completed: float) -> bool:
    """A completed record must carry the exact observation that proved it."""
    task = record["task_id"]
    expected_source = SOURCE_APP_INSTALL if task == "github-app-create" else SOURCE_REPOSITORY
    observed_at = observation.get("observed_at")
    if (observation.get("status") != "matched"
            or observation.get("source") != expected_source
            or observation.get("hostname") != "github.com"
            or observation.get("target") != (record["owner"] + "/" + record["repo"]).casefold()
            or observation.get("template_sha256") != record["template_sha256"]
            or not _finite_time(observed_at)
            or observed_at != completed):
        return False
    if task == "pr-access":
        return (observation.get("policy") == "collaborators_only"
                and observation.get("pull_requests_enabled") is True)
    if task == "issue-access":
        return (observation.get("issue_creation_policy") == "collaborators_only"
                and observation.get("issues_enabled") is True)
    if task == "github-app-create":
        app_id = observation.get("app_id")
        return (observation.get("app_slug") == record.get("app_name")
                and observation.get("app_found") is True
                and _is_positive_int(app_id)
                and observation.get("perm_statuses") == "write"
                and observation.get("perm_checks") == "write"
                and observation.get("perm_pull_requests") == "read"
                and observation.get("installation_found") is True
                and observation.get("installation_account_match") is True
                and observation.get("install_repos_exact") is True)
    return False


def track(
    *, root: Path, task_id: str, name: str, seconds: int, notify_owner: str,
    owner: str, repo: str, directory: Path | None = None, yes: bool = False,
    app_name: str | None = None,
    runner: Runner = _run, clock: Callable[[], float] = time.time,
) -> tuple[dict[str, Any], int]:
    validate_name(name)
    if task_id not in SUPPORTED_TASKS:
        raise tasks.BrowserTaskError(
            "only " + ", ".join(SUPPORTED_TASKS)
            + " have supported completion readbacks; other templates remain unverified"
        )
    app_name_resolved: str | None = None
    if task_id == "github-app-create":
        app_name_resolved = validate_app_name(app_name or "ade-merge-gate")
    if isinstance(seconds, bool) or not isinstance(seconds, int) or not 1 <= seconds <= 86400:
        raise tasks.BrowserTaskError("deadline-seconds must be between 1 and 86400")
    if (not isinstance(notify_owner, str) or _has_unsafe_char(notify_owner)
            or ".." in notify_owner or not NOTIFY_OWNER.fullmatch(notify_owner)):
        raise tasks.BrowserTaskError("invalid notify-owner ID")
    _validate_owner_repo(owner, kind="owner")
    _validate_owner_repo(repo, kind="repo")
    root_validated = _validate_user_path(root, label="root")
    state_dir = _abs_path(_resolve_state_dir(directory))
    rendered = _render(root_validated, owner, repo, task_id=task_id, app_name=app_name_resolved)
    root = root_validated.resolve()
    path = state_dir / (name + ".json")
    deadline_name = "browser-task-" + name + "-" + uuid.uuid4().hex[:16]
    argv = [sys.executable, "-I", str(DEADLINE), "start", deadline_name,
            "--budget", str(seconds), "--owner", notify_owner, "--on-expire", "notify",
            "--checkpoint", str(path), "--json"]
    if not yes:
        return {"status": "dry-run", "completed": False, "task_id": task_id,
                "name": name, "target": owner + "/" + repo, "record": str(path),
                "deadline_argv": argv, "send": False}, 0
    with _locked(path):
        if _path_entry_exists(path):
            raise tasks.BrowserTaskError("task name already exists; choose a new name (records are never retargeted)")
        now = clock()
        if not _finite_time(now) or not _finite_time(now + seconds) or now + seconds <= now:
            raise tasks.BrowserTaskError("clock anomaly: creation time is not finite")
        record = {"schema_version": 1, "name": name, "task_id": task_id,
                  "owner": owner, "repo": repo, "root": str(root),
                  "template_sha256": _digest(rendered), "created_at": now,
                  "deadline_at": now + seconds, "notify_owner": notify_owner,
                  "state": "pending", "monitoring": "registration-unknown",
                  "deadline_name": deadline_name}
        if app_name_resolved is not None:
            record["app_name"] = app_name_resolved
        # Persist intent first: timeout/crash can leave an actual deadline registered.
        # Never automatically retry registration or erase the uncertain record.
        _write(path, record)
        try:
            proc = runner(argv)
            rc_ok = type(proc.returncode) is int and proc.returncode == 0
            try:
                reply = _strict_json_loads(proc.stdout) if rc_ok else None
            except (ValueError, TypeError):
                reply = None
            expected_str = {"name": deadline_name, "owner": notify_owner,
                            "state": "running", "on_expire": "notify", "checkpoint": str(path)}
            if (isinstance(reply, dict)
                    and all(isinstance(reply.get(k), str) and reply.get(k) == v for k, v in expected_str.items())
                    and not isinstance(reply.get("budget_s"), bool)
                    and isinstance(reply.get("budget_s"), int)
                    and reply.get("budget_s") == seconds
                    and isinstance(reply.get("reg_id"), str)
                    and _REG_ID_HEX.fullmatch(reply["reg_id"])):
                record["monitoring"] = "registered"
                record["deadline_registration_id"] = reply["reg_id"]
            elif type(proc.returncode) is int and proc.returncode != 0:
                record["monitoring"] = "registration-failed"
        except (OSError, subprocess.TimeoutExpired):
            pass
        _write(path, record)
        return {"status": record["state"], "completed": False, **record}, (0 if record["monitoring"] == "registered" else 1)


def status(name: str, *, directory: Path | None = None, clock: Callable[[], float] = time.time) -> dict[str, Any]:
    validate_name(name)
    record = _read(_resolve_state_dir(directory) / (name + ".json"), name)
    state = record["state"]
    if state == "pending":
        now = clock()
        if not _finite_time(now):
            raise tasks.BrowserTaskError("clock anomaly: status time is not finite")
        if now >= record["deadline_at"]:
            state = "expired"
    return {**record, "status": state, "completed": state == "completed"}


def verify(
    name: str, *, directory: Path | None = None, dry_run: bool = False,
    runner: Runner = _run, clock: Callable[[], float] = time.time,
) -> tuple[dict[str, Any], int]:
    validate_name(name)
    path = _resolve_state_dir(directory) / (name + ".json")
    # A plan does not create a lock/state directory or execute anything.
    if dry_run:
        record = _read(path, name)
        plan: dict[str, Any] = {"status": "dry-run", "completed": False, "name": name,
                                "verify_argv": _verify_argv(record),
                                "record_state": record["state"]}
        if record["task_id"] == "github-app-create":
            plan.update(_app_argv_plan(record))
        return plan, 0
    # Lock spans read, bounded API request, and write: a late failed verifier
    # cannot overwrite another verifier's completed result.
    with _locked(path):
        record = _read(path, name)
        if record["state"] == "completed":
            return {**record, "status": "completed", "completed": True}, 0
        checked_at = clock()
        if not _finite_time(checked_at) or checked_at < record["created_at"]:
            raise tasks.BrowserTaskError("clock anomaly: verification time is invalid or before creation")
        if record["state"] == "expired" or checked_at >= record["deadline_at"]:
            record["state"] = "expired"
            _write(path, record)
            return {**record, "status": "expired", "completed": False}, 1
        try:
            rendered = _render(Path(record["root"]), record["owner"], record["repo"],
                               task_id=record["task_id"], app_name=record.get("app_name"))
        except tasks.BrowserTaskError:
            rendered = None
        observation: dict[str, Any] = {"status": "unknown",
                                       "source": (SOURCE_APP_INSTALL
                                                  if record["task_id"] == "github-app-create"
                                                  else SOURCE_REPOSITORY),
                                       "hostname": "github.com"}
        matches = False
        if rendered is None or _digest(rendered) != record["template_sha256"]:
            observation["reason"] = "template-binding-changed"
        else:
            matches = _observe_task(record, observation, runner)
        observed_at = clock()
        valid_clock = _finite_time(observed_at) and observed_at >= checked_at
        if valid_clock:
            observation["observed_at"] = observed_at
        else:
            observation.update(status="unknown", reason="clock-anomaly")
        record["observation"] = observation
        if valid_clock and observed_at >= record["deadline_at"]:
            record["state"] = "expired"
        elif matches and valid_clock:
            record["state"] = "completed"
            record["completed_at"] = observed_at
            record["deadline_cleanup"] = "not-attempted-unconfirmed-registration"
        _write(path, record)
        if record["state"] == "completed" and record.get("monitoring") == "registered":
            try:
                proc = runner([sys.executable, "-I", str(DEADLINE), "done", record["deadline_name"]])
                rc_ok = type(proc.returncode) is int and proc.returncode == 0
                record["deadline_cleanup"] = "done" if rc_ok else "failed"
            except (OSError, subprocess.TimeoutExpired):
                record["deadline_cleanup"] = "unknown"
            _write(path, record)
        return {**record, "status": record["state"], "completed": record["state"] == "completed"}, (0 if record["state"] == "completed" else 1)


def poll(
    name: str, *, directory: Path | None = None,
    interval_seconds: int = 60, max_wait_seconds: int = 3600,
    dry_run: bool = False, runner: Runner = _run,
    clock: Callable[[], float] = time.time,
    sleeper: Callable[[float], None] = time.sleep,
) -> tuple[dict[str, Any], int]:
    """Bounded automatic polling: run ``verify`` on an interval until done.

    A foreground loop, not a scheduler: each iteration is one verify (its own
    lock, one bounded GET readback; two more for github-app-create). Stops on
    completed/expired, at ``max_wait_seconds``, at the record's own deadline,
    or at POLL_HARD_CAP. Never sends prompts, never registers or retries
    deadline waits. ``--dry-run`` is a pure plan: no lock, no writes, no
    network, no sleeps. Exit 0 only when the record is completed at return.
    """
    validate_name(name)
    if (isinstance(interval_seconds, bool) or not isinstance(interval_seconds, int)
            or not POLL_INTERVAL_BOUNDS[0] <= interval_seconds <= POLL_INTERVAL_BOUNDS[1]):
        raise tasks.BrowserTaskError(
            "interval-seconds must be between "
            + str(POLL_INTERVAL_BOUNDS[0]) + " and " + str(POLL_INTERVAL_BOUNDS[1])
        )
    if (isinstance(max_wait_seconds, bool) or not isinstance(max_wait_seconds, int)
            or not POLL_MAX_WAIT_BOUNDS[0] <= max_wait_seconds <= POLL_MAX_WAIT_BOUNDS[1]):
        raise tasks.BrowserTaskError(
            "max-wait-seconds must be between "
            + str(POLL_MAX_WAIT_BOUNDS[0]) + " and " + str(POLL_MAX_WAIT_BOUNDS[1])
        )
    state_dir = _resolve_state_dir(directory)
    path = state_dir / (name + ".json")
    record = _read(path, name)
    if dry_run:
        now = clock()
        if not _finite_time(now):
            raise tasks.BrowserTaskError("clock anomaly: poll dry-run time is not finite")
        horizon = min(float(max_wait_seconds), max(0.0, record["deadline_at"] - now))
        planned = min(POLL_HARD_CAP, int(math.ceil(horizon / interval_seconds)) + 2)
        plan: dict[str, Any] = {
            "status": "dry-run", "completed": False, "name": name,
            "record_state": record["state"],
            "interval_seconds": interval_seconds,
            "max_wait_seconds": max_wait_seconds,
            "deadline_in_seconds": max(0.0, record["deadline_at"] - now),
            "planned_polls_upper_bound": planned,
            "verify_argv": _verify_argv(record),
        }
        if record["task_id"] == "github-app-create":
            plan.update(_app_argv_plan(record))
        return plan, 0
    start = clock()
    if not _finite_time(start):
        raise tasks.BrowserTaskError("clock anomaly: poll start time is not finite")
    deadline_at = record["deadline_at"]
    payload: dict[str, Any] = {}
    rc = 1
    polls = 0
    stopped = "poll-limit"
    while polls < POLL_HARD_CAP:
        payload, rc = verify(name, directory=state_dir, runner=runner, clock=clock)
        polls += 1
        state_now = payload.get("status")
        if state_now in ("completed", "expired"):
            stopped = str(state_now)
            break
        now = clock()
        if not _finite_time(now):
            stopped = "clock-anomaly"
            break
        remaining = min(max_wait_seconds - (now - start), deadline_at - now)
        if not _finite_time(remaining):
            stopped = "clock-anomaly"
            break
        if remaining <= 0:
            # The verify at the start of this iteration already ran. A wait-cap
            # expiry is not a second readback. Only a clock that crossed the
            # record deadline after that verify gets one settling pass, so the
            # persisted state is expired rather than a stale pending view.
            if state_now == "pending" and deadline_at - now <= 0:
                payload, rc = verify(name, directory=state_dir, runner=runner, clock=clock)
                polls += 1
                stopped = str(payload.get("status"))
            else:
                stopped = "max-wait-reached"
            break
        sleeper(min(interval_seconds, remaining))
    if payload.get("status") not in ("completed", "expired") and polls >= POLL_HARD_CAP:
        stopped = "poll-limit"
    payload = {**payload, "polls": polls, "interval_seconds": interval_seconds,
               "max_wait_seconds": max_wait_seconds, "poll_stopped": stopped}
    return payload, rc


def _app_argv_plan(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "verify_argv_all": [_verify_argv(record), _installations_argv()],
        "verify_argv_note": (
            "the installation-repositories GET is computed at runtime from "
            "the observed installation id"
        ),
    }


def _verify_argv(record: dict[str, Any]) -> list[str]:
    # The checked-in template is bound to github.com, regardless of GH_HOST.
    if record["task_id"] == "github-app-create":
        app_name = validate_app_name(record.get("app_name"))
        return _api_argv("apps/" + app_name)
    owner = _validate_owner_repo(record.get("owner"), kind="owner")
    repo = _validate_owner_repo(record.get("repo"), kind="repo")
    return _api_argv("repos/" + owner + "/" + repo)


def _observe_task(record: dict[str, Any], observation: dict[str, Any],
                  runner: Runner) -> bool:
    """Run the task's bounded GET readback(s); persist enums/bools only.

    Never stores an API body, bot reply or subprocess output. Returns True
    only when the exact requested end state is observed.
    """
    task = record["task_id"]
    if task == "github-app-create":
        return _observe_app(record, observation, runner)
    try:
        proc = runner(_verify_argv(record))
        rc_ok = type(proc.returncode) is int and proc.returncode == 0
        data = _strict_json_loads(proc.stdout) if rc_ok else None
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError):
        data = None
    if not isinstance(data, dict):
        observation["reason"] = "api-unreadable"
        return False  # status stays unknown: nothing authoritative observed
    full = data.get("full_name")
    if not (isinstance(full, str) and full.casefold() == (record["owner"] + "/" + record["repo"]).casefold()):
        observation["reason"] = "repository-identity-mismatch"
        return False  # status stays unknown: wrong repository is not our setting
    # Persist only fixed enums/bools; no API body or bot content.
    observation["target"] = (record["owner"] + "/" + record["repo"]).casefold()
    observation["template_sha256"] = record["template_sha256"]
    matches = False
    if task == "pr-access":
        policy = data.get("pull_request_creation_policy")
        observation["policy"] = policy if policy in POLICY_VALUES else "unknown"
        enabled = data.get("has_pull_requests") is True
        observation["pull_requests_enabled"] = enabled
        matches = policy == "collaborators_only" and enabled
    elif task == "issue-access":
        # The template documents no REST field for issue_creation_policy
        # (browser-only until GitHub exposes one). A missing field is recorded
        # explicitly and can never complete; a present field must carry the
        # exact collaborator-only value with issues still enabled.
        if "issue_creation_policy" not in data:
            observation["reason"] = "field-missing"
        ipolicy = data.get("issue_creation_policy")
        observation["issue_creation_policy"] = ipolicy if ipolicy in POLICY_VALUES else "unknown"
        issues_on = data.get("has_issues") is True
        observation["issues_enabled"] = issues_on
        matches = ipolicy == "collaborators_only" and issues_on
    else:
        observation["reason"] = "unsupported-task"
        return False
    observation["status"] = "matched" if matches else "not-matched"
    return matches


def _observe_app(record: dict[str, Any], observation: dict[str, Any],
                 runner: Runner) -> bool:
    """App identity/permissions plus the user-visible installation set.

    ``GET /apps/{slug}`` (public) fixes the App identity and requested
    permissions; ``GET /user/installations`` plus that installation's
    repository list (operator gh credentials, never an App JWT) fix where it
    is installed. Completion requires the repository list to be exactly the
    configured repository — nothing wider. Aspects the public readback cannot
    see (public/private flag, webhook active, repository list past page 1)
    stay outside the proof and are never assumed.
    """
    name = record["app_name"]
    target = (record["owner"] + "/" + record["repo"]).casefold()
    observation.update(
        target=target,
        template_sha256=record["template_sha256"],
        app_slug=name,
        app_found=False,
        app_id=None,
        perm_statuses="unknown",
        perm_checks="unknown",
        perm_pull_requests="unknown",
        installation_found=False,
        installation_id=None,
        installation_account_match=False,
        repository_selection="unknown",
        install_repos_exact=False,
        install_repos_count=0,
    )
    try:
        proc = runner(_verify_argv(record))
        rc_ok = type(proc.returncode) is int and proc.returncode == 0
        app = _strict_json_loads(proc.stdout) if rc_ok else None
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError):
        app = None
    if not isinstance(app, dict) or app.get("slug") != name:
        observation["reason"] = "app-unreadable"
        return False  # status stays unknown
    app_id = app.get("id")
    found = _is_positive_int(app_id)
    observation["app_found"] = found
    observation["app_id"] = app_id if found else None
    perms = app.get("permissions")
    perms = perms if isinstance(perms, dict) else {}
    observation["perm_statuses"] = perms.get("statuses") if perms.get("statuses") == "write" else "unknown"
    observation["perm_checks"] = perms.get("checks") if perms.get("checks") == "write" else "unknown"
    observation["perm_pull_requests"] = perms.get("pull_requests") if perms.get("pull_requests") == "read" else "unknown"
    perms_ok = (found
                and observation["perm_statuses"] == "write"
                and observation["perm_checks"] == "write"
                and observation["perm_pull_requests"] == "read")
    try:
        proc = runner(_installations_argv())
        rc_ok = type(proc.returncode) is int and proc.returncode == 0
        rows = _strict_json_loads(proc.stdout) if rc_ok else None
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError):
        rows = None
    if not isinstance(rows, list):
        observation["reason"] = "installations-unreadable"
        return False  # status stays unknown
    candidates = [row for row in rows
                  if isinstance(row, dict) and row.get("app_slug") == name]
    if not candidates:
        observation["reason"] = "installation-missing"
        observation["status"] = "not-matched"
        return False
    observation["installation_found"] = True
    # Prefer the configured owner's installation; bounded page-1 candidates.
    candidates.sort(key=lambda row: 0 if _same_login(row.get("account"), record["owner"]) else 1)
    readable: dict[str, Any] | None = None
    for row in candidates[:5]:
        iid = row.get("id")
        if not _is_positive_int(iid):
            continue
        try:
            proc = runner(_installation_repos_argv(iid))
            rc_ok = type(proc.returncode) is int and proc.returncode == 0
            repos = _strict_json_loads(proc.stdout) if rc_ok else None
        except (OSError, subprocess.TimeoutExpired, ValueError, TypeError):
            repos = None
        if not isinstance(repos, list):
            continue
        names = [r for r in repos if isinstance(r, str)]
        exact = len(names) == 1 and names[0].casefold() == target
        if readable is None or (exact and not readable["exact"]):
            readable = {"id": iid, "account_match": _same_login(row.get("account"), record["owner"]),
                        "selection": row.get("repository_selection"),
                        "count": len(names), "exact": exact}
        if exact:
            break
    if readable is None:
        observation["reason"] = "installation-repos-unreadable"
        return False  # status stays unknown
    observation["installation_id"] = readable["id"]
    observation["installation_account_match"] = readable["account_match"]
    selection = readable["selection"]
    observation["repository_selection"] = selection if selection in ("selected", "all") else "unknown"
    observation["install_repos_count"] = readable["count"]
    observation["install_repos_exact"] = readable["exact"]
    observation["status"] = "not-matched"
    if not readable["exact"]:
        observation["reason"] = ("installation-repos-missing" if readable["count"] == 0
                                 else "installation-repos-extra")
        return False
    if not readable["account_match"]:
        observation["reason"] = "installation-account-mismatch"
        return False
    if not perms_ok:
        observation["reason"] = "permissions-mismatch"
        return False
    observation["status"] = "matched"
    return True
