#!/usr/bin/env python3
"""Submit a single PDF to CSPaper and retrieve its private review."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping
import errno
from hashlib import sha256
from http.client import HTTPException, HTTPSConnection
import json
import math
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import sys
from typing import Any
import unicodedata
from urllib.parse import quote
from uuid import uuid4


HOST = "cspaper.org"
REVIEW_PATH = "/api/platform/review"
REVIEW_STATUS_PREFIX = f"{REVIEW_PATH}s/"
RESPONSE_LIMIT = 8 * 1024 * 1024
MAX_PDF_BYTES = 64 * 1024 * 1024
MAX_REQUEST_BYTES = MAX_PDF_BYTES + 1024 * 1024
MAX_STATE_BYTES = 1024 * 1024
MAX_OUTPUT_BYTES = 16 * 1024 * 1024
MAX_HOME_LEN = 4096
MAX_PATH_LEN = 4096
MAX_AGENT_LEN = 128
MAX_JOB_LEN = 128
MAX_KEY_LEN = 512
MAX_STATUS_LEN = 64
MAX_HEADER_VALUE_LEN = 4096
MAX_JSON_DEPTH = 32
MAX_JSON_INT_DIGITS = 1000
HTTP_TIMEOUT = 60.0
MAX_TIMEOUT = 300.0
_READ_CHUNK = 65536

ALLOWED_METHODS = frozenset({"GET", "POST"})
ALLOWED_JOB_STATES = frozenset({"PENDING", "PROCESSING", "COMPLETED", "FAILED"})
_FORBIDDEN_CALLER_HEADERS = frozenset({"host", "x-api-key"})

KEY_FORMAT = re.compile(r"csp_live_[A-Za-z0-9_-]{1,500}", re.ASCII)
AGENT_FORMAT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", re.ASCII)
JOB_FORMAT = re.compile(r"[A-Za-z0-9_-]{1,128}", re.ASCII)
DIGEST_FORMAT = re.compile(r"[0-9a-f]{64}", re.ASCII)
STATUS_TEXT_FORMAT = re.compile(r"[A-Za-z0-9_-]{1,64}", re.ASCII)
HEADER_NAME_FORMAT = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}", re.ASCII)
DIGITS_FORMAT = re.compile(r"[0-9]+", re.ASCII)
REVIEW_GET_PATH_FORMAT = re.compile(r"/api/platform/reviews/[A-Za-z0-9_-]{1,128}", re.ASCII)

_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_INPUT_BAD_CHAR_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


def _has_input_bad_char(value: str) -> bool:
    return any(unicodedata.category(ch) in _INPUT_BAD_CHAR_CATEGORIES for ch in value)


# ---------- diagnostic sanitization (shared lib/ade_diag_redact.py) ----------

_RESOLVED_FILE = Path(__file__).resolve()
_LIB_DIR = str(_RESOLVED_FILE.parents[3] / "lib") if len(_RESOLVED_FILE.parents) > 3 else ""
_FALLBACK_MAX_RAW_CHARS = 65_536
_FALLBACK_REDACTED = "[REDACTED]"
_FALLBACK_PLACEHOLDERS = frozenset({"", "...", "[redacted]", "<redacted>", "***", "none", "null", "true", "false"})
_FALLBACK_KV_STOP = frozenset(" \t\r\n,;\"'}]&)")
_FALLBACK_BEARER_STOP = frozenset(" \t\r\n\"'\\,;})]")
_FALLBACK_CLI_STOP = frozenset(" \t\r\n\"'")
_FALLBACK_URL_STOP = frozenset(" \t\r\n\"'<>{}|\\^`?#/")
_FALLBACK_ANSI_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x9c\x1b\r\n]*(?:\x07|\x9c|\x1b\\|(?=[\r\n\x1b])|$)"
    r"|\x1b[PX^_][^\x1b\x9c\r\n]*(?:\x1b\\|\x9c|(?=[\r\n\x1b])|$)"
    r"|\x1b\$(?:[()*+][ -~]|[@AB])"
    r"|\x1b[()*+\-./][ -~]"
    r"|\x1b[@-Z\\-_]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x9d[^\x07\x9c\x1b\r\n]*(?:\x9c|\x07|\x1b\\|(?=[\r\n\x1b])|$)"
    r"|[\x90\x98\x9e\x9f][^\x9c\x1b\r\n]*(?:\x9c|\x1b\\|(?=[\r\n\x1b])|$)"
)
_FALLBACK_LINE_SEP_RE = re.compile(r"\r\n|\r|\u2028|\u2029")
_FALLBACK_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u00ad\u034f\u061c\u180e"
    r"\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ud800-\udfff\ufeff]+"
)
_FALLBACK_PEM_SCAN_RE = re.compile(
    r"-----(?P<kind>BEGIN|END) [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----"
)
_FALLBACK_URL_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,15}://")
_FALLBACK_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"csp_live_[A-Za-z0-9_-]+"
    r"|sk-(?:proj|svcacct|admin|ant|or-v1|live|test)-[A-Za-z0-9_-]{12,}"
    r"|sk-(?!redacted\b)[A-Za-z0-9_-]{20,}"
    r"|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|AIza[0-9A-Za-z_-]{20,}|ya29\.[0-9A-Za-z._-]{20,}|GOCSPX-[0-9A-Za-z_-]{20,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])|xox[baprs]-[0-9A-Za-z-]{10,}"
    r"|(?:rk|pk|sk)_(?:live|test)_[0-9A-Za-z]{16,}"
    r"|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r"|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}"
    r"|AGE-SECRET-KEY-1[0-9A-Z]{20,}"
    r")",
    re.ASCII,
)
_FALLBACK_BEARER_HEAD_RE = re.compile(r"(?<![A-Za-z0-9_-])Bearer[ \t]+", re.IGNORECASE)
_FALLBACK_CURL_SHORT = r"[sSLfkivgGNqI046]"
_FALLBACK_CURL_USER_ATTACHED = r"[sSLfkiv046]"
_FALLBACK_CLI_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9-])--(?:token|api[-_]key|password|secret|auth|oauth2-bearer|bearer)"
    r"(?P<sep>[ \t]+(?:=[ \t]*)?|=[ \t]*)",
    re.IGNORECASE,
)
_FALLBACK_CLI_USER_RE = re.compile(
    r"(?<![A-Za-z0-9-])(?:--user(?:[ \t]+(?:=[ \t]*)?|=[ \t]*|\\?[\"'],[ \t]*(?=\\?[\"']))"
    r"|(?-i:-" + _FALLBACK_CURL_SHORT + r"*u)(?:[ \t]+|\\?[\"'],[ \t]*(?=\\?[\"'])))"
    r"|(?:(?<![A-Za-z0-9-\"'])(?-i:-" + _FALLBACK_CURL_SHORT + r"*u)(?=\\?[\"'])"
    r"|(?<![A-Za-z0-9-])(?-i:-" + _FALLBACK_CURL_USER_ATTACHED + r"*u)(?![ \t=\"'-])(?!\\[\"']))",
    re.IGNORECASE,
)
_FALLBACK_KV_HEAD_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:api[-_]?key|access[-_]?key|secret[-_]?key|client[-_]?secret|private[-_]?key"
    r"|auth[-_]?token|refresh[-_]?token|session[-_]?id|session[-_]?token|signing[-_]?key"
    r"|webhook[-_]?secret|webhook[-_]?url|consumer[-_]?key"
    r"|(?:db[-_]?)?password|passphrase|passwd|pwd|secret|token|cookie|credentials?|x-api-key)"
    r"(?![A-Za-z0-9_-])(?:\\?[\"'])?[ \t\n]*[:=][ \t\n]*",
    re.IGNORECASE,
)
_FALLBACK_WS_RE = re.compile(r"\s+")
_CSP_KEY_RE = re.compile(r"(?<![A-Za-z0-9_])csp_live_[A-Za-z0-9_-]+", re.ASCII)


def _candidate_lib_dirs() -> list[str]:
    dirs: list[str] = [_LIB_DIR] if _LIB_DIR else []
    try:
        skill_dir = _RESOLVED_FILE.parents[1]
        marker = skill_dir / ".skill-everywhere"
        if marker.is_file() and not marker.is_symlink():
            first_line = marker.read_text(encoding="utf-8", errors="ignore").splitlines()[0].strip()
            if first_line.startswith("source="):
                src_raw = first_line[len("source=") :].strip()
                if src_raw and "\x00" not in src_raw:
                    src_resolved = Path(src_raw).resolve()
                    if len(src_resolved.parents) > 1:
                        dirs.append(str(src_resolved.parents[1] / "lib"))
    except (OSError, IndexError, ValueError):
        pass
    ade_root = os.environ.get("ADE_ROOT", "").strip()
    if ade_root and "\x00" not in ade_root and os.path.isabs(ade_root):
        dirs.append(str(Path(ade_root) / "lib"))
    return dirs


def _fallback_scan_quoted(text: str, start: int, quote: str) -> tuple[int, int]:
    """Scan a single- or double-quoted value (or unclosed quote) in O(N)."""
    i, n = start, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n and text[i + 1] != "\n":
            i += 2
            continue
        if ch == quote:
            return i, i + 1
        if ch == "\n":
            return i, i
        i += 1
    return n, n


def _fallback_scan_escaped_quoted(text: str, start: int, quote: str) -> tuple[int, int]:
    """Scan a JSON-escaped quoted value (\\\" or \\', including unclosed) in O(N)."""
    q_char = quote[1]
    i, n = start, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            j = i
            while j < n and text[j] == "\\":
                j += 1
            bs = j - i
            if j < n and text[j] == q_char:
                if bs % 4 == 1:
                    return j - 1, j + 1
                i = j + 1
                continue
            if j < n and text[j] == "\n":
                return j, j
            i = j + (1 if (bs % 2 == 1 and j < n) else 0)
            continue
        if ch == "\n":
            return i, i
        i += 1
    return n, n


def _fallback_redact_values(
    text: str,
    head_re: re.Pattern[str],
    stop_chars: frozenset[str],
    *,
    single_line: bool,
    transform: Callable[[re.Match[str], str, str], str | None] | None = None,
) -> str:
    """Redact quoted, JSON-escaped quoted, unclosed-quoted, and unquoted values in O(N)."""
    out: list[str] = []
    pos = 0
    n = len(text)
    red_len = len(_FALLBACK_REDACTED)
    red_lower = _FALLBACK_REDACTED.lower()
    for match in head_re.finditer(text):
        if match.start() < pos:
            continue
        start = match.end()
        if start + 1 < n and text[start] == "\\" and text[start + 1] in "\"'":
            quote = text[start : start + 2]
            val_start = start + 2
            val_end, after = _fallback_scan_escaped_quoted(text, val_start, quote)
        elif start < n and text[start] in "\"'":
            quote = text[start]
            val_start = start + 1
            val_end, after = _fallback_scan_quoted(text, val_start, quote)
        else:
            quote = ""
            val_start = start
            i = val_start
            while i < n:
                if text[i] == "[" and text[i : i + red_len].lower() == red_lower:
                    i += red_len
                    continue
                if text[i] in stop_chars:
                    break
                i += 1
            val_end = after = i
        val = text[val_start:val_end]
        if transform is None:
            if val.strip().lower() in _FALLBACK_PLACEHOLDERS:
                continue
            repl = _FALLBACK_REDACTED
        else:
            repl = transform(match, quote, val)
            if repl is None:
                continue
        closing = quote if (single_line and quote and val_end == after) else text[val_end:after]
        out.append(text[pos:start] + quote + repl + closing)
        pos = after
    out.append(text[pos:])
    return "".join(out)


def _fallback_cli_flag_repl(match: re.Match[str], quote: str, val: str) -> str | None:
    sep = match.group("sep") or ""
    if val.strip().lower() in _FALLBACK_PLACEHOLDERS or (not quote and "=" not in sep and val.startswith("--")):
        return None
    return _FALLBACK_REDACTED


def _fallback_cli_user_repl(_match: re.Match[str], _quote: str, val: str) -> str | None:
    colon = val.find(":")
    if colon == -1 or val[colon + 1 :].strip().lower() in _FALLBACK_PLACEHOLDERS:
        return None
    return val[: colon + 1] + _FALLBACK_REDACTED


def _fallback_redact_pem(text: str) -> str:
    if "-----" not in text:
        return text
    out: list[str] = []
    pos = 0
    depth = 0
    for match in _FALLBACK_PEM_SCAN_RE.finditer(text):
        if match.group("kind") == "BEGIN":
            if depth == 0:
                out.append(text[pos : match.start()])
                out.append(_FALLBACK_REDACTED)
            depth += 1
        elif depth > 0:
            depth -= 1
            if depth == 0:
                pos = match.end()
    if depth == 0:
        out.append(text[pos:])
    return "".join(out)


def _fallback_redact_url_userinfo(text: str) -> str:
    if "://" not in text or "@" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    for match in _FALLBACK_URL_SCHEME_RE.finditer(text):
        if match.start() < pos:
            continue
        auth_start = match.end()
        i = auth_start
        while i < n and text[i] not in _FALLBACK_URL_STOP:
            i += 1
        at = text.rfind("@", auth_start, i)
        if at != -1 and at > auth_start:
            out.append(text[pos:auth_start] + _FALLBACK_REDACTED + "@")
            pos = at + 1
    out.append(text[pos:])
    return "".join(out)


def _truncate_safe_len(
    text: str,
    *,
    max_len: int | None,
    max_bytes: int | None = None,
) -> str:
    """Truncate without splitting UTF-8 characters, combining marks, or [REDACTED]."""
    if max_len is not None and max_len <= 0:
        return ""
    if max_bytes is not None and max_bytes <= 0:
        return ""
    if (max_len is None or len(text) <= max_len) and (
        max_bytes is None or len(text.encode("utf-8", errors="replace")) <= max_bytes
    ):
        return text
    char_limit = len(text) if max_len is None else max_len
    ellipsis = "..." if char_limit >= 3 and (max_bytes is None or max_bytes >= 3) else ""
    char_budget = char_limit - len(ellipsis)
    byte_budget = (max_bytes - len(ellipsis)) if max_bytes is not None else None
    used_bytes = 0
    cut = 0
    limit = min(len(text), char_budget)
    while cut < limit:
        ch = text[cut]
        if byte_budget is not None:
            ch_bytes = len(ch.encode("utf-8", errors="replace"))
            if used_bytes + ch_bytes > byte_budget:
                break
            used_bytes += ch_bytes
        cut += 1
    while cut > 0 and cut < len(text) and unicodedata.combining(text[cut]):
        cut -= 1
    red_len = len(_REDACTED)
    win_start = max(0, cut - red_len + 1)
    win_end = min(len(text), cut + red_len - 1)
    red_pos = text.find(_REDACTED, win_start, win_end)
    if red_pos != -1 and red_pos < cut < red_pos + red_len:
        cut = red_pos
    return text[:cut] + ellipsis


def _fallback_sanitize_diagnostic(
    value: object,
    *,
    max_len: int | None = 512,
    max_bytes: int | None = None,
    single_line: bool = True,
) -> str:
    """Linear-time fallback sanitizer when copied outside the repository without lib/ade_diag_redact.py."""
    if isinstance(max_len, bool) or isinstance(max_bytes, bool):
        raise TypeError("max_len and max_bytes must be int or None, not bool")
    if (max_len is not None and max_len <= 0) or (max_bytes is not None and max_bytes <= 0):
        return ""
    if value is None:
        return ""
    bounded = max_len is not None or max_bytes is not None
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value[: _FALLBACK_MAX_RAW_CHARS * 4] if bounded else value)
        text = raw.decode("utf-8", errors="replace")
    else:
        text = str(value)
    if bounded and len(text) > _FALLBACK_MAX_RAW_CHARS:
        text = text[:_FALLBACK_MAX_RAW_CHARS]
    if not text:
        return ""
    text = _FALLBACK_CTRL_RE.sub("", _FALLBACK_ANSI_RE.sub("", _FALLBACK_LINE_SEP_RE.sub("\n", text)))
    text = _fallback_redact_pem(text)
    text = _fallback_redact_url_userinfo(_FALLBACK_TOKEN_RE.sub(_FALLBACK_REDACTED, text))
    text = _fallback_redact_values(text, _FALLBACK_BEARER_HEAD_RE, _FALLBACK_BEARER_STOP, single_line=single_line)
    text = _fallback_redact_values(
        text, _FALLBACK_CLI_FLAG_RE, _FALLBACK_CLI_STOP, single_line=single_line, transform=_fallback_cli_flag_repl
    )
    text = _fallback_redact_values(
        text, _FALLBACK_CLI_USER_RE, _FALLBACK_CLI_STOP, single_line=single_line, transform=_fallback_cli_user_repl
    )
    text = _fallback_redact_values(text, _FALLBACK_KV_HEAD_RE, _FALLBACK_KV_STOP, single_line=single_line)
    if single_line:
        text = _FALLBACK_WS_RE.sub(" ", text).strip()
    return _truncate_safe_len(text, max_len=max_len, max_bytes=max_bytes)


if _LIB_DIR and Path(_LIB_DIR, "ade_diag_redact.py").is_file() and _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

try:
    from ade_diag_redact import (
        DEFAULT_MAX_LEN as MAX_DIAGNOSTIC_LEN,
        REDACTED as _REDACTED,
        sanitize_diagnostic as _shared_sanitize_diagnostic,
    )
except ImportError:
    MAX_DIAGNOSTIC_LEN = 512
    _REDACTED = _FALLBACK_REDACTED
    _shared_sanitize_diagnostic = _fallback_sanitize_diagnostic
    for _cand in _candidate_lib_dirs():
        if _cand != _LIB_DIR and Path(_cand, "ade_diag_redact.py").is_file():
            if _cand not in sys.path:
                sys.path.insert(0, _cand)
            try:
                from ade_diag_redact import (
                    DEFAULT_MAX_LEN as MAX_DIAGNOSTIC_LEN,
                    REDACTED as _REDACTED,
                    sanitize_diagnostic as _shared_sanitize_diagnostic,
                )
                break
            except ImportError:
                pass


def sanitize_diagnostic(
    value: object,
    max_len: int | None = MAX_DIAGNOSTIC_LEN,
    *,
    max_bytes: int | None = None,
    single_line: bool = True,
) -> str:
    """Delegate diagnostic redaction to lib/ade_diag_redact.py with CSPaper key scrubbing."""
    cleaned = _shared_sanitize_diagnostic(
        value,
        max_len=max_len,
        max_bytes=max_bytes,
        single_line=single_line,
    )
    if "csp_live_" in cleaned:
        cleaned = _CSP_KEY_RE.sub(_REDACTED, cleaned)
        cleaned = _truncate_safe_len(cleaned, max_len=max_len, max_bytes=max_bytes)
    return cleaned


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_strict_timeout(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("timeout must be a finite positive number")
    result = float(value)
    if not math.isfinite(result) or result <= 0 or result > MAX_TIMEOUT:
        raise ValueError("timeout must be a finite positive number")
    return result


def _check_utf8_len(value: str, max_len: int, label: str) -> None:
    if _SURROGATE_RE.search(value):
        raise ValueError(f"{label} contains invalid surrogate characters")
    if len(value) > max_len or len(value.encode("utf-8")) > max_len:
        raise ValueError(f"{label} exceeds maximum length")


def _validate_text_input(value: object, max_len: int, label: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string")
    if not value:
        raise ValueError(f"{label} must not be empty")
    if _has_input_bad_char(value):
        raise ValueError(f"{label} contains forbidden control or format characters")
    _check_utf8_len(value, max_len, label)
    return value


def _validated_home() -> Path:
    raw = os.environ.get("HOME")
    if not raw:
        raise ValueError("HOME is not set")
    _validate_text_input(raw, MAX_HOME_LEN, "HOME")
    path = Path(raw)
    if not path.is_absolute():
        raise ValueError("HOME must be an absolute path")
    if ".." in path.parts:
        raise ValueError("HOME must not contain path traversal")
    return path


def _validate_path(path: object, label: str = "path") -> Path:
    if isinstance(path, Path):
        raw = os.fspath(path)
    elif isinstance(path, str):
        raw = path
    else:
        raise ValueError(f"{label} must be a filesystem path")
    _validate_text_input(raw, MAX_PATH_LEN, label)
    if raw.startswith("-"):
        raise ValueError(f"{label} must not start with '-'")
    resolved = Path(raw)
    if ".." in resolved.parts:
        raise ValueError(f"{label} must not contain path traversal")
    if resolved.name in ("", ".", ".."):
        raise ValueError(f"{label} must name a file")
    if resolved.name.startswith("-"):
        raise ValueError(f"{label} filename must not start with '-'")
    return resolved


def _validate_agent(agent: object) -> str:
    text = _validate_text_input(agent, MAX_AGENT_LEN, "agent")
    if ".." in text or not AGENT_FORMAT.fullmatch(text):
        raise ValueError("use an agent ID from the CSPaper platform")
    return text


def _validate_job_id(job: object) -> str:
    if not isinstance(job, str) or not job or _has_input_bad_char(job):
        raise ValueError("CSPaper did not return a valid job ID")
    if len(job) > MAX_JOB_LEN or not JOB_FORMAT.fullmatch(job):
        raise ValueError("CSPaper did not return a valid job ID")
    return job


def _validate_digest(digest: object, label: str = "PDF SHA-256") -> str:
    if not isinstance(digest, str) or not DIGEST_FORMAT.fullmatch(digest):
        raise ValueError(f"{label} must be a 64-character lowercase hex digest")
    return digest


def _validate_api_key(key: object) -> str:
    if not isinstance(key, str) or len(key) > MAX_KEY_LEN or _has_input_bad_char(key):
        raise ValueError("enroll a csp_live_ CSPaper key and use sudo-secretspec run")
    if not KEY_FORMAT.fullmatch(key):
        raise ValueError("enroll a csp_live_ CSPaper key and use sudo-secretspec run")
    return key


def _validate_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    if headers is None:
        return {}
    if not isinstance(headers, Mapping):
        raise ValueError("request headers must be a mapping")
    cleaned: dict[str, str] = {}
    for name, value in headers.items():
        if not isinstance(name, str) or not HEADER_NAME_FORMAT.fullmatch(name):
            raise ValueError("invalid HTTP header name")
        if name.lower() in _FORBIDDEN_CALLER_HEADERS:
            raise ValueError("caller headers must not override authentication or host")
        cleaned[name] = _validate_text_input(value, MAX_HEADER_VALUE_LEN, "header value")
    return cleaned


def _validate_request_target(method: object, path: object) -> tuple[str, str]:
    if not isinstance(method, str) or method not in ALLOWED_METHODS:
        raise ValueError("unsupported HTTP method")
    if not isinstance(path, str) or not path or _has_input_bad_char(path):
        raise ValueError("invalid API request path")
    if path.startswith("//") or "?" in path or "#" in path or "\\" in path:
        raise ValueError("invalid API request path")
    if method == "POST" and path != REVIEW_PATH:
        raise ValueError("POST is restricted to the CSPaper review submission path")
    if method == "GET" and not REVIEW_GET_PATH_FORMAT.fullmatch(path):
        raise ValueError("GET is restricted to a single CSPaper review status path")
    return method, path


def _open_flags_read() -> int:
    flags = os.O_RDONLY
    for name in ("O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC"):
        flags |= getattr(os, name, 0)
    return flags


def _open_flags_dir() -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    for name in ("O_NOFOLLOW", "O_CLOEXEC"):
        flags |= getattr(os, name, 0)
    return flags


def _open_flags_temp() -> int:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    for name in ("O_NOFOLLOW", "O_CLOEXEC"):
        flags |= getattr(os, name, 0)
    return flags


def _read_regular_bytes(path: Path | str, max_bytes: int, label: str = "file") -> bytes:
    target = _validate_path(path, label)
    try:
        fd = os.open(target, _open_flags_read())
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"{label} must not be a symlink") from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label} must be a regular file")
        if st.st_size > max_bytes:
            raise ValueError(f"{label} exceeds the size limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(_READ_CHUNK, max_bytes + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{label} exceeds the size limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _ensure_safe_dir_under_home(target_dir: Path, home: Path) -> None:
    try:
        rel_parts = target_dir.relative_to(home).parts
    except ValueError:
        raise ValueError("receipt directory must stay under HOME") from None
    dir_flags = _open_flags_dir()
    euid = os.geteuid() if hasattr(os, "geteuid") else None
    try:
        cur_fd = os.open(home, dir_flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP or (
            exc.errno == errno.ENOTDIR and stat.S_ISLNK(os.lstat(home).st_mode)
        ):
            raise ValueError("HOME must not be a symlink") from None
        raise
    try:
        for part in rel_parts:
            try:
                os.mkdir(part, mode=0o700, dir_fd=cur_fd)
            except FileExistsError:
                pass
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError("receipt directory must not traverse symlinks") from None
                if exc.errno == errno.ENOTDIR:
                    if stat.S_ISLNK(os.lstat(part, dir_fd=cur_fd).st_mode):
                        raise ValueError("receipt directory must not traverse symlinks") from None
                    raise ValueError("receipt directory path is not a directory") from None
                raise
            os.close(cur_fd)
            cur_fd = next_fd
            st = os.fstat(cur_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError("receipt directory path is not a directory")
            if euid is not None and st.st_uid != euid:
                raise ValueError("receipt directory must be owned by the current user")
    finally:
        os.close(cur_fd)


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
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
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError("JSON nesting depth exceeds limit")
        elif ch in "}]":
            depth -= 1


def _parse_json_int(raw: str) -> int:
    digits = raw.lstrip("+-")
    if len(digits) > MAX_JSON_INT_DIGITS:
        raise ValueError("JSON integer exceeds digit limit")
    return int(raw)


def _parse_json_float(raw: str) -> float:
    if len(raw) > MAX_JSON_INT_DIGITS:
        raise ValueError("JSON number exceeds length limit")
    value = float(raw)
    if not math.isfinite(value):
        raise ValueError("JSON number must be finite")
    return value


def _reject_json_constant(_raw: str) -> Any:
    raise ValueError("non-standard JSON constant is not allowed")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _loads_json_strict(raw: bytes | str, max_bytes: int = RESPONSE_LIMIT) -> Any:
    if isinstance(raw, bytes):
        if len(raw) > max_bytes:
            raise ValueError("JSON payload exceeds the size limit")
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("JSON payload is not valid UTF-8") from exc
    elif isinstance(raw, str):
        _check_utf8_len(raw, max_bytes, "JSON payload")
        text = raw
    else:
        raise ValueError("JSON payload must be bytes or text")
    if _SURROGATE_RE.search(text):
        raise ValueError("JSON payload contains invalid surrogate characters")
    _check_json_depth(text, MAX_JSON_DEPTH)
    try:
        return json.loads(
            text,
            parse_int=_parse_json_int,
            parse_float=_parse_json_float,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except RecursionError:
        raise ValueError("JSON nesting depth exceeds limit") from None


def _build_tls_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _check_content_length(response: Any, limit: int) -> None:
    resp_headers = getattr(response, "headers", None)
    if resp_headers is None:
        return
    values = resp_headers.get_all("Content-Length")
    if not values:
        return
    parsed: int | None = None
    for raw in values:
        if not isinstance(raw, str):
            raise ValueError("CSPaper returned an invalid Content-Length header")
        item = raw.strip()
        if not DIGITS_FORMAT.fullmatch(item) or len(item) > 20:
            raise ValueError("CSPaper returned an invalid Content-Length header")
        val = int(item)
        if parsed is not None and val != parsed:
            raise ValueError("CSPaper returned conflicting Content-Length headers")
        parsed = val
    if parsed is not None and parsed > limit:
        raise ValueError("CSPaper response exceeded the size limit")


def request(
    method: str,
    path: str,
    body: bytes | None = None,
    headers: Mapping[str, str] | None = None,
    *,
    timeout: float = HTTP_TIMEOUT,
) -> dict[str, Any]:
    key = _validate_api_key(os.environ.pop("CSPAPER_API_KEY", ""))
    checked_method, checked_path = _validate_request_target(method, path)
    checked_timeout = _is_strict_timeout(timeout)
    safe_headers = _validate_headers(headers)
    if body is not None:
        if not isinstance(body, (bytes, bytearray)):
            raise ValueError("request body must be bytes")
        if len(body) > MAX_REQUEST_BYTES:
            raise ValueError("request body exceeds the size limit")
    connection = HTTPSConnection(HOST, port=443, timeout=checked_timeout, context=_build_tls_context())
    response: Any = None
    try:
        connection.request(
            checked_method,
            checked_path,
            body=body,
            headers={**safe_headers, "X-API-Key": key},
        )
        response = connection.getresponse()
        status_code = response.status
        if not _is_strict_int(status_code) or not 100 <= status_code <= 599:
            raise ValueError("CSPaper returned an invalid HTTP status")
        if 300 <= status_code < 400:
            raise ValueError(f"CSPaper returned redirect HTTP {status_code}; redirects are not followed")
        if not 200 <= status_code < 300:
            raise ValueError(f"CSPaper returned HTTP {status_code}")
        _check_content_length(response, RESPONSE_LIMIT)
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = response.read(min(_READ_CHUNK, RESPONSE_LIMIT + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > RESPONSE_LIMIT:
                raise ValueError("CSPaper response exceeded the size limit")
            chunks.append(chunk)
        raw = b"".join(chunks)
    finally:
        if response is not None:
            response.close()
        connection.close()
    parsed = _loads_json_strict(raw, RESPONSE_LIMIT)
    if not isinstance(parsed, dict):
        raise ValueError("CSPaper response is missing its data object")
    result = parsed.get("data")
    if not isinstance(result, dict):
        raise ValueError("CSPaper response is missing its data object")
    return result


def form(pdf: bytes, agent: str) -> tuple[bytes, dict[str, str]]:
    checked_agent = _validate_agent(agent)
    if not isinstance(pdf, bytes) or len(pdf) > MAX_PDF_BYTES:
        raise ValueError("input PDF exceeds the size limit")
    if not pdf.startswith(b"%PDF-"):
        raise ValueError("input is missing the PDF header")
    boundary = uuid4().hex
    fields = {"agent_id": checked_agent, "desk_rejection_enabled": "false"}
    parts = [
        f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
        for name, value in fields.items()
    ]
    parts.extend((
        (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="manuscript.pdf"\r\n'
         'Content-Type: application/pdf\r\n\r\n').encode(),
        pdf,
        f"\r\n--{boundary}--\r\n".encode(),
    ))
    return b"".join(parts), {"Content-Type": f"multipart/form-data; boundary={boundary}"}


def save_file(
    path: Path | str,
    value: str,
    *,
    replace: bool = False,
    max_bytes: int = MAX_OUTPUT_BYTES,
    sync_dir: bool = False,
) -> None:
    """Publish a complete mode-0600 file, atomically refusing an existing destination on creation."""
    target = _validate_path(path, "output path")
    if not isinstance(value, str):
        raise ValueError("output content must be text")
    if _SURROGATE_RE.search(value):
        raise ValueError("output content contains invalid surrogate characters")
    data = value.encode("utf-8", errors="strict")
    if len(data) > max_bytes:
        raise ValueError("output content exceeds the size limit")
    try:
        dir_fd = os.open(target.parent, _open_flags_dir())
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError("output directory must not be a symlink") from None
        raise
    temp_name: str | None = None
    try:
        dir_st = os.fstat(dir_fd)
        if not stat.S_ISDIR(dir_st.st_mode):
            raise ValueError("output parent must be a directory")
        fd = -1
        for _ in range(8):
            candidate = f".tmp-{secrets.token_hex(12)}"
            try:
                fd = os.open(candidate, _open_flags_temp(), 0o600, dir_fd=dir_fd)
                temp_name = candidate
                break
            except FileExistsError:
                continue
        if temp_name is None or fd == -1:
            raise OSError("could not allocate a unique temporary file")
        try:
            os.fchmod(fd, 0o600)
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("temporary output must be a regular file")
            view = memoryview(data)
            written = 0
            while written < len(view):
                count = os.write(fd, view[written:])
                if count <= 0:
                    raise OSError("short write to temporary output file")
                written += count
            os.fsync(fd)
        finally:
            os.close(fd)
        if replace:
            try:
                dst_st = os.lstat(target.name, dir_fd=dir_fd)
            except FileNotFoundError:
                dst_st = None
            if dst_st is not None and not stat.S_ISREG(dst_st.st_mode):
                raise ValueError("destination must be a regular file")
            os.replace(temp_name, target.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            temp_name = None
        else:
            os.link(temp_name, target.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        if sync_dir:
            os.fsync(dir_fd)
    finally:
        if temp_name is not None:
            try:
                os.unlink(temp_name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
        os.close(dir_fd)


def save_state(path: Path, record: Mapping[str, Any], *, replace: bool = False) -> None:
    save_file(path, json.dumps(record, indent=2) + "\n", replace=replace, max_bytes=MAX_STATE_BYTES, sync_dir=True)


def receipt_path(pdf_digest: str, agent: str) -> Path:
    checked_digest = _validate_digest(pdf_digest)
    checked_agent = _validate_agent(agent)
    home = _validated_home()
    identity = sha256(f"{checked_digest}:{checked_agent}".encode("ascii")).hexdigest()
    return home / ".local/state/cspaper-review" / f"{identity}.json"


def submit(args: argparse.Namespace) -> None:
    agent = _validate_agent(args.agent)
    pdf_path = _validate_path(args.pdf, "PDF path")
    pdf = _read_regular_bytes(pdf_path, MAX_PDF_BYTES, "PDF file")
    if not pdf.startswith(b"%PDF-"):
        raise ValueError("input is missing the PDF header")
    digest = sha256(pdf).hexdigest()
    state_path = receipt_path(digest, agent)
    if not args.confirm_upload:
        print(f"PDF SHA-256 {digest}\nAgent {agent}\nDestination https://{HOST}{REVIEW_PATH}"
              f"\nJob receipt {state_path}")
        return
    if not isinstance(args.confirm_upload, str) or _has_input_bad_char(args.confirm_upload):
        raise ValueError("PDF SHA-256 changed since preview")
    if args.confirm_upload != digest:
        raise ValueError("PDF SHA-256 changed since preview")
    _validate_api_key(os.environ.get("CSPAPER_API_KEY", ""))

    record: dict[str, Any] = {"pdf_sha256": digest, "agent_id": agent, "status": "SUBMISSION_UNCONFIRMED"}
    _ensure_safe_dir_under_home(state_path.parent, _validated_home())
    try:
        save_state(state_path, record)
    except FileExistsError:
        raise ValueError(f"review already attempted for this PDF and template. Use receipt {state_path}") from None
    body, headers = form(pdf, agent)
    result = request("POST", REVIEW_PATH, body, headers)
    if not isinstance(result, dict):
        raise ValueError("CSPaper response is missing its data object")
    job = _validate_job_id(result.get("job_id"))
    print(f"Accepted review job {job}", flush=True)
    raw_status = result.get("status", "PENDING")
    if not isinstance(raw_status, str) or len(raw_status) > MAX_STATUS_LEN or not STATUS_TEXT_FORMAT.fullmatch(raw_status):
        record.update(job_id=job, status="STATUS_UNKNOWN")
        save_state(state_path, record, replace=True)
        raise ValueError("CSPaper returned an invalid job status")
    record.update(job_id=job, status=raw_status)
    save_state(state_path, record, replace=True)
    print(f"Job receipt {state_path}")


def status(args: argparse.Namespace) -> int:
    state_path = _validate_path(args.state, "receipt path")
    output_path = _validate_path(args.output, "output path") if args.output is not None else None
    raw_state = _read_regular_bytes(state_path, MAX_STATE_BYTES, "receipt file")
    record = _loads_json_strict(raw_state, MAX_STATE_BYTES)
    if not isinstance(record, dict):
        raise ValueError("receipt file must contain a JSON object")
    raw_job = record.get("job_id")
    if not isinstance(raw_job, str) or not JOB_FORMAT.fullmatch(raw_job):
        raise ValueError("no confirmed job ID. Reconcile the attempt in CSPaper before another upload")
    job = raw_job
    review = request("GET", f"{REVIEW_STATUS_PREFIX}{quote(job, safe='')}")
    if not isinstance(review, dict):
        raise ValueError("CSPaper response is missing its data object")
    raw_review_state = review.get("status", "")
    if not isinstance(raw_review_state, str):
        raise ValueError("CSPaper returned an unknown job status")
    state = raw_review_state.strip().upper()
    if state not in ALLOWED_JOB_STATES:
        raise ValueError("CSPaper returned an unknown job status")
    print(f"{job}: {state}")
    if state == "FAILED":
        return 1
    if state == "COMPLETED" and output_path is not None:
        content = review.get("result")
        if not isinstance(content, str) or not content.strip():
            raise ValueError("completed job has no review text")
        if _SURROGATE_RE.search(content):
            raise ValueError("completed job review text contains invalid surrogates")
        rendered = content.rstrip() + "\n"
        _check_utf8_len(rendered, MAX_OUTPUT_BYTES, "review output")
        save_file(output_path, rendered, max_bytes=MAX_OUTPUT_BYTES)
        print(f"Saved review to {output_path}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    create = commands.add_parser("submit", help="preview or submit one PDF")
    create.add_argument("pdf", type=Path)
    create.add_argument("--agent", required=True, help="CSPaper review template ID")
    create.add_argument("--confirm-upload", metavar="SHA256", help="confirm upload of the previewed PDF")
    create.set_defaults(action=submit)
    fetch = commands.add_parser("status", help="check one job and optionally save the finished review")
    fetch.add_argument("--state", type=Path, required=True)
    fetch.add_argument("--output", type=Path, help="new output Markdown path")
    fetch.set_defaults(action=status)
    args = parser.parse_args()
    try:
        return args.action(args) or 0
    except KeyboardInterrupt:
        return 130
    except FileExistsError:
        print("A receipt or output already exists. Reuse the recorded job before initiating another.", file=sys.stderr)
    except (HTTPException, OSError, ValueError, AttributeError, TypeError, RecursionError) as error:
        raw_message = str(error) if type(error) is ValueError else type(error).__name__
        message = sanitize_diagnostic(raw_message)
        print(f"CSPaper: {message}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
