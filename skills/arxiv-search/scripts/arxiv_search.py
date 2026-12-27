#!/usr/bin/env python3
"""Search the arXiv API and return structured results.

arXiv requests must be serial and at least three seconds apart.
Results come back as Atom XML; this script parses them into JSON so the
LLM never has to touch the raw XML.

Usage:
    python arxiv_search.py "query terms" [--max 20] [--category cs.LG] \
        [--sort-by relevance|lastUpdatedDate|submittedDate] \
        [--from YYYY-MM-DD] [--to YYYY-MM-DD]

Output: JSON array of {id, title, authors, abstract, categories,
published, updated, pdf_url, abs_url, primary_category} on stdout.
"""

from __future__ import annotations

import argparse
import errno
import json
import math
import os
import re
import secrets
import ssl
import stat
import sys
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import xml.parsers.expat as expat
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

ATOM_NS = {
    "a": "http://www.w3.org/2005/Atom",
    "arxiv": "http://arxiv.org/schemas/atom",
    "os": "http://a9.com/-/spec/opensearch/1.1/",
}
USER_AGENT = "ai-skill-arxiv-search/1.0"
API_URL = "https://export.arxiv.org/api/query"

ALLOWED_API_SCHEMES = frozenset({"https"})
ALLOWED_API_HOSTS = frozenset({"export.arxiv.org"})
ALLOWED_RESULT_SCHEMES = frozenset({"https", "http"})
ALLOWED_SORT_BY = frozenset({"relevance", "lastUpdatedDate", "submittedDate"})
ALLOWED_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})

MAX_RESULTS = 2000
DEFAULT_TIMEOUT = 30.0
MAX_TIMEOUT = 300.0
MAX_REDIRECTS = 5
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_RESPONSE_BYTES_HARD = 64 * 1024 * 1024
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_XML_DEPTH = 64
MAX_XML_ELEMENTS = 100_000
MAX_XML_ATTRS = 64
MAX_XML_TEXT_CHARS = 16 * 1024 * 1024
MAX_URL_LEN = 8192
MAX_QUERY_LEN = 2048
MAX_CATEGORY_LEN = 64
MAX_PATH_LEN = 4096
MAX_DIAGNOSTIC_LEN = 1024
_READ_CHUNK = 65536
_FALLBACK_MAX_RAW_CHARS = 65_536

_REDACTED = "[REDACTED]"
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_DIGITS_RE = re.compile(r"[0-9]+")
_DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
_CATEGORY_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_CONTENT_LENGTH_RE = re.compile(r"^[0-9]+$")

# Disjoint ECMA-48 branches: CSI, OSC, DCS/SOS/PM/APC, ISO-2022 designations, and 2-byte ESC (7-bit and C1).
_ANSI_RE = re.compile(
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
_LINE_NORM_RE = re.compile(r"\r\n|\r|\u2028|\u2029")
_ASCII_CTRL_TRANS = {c: None for c in (*range(0x00, 0x09), 0x0B, 0x0C, *range(0x0E, 0x20), 0x7F)}
# Unicode general categories replace hand-maintained (and overlapping) regex ranges.
_CTRL_CATEGORIES = frozenset({"Cc", "Cf", "Cs"})
_INPUT_BAD_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})

# Standalone O(N) fallback, used only when lib/ade_diag_redact.py cannot be found (skill copied elsewhere).
_FB_PLACEHOLDERS = frozenset({"[redacted]", "<redacted>", "***", "none", "null", "true", "false", ""})
_FB_BEARER_PROSE = frozenset({"token", "header", "auth", "authentication", "value", "required", "missing", "invalid", "expired"})
_FB_KV_STOP = frozenset(" \t\r\n,;\"'}]&)")
_FB_CLI_STOP = frozenset(" \t\r\n\"'")
_FB_AUTHORITY_STOP = frozenset("/?#\"'<>")
_FB_ENV_RE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*\}$")
_FB_URL_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,15}://")
_FB_MASKED_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"sk-(?:proj|svcacct|admin|ant|or-v1|live|test)-[A-Za-z0-9_-]{12,}"
    r"|sk-(?!redacted\b)[A-Za-z0-9_-]{20,}"
    r"|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|AIza[0-9A-Za-z_-]{20,}|ya29\.[0-9A-Za-z._-]{20,}|GOCSPX-[0-9A-Za-z_-]{20,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])|xox[baprs]-[0-9A-Za-z-]{10,}"
    r"|(?:rk|pk|sk)_(?:live|test)_[0-9A-Za-z]{16,}"
    r"|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r"|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}"
    r")"
)
_FB_WEBHOOK_RE = re.compile(
    r"(/services/T[A-Z0-9]+/B[A-Z0-9]+/)[A-Za-z0-9]+"
    r"|(/api/(?:v\d+/)?webhooks/\d+/)[A-Za-z0-9._-]+"
    r"|(/webhooks/\d+/)[A-Za-z0-9._-]+"
    r"|(/hooks/catch/\d+/)[A-Za-z0-9._-]+"
)
_FB_HEADER_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:Proxy-Authorization|Authorization|Set-Cookie|Cookie"
    r"|X-Api-Key|X-Auth-Token|X-Access-Token|Private-Token|X-CSRF-Token|X-Session-Token)"
    r"(?:\\?[\"'])?[ \t]*:[ \t]*(?:(?:Bearer|Basic|Digest|Token|Negotiate)[ \t]+)?",
    re.IGNORECASE,
)
_FB_BEARER_RE = re.compile(r"(?<![A-Za-z0-9_-])Bearer[ \t]+", re.IGNORECASE)
_FB_CLI_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9-])(?P<flag>--(?:token|api[-_]key|password|secret|auth|oauth2-bearer|bearer|header)|-H)"
    r"(?P<sep>[ \t]*=[ \t]*|[ \t]+)",
    re.IGNORECASE,
)
_FB_CLI_USER_RE = re.compile(r"(?<![A-Za-z0-9-])(?:--user(?:[ \t]*=[ \t]*|[ \t]+)|-u[ \t]+)", re.IGNORECASE)
_FB_KV_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:api[-_]?key|access[-_]?key|secret[-_]?key|client[-_]?secret|private[-_]?key"
    r"|auth[-_]?token|refresh[-_]?token|session[-_]?id|session[-_]?token|signing[-_]?key"
    r"|webhook[-_]?secret|webhook[-_]?url|consumer[-_]?key"
    r"|(?:db[-_]?)?password|passphrase|passwd|pwd|secret|token|cookie|credentials?|bearer|x-api-key)"
    r"(?![A-Za-z0-9_-])(?:\\?[\"'])?[ \t]*[=:][ \t]*",
    re.IGNORECASE,
)
_FB_WS_RE = re.compile(r"[ \t\r\n]+")


class ArxivApiError(RuntimeError):
    """Raised when arXiv returns an Atom error entry instead of paper results."""


class ArxivInputError(ValueError):
    """Raised when CLI arguments or library inputs fail validation."""


class ArxivSecurityError(ValueError):
    """Raised when a URL, redirect, or filesystem path violates security guards."""


def _has_bad_input_char(text: str) -> bool:
    """True when text contains a control, format, surrogate, or line/paragraph-separator character."""
    return any(unicodedata.category(ch) in _INPUT_BAD_CATEGORIES for ch in text)


def _strip_controls_and_ansi(text: str) -> str:
    """Strip ANSI/C1/ISO-2022/bidi/control/surrogate chars without redacting prose."""
    if not text:
        return ""
    is_ascii = text.isascii()
    if "\x1b" in text or not is_ascii:
        text = _ANSI_RE.sub("", text)
        is_ascii = text.isascii()
    if "\r" in text or not is_ascii:
        text = _LINE_NORM_RE.sub("\n", text)
    if is_ascii:
        return text.translate(_ASCII_CTRL_TRANS)
    return "".join(ch for ch in text if ch in "\t\n\r" or unicodedata.category(ch) not in _CTRL_CATEGORIES)


def _fb_scan_quoted(text: str, start: int, quote: str) -> tuple[int, int]:
    """Return (value_end, after_close) for a plain or backslash-escaped quoted value; stops at newline."""
    i, n = start, len(text)
    if len(quote) == 2:
        q_char = quote[1]
        while i < n:
            ch = text[i]
            if ch == "\\":
                j = i
                while j < n and text[j] == "\\":
                    j += 1
                if j < n and text[j] == q_char:
                    if (j - i) % 4 == 1:
                        return j - 1, j + 1
                    i = j + 1
                    continue
                if j < n and text[j] == "\n":
                    return j, j
                i = j + (1 if ((j - i) % 2 == 1 and j < n) else 0)
                continue
            if ch == "\n":
                return i, i
            i += 1
        return n, n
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


def _fb_scan_value(text: str, start: int, stops: frozenset[str]) -> tuple[str, int, int, int]:
    if start + 1 < len(text) and text[start] == "\\" and text[start + 1] in "\"'":
        quote = text[start : start + 2]
        val_end, after = _fb_scan_quoted(text, start + 2, quote)
        return quote, start + 2, val_end, after
    if start < len(text) and text[start] in "\"'":
        quote = text[start]
        val_end, after = _fb_scan_quoted(text, start + 1, quote)
        return quote, start + 1, val_end, after
    i, n = start, len(text)
    while i < n and text[i] not in stops:
        # Keep an existing [REDACTED] marker whole so a second pass sees the same placeholder value.
        if text[i] == "[" and i + 1 < n and text[i + 1] == "R" and text.startswith(_REDACTED, i):
            i += len(_REDACTED)
        else:
            i += 1
    return "", start, i, i


def _fb_is_placeholder(val: str) -> bool:
    stripped = val.strip()
    return stripped.lower() in _FB_PLACEHOLDERS or _FB_ENV_RE.match(stripped) is not None


def _fb_replace_values(
    text: str,
    pattern: re.Pattern[str],
    stops: frozenset[str],
    decide: Callable[[re.Match[str], str, str], str | None],
    *,
    wrap_newline: bool = False,
) -> str:
    """Replace each value following a pattern match in one linear pass; decide() returns None to keep it.

    With wrap_newline, an unquoted value that ends at a newline with more content after it is emitted
    quoted, so collapsing the newline to a space cannot make a second pass swallow the following text.
    """
    out: list[str] = []
    pos = 0
    last_non_ws = len(text.rstrip()) if wrap_newline else 0
    for match in pattern.finditer(text):
        if match.start() < pos:
            continue
        start = match.end()
        quote, val_start, val_end, after = _fb_scan_value(text, start, stops)
        val = text[val_start:val_end]
        repl = decide(match, quote, val)
        wrap = wrap_newline and not quote and val_end < last_non_ws and text[val_end] == "\n"
        if repl is None:
            if wrap:
                out.append(text[pos:start] + '"' + val.strip() + '"')
                pos = after
            continue
        if wrap:
            out.append(text[pos:start] + '"' + repl + '"')
            pos = after
            continue
        closing = quote if (quote and val_end == after) else text[val_end:after]
        out.append(text[pos:start] + quote + repl + closing)
        pos = after
    out.append(text[pos:])
    return "".join(out)


def _fb_keep_placeholder(_m: re.Match[str], _q: str, val: str) -> str | None:
    return None if _fb_is_placeholder(val) else _REDACTED


def _fb_bearer(_m: re.Match[str], quote: str, val: str) -> str | None:
    if _fb_is_placeholder(val) or (not quote and val.lower() in _FB_BEARER_PROSE):
        return None
    return _REDACTED


def _fb_cli_flag(match: re.Match[str], quote: str, val: str) -> str | None:
    if _fb_is_placeholder(val) or (not quote and "=" not in match.group("sep") and val.startswith("--")):
        return None
    return _REDACTED


def _fb_cli_user(_m: re.Match[str], _q: str, val: str) -> str | None:
    colon = val.find(":")
    return None if (colon == -1 or _fb_is_placeholder(val[colon + 1 :])) else val[: colon + 1] + _REDACTED


def _fb_webhook(match: re.Match[str]) -> str:
    return (match.group(1) or match.group(2) or match.group(3) or match.group(4) or "") + _REDACTED


def _fb_url_userinfo(text: str) -> str:
    if "://" not in text or "@" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    for match in _FB_URL_SCHEME_RE.finditer(text):
        if match.start() < pos:
            continue
        auth_start = match.end()
        auth_end = auth_start
        while auth_end < n and not text[auth_end].isspace() and text[auth_end] not in _FB_AUTHORITY_STOP:
            auth_end += 1
        at = text.rfind("@", auth_start, auth_end)
        if at == -1 or text[auth_start:at] == _REDACTED:
            continue
        out.append(text[pos:auth_start] + _REDACTED)
        pos = at
    out.append(text[pos:])
    return "".join(out)


def _truncate_atomic(text: str, max_len: int | None) -> str:
    """Truncate to max_len without ever splitting a [REDACTED] marker."""
    if max_len is None or len(text) <= max_len:
        return text
    ellipsis = "..." if max_len >= 3 else ""
    cut = max(0, max_len - len(ellipsis))
    if 0 < cut < len(text):
        span = len(_REDACTED)
        idx = text.find(_REDACTED, max(0, cut - span + 1), min(len(text), cut + span - 1))
        if idx != -1 and idx < cut < idx + span:
            cut = idx
    return text[:cut] + ellipsis


def _fallback_sanitize_diagnostic(
    value: object,
    *,
    max_len: int | None = MAX_DIAGNOSTIC_LEN,
    single_line: bool = True,
) -> str:
    """Linear-time fallback used only when lib/ade_diag_redact.py is unavailable (skill copied elsewhere)."""
    if isinstance(max_len, bool) or (max_len is not None and not isinstance(max_len, int)):
        raise TypeError("max_len must be an int or None")
    if max_len is not None and max_len <= 0:
        return ""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray, memoryview)):
        text = bytes(value)[: _FALLBACK_MAX_RAW_CHARS * 4].decode("utf-8", errors="replace")
    else:
        text = value if type(value) is str else str(value)
    text = _strip_controls_and_ansi(text[:_FALLBACK_MAX_RAW_CHARS])
    text = _FB_MASKED_RE.sub(_REDACTED, text)
    text = _fb_url_userinfo(_FB_WEBHOOK_RE.sub(_fb_webhook, text))
    text = _fb_replace_values(text, _FB_HEADER_RE, frozenset("\n"), _fb_keep_placeholder, wrap_newline=single_line)
    text = _fb_replace_values(text, _FB_BEARER_RE, _FB_KV_STOP, _fb_bearer)
    text = _fb_replace_values(text, _FB_CLI_FLAG_RE, _FB_CLI_STOP, _fb_cli_flag)
    text = _fb_replace_values(text, _FB_CLI_USER_RE, _FB_CLI_STOP, _fb_cli_user)
    text = _fb_replace_values(text, _FB_KV_RE, _FB_KV_STOP, _fb_keep_placeholder)
    if single_line:
        text = _FB_WS_RE.sub(" ", text).strip()
    return _truncate_atomic(text, max_len)


_SCRIPT_PARENTS = Path(__file__).resolve().parents
_LIB_DIR = str(_SCRIPT_PARENTS[3] / "lib") if len(_SCRIPT_PARENTS) > 3 else ""


def _candidate_lib_dirs() -> list[str]:
    """Candidate lib/ dirs: repo-relative, then a .skill-everywhere source marker, then ADE_ROOT."""
    dirs: list[str] = [_LIB_DIR] if _LIB_DIR else []
    try:
        marker = _SCRIPT_PARENTS[1] / ".skill-everywhere"
        if marker.is_file() and not marker.is_symlink():
            lines = marker.read_text(encoding="utf-8", errors="ignore").splitlines()
            first = lines[0].strip() if lines else ""
            src_raw = first[len("source="):].strip() if first.startswith("source=") else ""
            if src_raw and not _has_bad_input_char(src_raw) and Path(src_raw).is_absolute():
                src_parents = Path(src_raw).resolve().parents
                if len(src_parents) > 1:
                    dirs.append(str(src_parents[1] / "lib"))
    except (OSError, ValueError, IndexError):
        pass
    ade_root = os.environ.get("ADE_ROOT", "").strip()
    if ade_root and os.path.isabs(ade_root) and not _has_bad_input_char(ade_root):
        dirs.append(str(Path(ade_root) / "lib"))
    return dirs


def _load_shared_redactor() -> Callable[..., str]:
    for cand in _candidate_lib_dirs():
        if Path(cand, "ade_diag_redact.py").is_file():
            if cand not in sys.path:
                sys.path.insert(0, cand)
            try:
                from ade_diag_redact import sanitize_diagnostic as shared
            except ImportError:
                continue
            return shared
    return _fallback_sanitize_diagnostic


_shared_sanitize_diagnostic: Callable[..., str] = _load_shared_redactor()


def sanitize_diagnostic(value: object, max_len: int | None = MAX_DIAGNOSTIC_LEN) -> str:
    """Delegate diagnostic redaction and sanitization to shared lib/ade_diag_redact.py."""
    return _shared_sanitize_diagnostic(value, max_len=max_len, single_line=True)


def is_strict_int(value: object, low: int | None = None, high: int | None = None) -> bool:
    """Return True iff value is an exact int (not bool) within optional inclusive bounds."""
    if type(value) is not int:
        return False
    if low is not None and value < low:
        return False
    if high is not None and value > high:
        return False
    return True


def validate_timeout(timeout: object) -> float:
    """Validate timeout is a finite positive number within MAX_TIMEOUT."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ArxivInputError("timeout must be a finite positive number")
    val = float(timeout)
    if not math.isfinite(val) or val <= 0.0 or val > MAX_TIMEOUT:
        raise ArxivInputError(f"timeout must be between 0 and {MAX_TIMEOUT}")
    return val


def validate_text_input(
    value: object,
    *,
    max_len: int,
    field: str,
    allow_empty: bool = False,
) -> str:
    """Reject non-strings, controls, bidi, surrogates, and oversized UTF-8 inputs."""
    if not isinstance(value, str):
        raise ArxivInputError(f"{field} must be a string")
    if not allow_empty and not value:
        raise ArxivInputError(f"{field} must not be empty")
    if len(value) > max_len or _has_bad_input_char(value):
        raise ArxivInputError(f"{field} contains disallowed characters or exceeds {max_len} chars")
    try:
        encoded = value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ArxivInputError(f"{field} contains invalid Unicode") from exc
    if len(encoded) > max_len:
        raise ArxivInputError(f"{field} exceeds {max_len} UTF-8 bytes")
    return value


def validate_category(category: str) -> str:
    """Validate an arXiv category token such as cs.LG or stat.ML."""
    cleaned = validate_text_input(category, max_len=MAX_CATEGORY_LEN, field="category")
    if not _CATEGORY_RE.fullmatch(cleaned):
        raise ArxivInputError("category contains invalid characters")
    return cleaned


def validate_date_str(date_str: str, field: str = "date") -> str:
    """Validate a strict YYYY-MM-DD date string."""
    cleaned = validate_text_input(date_str, max_len=10, field=field)
    if not _DATE_RE.fullmatch(cleaned):
        raise ArxivInputError(f"{field} must be YYYY-MM-DD")
    try:
        datetime.strptime(cleaned, "%Y-%m-%d")
    except ValueError as exc:
        raise ArxivInputError(f"{field} is not a valid calendar date") from exc
    return cleaned


def validate_path(path: Any, *, max_len: int = MAX_PATH_LEN, require_absolute: bool = False) -> Path:
    """Validate a filesystem path without resolving symlinks."""
    try:
        raw = os.fspath(path)
    except TypeError as exc:
        raise ArxivSecurityError("invalid path") from exc
    if not isinstance(raw, str) or not (0 < len(raw) <= max_len):
        raise ArxivSecurityError("invalid path")
    if _has_bad_input_char(raw):
        raise ArxivSecurityError("invalid path characters")
    try:
        if len(raw.encode("utf-8", errors="strict")) > max_len:
            raise ArxivSecurityError("path exceeds maximum length")
    except UnicodeEncodeError as exc:
        raise ArxivSecurityError("invalid path encoding") from exc
    if raw == "." or raw.startswith("-"):
        raise ArxivSecurityError("invalid path")
    if ".." in raw.replace("\\", "/").split("/"):
        raise ArxivSecurityError("parent traversal not allowed in path")
    if require_absolute and not os.path.isabs(raw):
        raise ArxivSecurityError("absolute path required")
    return Path(raw)


def validate_api_url(
    url: object,
    *,
    allowed_hosts: frozenset[str] = ALLOWED_API_HOSTS,
    allowed_schemes: frozenset[str] = ALLOWED_API_SCHEMES,
) -> str:
    """Validate an arXiv API URL against scheme/host/port/userinfo/control-char rules."""
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LEN:
        raise ArxivSecurityError("invalid API URL")
    if _has_bad_input_char(url) or "\\" in url or any(ch.isspace() for ch in url):
        raise ArxivSecurityError("disallowed characters in API URL")
    try:
        url.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ArxivSecurityError("invalid API URL encoding") from exc
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in allowed_schemes:
        raise ArxivSecurityError(f"disallowed URL scheme: {scheme or 'missing'}")
    if parsed.fragment:
        raise ArxivSecurityError("URL fragments are not allowed in API URLs")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ArxivSecurityError("userinfo is not allowed in API URLs")
    host_raw = parsed.netloc.rsplit(":", 1)[0] if ":" in parsed.netloc else parsed.netloc
    if not parsed.hostname or host_raw.lower() not in allowed_hosts or parsed.hostname.lower() not in allowed_hosts:
        raise ArxivSecurityError("disallowed API host")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ArxivSecurityError("invalid API URL port") from exc
    default_port = 443 if scheme == "https" else 80
    if port is not None and port != default_port:
        raise ArxivSecurityError("disallowed API URL port")
    return url


def validate_result_url(url: object) -> str:
    """Return url if it uses an allowed http/https scheme without controls or userinfo."""
    if not isinstance(url, str):
        return ""
    cleaned = url.strip()
    if not cleaned or len(cleaned) > MAX_URL_LEN:
        return ""
    if _has_bad_input_char(cleaned) or "\\" in cleaned or any(ch.isspace() for ch in cleaned):
        return ""
    try:
        cleaned.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return ""
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme.lower() not in ALLOWED_RESULT_SCHEMES:
        return ""
    if not parsed.netloc or not parsed.hostname:
        return ""
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return ""
    try:
        _ = parsed.port
    except ValueError:
        return ""
    return cleaned


def _read_bounded_fd(fd: int, max_bytes: int) -> bytes:
    buf = bytearray()
    while len(buf) <= max_bytes:
        to_read = min(_READ_CHUNK, (max_bytes + 1) - len(buf))
        try:
            chunk = os.read(fd, to_read)
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            raise
        if not chunk:
            break
        buf.extend(chunk)
    if len(buf) > max_bytes:
        raise ValueError("input exceeds maximum allowed size")
    return bytes(buf)


def read_bounded_bytes(path: object, *, max_bytes: int = MAX_FILE_BYTES) -> bytes:
    """Read a regular, non-symlink, single-link file with bounded size."""
    if not is_strict_int(max_bytes, low=1, high=MAX_RESPONSE_BYTES_HARD):
        raise ArxivInputError("invalid max_bytes")
    target = validate_path(path)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(target, flags)
    try:
        st_before = os.fstat(fd)
        if not stat.S_ISREG(st_before.st_mode) or st_before.st_nlink != 1:
            raise ArxivSecurityError("input path must be a single-link regular file")
        if st_before.st_size > max_bytes:
            raise ValueError("input exceeds maximum allowed size")
        data = _read_bounded_fd(fd, max_bytes)
        st_after = os.fstat(fd)
        if (
            not stat.S_ISREG(st_after.st_mode)
            or st_after.st_nlink != 1
            or st_after.st_dev != st_before.st_dev
            or st_after.st_ino != st_before.st_ino
        ):
            raise ArxivSecurityError("input file changed while reading")
    finally:
        os.close(fd)
    return data


def _write_all_fd(fd: int, data: bytes | bytearray) -> None:
    view = memoryview(data)
    written = 0
    total = len(view)
    while written < total:
        try:
            count = os.write(fd, view[written:])
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            raise
        if count <= 0:
            raise OSError(errno.EIO, "short write")
        written += count


def write_atomic_bytes(
    path: object,
    data: bytes | bytearray,
    *,
    max_bytes: int = MAX_FILE_BYTES,
    mode: int = 0o600,
) -> None:
    """Atomically write bounded bytes to a regular, non-symlink file path."""
    if not is_strict_int(max_bytes, low=1, high=MAX_RESPONSE_BYTES_HARD):
        raise ArxivInputError("invalid max_bytes")
    if not is_strict_int(mode, low=0, high=0o777):
        raise ArxivInputError("invalid file mode")
    if not isinstance(data, (bytes, bytearray)):
        raise ArxivInputError("data must be bytes")
    if len(data) > max_bytes:
        raise ValueError("output exceeds maximum allowed size")
    target = validate_path(path)
    parent = target.parent
    try:
        existing = os.lstat(target)
    except FileNotFoundError:
        existing = None
    if existing is not None and (not stat.S_ISREG(existing.st_mode) or existing.st_nlink != 1):
        raise ArxivSecurityError("destination must be a single-link regular file")

    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    tmp_path: Path | None = None
    fd = -1
    for _ in range(16):
        candidate = parent / f".{target.name}.{secrets.token_hex(8)}.tmp"
        try:
            fd = os.open(candidate, flags, mode)
            tmp_path = candidate
            break
        except FileExistsError:
            continue
    if tmp_path is None or fd < 0:
        raise OSError(errno.EEXIST, "could not create unique temporary file")

    try:
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise ArxivSecurityError("temporary path must be a single-link regular file")
            os.fchmod(fd, mode)
            _write_all_fd(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, target)
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
        dir_fd = os.open(parent, dir_flags)
        try:
            try:
                os.fsync(dir_fd)
            except OSError as exc:
                if exc.errno not in (errno.EINVAL, errno.EROFS):
                    raise
        finally:
            os.close(dir_fd)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def build_query(
    terms: str | None,
    category: str | None,
    date_from: str | None,
    date_to: str | None,
) -> str:
    """Build the unencoded arXiv search_query string."""
    parts: list[str] = []
    if terms:
        validated_terms = validate_text_input(terms, max_len=MAX_QUERY_LEN, field="query")
        cleaned = validated_terms.strip()
        if cleaned:
            if " " in cleaned and not (cleaned.startswith('"') and cleaned.endswith('"')):
                # Split into word AND-clauses rather than forcing phrase match
                words = [w for w in cleaned.split() if w]
                parts.append(" AND ".join(f"all:{w}" for w in words))
            else:
                parts.append(f"all:{cleaned}")
    if category:
        validated_cat = validate_category(category)
        parts.append(f"cat:{validated_cat}")
    valid_from = validate_date_str(date_from, "date_from") if date_from else None
    valid_to = validate_date_str(date_to, "date_to") if date_to else None
    if valid_from and valid_to and valid_from > valid_to:
        raise ArxivInputError("--from date must not be after --to date")
    if valid_from or valid_to:
        lo = _date_stamp(valid_from, start=True) if valid_from else "197001010000"
        hi = _date_stamp(valid_to, start=False) if valid_to else "999912312359"
        parts.append(f"submittedDate:[{lo} TO {hi}]")
    return " AND ".join(parts) if parts else "all:*"


def _date_stamp(date_str: str, start: bool) -> str:
    validated = validate_date_str(date_str)
    dt = datetime.strptime(validated, "%Y-%m-%d")
    return dt.strftime("%Y%m%d") + ("0000" if start else "2359")


def _close_quietly(resource: object) -> None:
    """Close an HTTP response/error body if it has a close(); never raise."""
    close = getattr(resource, "close", None)
    if callable(close):
        try:
            close()
        except (OSError, ValueError):
            pass


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow only bounded HTTPS redirects to pinned hosts."""

    def __init__(
        self,
        *,
        max_redirects: int = MAX_REDIRECTS,
        allowed_hosts: frozenset[str] = ALLOWED_API_HOSTS,
        allowed_schemes: frozenset[str] = ALLOWED_API_SCHEMES,
    ) -> None:
        super().__init__()
        self._max_redirects = max_redirects
        self._allowed_hosts = allowed_hosts
        self._allowed_schemes = allowed_schemes
        self._redirect_count = 0
        self._seen_urls: set[str] = set()

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # urllib only closes the 3xx response after a redirect is accepted; close it ourselves on rejection.
        try:
            return self._vet_redirect(req, code, newurl)
        except BaseException:
            _close_quietly(fp)
            raise

    def _vet_redirect(self, req, code, newurl):
        if code not in ALLOWED_REDIRECT_CODES:
            raise ArxivSecurityError(f"disallowed redirect status HTTP {code}")
        self._redirect_count += 1
        if self._redirect_count > self._max_redirects:
            raise ArxivSecurityError("too many redirects")
        if not isinstance(newurl, str) or not newurl:
            raise ArxivSecurityError("empty redirect location")
        target = urllib.parse.urljoin(req.full_url, newurl)
        validate_api_url(
            target,
            allowed_hosts=self._allowed_hosts,
            allowed_schemes=self._allowed_schemes,
        )
        if target in self._seen_urls or target == req.full_url:
            raise ArxivSecurityError("redirect loop detected")
        self._seen_urls.add(req.full_url)
        self._seen_urls.add(target)
        return urllib.request.Request(
            target,
            headers={"User-Agent": USER_AGENT},
            method="GET",
            origin_req_host=req.origin_req_host,
        )


def _build_safe_opener(
    *,
    max_redirects: int = MAX_REDIRECTS,
    allowed_hosts: frozenset[str] = ALLOWED_API_HOSTS,
    allowed_schemes: frozenset[str] = ALLOWED_API_SCHEMES,
) -> urllib.request.OpenerDirector:
    """Construct an OpenerDirector permitting only verified TLS HTTPS and safe redirects."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.HTTPSHandler(context=ctx))
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    opener.add_handler(
        _SafeRedirectHandler(
            max_redirects=max_redirects,
            allowed_hosts=allowed_hosts,
            allowed_schemes=allowed_schemes,
        )
    )
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    return opener


def _check_content_length(headers: object, max_bytes: int) -> None:
    if headers is None:
        return
    if hasattr(headers, "get_all"):
        values = headers.get_all("Content-Length") or []
    elif hasattr(headers, "get"):
        val = headers.get("Content-Length")
        values = [val] if val is not None else []
    else:
        return
    parsed_values: set[int] = set()
    for raw in values:
        if not isinstance(raw, str):
            continue
        stripped = raw.strip()
        if not stripped:
            continue
        if not _CONTENT_LENGTH_RE.fullmatch(stripped) or len(stripped) > 20:
            raise ValueError("invalid Content-Length header")
        parsed_values.add(int(stripped))
    if len(parsed_values) > 1:
        raise ValueError("conflicting Content-Length headers")
    if parsed_values and next(iter(parsed_values)) > max_bytes:
        raise ValueError("response exceeds maximum allowed size")


def _read_bounded_stream(stream: Any, max_bytes: int) -> bytes:
    buf = bytearray()
    while len(buf) <= max_bytes:
        to_read = min(_READ_CHUNK, (max_bytes + 1) - len(buf))
        chunk = stream.read(to_read)
        if not chunk:
            break
        if not isinstance(chunk, (bytes, bytearray)):
            raise ValueError("unexpected non-bytes response chunk")
        buf.extend(chunk)
    if len(buf) > max_bytes:
        raise ValueError("response exceeds maximum allowed size")
    return bytes(buf)


def fetch(
    query: str,
    max_results: int,
    sort_by: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = MAX_RESPONSE_BYTES,
    api_url: str = API_URL,
) -> str:
    validated_query = validate_text_input(query, max_len=MAX_QUERY_LEN, field="query")
    if not is_strict_int(max_results, low=1, high=MAX_RESULTS):
        raise ArxivInputError(f"max_results must be an integer between 1 and {MAX_RESULTS}")
    if not isinstance(sort_by, str) or sort_by not in ALLOWED_SORT_BY:
        raise ArxivInputError("invalid sort_by value")
    validated_timeout = validate_timeout(timeout)
    if not is_strict_int(max_bytes, low=1, high=MAX_RESPONSE_BYTES_HARD):
        raise ArxivInputError("invalid max_bytes")
    validated_base = validate_api_url(api_url)
    params = urllib.parse.urlencode({
        "search_query": validated_query,
        "start": "0",
        "max_results": str(max_results),
        "sortBy": sort_by,
        "sortOrder": "descending",
    })
    url = f"{validated_base}?{params}"
    validate_api_url(url)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="GET")
    opener = _build_safe_opener()
    try:
        response = opener.open(req, timeout=validated_timeout)
    except urllib.error.HTTPError as exc:
        _close_quietly(exc)
        raise
    with response as resp:
        geturl = getattr(resp, "geturl", None)
        if callable(geturl):
            final_url = geturl()
            if final_url:
                validate_api_url(final_url)
        _check_content_length(getattr(resp, "headers", None), max_bytes)
        raw = _read_bounded_stream(resp, max_bytes)
    return raw.decode("utf-8", errors="replace")


def _format_expat_name(name: str) -> str:
    if " " in name:
        ns, local = name.rsplit(" ", 1)
        return f"{{{ns}}}{local}"
    return name


def _parse_xml_safe(
    xml_text: str,
    *,
    max_bytes: int = MAX_RESPONSE_BYTES,
    max_depth: int = MAX_XML_DEPTH,
    max_elements: int = MAX_XML_ELEMENTS,
    max_attrs: int = MAX_XML_ATTRS,
    max_text_chars: int = MAX_XML_TEXT_CHARS,
) -> ET.Element:
    """Parse XML strictly using expat while rejecting DTD/ENTITY/NOTATION and excessive size/depth."""
    if not isinstance(xml_text, str):
        raise ET.ParseError("XML payload must be a string")
    if len(xml_text) > max_bytes:
        raise ET.ParseError("XML payload exceeds maximum allowed size")
    if "\x00" in xml_text or _SURROGATE_RE.search(xml_text):
        raise ET.ParseError("XML payload contains disallowed NUL or surrogate characters")
    try:
        xml_bytes = xml_text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ET.ParseError("XML payload contains invalid UTF-8") from exc
    if len(xml_bytes) > max_bytes:
        raise ET.ParseError("XML payload exceeds maximum allowed size")

    parser = expat.ParserCreate("UTF-8", " ")
    if hasattr(parser, "SetParamEntityParsing"):
        parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    if hasattr(parser, "UseForeignDTD"):
        parser.UseForeignDTD(False)

    root: ET.Element | None = None
    stack: list[ET.Element] = []
    text_chunks: list[list[str]] = []
    has_child: list[bool] = []
    element_count = 0
    text_chars = 0

    def _reject_doctype(*_args: object) -> None:
        raise ET.ParseError("XML DOCTYPE declarations are disallowed")

    def _reject_entity(*_args: object) -> None:
        raise ET.ParseError("XML ENTITY declarations are disallowed")

    def _reject_notation(*_args: object) -> None:
        raise ET.ParseError("XML NOTATION declarations are disallowed")

    def _reject_external(*_args: object) -> int:
        raise ET.ParseError("XML external entities are disallowed")

    def _reject_skipped(*_args: object) -> None:
        raise ET.ParseError("XML unresolved entities are disallowed")

    def _start_element(name: str, attrs: dict[str, str]) -> None:
        nonlocal root, element_count
        element_count += 1
        if element_count > max_elements:
            raise ET.ParseError("XML exceeds maximum element count")
        if len(stack) >= max_depth:
            raise ET.ParseError("XML exceeds maximum nesting depth")
        if len(attrs) > max_attrs:
            raise ET.ParseError("XML element exceeds maximum attribute count")
        formatted_attrs = {_format_expat_name(k): v for k, v in attrs.items()}
        elem = ET.Element(_format_expat_name(name), formatted_attrs)
        if stack:
            if not has_child[-1]:
                if text_chunks[-1]:
                    stack[-1].text = "".join(text_chunks[-1])
                    text_chunks[-1].clear()
                has_child[-1] = True
            stack[-1].append(elem)
        else:
            root = elem
        stack.append(elem)
        text_chunks.append([])
        has_child.append(False)

    def _end_element(_name: str) -> None:
        elem = stack.pop()
        chunks = text_chunks.pop()
        saw_child = has_child.pop()
        if not saw_child and chunks:
            elem.text = "".join(chunks)

    def _char_data(data: str) -> None:
        nonlocal text_chars
        if not stack or has_child[-1]:
            return
        text_chars += len(data)
        if text_chars > max_text_chars:
            raise ET.ParseError("XML text exceeds maximum allowed size")
        text_chunks[-1].append(data)

    parser.StartDoctypeDeclHandler = _reject_doctype
    parser.EntityDeclHandler = _reject_entity
    parser.UnparsedEntityDeclHandler = _reject_entity
    parser.NotationDeclHandler = _reject_notation
    parser.ExternalEntityRefHandler = _reject_external
    parser.SkippedEntityHandler = _reject_skipped
    parser.StartElementHandler = _start_element
    parser.EndElementHandler = _end_element
    parser.CharacterDataHandler = _char_data

    try:
        for offset in range(0, len(xml_bytes), _READ_CHUNK):
            parser.Parse(xml_bytes[offset:offset + _READ_CHUNK], False)
        parser.Parse(b"", True)
    except ET.ParseError:
        raise
    except expat.ExpatError as exc:
        raise ET.ParseError(sanitize_diagnostic(str(exc))) from exc
    if root is None:
        raise ET.ParseError("XML payload has no root element")
    return root


def parse(xml_text: str, *, max_bytes: int = MAX_RESPONSE_BYTES) -> list[dict[str, object]]:
    if not is_strict_int(max_bytes, low=1, high=MAX_RESPONSE_BYTES_HARD):
        raise ArxivInputError("invalid max_bytes")
    root = _parse_xml_safe(xml_text, max_bytes=max_bytes)
    results: list[dict[str, object]] = []
    for entry in root.findall("a:entry", ATOM_NS):
        raw_abs_url = (_text(entry, "a:id") or "").strip()
        if "/api/errors#" in raw_abs_url or raw_abs_url.rstrip("/").startswith(
            ("http://arxiv.org/api/errors", "https://arxiv.org/api/errors")
        ):
            summary = _clean(_text(entry, "a:summary"))
            title = _clean(_text(entry, "a:title"))
            detail = sanitize_diagnostic(summary or title or raw_abs_url)
            raise ArxivApiError(detail)
        abs_url = validate_result_url(raw_abs_url)
        id_source = abs_url or _strip_controls_and_ansi(raw_abs_url)
        arxiv_id = id_source.rsplit("/abs/", 1)[-1] if "/abs/" in id_source else id_source
        pdf_url = ""
        for link in entry.findall("a:link", ATOM_NS):
            if link.get("title") == "pdf":
                pdf_url = validate_result_url(link.get("href", ""))
                break
        primary = entry.find("arxiv:primary_category", ATOM_NS)
        raw_term = primary.get("term") if primary is not None else None
        primary_term = _strip_controls_and_ansi(raw_term) if raw_term is not None else None
        results.append({
            "id": _strip_controls_and_ansi(arxiv_id),
            "title": _clean(_text(entry, "a:title")),
            "authors": [
                _clean(_text(a, "a:name") or "")
                for a in entry.findall("a:author", ATOM_NS)
            ],
            "abstract": _clean(_text(entry, "a:summary")),
            "categories": [
                _strip_controls_and_ansi(c.get("term", ""))
                for c in entry.findall("a:category", ATOM_NS)
            ],
            "primary_category": primary_term,
            "published": _opt_clean(_text(entry, "a:published")),
            "updated": _opt_clean(_text(entry, "a:updated")),
            "abs_url": abs_url,
            "pdf_url": pdf_url,
            "doi": _opt_clean(_text(entry, "arxiv:doi")),
            "journal_ref": _opt_clean(_text(entry, "arxiv:journal_ref")),
            "comment": _clean(_text(entry, "arxiv:comment") or ""),
        })
    return results


def _text(parent: ET.Element, path: str) -> str | None:
    el = parent.find(path, ATOM_NS)
    return el.text if el is not None and el.text else None


def _opt_clean(s: str | None) -> str | None:
    if s is None:
        return None
    return _strip_controls_and_ansi(s)


def _clean(s: str | None) -> str:
    if not s:
        return ""
    return " ".join(_strip_controls_and_ansi(s).split())


def _parse_max_results(raw: str) -> int:
    if not _DIGITS_RE.fullmatch(raw) or len(raw) > 10:
        raise argparse.ArgumentTypeError(f"--max must be an integer between 1 and {MAX_RESULTS}")
    val = int(raw)
    if not is_strict_int(val, low=1, high=MAX_RESULTS):
        raise argparse.ArgumentTypeError(f"--max must be between 1 and {MAX_RESULTS}")
    return val


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Search arXiv via the public API.")
    parser.add_argument("query", nargs="?", default=None, help="Free-text search terms")
    parser.add_argument(
        "--max",
        type=_parse_max_results,
        default=20,
        help="Max results (default 20)",
    )
    parser.add_argument("--category", help="arXiv category (e.g. cs.LG, stat.ML)")
    parser.add_argument(
        "--sort-by",
        choices=["relevance", "lastUpdatedDate", "submittedDate"],
        default="relevance",
    )
    parser.add_argument("--from", dest="date_from", help="Earliest submission date (YYYY-MM-DD)")
    parser.add_argument("--to", dest="date_to", help="Latest submission date (YYYY-MM-DD)")

    try:
        args = parser.parse_args(argv)
        if args.query is not None:
            validate_text_input(args.query, max_len=MAX_QUERY_LEN, field="query", allow_empty=True)
        has_query = bool(args.query and args.query.strip())
        if not has_query and not args.category:
            parser.error("provide query terms and/or --category")
        if not is_strict_int(args.max, low=1, high=MAX_RESULTS):
            parser.error(f"--max must be between 1 and {MAX_RESULTS}")
        query_terms = args.query if has_query else None
        query = build_query(query_terms, args.category, args.date_from, args.date_to)
        xml_text = fetch(query, args.max, args.sort_by)
        results = parse(xml_text)
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 130
    except ArxivInputError as e:
        print(f"error: invalid input: {sanitize_diagnostic(e)}", file=sys.stderr)
        return 2
    except ArxivApiError as e:
        print(f"error: arXiv API error: {sanitize_diagnostic(e)}", file=sys.stderr)
        return 6
    except urllib.error.HTTPError as e:
        code = getattr(e, "code", "unknown")
        _close_quietly(e)
        print(f"error: arXiv API returned HTTP {sanitize_diagnostic(code)}", file=sys.stderr)
        return 4
    except (ArxivSecurityError, urllib.error.URLError, TimeoutError, OSError) as e:
        print(f"error: network error: {sanitize_diagnostic(e)}", file=sys.stderr)
        return 4
    except (ET.ParseError, ValueError) as e:
        print(f"error: malformed arXiv response: {sanitize_diagnostic(e)}", file=sys.stderr)
        return 5

    print(json.dumps({"query": query, "count": len(results), "results": results}, indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        sys.exit(130)
