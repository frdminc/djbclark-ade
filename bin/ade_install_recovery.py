"""Installer crash/orphan recovery (W18, 2026-11-12).

``scan`` is read-only and is what ``ade-install doctor`` reports. ``recover`` is the
one explicit repair (``ade-install recover --yes``); nothing here runs at the next
install, apply or doctor. Owners are identified by PID plus process start time
(``ade_install.owner_status``), never by a name pattern. Ledger evidence is kept: an
orphaned ``pending`` entry is re-labelled ``interrupted`` with its original fields
intact, half-written temp files are moved to ``recovered/``, and every action is
appended first to ``recovery-evidence.jsonl``. Refuses to repair as root.
"""
from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import math
import os
from pathlib import Path, PosixPath, PurePosixPath
import re
import stat
import tempfile
import time
import unicodedata
from dataclasses import dataclass
from typing import Any

import ade_install as ai

TEMP_MIN_AGE_S = 300  # no live writer holds a temp this long: gates pre-W18 temps and pid-reuse verdicts
QUARANTINE_DIR = "recovered"
PYTHON_RECOVER_COMMAND = "bin/ade-install python --recover --yes"
RECOVER_COMMAND = "bin/ade-install recover --yes"

MAX_LOCK_HOLDER_BYTES = 4096
MAX_LEDGER_BYTES = 4 * 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 100_000
MAX_JSON_INT_DIGITS = 64
MAX_DIAG_CHARS = 300
MAX_PID_DIGITS = 20

_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_DIR_FSYNC_IGNORED_ERRNOS = frozenset({
    errno.EINVAL,
    errno.EROFS,
    errno.EBADF,
    errno.ENOTSUP,
    errno.EOPNOTSUPP,
})

_NEW_TEMP = re.compile(r"^(?P<base>.+)\.(?P<pid>\d+)\.(?P<tok>[0-9a-f]{8}|unknown)\.[A-Za-z0-9_]+\.tmp$")
_LEGACY_TEMP = re.compile(r"^(?P<base>.+)\.[A-Za-z0-9_]{8}$")
_STAMP_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z$")
_TARGET_NAMES = frozenset({"ledger.json", ai.HERMES_CHOICE_FILE})
_UNSAFE_CATS = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _join(*parts: str) -> str:
    return "".join(parts)


_REDACTED = "[REDACTED]"
_PEM_BEGIN = _join("-----", "be", "gin ")
_PEM_END = _join("-----", "e", "nd ")

_AUTH_ONLY_HEADERS = (
    "proxy-authorization",
    "authorization",
    "proxy_authorization",
)
_COOKIE_HEADERS = (
    "set-cookie",
    "cookie",
    "set_cookie",
)
_HTTP_HEADER_NAMES = (
    *_AUTH_ONLY_HEADERS,
    *_COOKIE_HEADERS,
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-secret-token",
    "x-csrf-token",
    "x-xsrf-token",
    "private-token",
    "private_token",
    "x-amz-security-token",
    "x_amz_security_token",
    "x-amz-credential",
    "x_amz_credential",
    "x-amz-signature",
    "x_amz_signature",
    "x-goog-credential",
    "x_goog_credential",
    "x-goog-signature",
    "x_goog_signature",
    "x_api_key",
    "x_auth_token",
    "x_access_token",
    "x_secret_token",
    "x_csrf_token",
    "x_xsrf_token",
)
_JSON_YAML_SECRET_KEYS = (
    "api-key",
    "api_key",
    "apikey",
    "api-token",
    "api_token",
    "access-token",
    "access_token",
    "access-key",
    "access_key",
    "refresh-token",
    "refresh_token",
    "id-token",
    "id_token",
    "auth-token",
    "auth_token",
    "bearer-token",
    "bearer_token",
    "client-secret",
    "client_secret",
    "private-key",
    "private_key",
    "secret-key",
    "secret_key",
    "signing-key",
    "signing_key",
    "webhook-secret",
    "webhook_secret",
    "oauth-token",
    "oauth_token",
    "auth-code",
    "auth_code",
    "authorization-code",
    "authorization_code",
    "session-id",
    "session_id",
    "sessionid",
    "session-token",
    "session_token",
    "jsessionid",
    "phpsessid",
    "csrf-token",
    "csrf_token",
    "xsrf-token",
    "xsrf_token",
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_session_token",
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "secret",
    "token",
    "jwt",
    "credential",
    "credentials",
    "signature",
    "hmac",
    "pat",
)
_HEADER_SET = frozenset(_HTTP_HEADER_NAMES)
_AUTH_ONLY_SET = frozenset(_AUTH_ONLY_HEADERS)
_COOKIE_SET = frozenset(_COOKIE_HEADERS)
_JSON_YAML_SET = frozenset(_JSON_YAML_SECRET_KEYS)
_SCHEME_NEEDLES = (
    "aws4-hmac-sha256",
    "bearer",
    "basic",
    "digest",
    "hawk",
)
_AUTH_NEEDLES = _HTTP_HEADER_NAMES + _JSON_YAML_SECRET_KEYS + _SCHEME_NEEDLES
_ALL_HEADER_KEY_SET = _HEADER_SET | _JSON_YAML_SET

_KV_SECRET_KEYS = frozenset({
    *_ALL_HEADER_KEY_SET,
    "auth",
    "bearer",
    "code",
    "csrf",
    "googleaccessid",
    "key",
    "pass",
    "session",
    "sig",
    "xsrf",
})
_QUERY_ONLY_KEYS = frozenset({"key", "code"})
_MATRIX_SLASH_STOP_KEYS = frozenset({"jsessionid", "phpsessid"})

_CLI_VALUE_FLAGS = frozenset({
    *_JSON_YAML_SECRET_KEYS,
    *_HTTP_HEADER_NAMES,
    "auth",
    "bearer",
    "pass",
    "session",
})
_CLI_USERPW_FLAGS = ("--proxy-user", "--user", "-u", "-U")
_CLI_LONG_FLAGS = tuple(sorted((f"--{name}" for name in _CLI_VALUE_FLAGS), key=len, reverse=True))
_CLI_LONG_FLAG_SET = frozenset(_CLI_LONG_FLAGS)
_CLI_FLAG_NEEDLES = _CLI_LONG_FLAGS + _CLI_USERPW_FLAGS

_BASIC_SAFE_WORDS = frozenset({
    "a",
    "an",
    "and",
    "are",
    "as",
    "at",
    "auth",
    "authentication",
    "by",
    "check",
    "config",
    "error",
    "example",
    "failed",
    "for",
    "format",
    "from",
    "help",
    "in",
    "info",
    "is",
    "mode",
    "no",
    "not",
    "of",
    "on",
    "or",
    "setup",
    "string",
    "syntax",
    "test",
    "the",
    "to",
    "usage",
    "validation",
    "was",
    "with",
})
_NON_CRED_SCHEMES = frozenset({
    "about",
    "blob",
    "data",
    "file",
    "ftp",
    "http",
    "https",
    "javascript",
    "mailto",
    "md5",
    "sha1",
    "sha256",
    "sha512",
    "ssh",
    "tel",
    "urn",
})
_SCHEME_MARKERS = ("://", "%3a%2f%2f", "%253a%252f%252f")
_DBL_MARKERS = ("//", "%2f%2f", "%252f%252f")
_AT_MARKERS = ("@", "%40", "%2540")
_PCT_URI_STOPS_3 = frozenset({"%23", "%26", "%3b", "%3f", "%22", "%27", "%5c", "%3c", "%3e", "%60"})
_PCT_URI_STOPS_5 = frozenset({"%2523", "%2526", "%253b", "%253f", "%2522", "%2527", "%255c", "%253c", "%253e", "%2560"})
_PCT_KV_DELIMS_3 = frozenset({"%23", "%26", "%3b"})
_PCT_KV_DELIMS_5 = frozenset({"%2523", "%2526", "%253b"})
_PCT_QUERY_DELIMS_3 = frozenset({"%3f", "%26", "%3b", "%2f"})
_PCT_QUERY_DELIMS_5 = frozenset({"%253f", "%2526", "%253b", "%252f"})
_PCT_EQ_MARKERS = ("=", "%3d", "%253d")
_PCT_BRACKET_RED = ("%5b" + "redacted" + "%5d", "%255b" + "redacted" + "%255d")

_SLACK_HOOK_PREFIXES = (
    _join("hooks.", "slack.", "com/", "services/"),
    _join("hooks.", "slack.", "com/", "workflows/"),
    _join("hooks.", "slack.", "com/", "triggers/"),
    _join("hooks.", "slack-gov.", "com/", "services/"),
    _join("hooks.", "slack-gov.", "com/", "workflows/"),
    _join("hooks.", "slack-gov.", "com/", "triggers/"),
)

_ALNUM_LOWER = "abcdefghijklmnopqrstuvwxyz"
_ALNUM_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_DIGITS = "0123456789"
_ALNUM = _ALNUM_LOWER + _ALNUM_UPPER + _DIGITS
_ALNUM_US = _ALNUM + "_"
_ALNUM_DASH_US = _ALNUM + "_-"
_ALNUM_DASH = _ALNUM + "-"
_ALNUM_UPPER_DIG = _ALNUM_UPPER + _DIGITS

_ENTROPY_GUARD_PREFIXES = frozenset({_join("hf", "_"), _join("np", "m_")})

_TOKEN_PREFIX_RULES: tuple[tuple[str, frozenset[str], int, int, bool, bool], ...] = (
    (_join("github", "_pat_"), frozenset(_ALNUM_US), 4, 0, True, False),
    (_join("gh", "p_"), frozenset(_ALNUM_US), 4, 0, True, False),
    (_join("gh", "o_"), frozenset(_ALNUM_US), 4, 0, True, False),
    (_join("gh", "u_"), frozenset(_ALNUM_US), 4, 0, True, False),
    (_join("gh", "s_"), frozenset(_ALNUM_US), 4, 0, True, False),
    (_join("gh", "r_"), frozenset(_ALNUM_US), 4, 0, True, False),
    (_join("xo", "xb-"), frozenset(_ALNUM_DASH), 4, 0, True, False),
    (_join("xo", "xp-"), frozenset(_ALNUM_DASH), 4, 0, True, False),
    (_join("xo", "xa-"), frozenset(_ALNUM_DASH), 4, 0, True, False),
    (_join("xo", "xr-"), frozenset(_ALNUM_DASH), 4, 0, True, False),
    (_join("xo", "xs-"), frozenset(_ALNUM_DASH), 4, 0, True, False),
    (_join("xa", "pp-"), frozenset(_ALNUM_DASH), 4, 0, True, False),
    (_join("AK", "IA"), frozenset(_ALNUM_UPPER_DIG), 16, 16, True, True),
    (_join("AS", "IA"), frozenset(_ALNUM_UPPER_DIG), 16, 16, True, True),
    (_join("AB", "IA"), frozenset(_ALNUM_UPPER_DIG), 16, 16, True, True),
    (_join("AC", "CA"), frozenset(_ALNUM_UPPER_DIG), 16, 16, True, True),
    (_join("sk", "-svcacct-"), frozenset(_ALNUM_DASH_US), 4, 0, True, False),
    (_join("sk", "-admin-"), frozenset(_ALNUM_DASH_US), 4, 0, True, False),
    (_join("sk", "-or-v1-"), frozenset(_ALNUM_DASH_US), 4, 0, True, False),
    (_join("sk", "-ant-"), frozenset(_ALNUM_DASH_US), 4, 0, True, False),
    (_join("sk", "-proj-"), frozenset(_ALNUM_DASH_US), 4, 0, True, False),
    (_join("sk", "-"), frozenset(_ALNUM_DASH_US), 16, 0, True, False),
    (_join("sk", "_live_"), frozenset(_ALNUM_US), 6, 0, True, False),
    (_join("sk", "_test_"), frozenset(_ALNUM_US), 6, 0, True, False),
    (_join("rk", "_live_"), frozenset(_ALNUM_US), 6, 0, True, False),
    (_join("rk", "_test_"), frozenset(_ALNUM_US), 6, 0, True, False),
    (_join("xa", "i-"), frozenset(_ALNUM_DASH_US), 8, 0, True, False),
    (_join("gl", "pat-"), frozenset(_ALNUM_DASH_US), 8, 0, True, False),
    (_join("ya", "29."), frozenset(_ALNUM_DASH_US + "."), 8, 0, True, False),
    (_join("hf", "_"), frozenset(_ALNUM_DASH_US), 10, 0, True, False),
    (_join("np", "m_"), frozenset(_ALNUM_DASH_US), 10, 0, True, False),
    (_join("AI", "za"), frozenset(_ALNUM_DASH_US), 20, 0, True, False),
    (_join("MI", "IE"), frozenset(_ALNUM + "+/=_-"), 24, 0, True, False),
)
_JWT_CHARS = frozenset(_ALNUM_DASH_US)
_JWT_PREFIX = _join("ey", "J")
_KEY_NAME_CHARS = frozenset(_ALNUM_DASH_US)
_URI_HARD_STOPS = frozenset(" \t\n\"'\\<>`?#)]},;")
_DBL_RED_STOPS = frozenset("\n\"'\\<>`?#;)]},")
_AUTH_VAL_DELIMS = frozenset(";,)]}>\"'\n")
_KV_VAL_STOP_CHARS = frozenset(" \t\n&;#,<>`\"'\\(){}")
_HOOK_STOP_CHARS = frozenset(" \t\n\"'?#&;)]},<>`")
_AT_SLASH_STOP_CHARS = frozenset(" \t\n\"'\\<>`?#&;()[]{},")
_BARE_USERINFO_STOP_CHARS = frozenset(" \t\n\"'\\<>`?#&;()[]{},=/")
_HOST_START_CHARS = frozenset(_ALNUM + "._-[")
_CLI_BOUNDARY_CHARS = frozenset(" \t\n\"'([,;=")
_CLI_VAL_STOP_CHARS = frozenset(" \t\n;,)]}\"'\\&")


@dataclass(frozen=True)
class Finding:
    kind: str     # ledger-entry | lock-holder | temp-file | python-pending | ledger
    id: str
    status: str   # active | orphaned | unverifiable | corrupt
    detail: str
    repair: str | None = None  # command that repairs it, if any


# ---------------------------------------------------------------------------
# Validation helpers (exact types, controls, HOME)
# ---------------------------------------------------------------------------


def _has_unsafe_chars(text: str, *, allow_ws: bool = False) -> bool:
    """True if ``text`` contains NUL, ANSI ESC, or Unicode Cc/Cf/Cs/Zl/Zp."""
    if "\x00" in text or "\x1b" in text:
        return True
    for ch in text:
        code = ord(ch)
        if code < 0x80:
            if code < 0x20:
                if allow_ws and code in (0x09, 0x0A, 0x0D):
                    continue
                return True
            if code == 0x7F:
                return True
            continue
        if unicodedata.category(ch) in _UNSAFE_CATS:
            return True
    return False


def _validate_exact_str(value: object, label: str, *, allow_empty: bool = False, allow_ws: bool = False) -> str:
    if type(value) is not str:
        raise ValueError(f"{label} must be an exact str")
    if not allow_empty and not value:
        raise ValueError(f"{label} must not be empty")
    if _has_unsafe_chars(value, allow_ws=allow_ws):
        raise ValueError(f"{label} contains disallowed control, format, surrogate, or ANSI characters")
    return value


def _validate_home(home: object | None = None) -> str:
    """Require an absolute, control-free exact-str HOME with no ``..`` segments."""
    raw = os.environ.get("HOME") if home is None else home
    if type(raw) is not str:
        raise ValueError("HOME must be an exact str")
    if not raw or raw != raw.strip():
        raise ValueError("HOME must be non-empty without surrounding whitespace")
    if _has_unsafe_chars(raw, allow_ws=False):
        raise ValueError("HOME contains disallowed control, format, surrogate, or ANSI characters")
    if not os.path.isabs(raw):
        raise ValueError("HOME must be an absolute path")
    if ".." in PurePosixPath(raw).parts or ".." in raw.split("/"):
        raise ValueError("HOME must not contain '..' segments")
    return raw


def _validate_state_dir(state_dir: object) -> Path:
    if type(state_dir) not in (Path, PosixPath):
        raise ai.InstallError("state_dir must be a pathlib.Path")
    raw = os.fspath(state_dir)
    if type(raw) is not str or not raw:
        raise ai.InstallError("state_dir must be a non-empty exact-str path")
    if _has_unsafe_chars(raw, allow_ws=False):
        raise ai.InstallError("state_dir contains disallowed control, format, surrogate, or ANSI characters")
    if ".." in state_dir.parts or ".." in raw.split("/"):
        raise ai.InstallError("state_dir must not contain '..' segments")
    return state_dir


def _validate_now(now: object | None) -> float:
    if now is None:
        return time.time()
    if type(now) not in (int, float) or not math.isfinite(now):
        raise ValueError("now must be a finite exact int or float")
    return float(now)


def _validate_euid(euid: object | None) -> int:
    if euid is None:
        return os.geteuid()
    if type(euid) is not int or euid < 0:
        raise ValueError("euid must be a non-negative exact int")
    return euid


def _validate_entry_filename(name: object) -> str:
    if type(name) is not str or not name or name in (".", ".."):
        raise ai.InstallError("invalid state-dir filename")
    if "/" in name or "\\" in name or _has_unsafe_chars(name, allow_ws=False):
        raise ai.InstallError("unsafe state-dir filename")
    return name


# ---------------------------------------------------------------------------
# Day-1 O(N) diagnostic sanitizer
# ---------------------------------------------------------------------------


def _keep_redacted(existing: str) -> str:
    """Return ``existing`` if it is already ``[REDACTED]``/``[redacted]``, else ``_REDACTED``."""
    low = existing.translate(_ASCII_LOWER)
    if low == "[redacted]":
        return existing
    return _REDACTED


def _strip_controls_and_ansi(text: str) -> str:
    """Strip ANSI/VT100/OSC/DCS/C1 sequences and Cc/Cf/Cs/Zl/Zp (preserving ``\\n``/``\\t``) in O(N)."""
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    n = len(text)
    if n == 0:
        return text
    needs_scan = False
    for ch in text:
        code = ord(ch)
        if code < 0x80:
            if (code < 0x20 and code not in (0x09, 0x0A)) or code == 0x7F:
                needs_scan = True
                break
        elif code <= 0x9F or unicodedata.category(ch) in _UNSAFE_CATS:
            needs_scan = True
            break
    if not needs_scan:
        return text

    out: list[str] = []
    i = 0
    while i < n:
        ch = text[i]
        code = ord(ch)
        if code == 0x1B:  # ESC
            if i + 1 >= n:
                break
            nxt = text[i + 1]
            nxt_code = ord(nxt)
            if nxt == "[":  # CSI
                j = i + 2
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    i = j + 1
                else:
                    i = j
                continue
            if nxt in "]PX^_":  # OSC / DCS / SOS / PM / APC
                j = i + 2
                while j < n:
                    c_ord = ord(text[j])
                    if nxt == "]" and c_ord == 0x07:
                        j += 1
                        break
                    if c_ord == 0x9C:
                        j += 1
                        break
                    if c_ord == 0x1B and j + 1 < n and text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                i = j
                continue
            if 0x20 <= nxt_code <= 0x2F:  # nF sequence
                j = i + 2
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                    i = j + 1
                else:
                    i = j
                continue
            if 0x30 <= nxt_code <= 0x7E:  # Fp / Fe / Fs two-byte sequence
                i += 2
                continue
            i += 1
            continue
        if code == 0x9B:  # 8-bit CSI
            j = i + 1
            while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                j += 1
            if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                i = j + 1
            else:
                i = j
            continue
        if code in (0x90, 0x98, 0x9D, 0x9E, 0x9F):  # 8-bit DCS/SOS/OSC/PM/APC
            j = i + 1
            while j < n:
                c_ord = ord(text[j])
                if code == 0x9D and c_ord == 0x07:
                    j += 1
                    break
                if c_ord == 0x9C:
                    j += 1
                    break
                if c_ord == 0x1B and j + 1 < n and text[j + 1] == "\\":
                    j += 2
                    break
                j += 1
            i = j
            continue
        if code < 0x80:
            if (code < 0x20 and code not in (0x09, 0x0A)) or code == 0x7F:
                i += 1
                continue
            out.append(ch)
            i += 1
            continue
        if code <= 0x9F or unicodedata.category(ch) in _UNSAFE_CATS:
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _redact_pem(text: str) -> str:
    """Redact PEM-armored blocks (including truncated headers) in strict O(N)."""
    if "-----" not in text:
        return text
    low = text.translate(_ASCII_LOWER)
    next_begin = low.find(_PEM_BEGIN, 0)
    if next_begin == -1:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    next_end = -1
    end_searched = False
    while next_begin != -1:
        out.append(text[pos:next_begin])
        limit = min(n, next_begin + 120)
        nl = text.find("\n", next_begin, limit)
        hdr_lim = nl if nl != -1 else limit
        hdr_close = text.find("-----", next_begin + len(_PEM_BEGIN), hdr_lim)
        if hdr_close == -1:
            out.append(_REDACTED)
            pos = n
            break
        search_from = hdr_close + 5
        if not end_searched or (next_end != -1 and next_end < search_from):
            next_end = low.find(_PEM_END, search_from)
            end_searched = True
        if next_end == -1:
            out.append(_REDACTED)
            pos = n
            break
        end_lim = min(n, next_end + 120)
        end_nl = text.find("\n", next_end, end_lim)
        end_hdr_lim = end_nl if end_nl != -1 else end_lim
        end_close = text.find("-----", next_end + len(_PEM_END), end_hdr_lim)
        out.append(_REDACTED)
        if end_close != -1:
            pos = end_close + 5
        else:
            pos = end_nl if end_nl != -1 else n
        next_begin = low.find(_PEM_BEGIN, pos) if pos < n else -1
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _skip_hws(text: str, idx: int, n: int) -> int:
    while idx < n and text[idx] in " \t":
        idx += 1
    return idx


def _match_open_quote(text: str, idx: int, n: int) -> tuple[str, int] | None:
    if idx < n and text[idx] in "\"'":
        return text[idx], idx + 1
    if idx + 1 < n and text[idx] == "\\" and text[idx + 1] in "\"'":
        return text[idx:idx + 2], idx + 2
    return None


def _scan_quoted_end(text: str, start: int, n: int, quote: str) -> int:
    """Return index right after closing ``quote`` (``\"``, ``'``, ``\\\"``, ``\\'``), or newline/EOF."""
    q_char = quote[-1]
    escaped_mode = len(quote) == 2
    i = start
    while i < n:
        c = text[i]
        if c == "\n":
            return i
        if c == "\\":
            bs_start = i
            while i < n and text[i] == "\\":
                i += 1
            bs_count = i - bs_start
            if i < n and text[i] == q_char:
                if escaped_mode:
                    if bs_count == 1:
                        return i + 1
                    i += 1
                    continue
                if bs_count % 2 == 0:
                    return i + 1
                i += 1
                continue
            continue
        if not escaped_mode and c == q_char:
            return i + 1
        i += 1
    return n


def _is_redacted_token_at(low: str, idx: int, n: int) -> tuple[bool, int]:
    """Return (True, end_idx) if ``low[idx:]`` starts with ``[redacted]``."""
    target = "[redacted]"
    if low.startswith(target, idx):
        return True, idx + len(target)
    return False, idx


def _enc_uri_stop_at(low: str, idx: int, limit: int) -> bool:
    if idx + 3 <= limit:
        p3 = low[idx:idx + 3]
        if p3 in _PCT_URI_STOPS_3:
            return True
        if p3 == "%25" and idx + 5 <= limit and low[idx:idx + 5] in _PCT_URI_STOPS_5:
            return True
    return False


def _find_last_at(text: str, low: str, start: int, end: int, has_pct: bool) -> tuple[int, int]:
    last_idx = text.rfind("@", start, end)
    last_len = 1 if last_idx != -1 else 0
    if has_pct:
        for m in ("%40", "%2540"):
            idx = low.rfind(m, start, end)
            if idx > last_idx:
                last_idx = idx
                last_len = len(m)
    return last_idx, last_len


def _find_first_slash(text: str, low: str, start: int, end: int, has_pct: bool) -> tuple[int, int]:
    best = text.find("/", start, end)
    best_len = 1 if best != -1 else 0
    if has_pct:
        for m in ("%2f", "%252f"):
            idx = low.find(m, start, end)
            if idx != -1 and (best == -1 or idx < best):
                best = idx
                best_len = len(m)
    return best, best_len


def _find_first_colon(text: str, low: str, start: int, end: int, has_pct: bool) -> tuple[int, int]:
    best = text.find(":", start, end)
    best_len = 1 if best != -1 else 0
    if has_pct:
        for m in ("%3a", "%253a"):
            idx = low.find(m, start, end)
            if idx != -1 and (best == -1 or idx < best):
                best = idx
                best_len = len(m)
    return best, best_len


def _dbl_marker_prev_ok(text: str, idx: int) -> bool:
    if idx == 0:
        return True
    prev = text[idx - 1]
    return prev in " \t\n\"'([{=,;:/"


def _is_host_port_before_slash(text: str, low: str, start: int, slash_idx: int, has_pct: bool) -> bool:
    colon_idx, colon_len = _find_first_colon(text, low, start, slash_idx, has_pct)
    if colon_idx == -1:
        return False
    host = text[start:colon_idx]
    port = text[colon_idx + colon_len:slash_idx]
    if not host or not port or not port.isdigit() or len(port) > 5:
        return False
    if "." not in host and host.translate(_ASCII_LOWER) != "localhost":
        return False
    return 1 <= int(port) <= 65535


def _should_redact_uri_auth(
    text: str,
    low: str,
    auth_start: int,
    last_at: int,
    has_pct: bool,
) -> bool:
    if last_at <= auth_start:
        return False
    prefix_low = low[auth_start:last_at]
    first_slash, slash_len = _find_first_slash(text, low, auth_start, last_at, has_pct)
    first_colon, _colon_len = _find_first_colon(text, low, auth_start, last_at, has_pct)
    has_colon = first_colon != -1
    if first_slash == -1:
        return True
    after_slash = first_slash + slash_len
    # Case-insensitive `[REDACTED]/@` smuggling before `@`.
    before_slash_low = low[auth_start:first_slash]
    if before_slash_low == "[redacted]" or before_slash_low in _PCT_BRACKET_RED:
        return True
    if has_colon:
        if after_slash == last_at and _is_host_port_before_slash(text, low, auth_start, first_slash, has_pct):
            return False
        if first_colon < first_slash and not _is_host_port_before_slash(text, low, auth_start, first_slash, has_pct):
            return True
        if first_colon > first_slash:
            return True
        return after_slash < last_at
    if after_slash < last_at:
        return True
    if "." not in prefix_low and before_slash_low != "localhost":
        return True
    return False


def _existing_uri_marker(text: str, low: str, auth_start: int, last_at: int) -> str:
    raw = text[auth_start:last_at]
    if raw.translate(_ASCII_LOWER) == "[redacted]":
        return raw
    if low[auth_start:last_at] in _PCT_BRACKET_RED:
        return _REDACTED
    return _REDACTED


def _redact_bare_userinfo(text: str) -> str:
    """Redact bare ``user:pass@host`` (raw or percent-encoded) in strict O(N)."""
    has_pct = "%" in text
    if "@" not in text and not has_pct:
        return text
    n = len(text)
    if not has_pct:
        best_at = text.find("@", 0)
        if best_at == -1:
            return text
        out: list[str] = []
        pos = 0
        emit_pos = 0
        stops = _BARE_USERINFO_STOP_CHARS
        hosts = _HOST_START_CHARS
        schemes = _NON_CRED_SCHEMES
        while best_at != -1:
            after_at = best_at + 1
            if after_at >= n or text[after_at] not in hosts:
                pos = after_at
                best_at = text.find("@", pos)
                continue
            tok_start = best_at
            while tok_start > pos and text[tok_start - 1] not in stops:
                tok_start -= 1
            colon_idx = text.find(":", tok_start, best_at)
            if colon_idx == -1 or colon_idx == tok_start or colon_idx + 1 >= best_at:
                pos = after_at
                best_at = text.find("@", pos)
                continue
            if best_at - tok_start == 10 and text[tok_start:best_at].translate(_ASCII_LOWER) == "[redacted]":
                pos = after_at
                best_at = text.find("@", pos)
                continue
            host_ch = text[after_at]
            if host_ch in "sS":
                hp = text[after_at:after_at + 7].translate(_ASCII_LOWER)
                if hp == "sha256:" or hp == "sha512:":
                    pos = after_at
                    best_at = text.find("@", pos)
                    continue
            if text[tok_start:colon_idx].translate(_ASCII_LOWER) in schemes:
                pos = after_at
                best_at = text.find("@", pos)
                continue
            out.append(text[emit_pos:tok_start])
            out.append(_REDACTED)
            emit_pos = best_at
            pos = after_at
            best_at = text.find("@", pos)
        if not out:
            return text
        if emit_pos < n:
            out.append(text[emit_pos:])
        return "".join(out)

    low = text.translate(_ASCII_LOWER)
    if "@" not in text and "%40" not in low and "%2540" not in low:
        return text
    at_off = {m: low.find(m, 0) for m in _AT_MARKERS}
    at_active = [m for m in _AT_MARKERS if at_off[m] != -1]
    if not at_active:
        return text

    out = []
    pos = 0
    emit_pos = 0
    while pos < n:
        best_at = -1
        best_m = ""
        for m in at_active:
            idx = at_off[m]
            if idx != -1 and idx < pos:
                idx = low.find(m, pos)
                at_off[m] = idx
            if idx != -1 and (best_at == -1 or idx < best_at):
                best_at = idx
                best_m = m
        if best_at == -1:
            break
        tok_start = best_at
        while tok_start > pos and text[tok_start - 1] not in _BARE_USERINFO_STOP_CHARS:
            tok_start -= 1
        after_at = best_at + len(best_m)
        if after_at >= n or text[after_at] not in _HOST_START_CHARS:
            pos = after_at
            continue
        host_preview = low[after_at:min(n, after_at + 10)]
        if host_preview.startswith("sha256:") or host_preview.startswith("sha512:"):
            pos = after_at
            continue
        if best_at == tok_start or (best_at - tok_start == 10 and low[tok_start:best_at] == "[redacted]"):
            pos = after_at
            continue
        colon_idx, colon_len = _find_first_colon(text, low, tok_start, best_at, True)
        if colon_idx == -1 or colon_idx == tok_start or colon_idx + colon_len >= best_at:
            pos = after_at
            continue
        if low[tok_start:colon_idx] in _NON_CRED_SCHEMES:
            pos = after_at
            continue
        out.append(text[emit_pos:tok_start])
        out.append(_REDACTED)
        emit_pos = best_at
        pos = after_at
    if not out:
        return text
    if emit_pos < n:
        out.append(text[emit_pos:])
    return "".join(out)


def _redact_uris(text: str) -> str:
    """Redact URI userinfo (raw/encoded), ``//`` creds, smuggling, bare ``@/``, and bare ``user:pass@host`` in O(N)."""
    has_pct = "%" in text
    if not has_pct and "://" not in text and "//" not in text and "@" not in text:
        return text
    n = len(text)
    low = text.translate(_ASCII_LOWER)
    s_markers = _SCHEME_MARKERS if has_pct else ("://",)
    d_markers = _DBL_MARKERS if has_pct else ("//",)
    s_off = {m: low.find(m, 0) for m in s_markers}
    d_off = {m: low.find(m, 0) for m in d_markers}
    s_active = [m for m in s_markers if s_off[m] != -1]
    d_active = [m for m in d_markers if d_off[m] != -1]

    if s_active or d_active:
        out: list[str] = []
        pos = 0
        forced_dbl = -1
        while pos < n:
            if forced_dbl != -1:
                use_scheme = False
                marker_idx = forced_dbl
                marker_m = "//"
                auth_start = marker_idx + 2
                forced_dbl = -1
            else:
                best_s = -1
                best_s_m = ""
                for m in s_active:
                    idx = s_off[m]
                    if idx != -1 and idx < pos:
                        idx = low.find(m, pos)
                        s_off[m] = idx
                    if idx != -1 and (best_s == -1 or idx < best_s or (idx == best_s and len(m) > len(best_s_m))):
                        best_s = idx
                        best_s_m = m
                best_d = -1
                best_d_m = ""
                for m in d_active:
                    idx = d_off[m]
                    if idx != -1 and idx < pos:
                        idx = low.find(m, pos)
                        d_off[m] = idx
                    if idx != -1 and (best_d == -1 or idx < best_d or (idx == best_d and len(m) > len(best_d_m))):
                        best_d = idx
                        best_d_m = m
                if best_s == -1 and best_d == -1:
                    break
                use_scheme = best_s != -1 and (best_d == -1 or best_s <= best_d)
                if use_scheme:
                    marker_idx = best_s
                    marker_m = best_s_m
                    auth_start = marker_idx + len(marker_m)
                else:
                    marker_idx = best_d
                    marker_m = best_d_m
                    if not _dbl_marker_prev_ok(text, marker_idx):
                        d_off[marker_m] = low.find(marker_m, marker_idx + len(marker_m))
                        continue
                    auth_start = marker_idx + len(marker_m)

            limit = n
            for m in s_active:
                idx = s_off[m]
                if idx != -1 and idx < auth_start:
                    idx = low.find(m, auth_start)
                    s_off[m] = idx
                if idx != -1 and idx < limit:
                    limit = idx

            # Handle `//[REDACTED] <secret>@host` and `//[REDACTED] <secret>` smuggling.
            red_start = _skip_hws(text, auth_start, limit) if not use_scheme else auth_start
            is_red, after_red = _is_redacted_token_at(low, red_start, limit)
            if is_red and after_red < limit and text[after_red] in " \t":
                tok_start = _skip_hws(text, after_red, limit)
                scan = tok_start
                while scan < limit:
                    ch = text[scan]
                    if ch in _DBL_RED_STOPS:
                        break
                    if has_pct and ch == "%" and _enc_uri_stop_at(low, scan, limit):
                        break
                    scan += 1
                if scan > tok_start:
                    la, _la_len = _find_last_at(text, low, after_red, scan, has_pct)
                    existing_tok = text[red_start:after_red]
                    if la != -1:
                        out.append(text[pos:red_start])
                        out.append(existing_tok)
                        pos = la
                        continue
                    out.append(text[pos:after_red])
                    pos = scan
                    continue

            hard_end = auth_start
            rel_br = 0
            while hard_end < limit:
                ch = text[hard_end]
                if ch == "[":
                    rel_br += 1
                elif ch == "]":
                    if rel_br > 0:
                        rel_br -= 1
                    else:
                        break
                elif ch in _URI_HARD_STOPS:
                    break
                elif has_pct and ch == "%" and _enc_uri_stop_at(low, hard_end, limit):
                    break
                hard_end += 1
            last_at, _at_len = _find_last_at(text, low, auth_start, hard_end, has_pct)
            if last_at != -1 and _should_redact_uri_auth(text, low, auth_start, last_at, has_pct):
                out.append(text[pos:auth_start])
                out.append(_existing_uri_marker(text, low, auth_start, last_at))
                pos = last_at
            else:
                inner_dbl = -1
                if last_at == -1 and "[redacted]" in low[auth_start:hard_end]:
                    inner_dbl = low.find("//[redacted]", auth_start, hard_end)
                if inner_dbl != -1:
                    r_start = inner_dbl + 2
                    r_end = r_start + len(_REDACTED)
                    if r_end < limit and text[r_end] in " \t":
                        t_start = _skip_hws(text, r_end, limit)
                        scan = t_start
                        while scan < limit:
                            ch = text[scan]
                            if ch in _DBL_RED_STOPS:
                                break
                            if has_pct and ch == "%" and _enc_uri_stop_at(low, scan, limit):
                                break
                            scan += 1
                        if scan > t_start:
                            la, _la_len = _find_last_at(text, low, r_end, scan, has_pct)
                            existing_tok = text[r_start:r_end]
                            if la != -1:
                                out.append(text[pos:auth_start])
                                out.append(existing_tok)
                                pos = la
                                continue
                            out.append(text[pos:r_end])
                            pos = scan
                            continue
                if inner_dbl == -1 and last_at == -1 and hard_end < limit and text[hard_end] in " \t":
                    after_sp = _skip_hws(text, hard_end, limit)
                    if low.startswith("[redacted]", after_sp):
                        prev_dbl = text.rfind("//", auth_start, hard_end)
                        if prev_dbl != -1 and text[prev_dbl + 2:hard_end].strip() == "":
                            inner_dbl = prev_dbl
                if inner_dbl != -1:
                    out.append(text[pos:inner_dbl])
                    pos = inner_dbl
                    forced_dbl = inner_dbl
                    continue
                out.append(text[pos:hard_end])
                pos = hard_end
        if pos < n:
            out.append(text[pos:])
        text = "".join(out)

    # Sub-pass: bare `@/` without `://` or `//`.
    n = len(text)
    at_slash = text.find("@/", 0)
    if at_slash != -1:
        out = []
        pos = 0
        while at_slash != -1:
            start = at_slash
            while start > pos:
                c = text[start - 1]
                if c in _AT_SLASH_STOP_CHARS:
                    break
                if c == "/" and start - 2 >= pos and text[start - 2] == "/":
                    break
                if c == ":" and start >= pos + 3 and text[start - 3:start] == "://":
                    break
                start -= 1
            if start < at_slash:
                existing = text[start:at_slash]
                out.append(text[pos:start])
                out.append(_keep_redacted(existing))
                pos = at_slash
            else:
                out.append(text[pos:at_slash + 2])
                pos = at_slash + 2
            at_slash = text.find("@/", pos) if pos < n else -1
        if pos < n:
            out.append(text[pos:])
        text = "".join(out)

    return _redact_bare_userinfo(text)


def _find_line_end_with_fold(text: str, start: int, n: int, next_nl: int) -> tuple[int, int]:
    """Return ``(end_idx, updated_next_nl)`` consuming RFC 7230 folded continuation lines."""
    cur_nl = next_nl
    search = start
    while True:
        if cur_nl != -1 and cur_nl < search:
            cur_nl = text.find("\n", search)
        if cur_nl == -1:
            return n, -1
        if cur_nl + 1 < n and text[cur_nl + 1] in " \t":
            search = cur_nl + 1
            continue
        return cur_nl, cur_nl


def _consume_param_scheme(text: str, start: int, n: int) -> int:
    """Consume Digest/Hawk/AWS4 parameter lists (including folded continuations) in O(N)."""
    i = start
    while i < n:
        i = _skip_hws(text, i, n)
        if i >= n:
            return i
        if text[i] == "\n":
            if i + 1 < n and text[i + 1] in " \t":
                i = _skip_hws(text, i + 1, n)
                continue
            return i
        if text[i] in ";)}>":
            return i
        if text[i] == "]":
            return i
        if text[i] == ",":
            i += 1
            continue
        q_open = _match_open_quote(text, i, n)
        if q_open is not None:
            q, body_start = q_open
            i = _scan_quoted_end(text, body_start, n, q)
            continue
        rel_br = 0
        while i < n:
            ch = text[i]
            if ch == "[":
                rel_br += 1
                i += 1
                continue
            if ch == "]":
                if rel_br > 0:
                    rel_br -= 1
                    i += 1
                    continue
                break
            if ch in " \t\n,;)}>=\"'\\":
                break
            i += 1
        if i < n and text[i] == "=":
            i += 1
            q_open = _match_open_quote(text, i, n)
            if q_open is not None:
                q, body_start = q_open
                i = _scan_quoted_end(text, body_start, n, q)
            else:
                rel_br = 0
                while i < n:
                    ch = text[i]
                    if ch == "[":
                        rel_br += 1
                        i += 1
                        continue
                    if ch == "]":
                        if rel_br > 0:
                            rel_br -= 1
                            i += 1
                            continue
                        break
                    if ch in " \t\n,;)}>":
                        break
                    i += 1
    return i


def _consume_header_value_span(text: str, start: int, n: int, next_nl: int, *, stop_semi: bool) -> tuple[int, int]:
    """Consume a header value across folds and nested brackets in O(N)."""
    cur_nl = next_nl
    i = start
    rel_br = 0
    while i < n:
        ch = text[i]
        if ch == "\n":
            if i + 1 < n and text[i + 1] in " \t":
                i += 1
                continue
            return i, cur_nl
        if ch == "[":
            rel_br += 1
            i += 1
            continue
        if ch == "]":
            if rel_br > 0:
                rel_br -= 1
                i += 1
                continue
            return i, cur_nl
        if rel_br == 0 and ((stop_semi and ch == ";") or ch in ")}"):
            return i, cur_nl
        i += 1
    return i, cur_nl


def _redact_headers_and_auth(text: str) -> str:
    """Redact HTTP headers, JSON/YAML secret keys, and Bearer/Basic/Digest/Hawk/AWS4 schemes in O(N)."""
    n = len(text)
    if n == 0:
        return text
    has_colon = ":" in text
    low = text.translate(_ASCII_LOWER)
    needles = _AUTH_NEEDLES if has_colon else _SCHEME_NEEDLES
    offsets = {needle: low.find(needle, 0) for needle in needles}
    active = [needle for needle in needles if offsets[needle] != -1]
    if not active:
        return text

    out: list[str] = []
    pos = 0
    next_nl = text.find("\n", 0)
    while pos < n:
        best_idx = -1
        best_needle = ""
        for needle in active:
            idx = offsets[needle]
            if idx != -1 and idx < pos:
                idx = low.find(needle, pos)
                offsets[needle] = idx
            if idx != -1 and (best_idx == -1 or idx < best_idx or (idx == best_idx and len(needle) > len(best_needle))):
                best_idx = idx
                best_needle = needle
        if best_idx == -1:
            break

        end_name = best_idx + len(best_needle)
        if best_idx > 0 and (low[best_idx - 1].isalnum() or low[best_idx - 1] == "_"):
            offsets[best_needle] = low.find(best_needle, best_idx + 1)
            continue

        if best_needle in _ALL_HEADER_KEY_SET:
            j = end_name
            open_key_q = _match_open_quote(text, j, n)
            if open_key_q is not None:
                _, j = open_key_q
            j = _skip_hws(text, j, n)
            if j >= n or text[j] != ":":
                offsets[best_needle] = low.find(best_needle, best_idx + 1)
                continue
            colon_after = j + 1
            j = _skip_hws(text, colon_after, n)
            folded_empty = False
            while j < n and text[j] == "\n" and j + 1 < n and text[j + 1] in " \t":
                folded_empty = True
                j = _skip_hws(text, j + 1, n)
            if j >= n or text[j] == "\n":
                # Empty header value (including empty obs-fold): keep newline intact for idempotency.
                out.append(text[pos:colon_after])
                pos = j
                continue
            if best_needle in _HTTP_HEADER_NAMES:
                out.append(text[pos:colon_after])
                out.append(" ")
            elif folded_empty:
                out.append(text[pos:colon_after])
                out.append(" ")
            else:
                out.append(text[pos:j])

            q_open = _match_open_quote(text, j, n)
            if q_open is not None:
                q, body_start = q_open
                q_end = _scan_quoted_end(text, body_start, n, q)
                closed = q_end >= body_start + len(q) and text[q_end - len(q):q_end] == q
                body_end = q_end - len(q) if closed else q_end
                after = _skip_hws(text, q_end, n)
                if after < n and text[after] not in ",}];\n":
                    line_end, next_nl = _find_line_end_with_fold(text, after, n, next_nl)
                    out.append(_REDACTED)
                    pos = line_end
                else:
                    existing_body = text[body_start:body_end]
                    out.append(q)
                    out.append(_keep_redacted(existing_body))
                    if closed:
                        out.append(q)
                    pos = q_end
                continue

            if best_needle in _AUTH_ONLY_SET or best_needle in _COOKIE_SET:
                val_end, next_nl = _consume_header_value_span(text, j, n, next_nl, stop_semi=False)
                existing_val = text[j:val_end].strip()
                if val_end > j:
                    out.append(_keep_redacted(existing_val))
                pos = val_end
                continue

            if best_needle in _HEADER_SET:
                val_end, next_nl = _consume_header_value_span(text, j, n, next_nl, stop_semi=True)
                existing_val = text[j:val_end].strip()
                if val_end > j:
                    out.append(_keep_redacted(existing_val))
                pos = val_end
                continue

            # YAML / JSON secret key.
            nl = text.find("\n", j)
            val_end = n if nl == -1 else nl
            first_slice = text[j:val_end].strip()
            if first_slice in ("|", ">", "|-", ">-", "|+", ">+") and val_end < n:
                key_floor = max(pos, best_idx - 128)
                indent_start = best_idx
                while indent_start > key_floor and text[indent_start - 1] in " \t":
                    indent_start -= 1
                min_indent = best_idx - indent_start
                scan_nl = val_end
                while scan_nl < n:
                    line_start = scan_nl + 1
                    sp_end = _skip_hws(text, line_start, n)
                    if sp_end >= n or text[sp_end] == "\n":
                        scan_nl = sp_end
                        continue
                    if sp_end - line_start > min_indent:
                        next_line_nl = text.find("\n", sp_end)
                        val_end = n if next_line_nl == -1 else next_line_nl
                        scan_nl = val_end
                        continue
                    break
                out.append(_REDACTED)
                pos = val_end
                continue

            val_end, next_nl = _consume_header_value_span(text, j, n, next_nl, stop_semi=True)
            # Also stop unquoted YAML/JSON values at comma/brace.
            comma_idx = text.find(",", j, val_end)
            if comma_idx != -1:
                val_end = comma_idx
            existing_val = text[j:val_end].strip()
            if val_end > j:
                out.append(_keep_redacted(existing_val))
            pos = val_end
            continue

        # Standalone auth scheme: Bearer, Basic, Digest, Hawk, AWS4-HMAC-SHA256.
        if end_name < n and (low[end_name].isalnum() or low[end_name] in "_-"):
            offsets[best_needle] = low.find(best_needle, best_idx + 1)
            continue
        j = _skip_hws(text, end_name, n)
        while j < n and text[j] == "\n" and j + 1 < n and text[j + 1] in " \t":
            j = _skip_hws(text, j + 1, n)
        if j >= n or text[j] in "\n;,)]}>":
            offsets[best_needle] = low.find(best_needle, best_idx + 1)
            continue

        if best_needle == "basic":
            peek_end = j
            while peek_end < n and text[peek_end] not in " \t\n;,)]}>\"'":
                peek_end += 1
            if peek_end > j and low[j:peek_end] in _BASIC_SAFE_WORDS:
                offsets[best_needle] = low.find(best_needle, peek_end)
                continue

        if best_needle in ("digest", "hawk", "aws4-hmac-sha256"):
            param_end = _consume_param_scheme(text, j, n)
            span = text[j:param_end]
            if best_needle in ("digest", "hawk") and "=" not in span and span.translate(_ASCII_LOWER) != "[redacted]":
                offsets[best_needle] = low.find(best_needle, best_idx + 1)
                continue
            out.append(text[pos:end_name])
            out.append(" ")
            out.append(_keep_redacted(span.strip()))
            pos = param_end
            continue

        # Bearer / Basic token (including quoted, JSON-escaped, or newline-folded).
        q_open = _match_open_quote(text, j, n)
        if q_open is not None:
            q, body_start = q_open
            q_end = _scan_quoted_end(text, body_start, n, q)
            closed = q_end >= body_start + len(q) and text[q_end - len(q):q_end] == q
            body_end = q_end - len(q) if closed else q_end
            out.append(text[pos:end_name])
            out.append(" ")
            out.append(q)
            out.append(_keep_redacted(text[body_start:body_end]))
            if closed:
                out.append(q)
            pos = q_end
            continue

        tok_end = j
        rel_br = 0
        while tok_end < n:
            ch = text[tok_end]
            if ch == "[":
                rel_br += 1
                tok_end += 1
                continue
            if ch == "]":
                if rel_br > 0:
                    rel_br -= 1
                    tok_end += 1
                    continue
                break
            if ch in " \t\n;,)}\"'\\":
                break
            tok_end += 1
        if tok_end <= j:
            offsets[best_needle] = low.find(best_needle, best_idx + 1)
            continue
        existing_tok = text[j:tok_end]
        out.append(text[pos:end_name])
        out.append(" ")
        out.append(_keep_redacted(existing_tok))
        pos = tok_end

    if not out:
        return text
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _is_pct_kv_delim_at(low: str, idx: int, n: int) -> int:
    if idx + 3 <= n:
        p3 = low[idx:idx + 3]
        if p3 in _PCT_KV_DELIMS_3:
            return 3
        if p3 == "%25" and idx + 5 <= n and low[idx:idx + 5] in _PCT_KV_DELIMS_5:
            return 5
    return 0


def _is_query_delim_before(text: str, low: str, k_start: int, floor: int) -> bool:
    if k_start <= floor:
        return False
    if text[k_start - 1] in "?&;":
        return True
    if k_start - 3 >= floor and text[k_start - 3] == "%" and low[k_start - 3:k_start] in _PCT_QUERY_DELIMS_3:
        return True
    if k_start - 5 >= floor and text[k_start - 5] == "%" and low[k_start - 5:k_start] in _PCT_QUERY_DELIMS_5:
        return True
    return False


def _redact_kv(text: str) -> str:
    """Redact sensitive ``k=v`` / ``k%3Dv`` / ``k%253Dv`` pairs in strict O(N)."""
    has_eq = "=" in text
    has_pct = "%" in text
    if not has_eq and not has_pct:
        return text
    low = text.translate(_ASCII_LOWER) if has_pct else text
    markers = _PCT_EQ_MARKERS if has_pct else ("=",)
    if has_pct and not has_eq and "%3d" not in low and "%253d" not in low:
        return text
    offsets = {m: low.find(m, 0) for m in markers}
    active = [m for m in markers if offsets[m] != -1]
    if not active:
        return text

    n = len(text)
    out: list[str] = []
    scan_pos = 0
    emit_pos = 0
    floor = 0
    depth_cursor = 0
    outer_depth = 0

    while scan_pos < n:
        best_op = -1
        best_m = ""
        for m in active:
            idx = offsets[m]
            if idx != -1 and idx < scan_pos:
                idx = low.find(m, scan_pos)
                offsets[m] = idx
            if idx != -1 and (best_op == -1 or idx < best_op or (idx == best_op and len(m) > len(best_m))):
                best_op = idx
                best_m = m
        if best_op == -1:
            break
        op_end = best_op + len(best_m)

        # Walk backward over key characters (capped for O(N) safety); stop before `%3f`/`%26`/`%3b`/`%2f` etc.
        k_start = best_op
        steps = 0
        min_k = max(floor, best_op - 48)
        while k_start > min_k and text[k_start - 1] in _KEY_NAME_CHARS:
            if has_pct:
                if k_start - 3 >= floor and text[k_start - 3] == "%" and low[k_start - 3:k_start] in _PCT_QUERY_DELIMS_3:
                    break
                if k_start - 5 >= floor and text[k_start - 5] == "%" and low[k_start - 5:k_start] in _PCT_QUERY_DELIMS_5:
                    break
            k_start -= 1
            steps += 1
        if steps == 0:
            scan_pos = op_end
            continue
        raw_key = text[k_start:best_op]
        key_norm = raw_key.lstrip("-").translate(_ASCII_LOWER)
        if key_norm not in _KV_SECRET_KEYS:
            scan_pos = op_end
            continue

        # Update bracket depth monotonically up to k_start.
        while depth_cursor < k_start:
            c = text[depth_cursor]
            if c == "[":
                outer_depth += 1
            elif c == "]" and outer_depth > 0:
                outer_depth -= 1
            depth_cursor += 1

        is_query = _is_query_delim_before(text, low, k_start, floor)
        if key_norm == "key" and not is_query:
            scan_pos = op_end
            continue

        val_start = op_end
        q_open = _match_open_quote(text, val_start, n)
        if q_open is not None:
            q, body_start = q_open
            q_end = _scan_quoted_end(text, body_start, n, q)
            closed = q_end >= body_start + len(q) and text[q_end - len(q):q_end] == q
            body_end = q_end - len(q) if closed else q_end
            existing_body = text[body_start:body_end]
            out.append(text[emit_pos:val_start])
            out.append(q)
            out.append(_keep_redacted(existing_body))
            if closed:
                out.append(q)
            floor = q_end
            scan_pos = q_end
            emit_pos = q_end
            depth_cursor = q_end
            continue

        if val_start >= n or text[val_start] in _KV_VAL_STOP_CHARS or (has_pct and _is_pct_kv_delim_at(low, val_start, n)):
            scan_pos = op_end
            continue

        rel_depth = 0
        j = val_start
        stop_slash = key_norm in _MATRIX_SLASH_STOP_KEYS
        while j < n:
            ch = text[j]
            if ch == "\n":
                break
            if ch == "[":
                rel_depth += 1
                j += 1
                continue
            if ch == "]":
                if rel_depth > 0:
                    rel_depth -= 1
                    j += 1
                    continue
                if outer_depth > 0:
                    break
                j += 1
                continue
            if rel_depth == 0:
                if ch in _KV_VAL_STOP_CHARS or (stop_slash and ch == "/"):
                    break
                if has_pct and ch == "%" and _is_pct_kv_delim_at(low, j, n):
                    break
            elif ch in "&;":
                break
            j += 1

        if key_norm == "code" and not is_query:
            val_slice = text[val_start:j]
            if val_slice.isdigit() and len(val_slice) <= 3:
                floor = j
                scan_pos = j
                depth_cursor = j
                continue

        existing_val = text[val_start:j]
        out.append(text[emit_pos:op_end])
        if j > val_start:
            out.append(_keep_redacted(existing_val))
        floor = j
        scan_pos = j
        emit_pos = j
        depth_cursor = j

    if not out:
        return text
    if emit_pos < n:
        out.append(text[emit_pos:])
    return "".join(out)


def _redact_cli_flags(text: str) -> str:
    """Redact CLI secret flags (``--token``, ``--api-key``, ``--password``) and ``-u``/``--user`` creds in O(N)."""
    if "-" not in text:
        return text
    n = len(text)
    low = text.translate(_ASCII_LOWER)
    offsets = {fl: low.find(fl, 0) for fl in _CLI_FLAG_NEEDLES}
    active = [fl for fl in _CLI_FLAG_NEEDLES if offsets[fl] != -1]
    if not active:
        return text

    out: list[str] = []
    pos = 0
    emit_pos = 0
    while pos < n:
        best_idx = -1
        best_fl = ""
        for fl in active:
            idx = offsets[fl]
            if idx != -1 and idx < pos:
                idx = low.find(fl, pos)
                offsets[fl] = idx
            if idx != -1 and (best_idx == -1 or idx < best_idx or (idx == best_idx and len(fl) > len(best_fl))):
                best_idx = idx
                best_fl = fl
        if best_idx == -1:
            break

        if best_idx > 0 and text[best_idx - 1] not in _CLI_BOUNDARY_CHARS:
            offsets[best_fl] = low.find(best_fl, best_idx + 1)
            continue

        fl_end = best_idx + len(best_fl)
        is_user_flag = best_fl not in _CLI_LONG_FLAG_SET
        attached = False
        if is_user_flag:
            if best_fl in ("--user", "--proxy-user"):
                if fl_end >= n or text[fl_end] not in " \t=":
                    offsets[best_fl] = low.find(best_fl, best_idx + 1)
                    continue
                val_start = _skip_hws(text, fl_end + 1, n) if text[fl_end] in " \t" else fl_end + 1
            else:
                if fl_end >= n:
                    break
                nxt = text[fl_end]
                if nxt in " \t":
                    val_start = _skip_hws(text, fl_end, n)
                elif nxt == "=":
                    val_start = fl_end + 1
                else:
                    val_start = fl_end
                    attached = True
        else:
            if fl_end >= n or text[fl_end] not in " \t":
                offsets[best_fl] = low.find(best_fl, best_idx + 1)
                continue
            val_start = _skip_hws(text, fl_end, n)

        if val_start >= n or text[val_start] in "\n;,)[]}" or text[val_start:val_start + 2] == "--":
            pos = fl_end
            continue

        q_open = _match_open_quote(text, val_start, n)
        if q_open is not None:
            q, body_start = q_open
            q_end = _scan_quoted_end(text, body_start, n, q)
            closed = q_end >= body_start + len(q) and text[q_end - len(q):q_end] == q
            body_end = q_end - len(q) if closed else q_end
            body = text[body_start:body_end]
            if is_user_flag and ":" not in body and "[redacted]" not in body.translate(_ASCII_LOWER):
                pos = q_end
                continue
            out.append(text[emit_pos:val_start])
            out.append(q)
            out.append(_keep_redacted(body))
            if closed:
                out.append(q)
            emit_pos = q_end
            pos = q_end
            continue

        val_end = val_start
        while val_end < n and text[val_end] not in _CLI_VAL_STOP_CHARS:
            val_end += 1
        if val_end <= val_start:
            pos = fl_end
            continue
        val_tok = text[val_start:val_end]
        if is_user_flag:
            val_low = val_tok.translate(_ASCII_LOWER)
            if ":" not in val_tok and "[redacted]" not in val_low:
                pos = val_end
                continue
            if attached:
                # Spare flags such as `-url=https://example.com`.
                colon_i = val_tok.find(":")
                eq_i = val_tok.find("=")
                if eq_i != -1 and (colon_i == -1 or eq_i < colon_i):
                    pos = val_end
                    continue
        out.append(text[emit_pos:val_start])
        out.append(_keep_redacted(val_tok))
        emit_pos = val_end
        pos = val_end

    if not out:
        return text
    if emit_pos < n:
        out.append(text[emit_pos:])
    return "".join(out)


def _passes_entropy_guard(tail: str) -> bool:
    has_digit = any(c in _DIGITS for c in tail)
    has_upper = any(c in _ALNUM_UPPER for c in tail)
    has_lower = any(c in _ALNUM_LOWER for c in tail)
    return has_digit or (has_upper and has_lower)


def _redact_slack_hooks(text: str) -> str:
    low = text.translate(_ASCII_LOWER)
    if "hooks." not in low:
        return text
    n = len(text)
    offsets = {p: low.find(p, 0) for p in _SLACK_HOOK_PREFIXES}
    active = [p for p in _SLACK_HOOK_PREFIXES if offsets[p] != -1]
    if not active:
        return text
    out: list[str] = []
    pos = 0
    while pos < n:
        best_idx = -1
        best_p = ""
        for p in active:
            idx = offsets[p]
            if idx != -1 and idx < pos:
                idx = low.find(p, pos)
                offsets[p] = idx
            if idx != -1 and (best_idx == -1 or idx < best_idx):
                best_idx = idx
                best_p = p
        if best_idx == -1:
            break
        secret_start = best_idx + len(best_p)
        scan = secret_start
        rel_br = 0
        while scan < n:
            ch = text[scan]
            if ch == "[":
                rel_br += 1
                scan += 1
                continue
            if ch == "]":
                if rel_br > 0:
                    rel_br -= 1
                    scan += 1
                    continue
                break
            if ch in _HOOK_STOP_CHARS:
                break
            scan += 1
        out.append(text[pos:secret_start])
        if scan > secret_start:
            out.append(_keep_redacted(text[secret_start:scan]))
        pos = scan
    if not out:
        return text
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _redact_dotted_tokens(text: str) -> str:
    """Redact JWT (``eyJ...``) and Discord 3-part base64url tokens in strict O(N)."""
    if "." not in text:
        return text
    n = len(text)
    intervals: list[tuple[int, int]] = []
    i = 0
    while i < n:
        if text[i] not in _JWT_CHARS:
            i += 1
            continue
        run_start = i
        segs: list[tuple[int, int]] = []
        while i < n:
            s0 = i
            while i < n and text[i] in _JWT_CHARS:
                i += 1
            segs.append((s0, i))
            if i < n and text[i] == "." and i + 1 < n and text[i + 1] in _JWT_CHARS:
                i += 1
                continue
            break
        if len(segs) == 3:
            (a0, a1), (b0, b1), (c0, c1) = segs
            la, lb, lc = a1 - a0, b1 - b0, c1 - c0
            left_ok = run_start == 0 or not (text[run_start - 1].isalnum() or text[run_start - 1] == "_")
            right_ok = c1 >= n or not (text[c1].isalnum() or text[c1] == "_")
            if left_ok and right_ok:
                is_discord = 20 <= la <= 32 and 5 <= lb <= 8 and lc >= 25
                is_jwt = text.startswith(_JWT_PREFIX, a0) and la >= 6 and lb >= 6 and lc >= 6
                if is_discord or is_jwt:
                    intervals.append((a0, c1))
    if not intervals:
        return text
    out: list[str] = []
    pos = 0
    for start, end in intervals:
        out.append(text[pos:start])
        out.append(_REDACTED)
        pos = end
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _redact_token_prefixes(text: str) -> str:
    """Redact known API/cloud/key token prefixes in strict O(N)."""
    n = len(text)
    if n < 8:
        return text
    offsets: dict[str, int] = {}
    active: list[tuple[str, frozenset[str], int, int, bool, bool]] = []
    for rule in _TOKEN_PREFIX_RULES:
        pfx = rule[0]
        idx = text.find(pfx, 0)
        if idx != -1:
            offsets[pfx] = idx
            active.append(rule)
    if not active:
        return text
    out: list[str] = []
    pos = 0
    while pos < n:
        best_idx = -1
        best_rule: tuple[str, frozenset[str], int, int, bool, bool] | None = None
        for rule in active:
            pfx = rule[0]
            idx = offsets[pfx]
            if idx != -1 and idx < pos:
                idx = text.find(pfx, pos)
                offsets[pfx] = idx
            if idx != -1 and (
                best_idx == -1
                or idx < best_idx
                or (idx == best_idx and best_rule is not None and len(pfx) > len(best_rule[0]))
            ):
                best_idx = idx
                best_rule = rule
        if best_idx == -1 or best_rule is None:
            break
        pfx, charset, min_tail, max_tail, req_lwb, req_rwb = best_rule
        if req_lwb and best_idx > 0 and (text[best_idx - 1].isalnum() or text[best_idx - 1] == "_"):
            offsets[pfx] = text.find(pfx, best_idx + 1)
            continue
        tail_start = best_idx + len(pfx)
        scan = tail_start
        cap = tail_start + max_tail if max_tail > 0 else n
        while scan < cap and scan < n and text[scan] in charset:
            scan += 1
        tail_len = scan - tail_start
        if tail_len < min_tail:
            offsets[pfx] = text.find(pfx, best_idx + 1)
            continue
        if max_tail > 0 and tail_len > max_tail:
            offsets[pfx] = text.find(pfx, best_idx + 1)
            continue
        if req_rwb and scan < n and (text[scan].isalnum() or text[scan] == "_"):
            offsets[pfx] = text.find(pfx, best_idx + 1)
            continue
        if pfx in _ENTROPY_GUARD_PREFIXES and not _passes_entropy_guard(text[tail_start:scan]):
            offsets[pfx] = text.find(pfx, scan)
            continue
        out.append(text[pos:best_idx])
        out.append(_REDACTED)
        pos = scan
    if not out:
        return text
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _sanitize_diag(text: object, *, limit: int | None = MAX_DIAG_CHARS) -> str:
    """Linear-time, idempotent diagnostic sanitizer for untrusted text."""
    if type(text) is not str:
        raw = str(text)
    else:
        raw = text
    out = _strip_controls_and_ansi(raw)
    out = _redact_pem(out)
    out = _redact_uris(out)
    out = _redact_headers_and_auth(out)
    out = _redact_kv(out)
    out = _redact_cli_flags(out)
    out = _redact_slack_hooks(out)
    out = _redact_dotted_tokens(out)
    out = _redact_token_prefixes(out)
    if limit is not None and type(limit) is int and limit >= 0 and len(out) > limit:
        out = out[:limit]
    return out


# ---------------------------------------------------------------------------
# Safe I/O and iterative O(N) strict JSON pre-parse
# ---------------------------------------------------------------------------


def _fsync_dir_fd(dir_fd: int) -> None:
    try:
        os.fsync(dir_fd)
    except OSError as error:
        if error.errno not in _DIR_FSYNC_IGNORED_ERRNOS:
            raise


def _open_state_dir_nofollow(state_dir: Path) -> int:
    """Open an existing state dir with ``O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC``."""
    return os.open(state_dir, _DIR_OPEN_FLAGS)


def _read_regular_file_bounded(
    name: str,
    *,
    limit: int,
    dir_fd: int | None = None,
    require_owner: bool = False,
) -> bytes:
    """Bounded, non-blocking, symlink-refusing read of a singly-linked regular file."""
    if type(limit) is not int or limit < 0:
        raise ValueError("read limit must be a non-negative exact int")
    fd = os.open(name, _FILE_READ_FLAGS, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        if st.st_nlink != 1:
            raise OSError(errno.EMLINK, "file has multiple hard links")
        if require_owner and st.st_uid != os.geteuid():
            raise OSError(errno.EPERM, "file not owned by current effective user")
        if st.st_size > limit:
            raise ValueError(f"file exceeds size limit ({limit} bytes)")
        chunks: list[bytes] = []
        total = 0
        while True:
            to_read = min(65_536, limit + 1 - total)
            chunk = os.read(fd, to_read)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise ValueError(f"file exceeds size limit ({limit} bytes)")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    total = len(data)
    while written < total:
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError(errno.EIO, "short write")
        written += n


def _atomic_write_bytes(path: Path, data: bytes, *, temp_prefix: str | None = None) -> None:
    """Atomic ``mkstemp`` + ``fchmod(0o600)`` + ``fsync`` + ``os.replace`` + dir ``fsync``."""
    if type(data) is not bytes:
        raise ValueError("atomic write payload must be exact bytes")
    if os.geteuid() == 0:
        os.close(ai.open_state_dir(path.parent))
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
    parent_fd = _open_state_dir_nofollow(path.parent)
    tmp_path: Path | None = None
    try:
        prefix = temp_prefix if temp_prefix is not None else (
            f"{path.name}.{os.getpid()}.{ai._start_token(ai.process_start_time(os.getpid()))}."
        )
        fd, tmp_name = tempfile.mkstemp(prefix=prefix, suffix=".tmp", dir=str(path.parent))
        tmp_path = Path(tmp_name)
        try:
            os.fchmod(fd, 0o600)
            _write_all(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, path)
        tmp_path = None
        _fsync_dir_fd(parent_fd)
    except BaseException:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                if not os.path.islink(tmp_path):
                    tmp_path.unlink(missing_ok=True)
        raise
    finally:
        os.close(parent_fd)


def _decode_strict_utf8(raw: bytes) -> str:
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise ValueError("file is not valid UTF-8") from error


def _is_hex4(text: str, idx: int) -> bool:
    if idx + 4 > len(text):
        return False
    for ch in text[idx:idx + 4]:
        if ch not in "0123456789abcdefABCDEF":
            return False
    return True


def _prescan_json_strict(
    text: str,
    *,
    max_bytes: int = MAX_LEDGER_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> None:
    """Iterative O(N) pre-parse gate for size, nesting depth, nodes, controls, and lone surrogates."""
    if type(text) is not str:
        raise ValueError("JSON input must be an exact str")
    if len(text.encode("utf-8", errors="surrogatepass")) > max_bytes:
        raise ValueError(f"JSON input exceeds {max_bytes} bytes")
    n = len(text)
    if n == 0:
        raise ValueError("JSON input is empty")
    depth = 0
    nodes = 0
    i = 0
    while i < n:
        ch = text[i]
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("JSON contains a lone surrogate character")
        if ch in "{[":
            depth += 1
            nodes += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting depth exceeds {max_depth}")
            if nodes > max_nodes:
                raise ValueError(f"JSON node count exceeds {max_nodes}")
            i += 1
            continue
        if ch in "}]":
            depth -= 1
            if depth < 0:
                raise ValueError("JSON has unbalanced closing bracket")
            i += 1
            continue
        if ch == '"':
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"JSON node count exceeds {max_nodes}")
            i += 1
            closed = False
            while i < n:
                sc = text[i]
                s_code = ord(sc)
                if s_code < 0x20:
                    raise ValueError("JSON string contains unescaped control character")
                if 0xD800 <= s_code <= 0xDFFF:
                    raise ValueError("JSON string contains a lone surrogate character")
                if sc == "\\":
                    if i + 1 >= n:
                        raise ValueError("JSON string has truncated escape")
                    esc = text[i + 1]
                    if esc == "u":
                        if not _is_hex4(text, i + 2):
                            raise ValueError("JSON string has invalid \\u escape")
                        unit = int(text[i + 2:i + 6], 16)
                        if 0xD800 <= unit <= 0xDBFF:
                            if (
                                i + 12 <= n
                                and text[i + 6] == "\\"
                                and text[i + 7] == "u"
                                and _is_hex4(text, i + 8)
                            ):
                                low_unit = int(text[i + 8:i + 12], 16)
                                if 0xDC00 <= low_unit <= 0xDFFF:
                                    i += 12
                                    continue
                            raise ValueError("JSON string contains a lone high surrogate escape")
                        if 0xDC00 <= unit <= 0xDFFF:
                            raise ValueError("JSON string contains a lone low surrogate escape")
                        i += 6
                        continue
                    i += 2
                    continue
                if sc == '"':
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                raise ValueError("JSON string is unterminated")
            continue
        if ch == ":":
            i += 1
            continue
        if ch == ",":
            i += 1
            continue
        if ch in " \t\r\n":
            i += 1
            continue
        # Scalar literal (number, true, false, null).
        nodes += 1
        if nodes > max_nodes:
            raise ValueError(f"JSON node count exceeds {max_nodes}")
        while i < n and text[i] not in " \t\r\n,]}:":
            c_ord = ord(text[i])
            if 0xD800 <= c_ord <= 0xDFFF:
                raise ValueError("JSON contains a lone surrogate character")
            i += 1
    if depth != 0:
        raise ValueError("JSON has unbalanced brackets")


def _parse_json_strict(
    text: str,
    *,
    max_bytes: int = MAX_LEDGER_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> Any:
    """Strict JSON parse rejecting dup keys, non-finite floats, lone surrogates, and excessive size/depth/nodes."""
    _prescan_json_strict(text, max_bytes=max_bytes, max_depth=max_depth, max_nodes=max_nodes)

    def _reject_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"JSON contains duplicate key: {_sanitize_diag(k, limit=64)}")
            obj[k] = v
        return obj

    def _reject_const(token: str) -> Any:
        raise ValueError(f"JSON contains non-finite constant: {_sanitize_diag(token, limit=32)}")

    def _strict_float(token: str) -> float:
        val = float(token)
        if not math.isfinite(val):
            raise ValueError("JSON contains non-finite float")
        return val

    def _strict_int(token: str) -> int:
        digits = token[1:] if token.startswith("-") else token
        if len(digits) > MAX_JSON_INT_DIGITS:
            raise ValueError("JSON integer exceeds allowed digit bound")
        return int(token)

    return json.loads(
        text,
        object_pairs_hook=_reject_dups,
        parse_constant=_reject_const,
        parse_float=_strict_float,
        parse_int=_strict_int,
    )


def _append_recovery_evidence(state_dir: Path, record: dict[str, Any], *, dir_fd: int | None = None) -> None:
    """Append-only, fchmod(0o600), file+dir fsynced recovery evidence line."""
    line = json.dumps({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **record}, sort_keys=True) + "\n"
    own_dir = dir_fd is None
    held_fd = dir_fd
    try:
        if held_fd is None:
            if os.geteuid() == 0:
                held_fd = ai.open_state_dir(state_dir)
            else:
                state_dir.mkdir(parents=True, exist_ok=True)
                held_fd = _open_state_dir_nofollow(state_dir)
        fd = os.open(
            ai.RECOVERY_EVIDENCE,
            os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            0o600,
            dir_fd=held_fd,
        )
    except OSError as error:
        raise ai.InstallError(
            f"{state_dir / ai.RECOVERY_EVIDENCE}: cannot open the evidence log ({_sanitize_diag(str(error))}); it must be a plain file"
        ) from error
    try:
        try:
            if not ai.owned_regular_file(fd):
                raise ai.InstallError(
                    f"{state_dir / ai.RECOVERY_EVIDENCE}: evidence log is not a regular file owned by you; refusing to write"
                )
            os.fchmod(fd, 0o600)
            _write_all(fd, line.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        _fsync_dir_fd(held_fd)
    finally:
        if own_dir and held_fd is not None:
            os.close(held_fd)


def _save_ledger_atomic(state_dir: Path, ledger: dict[str, Any]) -> Path:
    path = state_dir / "ledger.json"
    out = {
        "schema_version": ai.LEDGER_SCHEMA_VERSION,
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "entries": ledger.get("entries") or {},
    }
    text = json.dumps(out, indent=2, sort_keys=True) + "\n"
    _atomic_write_bytes(path, text.encode("utf-8"))
    return path


def _load_ledger_strict(state_dir: Path, *, dir_fd: int | None = None) -> tuple[dict[str, Any] | None, str | None]:
    """Return ``(ledger, None)``, ``(None, None)`` if absent, or ``(None, error_msg)`` if corrupt."""
    try:
        raw = _read_regular_file_bounded(
            "ledger.json" if dir_fd is not None else str(state_dir / "ledger.json"),
            limit=MAX_LEDGER_BYTES,
            dir_fd=dir_fd,
            require_owner=True,
        )
    except FileNotFoundError:
        return None, None
    except (OSError, ValueError) as error:
        return None, _sanitize_diag(f"{state_dir / 'ledger.json'}: unreadable ledger ({error})")
    try:
        text = _decode_strict_utf8(raw)
        parsed = _parse_json_strict(text, max_bytes=MAX_LEDGER_BYTES)
    except ValueError as error:
        return None, _sanitize_diag(f"{state_dir / 'ledger.json'}: unreadable ledger ({error})")
    if type(parsed) is not dict:
        return None, _sanitize_diag(f"{state_dir / 'ledger.json'}: ledger root must be an object")
    entries = parsed.get("entries")
    if entries is None:
        entries = {}
    if type(entries) is not dict:
        return None, _sanitize_diag(f"{state_dir / 'ledger.json'}: entries must be an object")
    raw_ver = parsed.get("schema_version")
    if raw_ver is None:
        schema_version = ai.LEDGER_SCHEMA_VERSION
    elif type(raw_ver) is int and raw_ver > 0:
        schema_version = raw_ver
    else:
        return None, _sanitize_diag(f"{state_dir / 'ledger.json'}: schema_version must be a positive integer")
    return {
        "schema_version": schema_version,
        "entries": entries,
        "updated_at": parsed.get("updated_at"),
    }, None


# ---------------------------------------------------------------------------
# Recovery scan and explicit repair
# ---------------------------------------------------------------------------


def lock_state(state_dir: Path) -> str:
    """``absent`` | ``free`` | ``held`` (non-blocking probe; never creates the file)."""
    try:
        valid_dir = _validate_state_dir(state_dir)
        dir_fd = _open_state_dir_nofollow(valid_dir)
    except FileNotFoundError:
        return "absent"
    except (OSError, ai.InstallError):
        return "held"
    try:
        try:
            fd = os.open("ledger.lock", os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
        except FileNotFoundError:
            return "absent"
        except OSError:
            return "held"  # a link or unopenable file: unverifiable, never "free"
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                return "held"
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return "held"  # EAGAIN/EACCES: another open file description holds it
        finally:
            os.close(fd)
        return "free"
    finally:
        os.close(dir_fd)


def _read_lock_holder(state_dir: Path, *, dir_fd: int | None = None) -> dict[str, Any] | None:
    try:
        raw = _read_regular_file_bounded(
            "ledger.lock" if dir_fd is not None else str(state_dir / "ledger.lock"),
            limit=MAX_LOCK_HOLDER_BYTES,
            dir_fd=dir_fd,
        )
    except (OSError, ValueError):
        return None
    if not raw.strip():
        return None
    try:
        parsed = _parse_json_strict(_decode_strict_utf8(raw), max_bytes=MAX_LOCK_HOLDER_BYTES)
    except ValueError:
        return None
    return parsed if type(parsed) is dict else None


def _describe(owner: Any) -> str:
    if type(owner) is dict:
        return _sanitize_diag(f"pid {owner.get('pid')} start {owner.get('start')}", limit=120)
    return "no owner recorded"


def _scan_ledger(
    state_dir: Path,
    lock: str,
    python_sentinel: bool,
    *,
    dir_fd: int | None = None,
) -> list[Finding]:
    ledger, err = _load_ledger_strict(state_dir, dir_fd=dir_fd)
    if err is not None:
        return [Finding("ledger", "ledger.json", "corrupt", f"{err}; recovery never rewrites an unreadable ledger", None)]
    if ledger is None:
        return []
    out: list[Finding] = []
    for cid, entry in sorted(ledger["entries"].items()):
        if type(entry) is not dict or entry.get("status") != "pending":
            continue
        if cid == ai.PYTHON_LEDGER_ID and python_sentinel:
            continue  # the sentinel finding owns it (verified by `python --recover`)
        owner = entry.get("owner")
        at_safe = _sanitize_diag(entry.get("at"), limit=64)
        if type(owner) is dict:
            state = ai.owner_status(owner)
            if state in ("gone", "reused"):
                why = "process gone" if state == "gone" else "pid reused by a later process"
                out.append(Finding(
                    "ledger-entry",
                    cid,
                    "orphaned",
                    f"pending since {at_safe}; owner {_describe(owner)}: {why}; outcome unknown",
                    RECOVER_COMMAND,
                ))
            else:
                out.append(Finding("ledger-entry", cid, "active", f"owner {_describe(owner)} is running", None))
        elif lock == "held":
            out.append(Finding(
                "ledger-entry",
                cid,
                "unverifiable",
                "no owner recorded (pre-W18 entry) and the install lock is held by a running installer",
                None,
            ))
        else:
            out.append(Finding(
                "ledger-entry",
                cid,
                "orphaned",
                f"pending since {at_safe}; no owner recorded (pre-W18 entry) and the install lock is free; outcome unknown",
                RECOVER_COMMAND,
            ))
    return out


def _unsafe_state_file(
    state_dir: Path,
    name: str,
    want_dir: bool = False,
    *,
    dir_fd: int | None = None,
) -> Finding | None:
    """A link, FIFO, hardlinked or foreign-owned state file blocks apply and recovery; no command repairs it."""
    safe_name = _validate_entry_filename(name)
    try:
        st = os.lstat(safe_name, dir_fd=dir_fd) if dir_fd is not None else os.lstat(state_dir / safe_name)
    except OSError:
        return None
    ok_type = stat.S_ISDIR(st.st_mode) if want_dir else (stat.S_ISREG(st.st_mode) and st.st_nlink == 1)
    if ok_type and st.st_uid == os.geteuid():
        return None
    return Finding(
        "state-file",
        safe_name,
        "corrupt",
        f"{safe_name} is not a plain {'directory' if want_dir else 'file'} owned by you "
        "(link, special file, extra hard link or other owner); "
        "install and recovery refuse to write through it. Remove or fix it by hand; no command repairs this",
        None,
    )


def _scan_lock(state_dir: Path, lock: str, *, dir_fd: int | None = None) -> list[Finding]:
    unsafe = [
        f
        for f in (
            _unsafe_state_file(state_dir, "ledger.lock", dir_fd=dir_fd),
            _unsafe_state_file(state_dir, ai.RECOVERY_EVIDENCE, dir_fd=dir_fd),
            _unsafe_state_file(state_dir, QUARANTINE_DIR, want_dir=True, dir_fd=dir_fd),
        )
        if f
    ]
    if unsafe:
        return unsafe
    holder = _read_lock_holder(state_dir, dir_fd=dir_fd)
    if holder is None:
        return []
    state = ai.owner_status(holder)
    if lock == "free" and state in ("gone", "reused"):
        return [Finding(
            "lock-holder",
            "ledger.lock",
            "orphaned",
            f"holder {_describe(holder)} was killed while holding the install lock (the kernel already released it)",
            RECOVER_COMMAND,
        )]
    if lock == "held" and state in ("gone", "reused"):
        return [Finding(
            "lock-holder",
            "ledger.lock",
            "unverifiable",
            f"lock is held but its recorded holder {_describe(holder)} is gone; not breaking it",
            None,
        )]
    return [Finding("lock-holder", "ledger.lock", "active", f"held by {_describe(holder)}", None)]


def _scan_temps(state_dir: Path, now: float, *, dir_fd: int | None = None) -> list[Finding]:
    now_f = _validate_now(now)
    out: list[Finding] = []
    try:
        names = sorted(os.listdir(dir_fd if dir_fd is not None else state_dir))
    except OSError:
        return out
    for name in names:
        try:
            st = os.lstat(name, dir_fd=dir_fd) if dir_fd is not None else os.lstat(state_dir / name)
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        new = _NEW_TEMP.match(name)
        if new:
            if st.st_nlink != 1 or st.st_uid != os.geteuid():
                out.append(Finding(
                    "state-file",
                    name,
                    "corrupt",
                    f"{_sanitize_diag(name, limit=160)} is hardlinked or owned by another user; recovery refuses to move it",
                    None,
                ))
                continue
            pid_str = new.group("pid")
            pid = int(pid_str) if len(pid_str) <= MAX_PID_DIGITS else 0
            tok = new.group("tok")
            age = now_f - st.st_mtime
            if not (0 < pid <= ai.PID_MAX) or not ai._pid_alive(pid):
                status, why = "orphaned", "writer process gone"
            else:
                start = ai.process_start_time(pid)
                if start is None or tok == ai.UNKNOWN_START_TOKEN:
                    status, why = "active", "writer pid is running (start unverifiable)"
                elif ai._start_token(start) == tok:
                    status, why = "active", "writer is running"
                elif age >= TEMP_MIN_AGE_S:
                    status, why = "orphaned", "writer pid reused by a later process"
                else:
                    status, why = "active", f"writer start differs but the file is younger than {TEMP_MIN_AGE_S}s; may be in flight"
        else:
            legacy = _LEGACY_TEMP.match(name)
            if not legacy or legacy.group("base") not in _TARGET_NAMES:
                continue
            if st.st_nlink != 1 or st.st_uid != os.geteuid():
                out.append(Finding(
                    "state-file",
                    name,
                    "corrupt",
                    f"{_sanitize_diag(name, limit=160)} is hardlinked or owned by another user; recovery refuses to move it",
                    None,
                ))
                continue
            age = now_f - st.st_mtime
            if age >= TEMP_MIN_AGE_S:
                status, why = "orphaned", f"pre-W18 temp file, {int(age)}s old, no owner recorded"
            else:
                status, why = "active", f"pre-W18 temp file younger than {TEMP_MIN_AGE_S}s; may be in flight"
        out.append(Finding(
            "temp-file",
            name,
            status,
            f"{st.st_size} bytes; {why}; the target was never replaced by it",
            RECOVER_COMMAND if status == "orphaned" else None,
        ))
    return out


def _scan_python(state_dir: Path) -> list[Finding]:
    fields = ai.read_python_pending(state_dir)
    if fields is None:
        return []
    state = ai.sentinel_owner_status(fields)
    pid_s = _sanitize_diag(fields.get("pid"), limit=32)
    started_s = _sanitize_diag(fields.get("started"), limit=64)
    if state in ("gone", "reused", "unknown"):
        return [Finding(
            "python-pending",
            ai.PYTHON_PENDING,
            "orphaned",
            f"Python acquisition by pid {pid_s} started {started_s} did not finish; "
            "verifying it needs the interpreter, so it is repaired only by the W17 command",
            PYTHON_RECOVER_COMMAND,
        )]
    return [Finding("python-pending", ai.PYTHON_PENDING, "active", f"acquisition by pid {pid_s} is running", None)]


def scan(state_dir: Path, *, now: float | None = None) -> list[Finding]:
    """Read-only. Never creates, locks (beyond a momentary probe) or writes anything."""
    valid_dir = _validate_state_dir(state_dir)
    now_f = _validate_now(now)
    try:
        dir_fd = _open_state_dir_nofollow(valid_dir)
    except FileNotFoundError:
        return []
    except OSError as error:
        is_link = error.errno == errno.ELOOP
        if not is_link and error.errno == errno.ENOTDIR:
            with contextlib.suppress(OSError):
                is_link = stat.S_ISLNK(os.lstat(valid_dir).st_mode)
        if is_link:
            return [Finding(
                "state-file",
                valid_dir.name,
                "corrupt",
                f"{_sanitize_diag(valid_dir.name, limit=120)} is a symlink; refusing to scan through it",
                None,
            )]
        return []
    try:
        lock = lock_state(valid_dir)
        sentinel = ai.read_python_pending(valid_dir) is not None
        return (
            _scan_lock(valid_dir, lock, dir_fd=dir_fd)
            + _scan_ledger(valid_dir, lock, sentinel, dir_fd=dir_fd)
            + _scan_temps(valid_dir, now_f, dir_fd=dir_fd)
            + _scan_python(valid_dir)
        )
    finally:
        os.close(dir_fd)


def safe(text: str) -> str:
    """Sanitize secrets/ANSI and escape remaining control characters for terminal output."""
    if type(text) is not str:
        raw = str(text)
    else:
        raw = text
    cleaned = _sanitize_diag(raw, limit=None)
    return cleaned.encode("unicode_escape").decode("ascii")


def _sanitize_finding_dict(f: Finding) -> dict[str, Any]:
    return {
        "kind": f.kind,
        "id": _sanitize_diag(f.id, limit=None),
        "status": f.status,
        "detail": _sanitize_diag(f.detail, limit=None),
        "repair": f.repair,
    }


def observations(state_dir: Path, *, now: float | None = None) -> list[ai.Observation]:
    findings = scan(state_dir, now=now)
    if not findings:
        return [ai.Observation("install-state", safe(str(state_dir)), "ok", "no orphaned ledger entries, stale locks or half-written artifacts")]
    return [
        ai.Observation(
            "install-state",
            f"{f.kind}/{safe(f.id)}",
            f.status,
            safe(f.detail) + (f"; repair (explicit, never automatic): {f.repair}" if f.repair else ""),
        )
        for f in findings
    ]


def failing(obs: list[ai.Observation]) -> int:
    return sum(1 for o in obs if o.kind == "install-state" and o.status in ("orphaned", "corrupt"))


def _quarantine(state_dir: Path, name: str, stamp: str, *, dir_fd: int | None = None) -> str:
    safe_name = _validate_entry_filename(name)
    if type(stamp) is not str or _STAMP_RE.fullmatch(stamp) is None:
        raise ai.InstallError("invalid quarantine timestamp")
    own_dir = dir_fd is None
    held_fd = _open_state_dir_nofollow(state_dir) if own_dir else dir_fd
    if held_fd is None:
        raise ai.InstallError("state directory unavailable")
    try:
        try:
            os.mkdir(QUARANTINE_DIR, 0o700, dir_fd=held_fd)
        except FileExistsError:
            pass
        try:
            q_fd = os.open(QUARANTINE_DIR, _DIR_OPEN_FLAGS, dir_fd=held_fd)
        except OSError as error:
            raise ai.InstallError(
                f"{state_dir / QUARANTINE_DIR}: must be a directory you own (not a link); refusing to move files into it"
            ) from error
        try:
            q_st = os.fstat(q_fd)
            if not stat.S_ISDIR(q_st.st_mode) or q_st.st_uid != os.geteuid():
                raise ai.InstallError(
                    f"{state_dir / QUARANTINE_DIR}: must be a directory you own (not a link); refusing to move files into it"
                )
            src_st = os.lstat(safe_name, dir_fd=held_fd)
            if not stat.S_ISREG(src_st.st_mode) or src_st.st_nlink != 1 or src_st.st_uid != os.geteuid():
                raise ai.InstallError(f"{_sanitize_diag(safe_name, limit=120)}: refusing to quarantine unsafe temp file")
            dst_name = f"{stamp}-{safe_name}"
            try:
                os.link(safe_name, dst_name, src_dir_fd=held_fd, dst_dir_fd=q_fd)
                os.unlink(safe_name, dir_fd=held_fd)
            except FileExistsError as error:
                raise ai.InstallError(f"{_sanitize_diag(dst_name, limit=160)}: quarantine target already exists") from error
            except OSError as error:
                if error.errno not in (errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS):
                    raise
                try:
                    os.lstat(dst_name, dir_fd=q_fd)
                except FileNotFoundError:
                    pass
                else:
                    raise ai.InstallError(f"{_sanitize_diag(dst_name, limit=160)}: quarantine target already exists") from error
                os.rename(safe_name, dst_name, src_dir_fd=held_fd, dst_dir_fd=q_fd)
            _fsync_dir_fd(q_fd)
        finally:
            os.close(q_fd)
        _fsync_dir_fd(held_fd)
        return str(state_dir / QUARANTINE_DIR / dst_name)
    finally:
        if own_dir:
            os.close(held_fd)


def recover(state_dir: Path, *, yes: bool = False, euid: int | None = None, now: float | None = None) -> tuple[dict[str, Any], int]:
    """Dry-run by default. ``yes`` repairs under the install lock (never waits for it)."""
    if type(yes) is not bool:
        raise ValueError("yes must be an exact bool")
    eff_uid = _validate_euid(euid)
    now_f = _validate_now(now)
    valid_dir = _validate_state_dir(state_dir)
    report: dict[str, Any] = {
        "mode": "yes" if yes else "dry-run",
        "state_dir": _sanitize_diag(str(valid_dir), limit=None),
        "status": "dry-run",
        "note": "user-scoped; ledger evidence is relabelled, never deleted; the Python sentinel is left to `python --recover`",
    }
    findings = scan(valid_dir, now=now_f)
    report["findings"] = [_sanitize_finding_dict(f) for f in findings]
    report["deferred"] = [_sanitize_finding_dict(f) for f in findings if f.kind == "python-pending" and f.status == "orphaned"]
    actionable = [f for f in findings if f.status == "orphaned" and f.kind != "python-pending"]
    if not yes:
        report["would_repair"] = [f"{f.kind}/{_sanitize_diag(f.id, limit=None)}" for f in actionable]
        report["status"] = "dry-run" if actionable else (
            "manual-repair-needed" if any(f.status == "corrupt" for f in findings) else "nothing-to-recover"
        )
        return report, 0
    if eff_uid == 0:
        report.update(
            status="refused-root",
            reason="refusing to repair as root: the install state belongs to the target user. Nothing changed",
        )
        return report, 1
    try:
        dir_fd = _open_state_dir_nofollow(valid_dir)
    except FileNotFoundError:
        report["status"] = "nothing-to-recover"
        return report, 0
    except OSError as error:
        is_link = error.errno == errno.ELOOP
        if not is_link and error.errno == errno.ENOTDIR:
            with contextlib.suppress(OSError):
                is_link = stat.S_ISLNK(os.lstat(valid_dir).st_mode)
        if error.errno == errno.ENOTDIR and not is_link:
            report["status"] = "nothing-to-recover"
            return report, 0
        report.update(status="refused", reason=_sanitize_diag(f"{valid_dir}: cannot open state directory ({error})"))
        return report, 1
    try:
        with ai.install_ledger_lock(valid_dir, wait=False) as superseded:
            stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            repaired: list[str] = []
            if superseded is not None:
                repaired.append("lock-holder/ledger.lock")  # evidence appended by the lock before it was superseded
            elif any(f.kind == "lock-holder" and f.status == "orphaned" for f in findings):
                report["unrepaired"] = [
                    "lock-holder/ledger.lock: this run did not supersede the stale record "
                    "(the evidence log refused the write-ahead line, or another installer already took the lock); rerun doctor"
                ]
            locked = scan_locked(valid_dir, now=now_f)
            orphans = [f for f in locked if f.kind == "ledger-entry" and f.status == "orphaned"]
            if orphans:
                ledger, ledger_err = _load_ledger_strict(valid_dir, dir_fd=dir_fd)
                if ledger_err is not None or ledger is None:
                    raise ai.InstallError(ledger_err or f"{valid_dir / 'ledger.json'}: unreadable ledger")
                for f in orphans:
                    entry = ledger["entries"][f.id]
                    _append_recovery_evidence(
                        valid_dir,
                        {"event": "ledger-entry-interrupted", "id": f.id, "entry": entry, "finding": _sanitize_diag(f.detail, limit=None)},
                        dir_fd=dir_fd,
                    )
                    ledger["entries"][f.id] = {
                        **entry,
                        "status": "interrupted",
                        "previous_status": "pending",
                        "interrupted_at": stamp,
                        "interrupted_reason": _sanitize_diag(f.detail, limit=None) + "; verify with `ade-install doctor` or rerun apply",
                    }
                    repaired.append(f"{f.kind}/{_sanitize_diag(f.id, limit=None)}")
                _save_ledger_atomic(valid_dir, ledger)
            for f in (x for x in locked if x.kind == "temp-file" and x.status == "orphaned"):
                _append_recovery_evidence(
                    valid_dir,
                    {"event": "temp-file-quarantined", "name": f.id, "finding": _sanitize_diag(f.detail, limit=None)},
                    dir_fd=dir_fd,
                )
                _quarantine(valid_dir, f.id, stamp, dir_fd=dir_fd)
                repaired.append(f"{f.kind}/{_sanitize_diag(f.id, limit=None)}")
    except ai.InstallError as error:
        err_str = _sanitize_diag(str(error), limit=None)
        report.update(
            status="lock-busy" if "is held by a running" in str(error) else "refused",
            reason=err_str + ". Remaining repairs not attempted",
        )
        return report, 1
    finally:
        os.close(dir_fd)
    report["repaired"] = repaired
    blocked = [f"{f.kind}/{_sanitize_diag(f.id, limit=None)}: {_sanitize_diag(f.detail, limit=None)}" for f in findings if f.status == "corrupt"]
    if blocked and not report.get("unrepaired"):
        report["unrepaired"] = blocked  # no command repairs these; exit 1 so a script does not read this as healthy
    if report.get("unrepaired"):
        report["status"] = "refused"
        report["reason"] = report["unrepaired"][0]
        return report, 1
    report["status"] = "recovered" if repaired else "nothing-to-recover"
    return report, 0


def scan_locked(state_dir: Path, *, now: float | None = None) -> list[Finding]:
    """Rescan while this process holds the install lock (the probe would see our own lock as held)."""
    valid_dir = _validate_state_dir(state_dir)
    now_f = _validate_now(now)
    try:
        dir_fd = _open_state_dir_nofollow(valid_dir)
    except (FileNotFoundError, NotADirectoryError):
        return []
    except OSError:
        return []
    try:
        sentinel = ai.read_python_pending(valid_dir) is not None
        return (
            _scan_ledger(valid_dir, "free", sentinel, dir_fd=dir_fd)
            + _scan_temps(valid_dir, now_f, dir_fd=dir_fd)
        )
    finally:
        os.close(dir_fd)
