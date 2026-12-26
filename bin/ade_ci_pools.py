"""Bounded Actions sampling and native Git synchronization for CI pools."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import errno
import fcntl
import json
import math
import os
from pathlib import Path
import pwd
import re
import secrets
import selectors
import signal
import stat
import subprocess
import sys
import time
import tomllib
import unicodedata
from urllib.parse import unquote, urlencode, urlsplit

ROOT = Path(__file__).resolve().parents[1]
LIMITS_URL = "https://docs.github.com/en/actions/reference/limits"
PLAN_LIMITS = {"Free": 20, "Pro": 40, "Team": 60, "Enterprise": 500}
ACTIVE = {"queued", "in_progress", "waiting", "pending", "requested"}
PAGE_SIZE = 100
RUN_FIELDS = ("id", "status", "path", "event", "updated_at", "run_attempt", "head_branch", "created_at")
SHA = re.compile(r"[0-9a-f]{40}")
MIRROR_SECRET = "GITHUB_TOKEN_DANJCLA_CI_MIRROR"
SECRET_NAME = re.compile(r"GITHUB_TOKEN_[A-Z0-9_]+")
NAME = re.compile(r"[a-zA-Z0-9_.-]+")
HOSTED_LABEL = re.compile(r"(?:ubuntu|windows|macos)-(?:latest|[0-9][a-z0-9.-]*)")

_DIR_OPEN_FLAGS = (
    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
)
_SAFE_FSYNC_ERRNOS = frozenset(
    {
        errno.EINVAL,
        errno.EROFS,
        errno.ENOTSUP,
        getattr(errno, "EOPNOTSUPP", errno.ENOTSUP),
    }
)
_DARWIN_ROOT_ALIASES = frozenset({"var", "tmp", "etc"})

_JSON_MAX_CHARS = 16 * 1024 * 1024
_JSON_MAX_DEPTH = 64
_JSON_MAX_NODES = 500_000
_JSON_MAX_DIGITS = 4300
_JSON_MAX_ESCAPES = 100_000
_CONFIG_MAX_BYTES = 1024 * 1024
_SUBPROCESS_MAX_BYTES = 16 * 1024 * 1024
_MAX_TIMEOUT_SECONDS = 3600.0
_MAX_NAME_LEN = 100
_MAX_SECRET_NAME_LEN = 128
_MAX_LABEL_LEN = 128
_MAX_ENV_LEN = 4096
_MAX_URL_LEN = 2048
_MAX_ENDPOINT_LEN = 4096

_JSON_WS = re.compile(r"[ \t\r\n]+")
_JSON_STR_PLAIN = re.compile(r'[^"\\\x00-\x1f\ud800-\udfff]+')
_JSON_DIGITS = re.compile(r"[0-9]+")
_JSON_HEX4 = frozenset("0123456789abcdefABCDEF")
_JSON_SIMPLE_ESCAPES = frozenset('"\\/bfnrt')

_S_VALUE = 0
_S_ARR_FIRST = 1
_S_ARR_AFTER = 2
_S_ARR_VAL = 3
_S_OBJ_FIRST = 4
_S_OBJ_KEY = 5
_S_OBJ_COLON = 6
_S_OBJ_VAL = 7
_S_OBJ_AFTER = 8
_S_DONE = 9


def _join(*parts: str) -> str:
    return "".join(parts)


_REDACTED = "[REDACTED]"
_CTRL_OR_ESC = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_SCHEME_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+._-"
)
_STD_URL_SCHEMES = frozenset(
    {
        "http",
        "https",
        "ftp",
        "ftps",
        "ssh",
        "git",
        "ws",
        "wss",
        "sftp",
        "scp",
        "smtp",
        "smtps",
        "imap",
        "imaps",
        "ldap",
        "ldaps",
        "postgres",
        "postgresql",
        "mysql",
        "redis",
        "rediss",
        "mongodb",
        "amqp",
        "amqps",
    }
)
_SPAN_DELIMS = frozenset(" \t\r\n\"'<>(){}")
_NESTED_SCHEME_PREV = frozenset(",;=&?#/()\"'<> \t")
_HOST_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:[ ]"
)
_PCT_HEX = frozenset("0123456789abcdefABCDEF")

_PEM_BEGIN = _join("-----BE", "GIN ")
_PEM_END = _join("-----EN", "D ")
_PEM_LINE = re.compile(r"[A-Za-z0-9+/=]{16,}")
_HDR_AUTH = _join("author", "ization")
_HDR_PROXY_AUTH = _join("proxy-", "author", "ization")
_SCHEME_BEARER = _join("bear", "er")
_SCHEME_BASIC = _join("bas", "ic")
_SCHEME_DIGEST = _join("dig", "est")
_SCHEME_HAWK = _join("ha", "wk")
_SCHEME_AWS4 = _join("aws4", "-hmac-sha256")
_KW_RESPONSE = _join("resp", "onse")
_KW_CREDENTIAL = _join("cred", "ential")
_KW_SIGNATURE = _join("sign", "ature")
_KW_AWS4_REQ = _join("aws4", "_request")
_AUTH_HDR_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(?:",
        "proxy-" + "author" + "ization",
        "|",
        "author" + "ization",
        r")[\"']?[ \t]*:[ \t]*",
    ),
    re.IGNORECASE,
)
_BEARER_BASIC_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(?:",
        r"(?:",
        "Bear" + "er",
        r")[ \t]+(?:\"(?:\\.|[^\"\\])*\"|'[^']*'|[^\s,;\"']+)",
        r"|",
        r"(?:",
        "Bas" + "ic",
        r")[ \t]+(?:\"(?:\\.|[^\"\\])*\"|'[^']*'|(?=[A-Za-z0-9+/=._-]*[A-Z0-9+/=_-])[A-Za-z0-9+/=._-]{4,}|[A-Za-z0-9+/=._-]{1,3}(?=$|[\s,;\"']))",
        r")",
    ),
    re.IGNORECASE,
)
_STANDALONE_KEYWORDS = (
    (_SCHEME_DIGEST, _KW_RESPONSE),
    (_SCHEME_HAWK, "mac"),
    (_SCHEME_AWS4, _KW_SIGNATURE),
)
_AWS_KEY_PREFIXES = (_join("AK", "IA"), _join("AS", "IA"))
_AWS_KEY_RE = re.compile(
    _join(r"(?<![A-Z0-9])(?:", _AWS_KEY_PREFIXES[0], "|", _AWS_KEY_PREFIXES[1], r")[A-Z0-9]{16}(?![A-Z0-9])")
)
_GH_TOKEN_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_])(?:",
        _join("gh", "p_"),
        "|",
        _join("gh", "o_"),
        "|",
        _join("gh", "u_"),
        "|",
        _join("gh", "s_"),
        "|",
        _join("gh", "r_"),
        "|",
        _join("github", "_pat_"),
        r")[A-Za-z0-9_]{12,}"
    )
)

_SENSITIVE_PARAMS = frozenset(
    {
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "api_token",
        "api_key",
        "apikey",
        "x_api_key",
        "x_auth_token",
        "token",
        "secret",
        "client_secret",
        "app_secret",
        "webhook_secret",
        "signing_secret",
        "password",
        "passwd",
        "pwd",
        "pass",
        "passphrase",
        "auth",
        _HDR_AUTH,
        "proxy_authorization",
        _SCHEME_BEARER,
        _SCHEME_BASIC,
        _KW_CREDENTIAL,
        "credentials",
        "private_key",
        "privkey",
        "session",
        "sessionid",
        "session_id",
        "sessid",
        "sid",
        "jsessionid",
        "phpsessid",
        "aspsessionid",
        "cfid",
        "cftoken",
        "cookie",
        "set_cookie",
        "jwt",
        "csrf",
        "csrftoken",
        "csrf_token",
        "xsrf",
        "xsrf_token",
        _KW_SIGNATURE,
        "sig",
        "x_amz_signature",
        "x_amz_security_token",
        "x_amz_credential",
        "x_goog_signature",
        "x_goog_credential",
        "sas",
        "oauth_token",
        "oauth_token_secret",
        "oauth_signature",
        "aws_access_key_id",
        "aws_secret_access_key",
        "aws_session_token",
        "github_token",
        "gh_token",
        "private_token",
        "personal_access_token",
        "secret_key",
        "encryption_key",
        "master_key",
        "license_key",
        "access_key",
        "hmac",
        _KW_RESPONSE,
    }
)
_BARE_SECRET_ASSIGN_PARAMS = frozenset(
    {
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "api_token",
        "api_key",
        "apikey",
        "x_api_key",
        "x_auth_token",
        "client_secret",
        "app_secret",
        "webhook_secret",
        "signing_secret",
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "private_key",
        "privkey",
        "jsessionid",
        "phpsessid",
        "aspsessionid",
        "aws_secret_access_key",
        "aws_session_token",
        "github_token",
        "gh_token",
        "private_token",
        "personal_access_token",
        "oauth_token_secret",
        "oauth_signature",
        "x_amz_signature",
        "x_amz_security_token",
        "x_amz_credential",
        "token",
        "secret",
        _KW_SIGNATURE,
        _KW_CREDENTIAL,
    }
)
_REDIRECT_PARAMS = frozenset(
    {
        "next",
        "next_url",
        "redirect",
        "redirect_uri",
        "redirect_url",
        "return",
        "return_to",
        "callback",
        "continue",
        "goto",
        "dest",
        "url",
    }
)
_QUERY_HINT_KEYS = (
    "token",
    "secret",
    "pass",
    "pwd",
    "auth",
    "bear",
    "bas",
    "cred",
    "priv",
    "sess",
    "sid",
    "cookie",
    "jwt",
    "csrf",
    "xsrf",
    "sig",
    "sas",
    "hmac",
    "key",
    "resp",
    "next",
    "redir",
    "return",
    "callback",
    "continue",
    "goto",
    "dest",
    "url",
    "%",
)
_SPAN_RUN_RE = re.compile(r"[^ \t\r\n\"'<>(){}]+")
_SIMPLE_HOST_RE = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
_BARE_ASSIGN_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])([A-Za-z][A-Za-z0-9_.-]{2,40})=([^\s&,;\"'<>()]+)"
)


def _has_query_hint(raw: str) -> bool:
    cf = raw.casefold()
    for key in _QUERY_HINT_KEYS:
        if key in cf:
            return True
    return False


class CommandError(Exception):
    """External command failed. Raw subprocess output can contain credentials."""


class NotFound(CommandError):
    pass


class BudgetExhausted(CommandError):
    pass


def _strip_ansi_and_controls(text: str) -> str:
    if not text:
        return ""
    if _CTRL_OR_ESC.search(text) is None:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    search = _CTRL_OR_ESC.search
    while i < n:
        match = search(text, i)
        if match is None:
            out.append(text[i:])
            break
        pos = match.start()
        if pos > i:
            out.append(text[i:pos])
        ch = text[pos]
        if ch == "\x1b":
            if pos + 1 >= n:
                break
            nxt = text[pos + 1]
            if nxt == "[":
                i = _skip_csi(text, pos + 2)
            elif nxt in ("]", "P", "X", "^", "_"):
                i = _skip_string_seq(text, pos + 2, allow_bel=(nxt == "]"))
            elif nxt == "/":
                # Preserve '/def' after lone ESC.
                i = pos + 1
            elif nxt in ("(", ")", "*", "+", "#", "%"):
                if pos + 2 < n and "0" <= text[pos + 2] <= "~":
                    i = pos + 3
                else:
                    i = pos + 2
            elif "0" <= nxt <= "~":
                i = pos + 2
            else:
                i = pos + 1
        elif ch == "\x9b":
            i = _skip_csi(text, pos + 1)
        elif ch in ("\x9d", "\x90", "\x98", "\x9e", "\x9f"):
            i = _skip_string_seq(text, pos + 1, allow_bel=(ch == "\x9d"))
        else:
            # Strip C0 (other than \t and \n), DEL, and remaining C1.
            i = pos + 1
    return "".join(out)


def _skip_csi(text: str, start: int) -> int:
    n = len(text)
    j = start
    while j < n and "0" <= text[j] <= "?":
        j += 1
    while j < n and " " <= text[j] <= "/":
        j += 1
    if j >= n:
        return n
    ch = text[j]
    if "@" <= ch <= "~" or ch == "\x18" or ch == "\x1a":
        return j + 1
    # Aborted by ESC, C1 CSI, or other control: leave aborting char for next step.
    return j


def _skip_string_seq(text: str, start: int, *, allow_bel: bool) -> int:
    n = len(text)
    j = start
    while j < n:
        code = ord(text[j])
        if code == 0x1B:
            if j + 1 < n and text[j + 1] == "\\":
                return j + 2
            return j
        if code in (0x9C, 0x18, 0x1A):
            return j + 1
        if allow_bel and code == 0x07:
            return j + 1
        j += 1
    return n


def _scrub_pem_blocks(text: str) -> str:
    if _PEM_BEGIN not in text:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    next_end = -2
    begin_len = len(_PEM_BEGIN)
    end_len = len(_PEM_END)
    while i < n:
        pos = text.find(_PEM_BEGIN, i)
        if pos < 0:
            out.append(text[i:])
            break
        if pos > i:
            out.append(text[i:pos])
        if next_end == -2 or (next_end != -1 and next_end < pos):
            next_end = text.find(_PEM_END, pos + begin_len)
        if next_end != -1:
            eol = text.find("\n", next_end + end_len)
            line_end = n if eol < 0 else eol
            dashes = text.find("-----", next_end + end_len, line_end)
            i = (dashes + 5) if dashes >= 0 else line_end
            out.append(_REDACTED)
            continue
        # Bare BEGIN without matching END: scrub through line and any PEM body lines.
        eol = text.find("\n", pos + begin_len)
        if eol < 0:
            out.append(_REDACTED)
            i = n
            break
        j = eol + 1
        while j < n:
            next_eol = text.find("\n", j)
            line_end = n if next_eol < 0 else next_eol
            stripped = text[j:line_end].strip()
            if not stripped:
                break
            if stripped.startswith(("Proc-Type:", "DEK-Info:")) or _PEM_LINE.fullmatch(stripped):
                j = n if next_eol < 0 else next_eol + 1
            else:
                break
        out.append(_REDACTED)
        i = j if j > eol + 1 else eol
    return "".join(out)


def _skip_quoted_value(text: str, start: int, limit: int) -> int:
    quote = text[start]
    j = start + 1
    while j < limit:
        ch = text[j]
        if ch == "\\" and j + 1 < limit:
            j += 2
            continue
        if ch == quote:
            return j + 1
        j += 1
    return limit


def _scrub_auth_headers(text: str) -> str:
    lower = text.casefold()
    if _HDR_AUTH not in lower:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        match = _AUTH_HDR_RE.search(text, i)
        if match is None:
            out.append(text[i:])
            break
        start = match.end()
        out.append(text[i:start])
        eol = text.find("\n", start)
        line_end = n if eol < 0 else eol
        if start >= line_end:
            i = line_end
            continue
        if text[start] in ('"', "'"):
            q = text[start]
            q_end = _skip_quoted_value(text, start, line_end)
            tail = text[q_end:line_end].lstrip(" \t")
            if q_end < line_end and (not tail or tail[0] in (",", "}", "]")):
                out.append(q + _REDACTED + q)
                i = q_end
                continue
            if q_end == line_end and text[line_end - 1] == q and line_end - start >= 2:
                out.append(q + _REDACTED + q)
                i = line_end
                continue
        raw_val = text[start:line_end]
        if raw_val.strip() == _REDACTED:
            out.append(raw_val)
            i = line_end
            continue
        # Handle RFC 7230 folded continuation lines for multi-part headers.
        val_end = line_end
        val_cf = raw_val.lstrip().casefold()
        is_multi = (
            val_cf.startswith((_SCHEME_DIGEST, _SCHEME_HAWK, _SCHEME_AWS4))
            or raw_val.rstrip().endswith(",")
        )
        while is_multi and val_end < n:
            next_start = val_end + 1
            if next_start >= n or text[next_start] not in (" ", "\t"):
                break
            next_eol = text.find("\n", next_start)
            next_end = n if next_eol < 0 else next_eol
            seg = text[next_start:next_end]
            if "=" not in seg and not seg.rstrip().endswith(","):
                break
            val_end = next_end
            if not seg.rstrip().endswith(","):
                # Keep checking if next line also looks like folded k=v.
                continue
        out.append(_REDACTED)
        i = val_end
    return "".join(out)


def _pct_unquote_bounded(value: str, rounds: int = 4) -> str:
    cur = value
    for _ in range(rounds):
        if "%" not in cur:
            break
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _has_non_25_pct_hex(value: str) -> bool:
    idx = 0
    n = len(value)
    find = value.find
    hex_chars = _PCT_HEX
    while idx < n:
        pos = find("%", idx)
        if pos < 0:
            return False
        j = pos + 1
        while j + 1 < n and value[j] == "2" and value[j + 1] == "5":
            j += 2
        if j + 1 < n and value[j] in hex_chars and value[j + 1] in hex_chars:
            return True
        idx = j
    return False


def _normalize_param_name(name: str) -> str:
    unquoted = _pct_unquote_bounded(name, 4)
    return unquoted.strip().lower().replace("-", "_")


def _is_host_after_at(host_cand: str) -> bool:
    if not host_cand:
        return False
    if host_cand[0] == "[":
        end = host_cand.find("]")
        if end <= 1:
            return False
        rest = host_cand[end + 1 :]
        return not rest or (rest[0] == ":" and rest[1:].isdigit())
    colon = host_cand.rfind(":")
    if colon >= 0:
        port = host_cand[colon + 1 :]
        if port.isdigit() and 1 <= len(port) <= 5 and colon > 0:
            return True
    if "." in host_cand:
        return _SIMPLE_HOST_RE.fullmatch(host_cand) is not None
    return host_cand.lower() == "localhost"


def _scrub_matrix_params(segment: str) -> str:
    if ";" not in segment or "=" not in segment:
        return segment
    parts = segment.split(";")
    changed = False
    for idx in range(1, len(parts)):
        part = parts[idx]
        slash = part.find("/")
        tail = part[slash:] if slash >= 0 else ""
        head = part[:slash] if slash >= 0 else part
        eq = head.find("=")
        if eq <= 0:
            continue
        raw_name = head[:eq]
        raw_val = head[eq + 1 :]
        if raw_val == _REDACTED:
            continue
        norm = _normalize_param_name(raw_name)
        if norm in _SENSITIVE_PARAMS:
            parts[idx] = f"{raw_name}={_REDACTED}{tail}"
            changed = True
    return ";".join(parts) if changed else segment


def _contains_standalone_auth(text: str) -> bool:
    cf = text.casefold()
    if (_SCHEME_BEARER in cf or _SCHEME_BASIC in cf) and _BEARER_BASIC_RE.search(text):
        return True
    for scheme, kw in _STANDALONE_KEYWORDS:
        if scheme in cf and kw in cf:
            pos = cf.find(scheme)
            eol = cf.find("\n", pos)
            line_end = len(cf) if eol < 0 else eol
            if kw in cf[pos:line_end]:
                return True
    return False


def _has_scheme_rel_creds(value: str) -> bool:
    if "//" not in value or "@" not in value:
        return False
    n = len(value)
    idx = 0
    if value.startswith("//"):
        st = 2
    else:
        pos = value.find("=//", idx)
        if pos < 0:
            return False
        st = pos + 3
    while st < n:
        end = n
        for sep in ("?", "#", "&"):
            sp = value.find(sep, st)
            if 0 <= sp < end:
                end = sp
        auth_part = value[st:end]
        if "@" in auth_part and (
            _scrub_url_segment(
                auth_part, has_scheme=True, allow_redirect=False, check_encoded=False
            )
            != auth_part
        ):
            return True
        if end >= n:
            break
        pos = value.find("=//", end)
        if pos < 0:
            break
        st = pos + 3
    return False


def _value_contains_secret_after_unquote(value: str) -> bool:
    if not value or value == _REDACTED:
        return False
    unq = _pct_unquote_bounded(value, 4) if _has_non_25_pct_hex(value) else value
    if "://" in unq and "@" in unq:
        return True
    if _has_scheme_rel_creds(unq):
        return True
    if "?" in unq or "#" in unq or ";" in unq:
        scrubbed = _scrub_url_segment(unq, has_scheme=False, allow_redirect=False)
        if scrubbed != unq:
            return True
    if _AUTH_HDR_RE.search(unq) or _contains_standalone_auth(unq):
        return True
    return False


def _scrub_kv_stream(raw: str, *, allow_redirect: bool) -> str:
    if not raw or "=" not in raw:
        return raw
    if not _has_query_hint(raw) and not ("//" in raw and "@" in raw):
        return raw
    parts = raw.split("&")
    changed = False
    for idx, pair in enumerate(parts):
        if ";" in pair:
            scrubbed_pair = _scrub_matrix_params(pair)
            if scrubbed_pair != pair:
                pair = scrubbed_pair
                parts[idx] = pair
                changed = True
        eq = pair.find("=")
        if eq <= 0:
            continue
        raw_key = pair[:eq]
        raw_val = pair[eq + 1 :]
        if raw_val == _REDACTED or not raw_val:
            continue
        norm = _normalize_param_name(raw_key)
        if norm in _SENSITIVE_PARAMS:
            parts[idx] = f"{raw_key}={_REDACTED}"
            changed = True
        elif allow_redirect and norm in _REDIRECT_PARAMS:
            if _value_contains_secret_after_unquote(raw_val):
                parts[idx] = f"{raw_key}={_REDACTED}"
                changed = True
        elif raw_val.startswith("//") and "@" in raw_val:
            if (
                _value_contains_secret_after_unquote(raw_val)
                if allow_redirect
                else _has_scheme_rel_creds(raw_val)
            ):
                parts[idx] = f"{raw_key}={_REDACTED}"
                changed = True
        elif "%" in raw_val and _has_non_25_pct_hex(raw_val):
            unq = _pct_unquote_bounded(raw_val, 4)
            if unq != raw_val and _value_contains_secret_after_unquote(unq):
                parts[idx] = f"{raw_key}={_REDACTED}"
                changed = True
    return "&".join(parts) if changed else raw


def _find_earliest_marker(cf: str, markers: tuple[str, ...], start: int, end: int | None = None) -> tuple[int, int]:
    best = -1
    best_len = 0
    limit = len(cf) if end is None else end
    for m in markers:
        p = cf.find(m, start, limit)
        if p >= 0 and (best < 0 or p < best):
            best = p
            best_len = len(m)
    return best, best_len


def _scrub_encoded_qf(segment: str) -> str:
    if "%" not in segment or not _has_non_25_pct_hex(segment):
        return segment
    unq = _pct_unquote_bounded(segment, 4)
    if unq == segment:
        return segment
    if (
        "?" not in unq
        and "#" not in unq
        and ";" not in unq
        and "://" not in unq
        and "@" not in unq
    ):
        return segment
    scrubbed_unq = _scrub_url_segment(unq, has_scheme=False, allow_redirect=True, check_encoded=False)
    if scrubbed_unq == unq:
        return segment
    cf = segment.casefold()
    eq_markers = ("%2525253d", "%25253d", "%253d", "%3d", "=")
    sep_markers = (
        "%25252523",
        "%252523",
        "%2523",
        "%23",
        "#",
        "%2525253f",
        "%25253f",
        "%253f",
        "%3f",
        "?",
    )
    amp_markers = ("%25252526", "%252526", "%2526", "%26", "&")
    earliest_sep, sep_len = _find_earliest_marker(cf, sep_markers, 0)
    if earliest_sep >= 0:
        # Walk encoded '&'-separated pairs linearly, redacting every secret pair.
        cursor = earliest_sep + sep_len
        n = len(segment)
        out: list[str] = [segment[:cursor]]
        changed = False
        while cursor < n:
            amp_pos, amp_len = _find_earliest_marker(cf, amp_markers, cursor)
            pair_end = n if amp_pos < 0 else amp_pos
            eq_pos, eq_len = _find_earliest_marker(cf, eq_markers, cursor, pair_end)
            if eq_pos > cursor:
                raw_key = segment[cursor:eq_pos]
                raw_val = segment[eq_pos + eq_len : pair_end]
                norm = _normalize_param_name(raw_key)
                if raw_val and raw_val != _REDACTED and (
                    norm in _SENSITIVE_PARAMS
                    or (norm in _REDIRECT_PARAMS and _value_contains_secret_after_unquote(raw_val))
                    or _value_contains_secret_after_unquote(raw_val)
                ):
                    out.append(segment[cursor : eq_pos + eq_len])
                    out.append(_REDACTED)
                    changed = True
                else:
                    out.append(segment[cursor:pair_end])
            else:
                out.append(segment[cursor:pair_end])
            if amp_pos < 0:
                break
            out.append(segment[amp_pos : amp_pos + amp_len])
            cursor = amp_pos + amp_len
        if changed:
            candidate = "".join(out)
            re_unq = _pct_unquote_bounded(candidate, 4)
            if _scrub_url_segment(re_unq, has_scheme=False, allow_redirect=True, check_encoded=False) == re_unq:
                return candidate
        return segment[:earliest_sep] + _REDACTED
    return _REDACTED


def _scrub_query_and_fragment(rest: str, *, allow_redirect: bool) -> str:
    if "?" not in rest and "#" not in rest:
        return _scrub_matrix_params(rest)
    # Split off first '?' or '#' linearly and scrub each segment.
    q_pos = rest.find("?")
    h_pos = rest.find("#")
    if q_pos >= 0 and (h_pos < 0 or q_pos < h_pos):
        path = _scrub_matrix_params(rest[:q_pos])
        if h_pos > q_pos:
            query = _scrub_kv_stream(rest[q_pos + 1 : h_pos], allow_redirect=allow_redirect)
            frag = _scrub_kv_stream(rest[h_pos + 1 :], allow_redirect=allow_redirect)
            return f"{path}?{query}#{frag}"
        query = _scrub_kv_stream(rest[q_pos + 1 :], allow_redirect=allow_redirect)
        return f"{path}?{query}"
    path = _scrub_matrix_params(rest[:h_pos])
    frag = _scrub_kv_stream(rest[h_pos + 1 :], allow_redirect=allow_redirect)
    return f"{path}#{frag}"


def _scrub_url_segment(
    segment: str,
    *,
    has_scheme: bool,
    allow_redirect: bool = True,
    check_encoded: bool = True,
) -> str:
    if not segment:
        return segment
    prefix = ""
    body = segment
    if has_scheme:
        sep = segment.find("://")
        if sep >= 0:
            scheme = segment[:sep]
            if (
                scheme.lower() not in _STD_URL_SCHEMES
                and segment[sep + 3 : sep + 4] == "@"
            ):
                # Handles 'usr://@example.test' by scrubbing 'usr://'.
                prefix = ""
                body = f"{_REDACTED}{segment[sep + 3 :]}"
            else:
                prefix = segment[: sep + 3]
                body = segment[sep + 3 :]

    # Authority scan stops at '?' or '#', leaving query/fragment for dedicated scrubber.
    has_q = "?" in body
    has_h = "#" in body
    if has_q or has_h:
        q_pos = body.find("?") if has_q else -1
        h_pos = body.find("#") if has_h else -1
        if q_pos >= 0 and (h_pos < 0 or q_pos < h_pos):
            auth_scan_end = q_pos
        else:
            auth_scan_end = h_pos
        auth_view = body[:auth_scan_end]
        tail_part = body[auth_scan_end:]
    else:
        auth_view = body
        tail_part = ""

    if "@" in auth_view:
        first_slash = auth_view.find("/")
        # Find the last '@' in auth_view that targets a host (scans past '/').
        chosen_at = -1
        pos = len(auth_view)
        rfind = auth_view.rfind
        find = auth_view.find
        while pos > 0:
            at = rfind("@", 0, pos)
            if at < 0:
                break
            after = at + 1
            next_slash = find("/", after)
            stop = next_slash if next_slash >= 0 else len(auth_view)
            host_cand = auth_view[after:stop]
            if ";" in host_cand:
                host_cand = host_cand.split(";", 1)[0]
            if "," in host_cand:
                host_cand = host_cand.split(",", 1)[0]
            in_scheme_authority = has_scheme and (first_slash < 0 or at < first_slash)
            if _is_host_after_at(host_cand) or (in_scheme_authority and bool(host_cand)):
                if at > 0:
                    chosen_at = at
                    break
            pos = at
        if chosen_at > 0:
            userinfo = auth_view[:chosen_at]
            if userinfo != _REDACTED:
                auth_view = f"{_REDACTED}{auth_view[chosen_at:]}"
            body = auth_view + tail_part if tail_part else auth_view

    if has_q or has_h or ";" in body:
        body = _scrub_query_and_fragment(body, allow_redirect=allow_redirect)
    if check_encoded and "%" in body:
        body = _scrub_encoded_qf(body)
    return prefix + body if prefix else body


def _split_scheme_segments(span: str) -> list[tuple[int, int, bool]]:
    if "://" not in span:
        return [(0, len(span), False)]
    n = len(span)
    starts: list[int] = []
    idx = 0
    prev_cut = 0
    find = span.find
    scheme_chars = _SCHEME_CHARS
    nested_prev = _NESTED_SCHEME_PREV
    while idx < n:
        colon = find("://", idx)
        if colon < 0:
            break
        s = colon
        while s > prev_cut and span[s - 1] in scheme_chars:
            s -= 1
        if s < colon and span[s].isascii() and span[s].isalpha():
            if not starts:
                is_valid = True
            else:
                prev_ch = span[s - 1] if s > 0 else ""
                is_valid = (prev_ch in nested_prev) or (
                    prev_ch == ":" and "/" in span[starts[-1] : s]
                )
            if is_valid:
                starts.append(s)
                prev_cut = colon + 3
        idx = colon + 3
    if not starts:
        return [(0, n, False)]
    segments: list[tuple[int, int, bool]] = []
    if starts[0] > 0:
        segments.append((0, starts[0], False))
    last_idx = len(starts) - 1
    for k, st in enumerate(starts):
        end = starts[k + 1] if k < last_idx else n
        segments.append((st, end, True))
    return segments


def _scrub_url_spans(text: str) -> str:
    if (
        "@" not in text
        and "?" not in text
        and "#" not in text
        and ";" not in text
        and "://" not in text
        and "%" not in text
    ):
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    search = _SPAN_RUN_RE.search
    while i < n:
        match = search(text, i)
        if match is None:
            out.append(text[i:])
            break
        ms, me = match.start(), match.end()
        if ms > i:
            out.append(text[i:ms])
        span = text[ms:me]
        if (
            "@" not in span
            and "?" not in span
            and "#" not in span
            and ";" not in span
            and "://" not in span
            and "%" not in span
        ):
            out.append(span)
        elif "://" not in span:
            out.append(_scrub_url_segment(span, has_scheme=False))
        else:
            for s_start, s_end, has_scheme in _split_scheme_segments(span):
                out.append(_scrub_url_segment(span[s_start:s_end], has_scheme=has_scheme))
        i = me
    return "".join(out)


def _scrub_multipart_scheme_line(text: str, scheme: str, keyword: str, required_kw: str = "") -> str:
    cf = text.casefold()
    if scheme not in cf or keyword not in cf:
        return text
    if required_kw and required_kw not in cf:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    s_len = len(scheme)
    while i < n:
        pos = cf.find(scheme, i)
        if pos < 0:
            out.append(text[i:])
            break
        if pos > 0 and (cf[pos - 1].isalnum() or cf[pos - 1] in ("_", "-")):
            out.append(text[i : pos + s_len])
            i = pos + s_len
            continue
        after_scheme = pos + s_len
        if after_scheme >= n or cf[after_scheme] not in (" ", "\t"):
            out.append(text[i:after_scheme])
            i = after_scheme
            continue
        eol = cf.find("\n", after_scheme)
        line_end = n if eol < 0 else eol
        line_slice = cf[after_scheme:line_end]
        if keyword in line_slice and (not required_kw or required_kw in line_slice):
            val_start = after_scheme
            while val_start < line_end and text[val_start] in (" ", "\t"):
                val_start += 1
            out.append(text[i:val_start])
            out.append(_REDACTED)
            i = line_end
        else:
            # Skip to end of line when keyword is absent to stay O(N).
            out.append(text[i:line_end])
            i = line_end
    return "".join(out)


def _scrub_standalone_auth(text: str) -> str:
    cf = text.casefold()
    if _SCHEME_BEARER in cf or _SCHEME_BASIC in cf:
        text = _BEARER_BASIC_RE.sub(
            lambda m: _replace_standalone_auth(m.group(0)), text
        )
        cf = text.casefold()
    if _SCHEME_DIGEST in cf and _KW_RESPONSE in cf:
        text = _scrub_multipart_scheme_line(text, _SCHEME_DIGEST, _KW_RESPONSE)
        cf = text.casefold()
    if _SCHEME_HAWK in cf and "mac=" in cf:
        text = _scrub_multipart_scheme_line(text, _SCHEME_HAWK, "mac=")
        cf = text.casefold()
    if _SCHEME_AWS4 in cf and _KW_SIGNATURE + "=" in cf and _KW_CREDENTIAL + "=" in cf:
        text = _scrub_multipart_scheme_line(text, _SCHEME_AWS4, _KW_SIGNATURE + "=", _KW_CREDENTIAL + "=")
    if _AWS_KEY_PREFIXES[0] in text or _AWS_KEY_PREFIXES[1] in text:
        text = _AWS_KEY_RE.sub(_REDACTED, text)
    if (
        _join("gh", "p_") in text
        or _join("gh", "o_") in text
        or _join("gh", "u_") in text
        or _join("gh", "s_") in text
        or _join("gh", "r_") in text
        or _join("github", "_pat_") in text
    ):
        text = _GH_TOKEN_RE.sub(_REDACTED, text)
    if "=" in text and _has_query_hint(text):
        text = _BARE_ASSIGN_RE.sub(
            lambda m: (
                f"{m.group(1)}={_REDACTED}"
                if m.group(2) != _REDACTED
                and m.group(1).lower().replace("-", "_") in _BARE_SECRET_ASSIGN_PARAMS
                else m.group(0)
            ),
            text,
        )
    return text


def _replace_standalone_auth(raw: str) -> str:
    parts = raw.split(None, 1)
    if len(parts) < 2:
        return raw
    scheme, rest = parts
    if rest.strip() == _REDACTED:
        return raw
    return f"{scheme} {_REDACTED}"


def _sanitize_text(text: str) -> str:
    if type(text) is not str:
        return _REDACTED
    cleaned = _strip_ansi_and_controls(text)
    cleaned = _scrub_pem_blocks(cleaned)
    cleaned = _scrub_auth_headers(cleaned)
    cleaned = _scrub_url_spans(cleaned)
    cleaned = _scrub_standalone_auth(cleaned)
    return cleaned


def _split_lines_strict(text: str) -> list[str]:
    if not text:
        return []
    lines = text.split("\n")
    if lines[-1] == "":
        lines.pop()
    return [line[:-1] if line.endswith("\r") else line for line in lines]


def _is_http_404_stderr(stderr: str) -> bool:
    if type(stderr) is not str:
        return False
    trimmed = stderr.rstrip()
    if "\n" in trimmed or "\r" in trimmed:
        return False
    prefix = "gh: "
    suffix = " (HTTP 404)"
    return (
        trimmed.startswith(prefix)
        and trimmed.endswith(suffix)
        and len(trimmed) > len(prefix) + len(suffix)
    )


def _after_json_value(stack: list[int]) -> int:
    return stack[-1] if stack else _S_DONE


def _scan_json_string(text: str, start: int, *, max_escapes: int, escape_count: list[int]) -> int:
    n = len(text)
    i = start + 1
    while i < n:
        plain = _JSON_STR_PLAIN.match(text, i)
        if plain is not None:
            i = plain.end()
            if i >= n:
                break
        ch = text[i]
        if ch == '"':
            return i + 1
        if ch == "\\":
            escape_count[0] += 1
            if escape_count[0] > max_escapes:
                raise ValueError("JSON escape limit exceeded")
            if i + 1 >= n:
                raise ValueError("unterminated JSON escape")
            esc = text[i + 1]
            if esc in _JSON_SIMPLE_ESCAPES:
                i += 2
                continue
            if esc == "u":
                if i + 6 > n:
                    raise ValueError("truncated unicode escape in JSON")
                hex_part = text[i + 2 : i + 6]
                if any(h not in _JSON_HEX4 for h in hex_part):
                    raise ValueError("invalid unicode escape in JSON")
                code = int(hex_part, 16)
                if 0xDC00 <= code <= 0xDFFF:
                    raise ValueError("lone low surrogate in JSON")
                if 0xD800 <= code <= 0xDBFF:
                    if i + 12 > n or text[i + 6 : i + 8] != "\\u":
                        raise ValueError("lone high surrogate in JSON")
                    low_hex = text[i + 8 : i + 12]
                    if any(h not in _JSON_HEX4 for h in low_hex):
                        raise ValueError("invalid surrogate pair in JSON")
                    low_code = int(low_hex, 16)
                    if not (0xDC00 <= low_code <= 0xDFFF):
                        raise ValueError("unpaired high surrogate in JSON")
                    i += 12
                    continue
                i += 6
                continue
            raise ValueError("invalid escape sequence in JSON")
        code = ord(ch)
        if code < 0x20:
            raise ValueError("unescaped control character in JSON string")
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("lone surrogate in JSON string")
        i += 1
    raise ValueError("unterminated JSON string")


def _scan_json_number(text: str, start: int, *, max_digits: int) -> int:
    n = len(text)
    i = start
    if i < n and text[i] == "-":
        i += 1
    if i >= n:
        raise ValueError("incomplete JSON number")
    digits = 0
    if text[i] == "0":
        i += 1
        digits += 1
        if i < n and "0" <= text[i] <= "9":
            raise ValueError("leading zero in JSON number")
    elif "1" <= text[i] <= "9":
        m = _JSON_DIGITS.match(text, i)
        if m is None:
            raise ValueError("invalid JSON number")
        digits += m.end() - i
        i = m.end()
    else:
        raise ValueError("invalid JSON number")
    if digits > max_digits:
        raise ValueError("JSON number digit limit exceeded")
    if i < n and text[i] == ".":
        i += 1
        m = _JSON_DIGITS.match(text, i)
        if m is None:
            raise ValueError("incomplete JSON fraction")
        digits += m.end() - i
        i = m.end()
        if digits > max_digits:
            raise ValueError("JSON number digit limit exceeded")
    if i < n and text[i] in ("e", "E"):
        i += 1
        if i < n and text[i] in ("+", "-"):
            i += 1
        m = _JSON_DIGITS.match(text, i)
        if m is None:
            raise ValueError("incomplete JSON exponent")
        digits += m.end() - i
        i = m.end()
        if digits > max_digits:
            raise ValueError("JSON number digit limit exceeded")
    return i


def _validate_json_text(
    text: str,
    *,
    max_chars: int = _JSON_MAX_CHARS,
    max_depth: int = _JSON_MAX_DEPTH,
    max_nodes: int = _JSON_MAX_NODES,
    max_digits: int = _JSON_MAX_DIGITS,
    max_escapes: int = _JSON_MAX_ESCAPES,
) -> None:
    if type(text) is not str:
        raise ValueError("JSON input must be a plain str")
    n = len(text)
    if n > max_chars:
        raise ValueError("JSON payload exceeds size limit")
    stack: list[int] = []
    state = _S_VALUE
    nodes = 0
    escapes = [0]
    i = 0
    while True:
        ws = _JSON_WS.match(text, i)
        if ws is not None:
            i = ws.end()
        if i >= n:
            break
        ch = text[i]
        if state == _S_OBJ_FIRST or state == _S_OBJ_KEY:
            if state == _S_OBJ_FIRST and ch == "}":
                stack.pop()
                i += 1
                state = _after_json_value(stack)
                continue
            if ch != '"':
                raise ValueError("expected JSON object key")
            i = _scan_json_string(text, i, max_escapes=max_escapes, escape_count=escapes)
            state = _S_OBJ_COLON
            continue
        if state == _S_OBJ_COLON:
            if ch != ":":
                raise ValueError("expected colon in JSON object")
            i += 1
            state = _S_OBJ_VAL
            continue
        if state == _S_ARR_AFTER:
            if ch == ",":
                i += 1
                state = _S_ARR_VAL
                continue
            if ch == "]":
                stack.pop()
                i += 1
                state = _after_json_value(stack)
                continue
            raise ValueError("expected comma or closing bracket in JSON array")
        if state == _S_OBJ_AFTER:
            if ch == ",":
                i += 1
                state = _S_OBJ_KEY
                continue
            if ch == "}":
                stack.pop()
                i += 1
                state = _after_json_value(stack)
                continue
            raise ValueError("expected comma or closing brace in JSON object")
        if state == _S_DONE:
            raise ValueError("trailing content after JSON value")
        if state == _S_ARR_FIRST and ch == "]":
            stack.pop()
            i += 1
            state = _after_json_value(stack)
            continue
        nodes += 1
        if nodes > max_nodes:
            raise ValueError("JSON node limit exceeded")
        if ch == "{":
            if len(stack) >= max_depth:
                raise ValueError("JSON nesting depth exceeded")
            stack.append(_S_OBJ_AFTER)
            i += 1
            state = _S_OBJ_FIRST
        elif ch == "[":
            if len(stack) >= max_depth:
                raise ValueError("JSON nesting depth exceeded")
            stack.append(_S_ARR_AFTER)
            i += 1
            state = _S_ARR_FIRST
        elif ch == '"':
            i = _scan_json_string(text, i, max_escapes=max_escapes, escape_count=escapes)
            state = _after_json_value(stack)
        elif ch == "t" and text.startswith("true", i):
            i += 4
            state = _after_json_value(stack)
        elif ch == "f" and text.startswith("false", i):
            i += 5
            state = _after_json_value(stack)
        elif ch == "n" and text.startswith("null", i):
            i += 4
            state = _after_json_value(stack)
        elif ch == "-" or "0" <= ch <= "9":
            i = _scan_json_number(text, i, max_digits=max_digits)
            state = _after_json_value(stack)
        else:
            raise ValueError("invalid JSON token")
    if stack or state != _S_DONE:
        raise ValueError("incomplete JSON value")


def _no_dup_object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate key in JSON object")
        obj[key] = value
    return obj


def _reject_json_constant(token: str) -> None:
    raise ValueError(f"disallowed JSON constant: {token}")


def _parse_json_float(raw: str) -> float:
    if len(raw) > _JSON_MAX_DIGITS + 8:
        raise ValueError("JSON float token too long")
    val = float(raw)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON float")
    return val


def _parse_json_int(raw: str) -> int:
    digits = raw[1:] if raw.startswith("-") else raw
    if len(digits) > _JSON_MAX_DIGITS:
        raise ValueError("JSON integer digit limit exceeded")
    return int(raw)


def _parse_json(
    text: str,
    *,
    max_chars: int = _JSON_MAX_CHARS,
    max_depth: int = _JSON_MAX_DEPTH,
    max_nodes: int = _JSON_MAX_NODES,
    max_digits: int = _JSON_MAX_DIGITS,
    max_escapes: int = _JSON_MAX_ESCAPES,
) -> object:
    _validate_json_text(
        text,
        max_chars=max_chars,
        max_depth=max_depth,
        max_nodes=max_nodes,
        max_digits=max_digits,
        max_escapes=max_escapes,
    )
    return json.loads(
        text,
        strict=True,
        object_pairs_hook=_no_dup_object_pairs,
        parse_constant=_reject_json_constant,
        parse_float=_parse_json_float,
        parse_int=_parse_json_int,
    )


def _validate_timeout(timeout: int | float, *, max_timeout: float = _MAX_TIMEOUT_SECONDS) -> float:
    if type(timeout) is int:
        try:
            value = float(timeout)
        except OverflowError as exc:
            raise ValueError("timeout out of range") from exc
    elif type(timeout) is float:
        value = timeout
    else:
        raise ValueError("timeout must be a plain int or float")
    if not math.isfinite(value) or value <= 0.0 or value > max_timeout:
        raise ValueError("timeout must be finite and positive")
    return value


_DISALLOWED_CTRL_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


def _validate_has_no_ctrl(value: str, label: str) -> None:
    for ch in value:
        if unicodedata.category(ch) in _DISALLOWED_CTRL_CATEGORIES:
            raise CommandError(f"invalid {label}")


def _validated_home() -> Path:
    if "HOME" in os.environ:
        raw = os.environ["HOME"]
        if type(raw) is not str or not raw or not raw.startswith("/"):
            raise CommandError("invalid HOME environment variable")
        _validate_has_no_ctrl(raw, "HOME environment variable")
        if ".." in raw.split("/"):
            raise CommandError("invalid HOME environment variable")
        return Path(raw)
    pw_dir = pwd.getpwuid(os.getuid()).pw_dir
    if type(pw_dir) is not str or not pw_dir or not pw_dir.startswith("/"):
        raise CommandError("invalid home directory fallback")
    _validate_has_no_ctrl(pw_dir, "home directory fallback")
    if ".." in pw_dir.split("/"):
        raise CommandError("invalid home directory fallback")
    return Path(pw_dir)


def _validated_env_binary(name: str, default: str) -> str:
    if name not in os.environ:
        return default
    raw = os.environ[name]
    if type(raw) is not str or not raw or len(raw) > _MAX_ENV_LEN:
        raise CommandError(f"invalid {name} environment variable")
    _validate_has_no_ctrl(raw, f"{name} environment variable")
    if not raw.strip() or raw.startswith("-"):
        raise CommandError(f"invalid {name} environment variable")
    if "/" in raw:
        if not raw.startswith("/") or ".." in raw.split("/"):
            raise CommandError(f"invalid {name} environment variable")
    elif raw in (".", ".."):
        raise CommandError(f"invalid {name} environment variable")
    return raw


def _validated_env_map(env: dict[str, str] | os._Environ[str] | None) -> dict[str, str]:
    source = os.environ if env is None else env
    if env is not None and type(env) is not dict:
        raise ValueError("environment must be a plain dict")
    clean: dict[str, str] = {}
    for key, value in source.items():
        if type(key) is not str or type(value) is not str:
            raise ValueError("environment keys and values must be plain str")
        if not key or "\x00" in key or "=" in key or "\x00" in value:
            raise ValueError("invalid character in environment entry")
        clean[key] = value
    return clean


def _validate_https_url(
    url: str,
    *,
    allowed_hosts: frozenset[str] = frozenset({"github.com"}),
    allow_query: bool = False,
) -> str:
    if type(url) is not str or not url or len(url) > _MAX_URL_LEN:
        raise CommandError("invalid remote URL")
    for ch in url:
        code = ord(ch)
        if code <= 0x20 or code == 0x7F or 0x80 <= code <= 0x9F or 0xD800 <= code <= 0xDFFF or ch == "\\":
            raise CommandError("invalid remote URL")
    parsed = urlsplit(url)
    if parsed.scheme != "https":
        raise CommandError("remote URL must use https")
    if parsed.username is not None or parsed.password is not None:
        raise CommandError("remote URL must not include credentials")
    if parsed.hostname not in allowed_hosts:
        raise CommandError("remote URL host not allowed")
    if parsed.port is not None and parsed.port != 443:
        raise CommandError("remote URL port not allowed")
    if parsed.fragment:
        raise CommandError("remote URL must not include a fragment")
    if not allow_query and parsed.query:
        raise CommandError("remote URL must not include a query string")
    return url


def _validate_api_endpoint(endpoint: str) -> str:
    if type(endpoint) is not str or not endpoint or len(endpoint) > _MAX_ENDPOINT_LEN:
        raise CommandError("invalid GitHub API endpoint")
    for ch in endpoint:
        code = ord(ch)
        if code <= 0x20 or code == 0x7F or 0x80 <= code <= 0x9F or 0xD800 <= code <= 0xDFFF or ch == "\\":
            raise CommandError("invalid GitHub API endpoint")
    if endpoint.startswith("/") or "://" in endpoint or "#" in endpoint:
        raise CommandError("invalid GitHub API endpoint")
    path_part = endpoint.split("?", 1)[0]
    if "@" in path_part or ".." in path_part.split("/"):
        raise CommandError("invalid GitHub API endpoint")
    return endpoint


def _validate_entry_name(name: str) -> None:
    if type(name) is not str or not name or name in (".", "..") or "/" in name or "\x00" in name:
        raise ValueError("invalid directory entry name")


def _fsync_dir_fd(dir_fd: int) -> None:
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in _SAFE_FSYNC_ERRNOS:
            raise


def _open_darwin_root_alias(root_fd: int, part: str) -> int:
    if part not in _DARWIN_ROOT_ALIASES:
        raise OSError(errno.ELOOP, f"symlink not allowed: {part}")
    info = os.lstat(part, dir_fd=root_fd)
    if not stat.S_ISLNK(info.st_mode) or info.st_uid != 0:
        raise OSError(errno.ELOOP, f"untrusted root alias: {part}")
    target = os.readlink(part, dir_fd=root_fd)
    if target not in (f"private/{part}", f"/private/{part}"):
        raise OSError(errno.ELOOP, f"unexpected root alias target: {part}")
    priv_fd = os.open("private", _DIR_OPEN_FLAGS, dir_fd=root_fd)
    try:
        priv_st = os.fstat(priv_fd)
        if (
            not stat.S_ISDIR(priv_st.st_mode)
            or priv_st.st_uid != 0
            or (priv_st.st_mode & 0o022) != 0
        ):
            raise OSError(errno.EPERM, "untrusted /private directory")
        part_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=priv_fd)
    finally:
        os.close(priv_fd)
    try:
        part_st = os.fstat(part_fd)
        if not stat.S_ISDIR(part_st.st_mode) or part_st.st_uid != 0:
            raise OSError(errno.EPERM, f"untrusted /private/{part} directory")
        if part == "tmp":
            if stat.S_IMODE(part_st.st_mode) != 0o1777:
                raise OSError(errno.EPERM, "unexpected mode on /private/tmp")
        elif (part_st.st_mode & 0o022) != 0:
            raise OSError(errno.EPERM, f"writable /private/{part} directory")
        return part_fd
    except BaseException:
        os.close(part_fd)
        raise


def _open_dir_walk(
    directory: Path,
    *,
    create: bool = False,
    mode: int = 0o700,
    parents: bool = False,
) -> int:
    raw = os.fspath(directory)
    if type(raw) is not str or not raw or "\x00" in raw:
        raise ValueError("invalid directory path")
    is_abs = raw.startswith("/")
    parts = [p for p in raw.split("/") if p and p != "."]
    for p in parts:
        if p == "..":
            raise OSError(errno.EINVAL, "parent traversal not allowed")
    cur_fd = os.open("/" if is_abs else ".", _DIR_OPEN_FLAGS)
    at_root = is_abs
    try:
        for idx, part in enumerate(parts):
            is_last = idx == len(parts) - 1
            try:
                next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP and sys.platform == "darwin" and at_root and part in _DARWIN_ROOT_ALIASES:
                    next_fd = _open_darwin_root_alias(cur_fd, part)
                elif exc.errno == errno.ENOENT and create and (parents or is_last):
                    try:
                        os.mkdir(part, mode=mode, dir_fd=cur_fd)
                    except FileExistsError:
                        pass
                    _fsync_dir_fd(cur_fd)
                    next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
                else:
                    raise
            if not stat.S_ISDIR(os.fstat(next_fd).st_mode):
                os.close(next_fd)
                raise OSError(errno.ENOTDIR, f"not a directory: {part}")
            os.close(cur_fd)
            cur_fd = next_fd
            at_root = False
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _ensure_dir(directory: Path, *, mode: int = 0o700, parents: bool = False) -> None:
    dir_fd = _open_dir_walk(directory, create=True, mode=mode, parents=parents)
    os.close(dir_fd)


def _safe_unlink_in_dir(
    dir_fd: int,
    name: str,
    *,
    expected_dev_ino: tuple[int, int] | None = None,
) -> None:
    _validate_entry_name(name)
    try:
        info = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        return
    if not stat.S_ISREG(info.st_mode):
        raise OSError(errno.ELOOP if stat.S_ISLNK(info.st_mode) else errno.EISDIR, "refusing non-regular unlink")
    if expected_dev_ino is not None and (info.st_dev, info.st_ino) != expected_dev_ino:
        return
    try:
        os.unlink(name, dir_fd=dir_fd)
    except FileNotFoundError:
        pass


def _read_file_text_nofollow(
    path: Path,
    *,
    max_bytes: int = _JSON_MAX_CHARS,
    missing_ok: bool = False,
) -> str | None:
    _validate_entry_name(path.name)
    try:
        dir_fd = _open_dir_walk(path.parent, create=False)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise
    try:
        try:
            fd = os.open(
                path.name,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                dir_fd=dir_fd,
            )
        except FileNotFoundError:
            if missing_ok:
                return None
            raise
    finally:
        os.close(dir_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(errno.EINVAL, "expected regular file")
        if info.st_size > max_bytes:
            raise ValueError("file exceeds size limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("file exceeds size limit")
            chunks.append(chunk)
    finally:
        os.close(fd)
    return b"".join(chunks).decode("utf-8")


def _terminate_process_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        proc.wait()


def run(argv, *, env=None, codes=(0,), timeout=45, max_bytes=_SUBPROCESS_MAX_BYTES):
    if type(argv) not in (list, tuple) or not argv:
        raise ValueError("command argv must be a non-empty list or tuple")
    for item in argv:
        if type(item) is not str or "\x00" in item:
            raise ValueError("command argv entries must be plain str without NUL")
    if not argv[0]:
        raise ValueError("command binary must be non-empty")
    validated_timeout = _validate_timeout(timeout)
    if type(max_bytes) is not int or max_bytes < 1 or max_bytes > _SUBPROCESS_MAX_BYTES:
        raise ValueError("max_bytes out of range")
    valid_codes = []
    for code in codes:
        if type(code) is not int:
            raise ValueError("exit codes must be plain int")
        valid_codes.append(code)
    child_env = None if env is None else _validated_env_map(env)
    label = _sanitize_text(Path(argv[0]).name)
    deadline = time.monotonic() + validated_timeout
    try:
        proc = subprocess.Popen(
            list(argv),
            env=child_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            close_fds=True,
            start_new_session=True,
        )
    except OSError as exc:
        raise CommandError(f"{label} could not run or timed out") from exc
    if proc.stdout is None or proc.stderr is None:
        _terminate_process_group(proc)
        raise CommandError(f"{label} pipes unavailable")
    stdout_pipe = proc.stdout
    stderr_pipe = proc.stderr
    sel = selectors.DefaultSelector()
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    total_bytes = 0
    try:
        os.set_blocking(stdout_pipe.fileno(), False)
        os.set_blocking(stderr_pipe.fileno(), False)
        sel.register(stdout_pipe, selectors.EVENT_READ, data=out_chunks)
        sel.register(stderr_pipe, selectors.EVENT_READ, data=err_chunks)
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                _terminate_process_group(proc)
                raise CommandError(f"{label} could not run or timed out")
            events = sel.select(timeout=min(remaining, 0.25))
            for key, _ in events:
                try:
                    chunk = os.read(key.fd, min(65536, max_bytes - total_bytes + 1))
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    _terminate_process_group(proc)
                    raise CommandError(f"{label} output exceeded limit")
                key.data.append(chunk)
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            _terminate_process_group(proc)
            raise CommandError(f"{label} could not run or timed out")
        try:
            returncode = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            _terminate_process_group(proc)
            raise CommandError(f"{label} could not run or timed out") from exc
    except BaseException:
        if proc.poll() is None:
            _terminate_process_group(proc)
        raise
    finally:
        sel.close()
        stdout_pipe.close()
        stderr_pipe.close()
    try:
        stdout_text = b"".join(out_chunks).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CommandError(f"{label} produced invalid UTF-8") from exc
    stderr_text = b"".join(err_chunks).decode("utf-8", errors="replace")
    if returncode not in valid_codes:
        raise CommandError(f"{label} exited {returncode}")
    return subprocess.CompletedProcess(list(argv), returncode, stdout_text, stderr_text)


class GitHub:
    def __init__(self, budget, reserve):
        self.binary = _validated_env_binary("ADE_CI_POOLS_GH", "gh")
        self.budget = budget
        self.reserve = reserve
        self.calls = 0
        self.floor = 0

    def request(self, endpoint):
        _validate_api_endpoint(endpoint)
        if self.budget <= self.floor:
            raise BudgetExhausted("GitHub API call budget reached")
        self.budget -= 1
        self.calls += 1
        result = run([self.binary, "api", "--hostname", "github.com", endpoint], codes=(0, 1))
        if result.returncode:
            if _is_http_404_stderr(result.stderr):
                raise NotFound("GitHub API returned HTTP 404")
            raise CommandError("GitHub API request failed")
        return _parse_json(result.stdout)

    def check_quota(self):
        remaining = self.request("rate_limit")["resources"]["core"]["remaining"]
        if type(remaining) is not int:
            raise CommandError("invalid GitHub quota response")
        if remaining <= self.reserve:
            raise BudgetExhausted("GitHub API quota reserve reached")
        self.budget = min(self.budget, remaining - self.reserve)

    def pages(self, endpoint, key=None, **params):
        for page in range(1, 11):
            query = urlencode({**params, "per_page": PAGE_SIZE, "page": page})
            result = self.request(f"{endpoint}?{query}")
            rows = result[key] if key else result
            yield from rows
            if len(rows) < PAGE_SIZE or (key and result["total_count"] <= page * PAGE_SIZE):
                return
        raise CommandError("GitHub pagination limit reached")


def stamp(value):
    if value is None or value == "":
        return None
    if type(value) is not str:
        raise ValueError("timestamp must be a plain str")
    return datetime.fromisoformat(value)


def iso(value):
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def utcnow():
    return datetime.now(timezone.utc)


def load_json(path, default):
    text = _read_file_text_nofollow(path, missing_ok=True)
    if text is None:
        return default
    return _parse_json(text)


def read_rows(path):
    text = _read_file_text_nofollow(path, missing_ok=True)
    if text is None:
        return []
    # Split strictly on '\n' and discard any incomplete trailing record.
    complete_lines = text.split("\n")[:-1]
    return [_parse_json(line) for line in complete_lines]


def atomic_lines(path, rows):
    _validate_entry_name(path.name)
    dir_fd = _open_dir_walk(path.parent, create=False)
    tmp_name = None
    expected = None
    replaced = False
    try:
        try:
            dest_info = os.lstat(path.name, dir_fd=dir_fd)
        except FileNotFoundError:
            dest_info = None
        if dest_info is not None and not stat.S_ISREG(dest_info.st_mode):
            raise OSError(
                errno.ELOOP if stat.S_ISLNK(dest_info.st_mode) else errno.EISDIR,
                "refusing non-regular target",
            )
        fd = -1
        for _ in range(16):
            candidate = f".{path.name}.{secrets.token_hex(12)}.tmp"
            try:
                fd = os.open(
                    candidate,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o600,
                    dir_fd=dir_fd,
                )
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if fd < 0 or tmp_name is None:
            raise OSError(errno.EEXIST, "could not create temporary file")
        with os.fdopen(fd, "wb") as out:
            st = os.fstat(out.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise OSError(errno.EINVAL, "unexpected temporary file state")
            expected = (st.st_dev, st.st_ino)
            for row in rows:
                out.write((json.dumps(row, separators=(",", ":")) + "\n").encode("utf-8"))
            out.flush()
            os.fchmod(out.fileno(), 0o600)
            os.fsync(out.fileno())
        tmp_info = os.lstat(tmp_name, dir_fd=dir_fd)
        if not stat.S_ISREG(tmp_info.st_mode) or (tmp_info.st_dev, tmp_info.st_ino) != expected:
            raise OSError(errno.EINVAL, "temporary file identity changed")
        os.replace(tmp_name, path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        _fsync_dir_fd(dir_fd)
    finally:
        if not replaced and tmp_name is not None:
            _safe_unlink_in_dir(dir_fd, tmp_name, expected_dev_ino=expected)
        os.close(dir_fd)


def append_rows(path, rows):
    # Caller holds the telemetry lock. Discard an interrupted final record.
    if not rows:
        return
    _validate_entry_name(path.name)
    dir_fd = _open_dir_walk(path.parent, create=False)
    try:
        fd = os.open(
            path.name,
            os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            0o600,
            dir_fd=dir_fd,
        )
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError(errno.EINVAL, "append target must be a regular file")
            with os.fdopen(fd, "a+b") as out:
                fd = -1
                os.fchmod(out.fileno(), 0o600)
                end = out.seek(0, os.SEEK_END)
                while end:
                    start = max(0, end - 8192)
                    out.seek(start)
                    newline = out.read(end - start).rfind(b"\n")
                    if newline >= 0:
                        out.truncate(start + newline + 1)
                        break
                    end = start
                else:
                    out.truncate(0)
                for row in rows:
                    out.write((json.dumps(row, separators=(",", ":")) + "\n").encode("utf-8"))
                out.flush()
                os.fchmod(out.fileno(), 0o600)
                os.fsync(out.fileno())
        finally:
            if fd >= 0:
                os.close(fd)
        _fsync_dir_fd(dir_fd)
    finally:
        os.close(dir_fd)


@contextmanager
def lock(directory, filename):
    _validate_entry_name(filename)
    dir_fd = _open_dir_walk(directory, create=True, mode=0o700, parents=True)
    lock_fd = -1
    try:
        for _ in range(4):
            fd = os.open(
                filename,
                os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                0o600,
                dir_fd=dir_fd,
            )
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                os.close(fd)
                raise OSError(errno.EINVAL, "lock target must be a regular file")
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                cur = os.lstat(filename, dir_fd=dir_fd)
            except FileNotFoundError:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
                continue
            if stat.S_ISREG(cur.st_mode) and (cur.st_dev, cur.st_ino) == (st.st_dev, st.st_ino):
                lock_fd = fd
                break
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)
        if lock_fd < 0:
            raise OSError(errno.EAGAIN, "could not acquire stable lock file")
        yield
    finally:
        if lock_fd >= 0:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)
        os.close(dir_fd)


def runner_type(job):
    raw_group = job.get("runner_group_name")
    group = raw_group.casefold() if type(raw_group) is str else ""
    raw_labels = job.get("labels", [])
    labels = {label.casefold() for label in raw_labels if type(label) is str}
    if "self-hosted" in labels:
        return "self-hosted"
    if group == "github actions" or "github-hosted" in labels:
        return "hosted"
    if group and group != "default":
        return "unknown"
    if not group and any(
        len(label) <= _MAX_LABEL_LEN and HOSTED_LABEL.fullmatch(label)
        for label in labels
    ):
        return "hosted"
    return "self-hosted" if group == "default" else "unknown"


def seconds_between(start, end):
    return (end - start).total_seconds() if start and end and end >= start else None


def job_row(pool, repo, workflow, job):
    created, started, completed = (
        stamp(job.get(key)) for key in ("created_at", "started_at", "completed_at")
    )
    runner = runner_type(job)
    # GitHub can set equal start/end timestamps on jobs without a runner.
    executed = bool(job.get("runner_id") or job.get("runner_name"))
    return {
        "id": job["id"],
        "pool": pool,
        "repo": repo,
        "run_id": workflow["id"],
        "workflow_path": workflow["path"],
        "event": workflow["event"],
        "branch": workflow.get("head_branch"),
        "status": job["status"],
        "conclusion": job.get("conclusion"),
        "runner": runner,
        "created_at": job.get("created_at"),
        "started_at": job.get("started_at"),
        "completed_at": job.get("completed_at"),
        "wait_seconds": seconds_between(created, started) if executed else None,
        "duration_seconds": seconds_between(started, completed) if executed else None,
    }


def _validate_plain_int(value, label, *, min_value=0):
    if type(value) is not int or value < min_value:
        raise ValueError(f"{label} must be an integer >= {min_value}")
    return value


def _validate_plain_number(value, label):
    if type(value) is int:
        try:
            num = float(value)
        except OverflowError as exc:
            raise ValueError(f"{label} out of range") from exc
    elif type(value) is float:
        num = value
    else:
        raise ValueError(f"{label} must be a plain int or float")
    if not math.isfinite(num):
        raise ValueError(f"{label} must be finite")
    return value


def discover(gh, config, cursor, now):
    if cursor.get("inventory_at") and now - stamp(cursor["inventory_at"]) < timedelta(hours=1):
        return cursor["inventory"]
    inventory = {}
    for pool, settings in config["pools"].items():
        if settings["kind"] == "org":
            # Include private repositories visible to the active CLI account.
            repos = gh.pages(f"orgs/{pool}/repos", type="all")
            inventory[pool] = sorted(repo["full_name"] for repo in repos)
        else:
            inventory[pool] = [f"{pool}/{repo}" for repo in config["sync"]["repos"]]
    cursor.update(inventory=inventory, inventory_at=iso(now))
    return inventory


def record_run(workflow, active, snapshot):
    run_id = str(workflow["id"])
    if workflow["status"] in ACTIVE:
        active[run_id] = True
        snapshot["runs"].append(
            {
                key: workflow.get(key)
                for key in ("id", "status", "path", "head_branch", "event", "created_at", "run_attempt")
            }
        )


def queue_run(entry, run_id, now, workflow=None):
    if run_id in entry.get("deleted", {}):
        return
    if workflow is not None:
        attempt = workflow.get("run_attempt") or 1
        if workflow["status"] == "completed" and f"{run_id}/{attempt}" in entry.get("completed", {}):
            entry.setdefault("active", {}).pop(run_id, None)
            return
        workflow = {key: workflow.get(key) for key in RUN_FIELDS}
    pending = entry.setdefault("pending_runs", {})
    task = pending.setdefault(run_id, {"queued_at": iso(now), "workflow": workflow})
    previous = task["workflow"]
    if workflow is not None and (
        previous is None or (workflow.get("run_attempt") or 1) > (previous.get("run_attempt") or 1)
    ):
        task["workflow"] = workflow


def list_runs(gh, repo, entry, now, initial, overlap, rerun_lookback, snapshot):
    active = entry.setdefault("active", {})
    start = stamp(entry.get("discovered_at"))
    if start is None:
        start = (stamp(entry.get("complete_at")) or stamp(entry["first_poll_at"]) - initial) - initial
        lower = start
    else:
        # Created-at listing is also how we rediscover recently completed reruns.
        lower = start - (max(overlap, rerun_lookback) if entry.get("completed") else overlap)
    target = iso(min(now, start + 2 * initial))
    scan = entry.setdefault("scan", {"start": iso(lower), "end": target, "page": 1})
    scan.setdefault("target", scan["end"])
    while True:
        params = urlencode(
            {"created": f"{scan['start']}..{scan['end']}", "per_page": PAGE_SIZE, "page": scan["page"]}
        )
        result = gh.request(f"repos/{repo}/actions/runs?{params}")
        snapshot["probed"] = True
        if result["total_count"] > 1000:
            # GitHub caps filtered search at 1,000. Split the fixed window before paging.
            begin, end = stamp(scan["start"]), stamp(scan["end"])
            midpoint = iso(begin + (end - begin) / 2)
            if midpoint == scan["start"]:
                raise CommandError("GitHub run listing exceeds the limit within one second")
            scan.update(end=midpoint, page=1)
            continue
        rows = result["workflow_runs"]
        for workflow in rows:
            run_id = str(workflow["id"])
            if run_id not in entry.get("deleted", {}):
                queue_run(entry, run_id, now, workflow)
                record_run(workflow, active, snapshot)
        if len(rows) < PAGE_SIZE or result["total_count"] <= scan["page"] * PAGE_SIZE:
            entry["discovered_at"] = max(entry.get("discovered_at", ""), scan["end"])
            if scan["end"] == scan["target"]:
                del entry["scan"]
                break
            scan.update(start=scan["end"], end=scan["target"], page=1)
            continue
        scan["page"] += 1
    # Active runs can age out of the creation window before they finish.
    for run_id in active:
        queue_run(entry, run_id, now)


def collect_run(gh, pool, repo, run_id, entry, cutoff, snapshot, jobs):
    task = entry["pending_runs"][run_id]
    workflow = task["workflow"]
    active = entry.setdefault("active", {})
    if workflow is None:
        workflow = gh.request(f"repos/{repo}/actions/runs/{run_id}")
        task["workflow"] = {key: workflow.get(key) for key in RUN_FIELDS}
        record_run(workflow, active, snapshot)
    known = entry.setdefault("completed", {})
    current = workflow.get("run_attempt") or 1
    for attempt in range(task.get("attempt", 1), current + 1):
        key = f"{run_id}/{attempt}"
        if key in known:
            continue
        page = task.get("page", 1)
        while True:
            endpoint = f"repos/{repo}/actions/runs/{run_id}/attempts/{attempt}/jobs"
            result = gh.request(f"{endpoint}?per_page={PAGE_SIZE}&page={page}")
            for raw in result["jobs"]:
                row = job_row(pool, repo, workflow, raw)
                if raw["status"] in ACTIVE:
                    snapshot["jobs"].append(row)
                elif (
                    raw["status"] == "completed"
                    and stamp(row["completed_at"])
                    and stamp(row["completed_at"]) >= cutoff
                ):
                    jobs.setdefault((repo, row["id"]), row)
            if len(result["jobs"]) < PAGE_SIZE or result["total_count"] <= page * PAGE_SIZE:
                break
            page += 1
            task.update(attempt=attempt, page=page)
        if attempt != current or workflow["status"] == "completed":
            known[key] = workflow["updated_at"]
        task.update(attempt=attempt + 1, page=1)
    if workflow["status"] not in ACTIVE:
        active.pop(run_id, None)
    del entry["pending_runs"][run_id]


def new_snapshot(pool, repo):
    return {"repo": repo, "pool": pool, "runs": [], "jobs": [], "probed": False, "complete": False}


def sample(config, directory):
    settings = config["sample"]
    with lock(directory, "telemetry.lock"):
        now = utcnow()
        cursor_path = directory / "sample-cursor.json"
        cursor = load_json(cursor_path, {"repos": {}})
        min_interval = _validate_plain_number(
            settings["min_repo_interval_seconds"], "min_repo_interval_seconds"
        )
        interval = timedelta(seconds=max(60, min_interval))
        if cursor.get("at") and now - stamp(cursor["at"]) < interval:
            print("Sample skipped inside minimum poll interval")
            return 0
        max_api_calls = _validate_plain_int(settings["max_api_calls"], "max_api_calls", min_value=0)
        min_api_remaining = _validate_plain_int(
            settings["min_api_remaining"], "min_api_remaining", min_value=0
        )
        gh = GitHub(max_api_calls, min_api_remaining)
        batch_size = _validate_plain_int(settings["repos_per_sample"], "repos_per_sample", min_value=1)
        budget_limited = False
        try:
            gh.check_quota()
            inventory = discover(gh, config, cursor, now)
        except BudgetExhausted:
            inventory = cursor.get("inventory", {})
            gh.budget = 0
            budget_limited = True
        entries = cursor["repos"]
        candidates = sorted(
            (entries.get(repo, {}).get("polled_at", ""), pool, repo)
            for pool, repos in inventory.items()
            for repo in repos
        )
        eligible = [item for item in candidates if not item[0] or now - stamp(item[0]) >= interval]
        planned = eligible[:batch_size]
        batch = planned[: max(0, gh.budget)]
        budget_limited |= len(batch) < len(planned)
        sweep_runs = math.ceil(len(candidates) / batch_size)
        jobs_path = directory / "jobs.jsonl"
        jobs = {(row["repo"], row["id"]): row for row in read_rows(jobs_path)}
        recorded_ids = set(jobs)
        snapshots_by_repo = {}
        repo_access = {}
        errors = []
        deleted_runs = 0
        overlap = timedelta(
            minutes=_validate_plain_number(
                settings.get("discovery_overlap_minutes", 10), "discovery_overlap_minutes"
            )
        )
        rerun_lookback = timedelta(
            minutes=_validate_plain_number(
                settings.get("rerun_lookback_minutes", 75), "rerun_lookback_minutes"
            )
        )
        if min(overlap, rerun_lookback) < timedelta(0):
            raise ValueError("discovery overlap and rerun lookback must be nonnegative")
        initial = timedelta(
            minutes=_validate_plain_number(
                settings["initial_lookback_minutes"], "initial_lookback_minutes"
            )
        )
        if initial <= timedelta(0):
            raise ValueError("initial_lookback_minutes must be positive")
        cursor["at"] = now.isoformat()
        atomic_lines(cursor_path, [cursor])
        for index, (_, pool, repo) in enumerate(batch):
            entry = entries.setdefault(repo, {})
            entry["polled_at"] = utcnow().isoformat()
            entry["probe_target"] = iso(now)
            entry.setdefault("first_poll_at", iso(now))
            snapshot = snapshots_by_repo.setdefault(repo, new_snapshot(pool, repo))
            # Reserve exactly one run-list call per remaining repository.
            gh.floor = len(batch) - index - 1
            try:
                list_runs(gh, repo, entry, now, initial, overlap, rerun_lookback, snapshot)
                repo_access[repo] = True
            except NotFound as exc:
                repo_access[repo] = False
                errors.append({"repo": repo, "reason": _sanitize_text(f"run listing: {exc}")})
            except BudgetExhausted:
                budget_limited = True
            except CommandError as exc:
                errors.append({"repo": repo, "reason": _sanitize_text(str(exc))})
        gh.floor = 0
        # The remaining budget is shared by the oldest pending detail work,
        # including repos outside today's rotation batch.
        pending = sorted(
            (task["queued_at"], int(run_id), pool, repo)
            for _, pool, repo in candidates
            for run_id, task in entries.get(repo, {}).get("pending_runs", {}).items()
        )
        for _, run_id, pool, repo in pending:
            if repo_access.get(repo) is False:
                continue
            entry = entries[repo]
            snapshot = snapshots_by_repo.setdefault(repo, new_snapshot(pool, repo))
            cutoff = stamp(entry["first_poll_at"]) - initial
            try:
                collect_run(gh, pool, repo, str(run_id), entry, cutoff, snapshot, jobs)
            except NotFound:
                if repo not in repo_access:
                    try:
                        gh.request(f"repos/{repo}")
                    except BudgetExhausted:
                        budget_limited = True
                        break
                    except CommandError as exc:
                        repo_access[repo] = False
                        errors.append(
                            {
                                "repo": repo,
                                "reason": _sanitize_text(f"repository lookup after detail HTTP 404: {exc}"),
                            }
                        )
                        continue
                    repo_access[repo] = True
                entry["pending_runs"].pop(str(run_id), None)
                entry.get("active", {}).pop(str(run_id), None)
                entry.setdefault("deleted", {})[str(run_id)] = iso(now)
                deleted_runs += 1
            except BudgetExhausted:
                budget_limited = True
                break
            except CommandError as exc:
                errors.append({"repo": repo, "reason": _sanitize_text(str(exc))})
        snapshots = []
        for repo, snapshot in snapshots_by_repo.items():
            entry = entries[repo]
            through = stamp(entry.get("discovered_at"))
            if through and not entry.get("scan") and not entry.get("pending_runs") and (
                snapshot["probed"] or entry.get("complete_at") != entry["discovered_at"]
            ):
                entry["complete_at"] = entry["discovered_at"]
                snapshot["complete"] = entry["discovered_at"] >= entry.get(
                    "probe_target", entry["discovered_at"]
                )
                expiry = iso(through - max(2 * initial, overlap, rerun_lookback))
                for field in ("completed", "deleted"):
                    entry[field] = {
                        key: when for key, when in entry.get(field, {}).items() if when >= expiry
                    }
            if snapshot["probed"] or snapshot["complete"] or snapshot["jobs"] or snapshot["runs"]:
                snapshot["at"] = utcnow().isoformat()
                snapshot["runs"] = list({run["id"]: run for run in snapshot["runs"]}.values())
                snapshots.append(snapshot)
        record = {
            "at": now.isoformat(),
            "api_calls": gh.calls,
            "expected_repos": {pool: len(repos) for pool, repos in inventory.items()},
            "rotation": len(planned) < len(candidates),
            "budget_limited": budget_limited,
            "sweep_runs": sweep_runs,
            "repos": snapshots,
            "errors": errors,
            "deleted_runs": deleted_runs,
        }
        samples_path = directory / "samples.jsonl"
        new_jobs = [row for key, row in jobs.items() if key not in recorded_ids]
        append_rows(jobs_path, new_jobs)
        append_rows(samples_path, [record])
        atomic_lines(cursor_path, [cursor])
    print(
        f"Recorded {len(new_jobs)} new jobs, {len(snapshots)}/{len(candidates)} repositories, "
        f"{len(errors)} API errors, {deleted_runs} deleted runs"
    )
    print(
        f"Repository sweep: up to {batch_size} per run, {sweep_runs} runs at normal quota; "
        f"{gh.calls} API calls" + ("; API budget limited coverage" if budget_limited else "")
    )
    for pool, repos in inventory.items():
        covered = [row for row in snapshots if row["pool"] == pool]
        print(
            f"{pool}: {len(covered)}/{len(repos)} repositories, "
            f"{sum(run['status'] == 'queued' for row in covered for run in row['runs'])} queued runs, "
            f"{sum(run['status'] == 'in_progress' for row in covered for run in row['runs'])} in-progress runs, "
            f"{sum(job['status'] == 'queued' for row in covered for job in row['jobs'])} queued jobs, "
            f"{sum(job['status'] == 'in_progress' for row in covered for job in row['jobs'])} in-progress jobs"
        )
    for error in errors:
        print(f"{_sanitize_text(error['repo'])}: {_sanitize_text(error['reason'])}", file=sys.stderr)
    return int(bool(errors))


def percentile(values, fraction):
    if not values:
        return None
    return sorted(values)[math.ceil(len(values) * fraction) - 1]


def metrics(jobs, snapshots, limit, since, now, thresholds):
    hours = defaultdict(list)
    waits = []
    timeline = Counter()
    minutes = Counter()
    missing_waits = 0
    for job in jobs:
        started, completed = stamp(job["started_at"]), stamp(job["completed_at"])
        if job["duration_seconds"]:
            begin, end = max(started, since), min(completed, now)
            if begin < end:
                minutes[job["runner"]] += (end - begin).total_seconds() / 60
                if job["runner"] == "hosted":
                    timeline[begin] += 1
                    timeline[end] -= 1
        if job["runner"] == "hosted" and job["wait_seconds"] is not None and since <= started <= now:
            wait = job["wait_seconds"] / 60
            waits.append(wait)
            hour = started.replace(minute=0, second=0, microsecond=0)
            hours[iso(hour)].append(wait)
        elif job["runner"] == "hosted" and job["wait_seconds"] is None:
            missing_waits += 1
    completed_ids = {(job["repo"], job["id"]) for job in jobs}
    ongoing = {}
    snapshot_peak = 0
    periods = []
    for at, observations in snapshots:
        active = [job for repo in observations for job in repo["jobs"]]
        for repo in observations:
            observed = stamp(repo["at"])
            running = [
                job for job in repo["jobs"] if job["runner"] == "hosted" and job["status"] == "in_progress"
            ]
            snapshot_peak = max(snapshot_peak, len(running))
            for job in running:
                key = job["repo"], job["id"]
                start = stamp(job["started_at"])
                if key not in completed_ids and start and max(start, since) < observed:
                    ongoing[key] = (max(start, since), observed)
        queued = [job for job in active if job["status"] == "queued"]
        if queued:
            oldest = max(
                (
                    max(0, (stamp(repo["at"]) - stamp(job["created_at"])).total_seconds() / 60)
                    for repo in observations
                    for job in repo["jobs"]
                    if job["status"] == "queued" and job["created_at"]
                ),
                default=0,
            )
            periods.append({"at": at, "queued_jobs": len(queued), "oldest_minutes": round(oldest, 2)})
    for begin, end in ongoing.values():
        timeline[begin] += 1
        timeline[end] -= 1
    current = peak = 0
    for instant in sorted(timeline):
        current += timeline[instant]
        peak = max(peak, current)
    hourly = {hour: percentile(values, 0.9) for hour, values in sorted(hours.items())}
    significant = sum(wait > thresholds["significant_minutes"] for wait in hourly.values())
    return {
        "jobs": len(jobs),
        "jobs_by_runner": dict(Counter(job["runner"] for job in jobs)),
        "runner_minutes": round(sum(minutes.values()), 2),
        "hosted_runner_minutes": round(minutes["hosted"], 2),
        "peak_hosted": max(peak, snapshot_peak),
        "plan_limit": limit,
        "queue_wait_minutes": {
            label: percentile(waits, fraction)
            for label, fraction in (("p50", 0.5), ("p90", 0.9), ("p99", 0.99), ("max", 1))
        },
        "wait_observations": len(waits),
        "hosted_jobs_missing_wait": missing_waits,
        "active_hours": len(hours),
        "significant_hours": significant,
        "significant_fraction": significant / len(hours) if hours else None,
        "slow_hours": {hour: wait for hour, wait in hourly.items() if wait > thresholds["slow_minutes"]},
        "worst_queue_hours": sorted(hourly.items(), key=lambda row: row[1], reverse=True)[:5],
        "worst_snapshots": sorted(
            periods, key=lambda row: (row["queued_jobs"], row["oldest_minutes"]), reverse=True
        )[:5],
    }


def build_report(config, jobs, samples, since, now):
    pools = {}
    thresholds = config["thresholds"]
    for pool, settings in config["pools"].items():
        pool_jobs = [job for job in jobs if job["pool"] == pool]
        snapshots = [
            (row["at"], [repo for repo in row["repos"] if repo["pool"] == pool]) for row in samples
        ]
        repo_jobs = defaultdict(list)
        for job in pool_jobs:
            repo_jobs[job["repo"]].append(job)
        repo_samples = defaultdict(list)
        for at, repos in snapshots:
            for repo in repos:
                repo_samples[repo["repo"]].append((at, [repo]))
        limit = settings.get("plan_limit", PLAN_LIMITS["Free"])
        pools[pool] = metrics(pool_jobs, snapshots, limit, since, now, thresholds)
        pools[pool]["coverage"] = {
            "samples": len(samples),
            "latest_at": samples[-1]["at"] if samples else None,
            "latest_repos": len(snapshots[-1][1]) if snapshots else 0,
            "complete_repos": len(
                {repo["repo"] for _, repos in snapshots for repo in repos if repo.get("complete", True)}
            ),
            "budget_limited_samples": sum(bool(row.get("budget_limited")) for row in samples),
            "api_error_samples": sum(
                any(error["repo"].startswith(f"{pool}/") for error in row["errors"])
                for row in samples
                if "errors" in row
            ),
            "sweep_runs": samples[-1].get("sweep_runs") if samples else None,
            "rotated": any(row.get("rotation") for row in samples),
            "latest_expected_repos": samples[-1]["expected_repos"].get(pool, 0) if samples else 0,
            "observed_repos": len(repo_samples),
            "partial_samples": sum(
                sum(repo.get("complete", True) for repo in repos) < row["expected_repos"].get(pool, 0)
                for row, (_, repos) in zip(samples, snapshots, strict=True)
            ),
        }
        pools[pool]["repos"] = {
            repo: metrics(repo_jobs[repo], repo_samples[repo], limit, since, now, thresholds)
            for repo in sorted(repo_jobs.keys() | repo_samples.keys())
        }
    frdminc = pools["frdminc"]
    fraction = frdminc["significant_fraction"]
    if fraction is None:
        verdict = "Insufficient hosted-job wait data to assess frdminc capacity."
    else:
        significant = fraction > thresholds["significant_active_hour_fraction"]
        result = "Yes" if significant else "No"
        verdict = (
            f"{result} by the wait threshold ({frdminc['significant_hours']}/{frdminc['active_hours']} "
            f"active UTC hours). Peak observed hosted jobs: {frdminc['peak_hosted']}/{frdminc['plan_limit']}. "
            "Waits alone do not identify their cause."
        )
    coverage = frdminc["coverage"]
    expected = coverage["latest_expected_repos"]
    complete = coverage["complete_repos"]
    reasons = []
    if coverage["rotated"] and coverage["sweep_runs"]:
        reasons.append(f"rotation of {coverage['sweep_runs']} runs")
    if coverage["budget_limited_samples"]:
        reasons.append(f"{coverage['budget_limited_samples']} budget-limited samples")
    if coverage["api_error_samples"]:
        reasons.append(f"{coverage['api_error_samples']} samples with API errors")
    if not samples:
        reasons.append("no samples")
    elif not reasons and complete < expected:
        reasons.append("historical samples with incomplete coverage")
    suffix = f" ({', '.join(reasons)})" if reasons else ""
    verdict += f" frdminc coverage: {complete}/{expected} repositories fully sampled in the window{suffix}."
    return {
        "since": iso(since),
        "through": iso(now),
        "pools": pools,
        "thresholds": thresholds,
        "deleted_runs": sum(row.get("deleted_runs", 0) for row in samples),
        "plan_limits": PLAN_LIMITS,
        "plan_limits_source": _validate_https_url(
            LIMITS_URL, allowed_hosts=frozenset({"docs.github.com"})
        ),
        "verdict": verdict,
    }


def print_metrics(label, data):
    wait = " ".join(
        f"{key}={value:.2f}" if value is not None else f"{key}=n/a"
        for key, value in data["queue_wait_minutes"].items()
    )
    print(
        f"{label}: {data['jobs']} jobs, {data['runner_minutes']:.2f} runner-min "
        f"({data['hosted_runner_minutes']:.2f} hosted), peak hosted {data['peak_hosted']}/{data['plan_limit']}"
    )
    print(
        f"  Hosted wait (min, n={data['wait_observations']}): {wait}; "
        f"{len(data['slow_hours'])}/{data['active_hours']} slow hours"
    )
    for hour, value in data["worst_queue_hours"]:
        print(f"  {hour} hourly p90 {value:.2f} min")
    for snapshot in data["worst_snapshots"]:
        print(
            f"  {snapshot['at']} snapshot: {snapshot['queued_jobs']} queued, "
            f"oldest {snapshot['oldest_minutes']:.2f} min"
        )


def report(config, directory, days, as_json):
    now = utcnow()
    since = now - timedelta(days=days)
    with lock(directory, "telemetry.lock"):
        jobs = [
            row
            for row in read_rows(directory / "jobs.jsonl")
            if since <= stamp(row["completed_at"]) <= now
        ]
        samples = [
            row for row in read_rows(directory / "samples.jsonl") if since <= stamp(row["at"]) <= now
        ]
    data = build_report(config, jobs, samples, since, now)
    if as_json:
        print(json.dumps(data, indent=2))
        return 0
    print(f"CI pools {data['since']} through {data['through']} (UTC)")
    for pool, metrics_data in data["pools"].items():
        coverage = metrics_data["coverage"]
        print_metrics(pool, metrics_data)
        print(
            f"  Coverage: {coverage['samples']} snapshots, {coverage['partial_samples']} partial, "
            f"{coverage['observed_repos']} distinct repos; latest "
            f"{coverage['latest_repos']}/{coverage['latest_expected_repos']} repos"
        )
        for repo, item in metrics_data["repos"].items():
            if item["jobs"] or item["worst_snapshots"] or item["peak_hosted"]:
                print_metrics(f"  {repo}", item)
    print(f"Deleted runs skipped: {data['deleted_runs']}")
    print("GitHub standard hosted jobs")
    for plan, limit in PLAN_LIMITS.items():
        print(f"  {plan:12} {limit:3}")
    print(data["plan_limits_source"])
    print(f"Is frdminc capacity still a significant bottleneck? {data['verdict']}")
    return 0


def broker_push(secret_name, args=(), *, env=None, timeout=45):
    binary = _validated_env_binary("ADE_CI_POOLS_SECRETSPEC", "sudo-secretspec")
    child_env = _validated_env_map(env)
    child_env.pop(secret_name, None)
    child_env.pop("ADE_CI_PUSH_TOKEN", None)
    return run(
        [
            binary,
            "run",
            "--reason",
            "authorize CI mirror push",
            "--",
            str(ROOT / "bin/ade-ci-pools"),
            "--broker-push",
            secret_name,
            *args,
        ],
        env=child_env,
        timeout=timeout,
    )


def push_environment(env, owner):
    return {
        **env,
        "LC_ALL": "C",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "core.hooksPath",
        "GIT_CONFIG_VALUE_0": os.devnull,
        "GIT_ASKPASS": str(ROOT / "bin/ade-ci-pools"),
        "GIT_TERMINAL_PROMPT": "0",
        "ADE_CI_PUSH_USER": owner,
    }


class GitMirror:
    def __init__(self, path, *, filtered):
        self.binary = _validated_env_binary("ADE_CI_POOLS_GIT", "git")
        self.path = path
        self.filtered = filtered
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            run([self.binary, "init", "--bare", str(path)])
        else:
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise CommandError("mirror path must be a non-symlink directory")

    def git(self, *args, **kwargs):
        return run([self.binary, "-C", str(self.path), *args], **kwargs)

    def fetch(self, url, namespace):
        _validate_https_url(url)
        result = self.git("-c", "http.followRedirects=false", "ls-remote", "--symref", url, "HEAD")
        default = next(
            (
                line.split()[1]
                for line in _split_lines_strict(result.stdout)
                if line.startswith("ref: refs/heads/")
            ),
            None,
        )

        options = ["--filter=tree:0"] if self.filtered else []
        self.git(
            "-c",
            "http.followRedirects=false",
            "fetch",
            "--prune",
            "--no-tags",
            "--no-write-fetch-head",
            *options,
            url,
            f"+refs/heads/*:refs/{namespace}/*",
            timeout=240,
        )
        prefix = f"refs/{namespace}/"
        refs = self.git("for-each-ref", "--format=%(objectname) %(refname)", prefix)
        branches = {}
        for line in _split_lines_strict(refs.stdout):
            sha, ref = line.split()
            if len(sha) != 40 or not SHA.fullmatch(sha) or not ref.startswith(prefix):
                raise CommandError("unexpected mirror ref")
            branches["refs/heads/" + ref.removeprefix(prefix)] = sha
        if namespace == "fork" and not branches and default is None:
            return None, {}
        if default not in branches:
            raise CommandError("remote default absent from fetched refs")
        return default, branches

    def ancestor(self, old, new):
        return self.git("merge-base", "--is-ancestor", old, new, codes=(0, 1)).returncode == 0

    def absent(self, url, ref):
        _validate_https_url(url)
        result = self.git(
            "-c", "http.followRedirects=false", "ls-remote", "--exit-code", "--refs", url, ref, codes=(0, 2)
        )
        return result.returncode == 2

    def push(self, url, ref, sha, env, *, secret_name=None, observed=None):
        _validate_https_url(url)
        # A deletion requires compare-and-swap against the inspected tip.
        # Ordinary updates have no lease or force and obey Git's fast-forward check.
        lease = [f"--force-with-lease={ref}:{observed}"] if observed else []
        push_env = push_environment(env, env["ADE_CI_PUSH_USER"])
        push_env.pop("GIT_CONFIG_PARAMETERS", None)
        args = [
            "-c",
            "credential.helper=",
            "-c",
            "http.followRedirects=false",
            "push",
            "--porcelain",
            *lease,
            url,
            f"{sha}:{ref}",
        ]
        if secret_name is not None:
            broker_push(
                secret_name,
                [env["ADE_CI_PUSH_USER"], self.binary, "-C", str(self.path), *args],
                env=push_env,
                timeout=180,
            )
        else:
            self.git(*args, env=push_env, timeout=180)


def sync_repo(mirror, upstream_url, fork_url, state, env=None, *, secret_name=None):
    default, upstream = mirror.fetch(upstream_url, "upstream")
    fork_default, fork = mirror.fetch(fork_url, "fork")
    previously_seen = set(state.get("upstream_refs", []))
    last_synced = state.setdefault("last_synced", {})
    known_skips = state.get("non_fast_forward", {})
    skips = {}
    updates = {}
    failed = False
    counts = Counter()
    for ref in [default, *sorted(upstream.keys() - {default})]:
        old, new = fork.get(ref), upstream[ref]
        if old == new:
            last_synced[ref] = new
            counts["current"] += 1
            continue
        if old and not mirror.ancestor(old, new):
            action = "ahead" if mirror.ancestor(new, old) else "diverged"
            skips[ref] = [old, new]
            if known_skips.get(ref) == skips[ref]:
                counts[f"known {action}"] += 1
            else:
                print(f"  skip {action} {ref}")
                counts[action] += 1
                failed = True
            continue
        action = "fast-forward" if old else "create"
        try:
            if env is not None:
                mirror.push(fork_url, ref, new, env, secret_name=secret_name)
                last_synced[ref] = new
                updates[ref.removeprefix("refs/heads/")] = new
            counts[action] += 1
        except CommandError as exc:
            print(f"  failed {action} {_sanitize_text(ref)}: {_sanitize_text(str(exc))}")
            failed = True

    for ref in sorted(fork.keys() - upstream.keys()):
        old = fork[ref]
        synced = last_synced.get(ref)
        # Compare with the last common tip first, retaining unmerged fork work.
        merged = (
            mirror.ancestor(old, upstream[default])
            if ref in previously_seen and ref != fork_default
            else False
        )
        if ref not in previously_seen or ref == fork_default or not (
            merged or (synced and mirror.ancestor(old, synced))
        ):
            counts["retained fork ref"] += 1
            continue
        try:
            if env is not None:
                if not mirror.absent(upstream_url, ref):
                    print(f"  skip recreated upstream ref {ref}")
                    failed = True
                    continue
                mirror.push(fork_url, ref, "", env, secret_name=secret_name, observed=old)
                last_synced.pop(ref, None)
            counts["delete"] += 1
        except CommandError as exc:
            print(f"  failed delete {_sanitize_text(ref)}: {_sanitize_text(str(exc))}")
            failed = True
    # Keep evidence for retrying a failed or currently unsafe deletion.
    state["non_fast_forward"] = skips
    state["upstream_refs"] = sorted(upstream.keys() | (previously_seen & fork.keys()))
    print("  " + ", ".join(f"{action}={count}" for action, count in sorted(counts.items())))
    return failed, updates


def first_sync_runs(gh, owner, first):
    total = 0
    for name, updates in first["updates"].items():
        if not updates:
            continue
        for workflow in gh.pages(
            f"repos/{owner}/{name}/actions/runs",
            "workflow_runs",
            event="push",
            created=f"{first['started_at']}..{first['window_end']}",
        ):
            if updates.get(workflow["head_branch"]) == workflow["head_sha"]:
                total += 1
    return total


def sync_forks(config, directory, cache, apply):
    settings = config["sync"]
    owner = settings["fork_owner"]
    upstream_owner = settings["upstream"]
    repos = settings["repos"]
    if type(repos) is not list:
        raise CommandError("invalid configured repository or account name")
    names = [owner, upstream_owner, *repos]
    if any(
        type(name) is not str or len(name) > _MAX_NAME_LEN or not NAME.fullmatch(name) or name in {".", ".."}
        for name in names
    ):
        raise CommandError("invalid configured repository or account name")
    _ensure_dir(cache, mode=0o700, parents=True)
    env = None
    secret_name = None
    state_path = directory / "sync.json"
    with lock(directory, "sync.lock"):
        state = load_json(state_path, {"repos": {}})
        started = utcnow()
        if apply:
            configured_secret = settings.get("mirror_secret_name", MIRROR_SECRET)
            if (
                type(configured_secret) is not str
                or len(configured_secret) > _MAX_SECRET_NAME_LEN
                or not SECRET_NAME.fullmatch(configured_secret)
            ):
                raise CommandError("invalid configured mirror secret name")
            receipt = broker_push(configured_secret).stdout.strip()
            env = {**_validated_env_map(None), "ADE_CI_PUSH_USER": owner}
            env.pop("ADE_CI_PUSH_TOKEN", None)
            env.pop(configured_secret, None)
            if receipt == "available":
                secret_name = configured_secret
                print(f"Push credential: broker {secret_name}")
            elif receipt == "missing":
                gh_binary = _validated_env_binary("ADE_CI_POOLS_GH", "gh")
                token = run([gh_binary, "auth", "token", "--hostname", "github.com", "--user", owner]).stdout.strip()
                if not token or len(token) > _MAX_ENV_LEN:
                    raise CommandError("fork account credential unavailable")
                _validate_has_no_ctrl(token, "fork account credential")
                env["ADE_CI_PUSH_TOKEN"] = token
                print(f"Push credential: gh login for {owner} (broker name {configured_secret} absent)")
            else:
                raise CommandError("unexpected mirror credential receipt")
        failed = False
        first = state.get("first")
        recording_first = apply and first is None
        if recording_first:
            first = {"started_at": iso(started), "updates": {}}
        cache_mode = cache if apply else cache / "dry-run"
        _ensure_dir(cache_mode, mode=0o700, parents=False)
        for name in repos:
            upstream = f"{upstream_owner}/{name}"
            fork = f"{owner}/{name}"
            print(f"{upstream} -> {fork} ({'apply' if apply else 'dry-run'})", flush=True)
            try:
                mirror = GitMirror(cache_mode / f"{name}.git", filtered=not apply)
                repo_state = state["repos"].setdefault(name, {})
                error, updates = sync_repo(
                    mirror,
                    f"https://github.com/{upstream}.git",
                    f"https://github.com/{fork}.git",
                    repo_state,
                    env,
                    secret_name=secret_name,
                )
                failed |= error
                if apply:
                    if recording_first:
                        first["updates"][name] = updates
                        first["window_end"] = iso(utcnow() + timedelta(minutes=5))
                        state["first"] = first
                    atomic_lines(state_path, [state])
            except CommandError as exc:
                print(f"  failed: {_sanitize_text(str(exc))}")
                failed = True
        if apply and state.get("first") and not first.get("final"):
            try:
                gh = GitHub(40, config["sample"]["min_api_remaining"])
                gh.check_quota()
                first["observed_runs"] = first_sync_runs(gh, owner, first)
                first["final"] = started > stamp(first["window_end"]) + timedelta(minutes=15)
                atomic_lines(state_path, [state])
                print(
                    f"First sync: {first['observed_runs']} matching push workflow runs "
                    f"({'final' if first['final'] else 'provisional'})"
                )
            except CommandError as exc:
                print(f"First sync run count unavailable: {_sanitize_text(str(exc))}")
                failed = True
        elif not apply:
            print("Dry-run: 0 pushes and 0 workflow runs triggered")
    return int(failed)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=ROOT / "config/ci-pools.toml")
    parser.add_argument("--state-dir", type=Path, default=None)
    parser.add_argument("--cache-dir", type=Path, default=None)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("sample")
    summary = commands.add_parser("report")
    summary.add_argument("--days", type=int, default=7)
    summary.add_argument("--json", action="store_true")
    sync = commands.add_parser("sync-forks")
    sync.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "report" and (type(args.days) is not int or not 1 <= args.days <= 365):
        parser.error("--days must be between 1 and 365")
    try:
        state_dir = (
            args.state_dir
            if args.state_dir is not None
            else _validated_home() / ".local/state/djbclark-ade/ci-pools"
        )
        cache_dir = (
            args.cache_dir
            if args.cache_dir is not None
            else _validated_home() / ".cache/djbclark-ade/ci-forks"
        )
        config_text = _read_file_text_nofollow(args.config, max_bytes=_CONFIG_MAX_BYTES)
        config = tomllib.loads(config_text)
        if type(config) is not dict:
            raise ValueError("invalid config structure")
        if args.command == "sample":
            return sample(config, state_dir)
        if args.command == "report":
            return report(config, state_dir, args.days, args.json)
        return sync_forks(config, state_dir, cache_dir, args.apply)
    except (OSError, ValueError, KeyError, TypeError, CommandError) as exc:
        # Keep unexpected external metadata and subprocess output out of logs.
        detail = _sanitize_text(str(exc)) if isinstance(exc, CommandError) else type(exc).__name__
        print(f"ade-ci-pools: {_sanitize_text(str(args.command))}: {detail}", file=sys.stderr)
        return 3
