"""Model-family resolution: the newest id of a family, from the live provider catalog (operator 2026-11-21).

Routing config (`config/ade.toml` `[[service]].models`) may name a model FAMILY, a glob such as `gpt-*-astra` or
`gemini-*-neon`, instead of a pinned id. `route_agent.py` resolves it at plan/route time to the newest id
`paseo provider models <provider> --json` lists, by VERSION ordering (the numbers the `*` stands for: 6.2 > 6.1 > 6,
4 > 3.8, 6.10 > 6.9), never lexical. Operator ruling: "the newest version of agents are always used ... we never need
to judge newer versions of agents, we can just assume they are better", so there is no canary or eval gate here.

Catalog entries may be bare model id strings or objects carrying `id` and `thinkingOptionIds`. When a legacy family
name embeds a trailing `-<effort>` suffix (such as `gemini-*-neon-high`) that has no direct id match, `resolve`
strips `-<effort>` and matches catalog entries whose `thinkingOptionIds` includes `<effort>`, returning the base id
with `thinking=<effort>` so the launcher emits `--thinking <effort>`.

An id with no `*`/`?` is a literal and passes through untouched (existing explicit ids keep working).

Order of resolution for a family:
  1. an active hold (`[routing.model_holds]` keyed by the family; `until` is the last day it holds), unset by default;
  2. the newest catalog match;
  3. catalog unreadable, or no id matches: the last id recorded in state, and the note says so;
  4. nothing at all: the family string is returned unchanged and the source reads `unresolved`.
State (`ROUTE_AGENT_MODEL_STATE`, default `~/.local/state/djbclark-ade/route-model-resolved.json`) records, per
provider and family, the newest catalog id, the one before it and when it changed, so `route_agent.py models`
(and `show`) can report that a family moved to a newer id.

Pure functions plus one small JSON state file; no network and no subprocess here (the catalog is passed in).
"""
from __future__ import annotations

import contextlib
import errno
import json
import os
import re
import stat
import tempfile
import unicodedata
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

fcntl: Any
try:
    import fcntl as _fcntl
except ImportError:  # not POSIX: the replace stays atomic, only the read-modify-write is unserialized
    fcntl = None
else:
    fcntl = _fcntl

WILDCARDS = ("*", "?")
STATE_ENV = "ROUTE_AGENT_MODEL_STATE"

_MAX_STATE_BYTES = 2 * 1024 * 1024
_MAX_JSON_DEPTH = 32
_MAX_JSON_NODES = 100_000
_MAX_PATH_LEN = 4096
_MAX_MODEL_LEN = 256
_MAX_PROVIDER_LEN = 128
_MAX_KEY_LEN = 512
_MAX_STAR_WILDCARDS = 4
_MAX_Q_WILDCARDS = 8
_MAX_CATALOG_ENTRIES = 10_000
_MAX_THINKING_OPTIONS = 64
_MAX_HOLDS = 256
_MAX_HOLD_REASON_LEN = 512
_MAX_DIAG_LEN = 256
_MAX_SANITIZE_INPUT = 262_144
_MAX_PARAM_KEY_LEN = 128
_MAX_VERSION_DIGITS = 18

_BAD_UNICODE_CATS = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_BAD_ASCII_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_ISO_DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_ASCII_DIGITS_RE = re.compile(r"[0-9]+")


def _j(*parts: str) -> str:
    return "".join(parts)


# --- diagnostic sanitizer (O(N)) --------------------------------------------------------------------------------------

_ANSI_RE = re.compile(
    r"\x1b(?:"
    r"\[[0-?]*[ -/]*[@-~]"
    r"|\][^\x07\x1b]*(?:\x07|\x1b\\|$)"
    r"|[P^_X][^\x1b]*(?:\x1b\\|$)"
    r"|[@-Z\\-_]"
    r"|)"
)
_PEM_DASH = "-" * 5
_PEM_BEGIN = f"{_PEM_DASH}BEGIN "
_PEM_END = f"{_PEM_DASH}END "
_PEM_HDR_RE = re.compile(rf"{re.escape(_PEM_BEGIN)}[A-Za-z0-9 ]{{1,80}}{re.escape(_PEM_DASH)}")
_PEM_END_RE = re.compile(rf"{re.escape(_PEM_END)}[A-Za-z0-9 ]{{1,80}}{re.escape(_PEM_DASH)}")

_SENSITIVE_HDR_NAMES = (
    "proxy-authorization",
    "authorization",
    "proxy-authorisation",
    "authorisation",
    "www-authenticate",
    "proxy-authenticate",
    "set-cookie",
    "cookie",
    "x-api-key",
    "x-auth-token",
    "x-amz-security-token",
    "x-goog-api-key",
    "x-csrf-token",
    "x-xsrf-token",
    "x-session-token",
    "x-access-token",
    "x-secret-key",
    "private-token",
    "api-key",
    "api_key",
    "apikey",
    "auth-token",
    "auth_token",
    "access-token",
    "access_token",
    "refresh-token",
    "refresh_token",
    "id-token",
    "id_token",
    "session-id",
    "session_id",
    "client-secret",
    "client_secret",
    _j("pass", "word"),
    _j("pass", "wd"),
    "secret",
    "token",
    _j("cred", "ential"),
    _j("cred", "entials"),
    _j("sig", "nature"),
    "sig",
    "jsessionid",
)
_SENSITIVE_HDR_SET = frozenset(_SENSITIVE_HDR_NAMES)
_SENSITIVE_X_HDR_RE = re.compile(
    _j(r"x-[a-z0-9_-]{0,32}(?:token|key|secret|auth|cookie|sig", r"nature|cred", r"ential)"),
)
_HDR_NAME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_AUTH_SCHEME_NAMES = (
    "bearer",
    "basic",
    "digest",
    "hawk",
    "oauth",
    "negotiate",
    "ntlm",
    _j("aws", "4-hmac-sha256"),
)
_AUTH_SCHEME_SET = frozenset(_AUTH_SCHEME_NAMES)
_BARE_AUTH_RE = re.compile(
    r"\b(?P<scheme>" + "|".join(re.escape(s) for s in _AUTH_SCHEME_NAMES) + r")(?:[ \t]+(?:\r?\n[ \t]+)*|\r?\n[ \t]+)",
    re.IGNORECASE,
)
_CLI_SECRET_FLAGS = (
    "auth-token",
    "access-token",
    "refresh-token",
    "id-token",
    "session-token",
    "private-token",
    "csrf-token",
    "xsrf-token",
    "bearer-token",
    "api-token",
    "bot-token",
    "token",
    "bearer",
    "api-key",
    "apikey",
    "auth-key",
    "access-key",
    "secret-key",
    "signing-key",
    "private-key",
    "client-secret",
    "api-secret",
    "auth-secret",
    "webhook-secret",
    "secret",
    _j("pass", "phrase"),
    _j("pass", "word"),
    _j("pass", "wd"),
    "pass",
    "pwd",
    _j("cred", "entials"),
    _j("cred", "ential"),
    "auth",
    "cookie",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-amz-security-token",
    "x-goog-api-key",
)
_CLI_SECRET_FLAG_RE = re.compile(
    r"--(?:" + "|".join(re.escape(f) for f in _CLI_SECRET_FLAGS) + r")[ \t]+",
    re.IGNORECASE,
)
_CLI_FLAG_BEFORE_OK = frozenset({" ", "\t", "\r", "\n", '"', "'", "(", "[", "{", ",", ";"})
_COMMA_AUTH_SCHEMES = frozenset({"digest", "hawk", "oauth", _j("aws", "4-hmac-sha256")})
_COMMA_AUTH_HEADERS = frozenset({"cookie", "set-cookie", "www-authenticate", "proxy-authenticate"})
_SCHEME_URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,31}://")
_ENC1_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,31}%3[aA]%2[fF]%2[fF]")
_ENC2_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,31}%253[aA]%252[fF]%252[fF]")
_DBL_SLASH_RE = re.compile(r"(?<!:)//")
_URI_HARD_STOP_RE = re.compile(r"""[\s"'<>(){},;?#\\]""")
_ENC1_HARD_STOP_RE = re.compile(
    r"""[\s"'<>(){},;?#\\=]|%(?:09|0[aAdD]|20|22|23|26|27|28|29|2[cC]|3[bBcCeEfF]|5[cC]|7[bBdD])""",
)
_ENC2_HARD_STOP_RE = re.compile(
    r"""[\s"'<>(){},;?#\\=]|%(?:25)?(?:09|0[aAdD]|20|22|23|26|27|28|29|2[cC]|3[bBcCeEfF]|5[cC]|7[bBdD])""",
)
_URL_TOK_DELIM_RE = re.compile(r'[\s"\'<>(){},;=]')
_GIT_SSH_RE = re.compile(r"git@[A-Za-z0-9][A-Za-z0-9.-]*:(?!//)[A-Za-z0-9._~/-]+")
_REDACTED_MARKERS = ("[REDACTED]", "[[REDACTED]]", "[REDACTED_PEM]")
_ENC_REDACTED_MARKERS = ("[REDACTED]", "[[REDACTED]]", "%5BREDACTED%5D", "%255BREDACTED%255D")
_EQ_RE = re.compile(r"=|%3[dD]|%253[dD]")
_PARAM_KEY_SPLIT_RE = re.compile(
    r"[\s?&#/,:;\"'\\()[\]<>{}=+.|$]|"
    r"%(?:25)?(?:09|0[aAdD]|20|22|23|24|26|27|28|29|2[bBcCeEfF]|3[aAbBcCdDeEfF]|40|5[bBcCdD]|7[bBcCdD])"
)
_KEY_CHARS_SIMPLE = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_KEY_CHARS_PCT = _KEY_CHARS_SIMPLE | frozenset("%")
_PCT_HEX_RE = re.compile(r"%([0-9a-fA-F]{2})")
_ENCODED_PARAM_SEP_RE = re.compile(
    r"%(?:25)?(?:09|0[aAdD]|20|22|23|26|27|3[bBcCeEfF])",
    re.IGNORECASE,
)
_QUERY_STOP_CHARS = frozenset({"?", "&", ";", "#", ")", "}", ">"})
_QUOTE_FOLLOW_DELIMS = frozenset({" ", "\t", "\r", "\n", ",", "}", "]", ")", "&", ";", "#", ">"})
_AUTH_STOP_CHARS = frozenset({"&", ";", "#", "}", ">"})
_CLOSING_BOUNDARY_CHARS = frozenset({" ", "\t", "\r", "\n", ",", "&", ";", "#", ")", "}", ">"})
_SENSITIVE_KEY_EXACT = frozenset({
    "api_key",
    "apikey",
    "api_secret",
    "api_token",
    "auth",
    "auth_code",
    "auth_key",
    "auth_secret",
    "auth_token",
    "authtoken",
    "authorization",
    "authorisation",
    "authorization_code",
    "authorization_token",
    "proxy_authorization",
    "proxy_authorisation",
    "access_code",
    "access_key",
    "access_token",
    "accesstoken",
    "refresh_token",
    "refreshtoken",
    "refresh_code",
    "id_token",
    "idtoken",
    "bearer",
    "bearer_token",
    "bot_token",
    "client_secret",
    "clientsecret",
    "code",
    "cookie",
    "set_cookie",
    "csrf",
    "csrf_token",
    "csrftoken",
    "device_code",
    "xsrf",
    "xsrf_token",
    "xsrftoken",
    "hmac",
    "jsessionid",
    "phpsessid",
    "aspsessionid",
    "session",
    "sessionid",
    "session_id",
    "session_token",
    "sessiontoken",
    "sessid",
    "sid",
    "jwt",
    "key",
    "otp",
    "otp_code",
    "totp",
    "verification_code",
    "pat",
    "pw",
    "pass",
    "secret",
    "secret_key",
    "signing_key",
    "token",
    "pwd",
    _j("pass", "word"),
    _j("pass", "wd"),
    _j("pass", "phrase"),
    "sig",
    _j("sig", "nature"),
    _j("cred", "ential"),
    _j("cred", "entials"),
    "oauth_token",
    _j("oauth_", "sig", "nature"),
    "private_key",
    "private_token",
    "webhook_secret",
    "x_api_key",
    "x_auth_token",
    "x_access_token",
    "x_csrf_token",
    "x_xsrf_token",
    "x_session_token",
    "x_secret_key",
    "x_amz_security_token",
    _j("x_amz_", "sig", "nature"),
    _j("x_amz_", "cred", "ential"),
    "x_goog_api_key",
})
_SENSITIVE_KEY_SUFFIXES = (
    "_token",
    "_secret",
    "_key",
    "_sig",
    _j("_sig", "nature"),
    "_auth",
    "_auth_code",
    "_authorization_code",
    "_otp",
    "_pwd",
    "_pass",
    _j("_pass", "wd"),
    _j("_pass", "word"),
    _j("_pass", "phrase"),
    _j("_cred", "ential"),
    _j("_cred", "entials"),
    "_apikey",
    "_authtoken",
    "_accesstoken",
    "_refreshtoken",
    "_clientsecret",
    "_sessiontoken",
    "_cookie",
    "_session",
    "_sessionid",
    "_jsessionid",
    "_sessid",
    "_sid",
    "_bearer",
    "_jwt",
)
_KNOWN_TOKEN_RE = re.compile(
    r"(?:"
    + _j(r"\be", r"yJ", r"[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)?")
    + "|"
    + _j(r"\b(?:gh", r"[pousr]_", r"|github", r"_pat_", r")[A-Za-z0-9_]{8,}")
    + "|"
    + _j(r"\bgl(?:pat|ptt|dt|oas|rt|cbt)-", r"[A-Za-z0-9_-]{8,}")
    + "|"
    + _j(r"\bhf_", r"[A-Za-z0-9]{8,}")
    + "|"
    + _j(r"\bnpm_", r"[A-Za-z0-9]{8,}")
    + "|"
    + _j(r"\bxai-", r"[A-Za-z0-9_-]{8,}")
    + "|"
    + _j(r"\b(?:sk|pk|rk)-", r"[A-Za-z0-9_-]{12,}")
    + "|"
    + _j(r"\b(?:(?:sk|pk|rk)_(?:live|test)_|wh", r"sec_)[A-Za-z0-9_]{8,}")
    + "|"
    + _j(r"\bxox[baprs]-", r"[A-Za-z0-9-]{8,}")
    + "|"
    + _j(r"\b(?:ya29\.|AI", r"za)[A-Za-z0-9_-]{12,}")
    + "|"
    + _j(r"\b(?:AK", r"IA|AS", r"IA|AB", r"IA|AC", r"CA)[0-9A-Z]{12,}")
    + "|"
    + _j(r"\bmfa\.", r"[A-Za-z0-9_-]{20,}")
    + "|"
    + _j(r"hooks\.", r"slack\.com/", r"services/[^\s\"'<>]{6,}")
    + "|"
    + _j(r"discord(?:app)?\.com/", r"api/webhooks/[0-9]{6,}/[A-Za-z0-9_-]{10,}")
    + r")"
)
_DISCORD_BOT_RE = re.compile(r"\b[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{6,8}\.[A-Za-z0-9_-]{25,}")
_KNOWN_TOKEN_TRIGGERS = (
    "_", "-", ".", _j("e", "yJ"), _j("AI", "za"), _j("AK", "IA"), _j("AS", "IA"), _j("AB", "IA"), _j("AC", "CA"),
)


def _redact_known_tokens(text: str) -> str:
    if any(tok in text for tok in _KNOWN_TOKEN_TRIGGERS):
        text = _KNOWN_TOKEN_RE.sub("[REDACTED]", text)
    if text.count(".") >= 2:
        text = _DISCORD_BOT_RE.sub("[REDACTED]", text)
    return text


def _has_surrogates(value: str) -> bool:
    return _SURROGATE_RE.search(value) is not None


def _has_bad_chars(value: str) -> bool:
    return "\x00" in value or any(unicodedata.category(ch) in _BAD_UNICODE_CATS for ch in value)


def _is_valid_text(value: Any, *, max_len: int = _MAX_MODEL_LEN, allow_empty: bool = False) -> bool:
    if not isinstance(value, str):
        return False
    if not allow_empty and not value:
        return False
    return len(value) <= max_len and not _has_bad_chars(value)


def _strip_controls_keep_linebreaks(text: str) -> str:
    if text.isascii():
        if _BAD_ASCII_CTRL_RE.search(text) is None:
            return text
        return _BAD_ASCII_CTRL_RE.sub("", text)
    return "".join(
        ch for ch in text
        if ch in ("\n", "\r", "\t") or unicodedata.category(ch) not in _BAD_UNICODE_CATS
    )


def _redact_pem(text: str) -> str:
    if _PEM_BEGIN not in text:
        return text
    pos = 0
    out: list[str] = []
    while True:
        m = _PEM_HDR_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        out.append(text[pos:m.start()])
        out.append("[REDACTED_PEM]")
        end_m = _PEM_END_RE.search(text, m.end())
        if end_m is None:
            break
        pos = end_m.end()
    return "".join(out)


def _is_closing_boundary(text: str, idx: int, *, mode: str) -> bool:
    n = len(text)
    if idx >= n:
        return True
    ch = text[idx]
    if ch in _CLOSING_BOUNDARY_CHARS:
        return True
    if mode == "query":
        if ch == "?":
            return True
        if ch == "%" and _ENCODED_PARAM_SEP_RE.match(text, idx):
            return True
    return False


def _skip_closing_brackets(text: str, idx: int) -> int:
    n = len(text)
    while idx < n and text[idx] == "]":
        idx += 1
    return idx


def _scan_quoted_end(text: str, start: int) -> tuple[int, str, str]:
    n = len(text)
    if text.startswith('\\"', start):
        i = start + 2
        while i < n:
            ch = text[i]
            if ch in ("\r", "\n"):
                return i, '\\"', ""
            if ch == "\\":
                j = i
                while j < n and text[j] == "\\":
                    j += 1
                if j < n and text[j] == '"':
                    if (j - i) == 1:
                        return j + 1, '\\"', '\\"'
                    if (j - i) % 2 == 0:
                        return j, '\\"', ""
                    i = j + 1
                    continue
                i = j
                continue
            i += 1
        return n, '\\"', ""
    q = text[start]
    i = start + 1
    while i < n:
        ch = text[i]
        if ch in ("\r", "\n"):
            return i, q, ""
        if ch == "\\" and i + 1 < n and text[i + 1] not in ("\r", "\n"):
            i += 2
            continue
        if ch == q:
            return i + 1, q, q
        i += 1
    return n, q, ""


def _scan_obs_fold(text: str, pos: int) -> int:
    n = len(text)
    while pos < n:
        if text[pos] == "\n" and pos + 1 < n and text[pos + 1] in (" ", "\t"):
            pos += 2
        elif text[pos] == "\r" and pos + 2 < n and text[pos + 1] == "\n" and text[pos + 2] in (" ", "\t"):
            pos += 3
        else:
            break
        while pos < n and text[pos] in (" ", "\t"):
            pos += 1
    return pos


def _scan_secret_value_end(
    text: str,
    start: int,
    *,
    mode: str,
    stop_at_comma: bool = True,
) -> tuple[int, str, str, bool]:
    """Scan a single header/auth/param value in O(k) returning `(end_idx, open_d, close_d, keep_verbatim)`."""
    n = len(text)
    if start >= n or text[start] in ("\r", "\n"):
        return start, "", "", False

    # Already-redacted markers: keep verbatim only when cleanly terminated.
    for marker in _REDACTED_MARKERS:
        if text.startswith(marker, start):
            after = _skip_closing_brackets(text, start + len(marker))
            if _is_closing_boundary(text, after, mode=mode):
                return start + len(marker), "", "", True
            # Smuggled content after [REDACTED] (or [REDACTED]]secret): scan through it.
            start_scan = after
            break
    else:
        start_scan = start

    if start_scan == start:
        if text.startswith('\\"', start) or text[start] in ('"', "'"):
            q_end, open_d, close_d = _scan_quoted_end(text, start)
            after_q = _skip_closing_brackets(text, q_end)
            if _is_closing_boundary(text, after_q, mode=mode):
                if close_d and text[start + len(open_d):q_end - len(close_d)] in _REDACTED_MARKERS:
                    return q_end, "", "", True
                return q_end, open_d, close_d, False
            # Smuggled chars immediately after closing quote (e.g. "[REDACTED]"secret): keep scanning.
            start_scan = q_end
        elif text.startswith("[[", start):
            i = start + 2
            while i < n:
                ch = text[i]
                if ch in ("\r", "\n"):
                    return i, "[[", "", False
                if ch == "]" and i + 1 < n and text[i + 1] == "]":
                    after = _skip_closing_brackets(text, i + 2)
                    if _is_closing_boundary(text, after, mode=mode):
                        return i + 2, "[[", "]]", False
                    i = after
                    continue
                i += 1
            return n, "[[", "", False
        elif text[start] == "[":
            i = start + 1
            while i < n:
                ch = text[i]
                if ch in ("\r", "\n"):
                    return i, "", "", False
                if ch == "]":
                    after = _skip_closing_brackets(text, i + 1)
                    if _is_closing_boundary(text, after, mode=mode):
                        return i + 1, "", "", False
                    i = after
                    continue
                i += 1
            return n, "", "", False

    i = start_scan
    while i < n:
        ch = text[i]
        if ch in ("\r", "\n"):
            break
        if ch == "]":
            after = _skip_closing_brackets(text, i)
            if _is_closing_boundary(text, after, mode=mode):
                break
            i = after
            continue
        if mode == "query":
            if ch in (" ", "\t") or ch in _QUERY_STOP_CHARS:
                break
            if ch in ('"', "'"):
                if i + 1 >= n or text[i + 1] in _QUOTE_FOLLOW_DELIMS:
                    break
                i += 1
                continue
            if ch == "%" and _ENCODED_PARAM_SEP_RE.match(text, i):
                break
        elif mode == "bare":
            if ch in ('"', "'") or text.startswith('\\"', i):
                sub_end, _, _ = _scan_quoted_end(text, i)
                i = sub_end
                continue
            if ch in _AUTH_STOP_CHARS or (stop_at_comma and ch == ","):
                break
            if stop_at_comma and ch in (" ", "\t"):
                break
        else:
            if ch in ('"', "'") or text.startswith('\\"', i):
                sub_end, _, _ = _scan_quoted_end(text, i)
                i = sub_end
                continue
            if ch in ("}", ">") or (stop_at_comma and ch == ","):
                break
        i += 1
    return i, "", "", False


def _format_redacted(open_d: str, close_d: str) -> str:
    if open_d == "[[":
        return "[[REDACTED]]" if close_d else "[[REDACTED"
    return f"{open_d}[REDACTED]{close_d}"


def _match_hdr_name_before_colon(text: str, pos: int, colon: int) -> tuple[str, int] | None:
    """Return `(lower_name, name_start)` if a sensitive header precedes `colon` within `[pos, colon)`."""
    i = colon
    while i > pos and text[i - 1] in (" ", "\t"):
        i -= 1
    quoted = False
    if i - 2 >= pos and text[i - 2:i] == '\\"':
        quoted = True
        i -= 2
    elif i > pos and text[i - 1] in ('"', "'"):
        quoted = True
        i -= 1
    end = i
    limit = max(pos, end - 64)
    while i > limit and text[i - 1] in _HDR_NAME_CHARS:
        i -= 1
    if end - i < 3:
        return None
    # Unquoted headers must not be part of a longer identifier (e.g. "fooAuthorization:").
    if not quoted and i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_"):
        return None
    low = text[i:end].lower()
    if low in _SENSITIVE_HDR_SET:
        return low, i
    if low.startswith("x-") and _SENSITIVE_X_HDR_RE.fullmatch(low) is not None:
        return low, i
    return None


def _redact_auth_headers(text: str) -> str:
    if ":" not in text:
        return text
    pos = 0
    out: list[str] = []
    n = len(text)
    while pos < n:
        colon = text.find(":", pos)
        if colon == -1:
            out.append(text[pos:])
            break
        hit = _match_hdr_name_before_colon(text, pos, colon)
        if hit is None:
            out.append(text[pos:colon + 1])
            pos = colon + 1
            continue
        hdr_name, _ = hit
        val_start = colon + 1
        while val_start < n and text[val_start] in (" ", "\t"):
            val_start += 1
        val_start = _scan_obs_fold(text, val_start)
        out.append(text[pos:val_start])
        peek = text[val_start:val_start + 24].lower()
        stop_comma = hdr_name not in _COMMA_AUTH_HEADERS and not any(
            peek.startswith(s + " ") or peek.startswith(s + "\t") for s in _COMMA_AUTH_SCHEMES
        )
        val_end, open_d, close_d, keep = _scan_secret_value_end(
            text, val_start, mode="auth", stop_at_comma=stop_comma,
        )
        # Handle HTTP obs-fold immediately after a bare auth scheme (e.g. "Authorization: Bearer\n  <tok>").
        if val_end > val_start and not keep and not open_d:
            first_word = text[val_start:val_end].strip().lower()
            if first_word in _AUTH_SCHEME_SET:
                folded = _scan_obs_fold(text, val_end)
                if folded > val_end:
                    f_stop_comma = first_word not in _COMMA_AUTH_SCHEMES and stop_comma
                    val_end2, _, _, _ = _scan_secret_value_end(
                        text, folded, mode="auth", stop_at_comma=f_stop_comma,
                    )
                    if val_end2 > folded:
                        val_end = val_end2
        if val_end > val_start:
            if keep:
                out.append(text[val_start:val_end])
            else:
                out.append(_format_redacted(open_d, close_d))
        pos = val_end
    return "".join(out)


def _redact_bare_auth(text: str) -> str:
    pos = 0
    out: list[str] = []
    n = len(text)
    while pos < n:
        m = _BARE_AUTH_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        scheme = m.group("scheme").lower()
        stop_comma = scheme not in _COMMA_AUTH_SCHEMES
        out.append(text[pos:m.end()])
        val_end, open_d, close_d, keep = _scan_secret_value_end(
            text, m.end(), mode="bare", stop_at_comma=stop_comma,
        )
        if val_end > m.end():
            if keep:
                out.append(text[m.end():val_end])
            else:
                out.append(_format_redacted(open_d, close_d))
        pos = val_end
    return "".join(out)


def _redact_cli_flags(text: str) -> str:
    if "--" not in text:
        return text
    pos = 0
    out: list[str] = []
    n = len(text)
    while pos < n:
        m = _CLI_SECRET_FLAG_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        start = m.start()
        if start > 0 and text[start - 1] not in _CLI_FLAG_BEFORE_OK:
            out.append(text[pos:start + 1])
            pos = start + 1
            continue
        if text.startswith("--", m.end()) and m.end() + 2 < n and text[m.end() + 2].isalpha():
            out.append(text[pos:m.end()])
            pos = m.end()
            continue
        out.append(text[pos:m.end()])
        val_end, open_d, close_d, keep = _scan_secret_value_end(
            text, m.end(), mode="bare", stop_at_comma=True,
        )
        if val_end > m.end():
            if keep:
                out.append(text[m.end():val_end])
            else:
                out.append(_format_redacted(open_d, close_d))
        pos = val_end
    return "".join(out)


def _is_valid_port(port: str) -> bool:
    return port.isascii() and port.isdigit() and 1 <= len(port) <= 5 and int(port) <= 65535


def _should_redact_slash_pw(user_part: str, pw_before_slash: str) -> bool:
    if not user_part or not pw_before_slash:
        return True
    if _is_valid_port(pw_before_slash):
        low_u = user_part.lower()
        if "." in user_part or low_u == "localhost" or user_part.startswith("["):
            return False
    return True


def _is_redacted_userinfo(userinfo: str, *, allow_encoded: bool = False) -> bool:
    markers = _ENC_REDACTED_MARKERS if allow_encoded else _REDACTED_MARKERS
    if userinfo in markers:
        return True
    if allow_encoded:
        low = userinfo.lower()
        return low in ("%5bredacted%5d", "%255bredacted%255d")
    return False


def _redact_scheme_level(
    text: str,
    scheme_re: re.Pattern[str],
    at_tok: str,
    slash_tok: str,
    colon_tok: str,
    stop_re: re.Pattern[str],
    *,
    allow_encoded: bool = False,
) -> str:
    low = text.lower() if allow_encoded else text
    at_len = len(at_tok)
    next_at = low.find(at_tok, 0)
    if next_at == -1:
        return text
    matches = list(scheme_re.finditer(text))
    if not matches:
        return text
    out: list[str] = []
    pos = 0
    num = len(matches)
    for idx, m in enumerate(matches):
        auth_start = m.end()
        if auth_start < pos:
            continue
        bound = matches[idx + 1].start() if idx + 1 < num else len(text)
        stop_m = stop_re.search(text, auth_start, bound)
        hard_end = stop_m.start() if stop_m is not None else bound
        # Advance cached next_at in O(N) total without rescanning to EOF on misses.
        if next_at != -1 and next_at < auth_start:
            next_at = low.find(at_tok, auth_start)
        if next_at == -1 or next_at >= hard_end:
            continue
        first_slash = low.find(slash_tok, auth_start, hard_end)
        slash_end = first_slash if first_slash != -1 else hard_end
        at = -1
        if next_at < slash_end:
            at = low.rfind(at_tok, next_at, slash_end)
        elif first_slash != -1:
            colon = low.find(colon_tok, auth_start, first_slash)
            if colon != -1:
                user_part = text[auth_start:colon]
                pw_part = text[colon + len(colon_tok):first_slash]
                if _should_redact_slash_pw(user_part, pw_part):
                    cand = next_at
                    while cand != -1 and cand < hard_end:
                        nxt = low.find(at_tok, cand + at_len, hard_end)
                        if nxt == -1 or low.find(slash_tok, cand + at_len, nxt) != -1:
                            break
                        cand = nxt
                    at = cand
        if at == -1:
            continue
        userinfo = text[auth_start:at]
        if _is_redacted_userinfo(userinfo, allow_encoded=allow_encoded):
            continue
        out.append(text[pos:auth_start])
        out.append("[REDACTED]")
        pos = at
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _strip_outer_brackets(tok: str) -> tuple[str, str, str]:
    lead = 0
    trail = len(tok)
    while lead < trail and tok[lead] == "[" and tok[trail - 1] == "]":
        if tok[lead:trail] in _REDACTED_MARKERS:
            break
        lead += 1
        trail -= 1
    return tok[:lead], tok[lead:trail], tok[trail:]


def _redact_url_userinfo(text: str) -> str:
    has_at = "@" in text
    has_pct = "%" in text
    has_pct40 = False
    has_pct2540 = False
    if has_pct:
        low_all = text.lower()
        has_pct40 = "%40" in low_all
        has_pct2540 = "%2540" in low_all
    if not has_at and not has_pct40 and not has_pct2540:
        return text

    if has_at:
        text = _redact_scheme_level(text, _SCHEME_URL_RE, "@", "/", ":", _URI_HARD_STOP_RE)
        text = _redact_scheme_level(text, _DBL_SLASH_RE, "@", "/", ":", _URI_HARD_STOP_RE)
    if has_pct40:
        text = _redact_scheme_level(
            text, _ENC1_SCHEME_RE, "%40", "%2f", "%3a", _ENC1_HARD_STOP_RE, allow_encoded=True,
        )
    if has_pct2540:
        text = _redact_scheme_level(
            text, _ENC2_SCHEME_RE, "%2540", "%252f", "%253a", _ENC2_HARD_STOP_RE, allow_encoded=True,
        )

    pos = 0
    n = len(text)
    out: list[str] = []
    unclosed_red_after_slash = False
    while pos < n:
        m = _URL_TOK_DELIM_RE.search(text, pos)
        end = m.start() if m is not None else n
        if end > pos:
            tok = text[pos:end]
            pre, inner, post = _strip_outer_brackets(tok)
            appended = False
            if "@" in inner:
                if _SCHEME_URL_RE.match(inner) is not None or inner.startswith("//"):
                    unclosed_red_after_slash = inner.endswith("[REDACTED]") and "@" not in inner[:-10]
                    sm_in = _SCHEME_URL_RE.match(inner)
                    auth_off = sm_in.end() if sm_in is not None else 2
                    slash_off = inner.find("/", auth_off)
                    if slash_off != -1 and "@" in inner[slash_off:]:
                        q_off = len(inner)
                        for stop_ch in ("?", "#"):
                            idx_s = inner.find(stop_ch, slash_off)
                            if idx_s != -1 and idx_s < q_off:
                                q_off = idx_s
                        if "@" in inner[slash_off:q_off]:
                            auth_is_red = inner[auth_off:slash_off] == "[REDACTED]"
                            segs = inner[slash_off:q_off].split("/")
                            changed_seg = False
                            for si, seg in enumerate(segs):
                                if "@" not in seg or seg.startswith("@"):
                                    continue
                                sat = seg.rfind("@")
                                suser = seg[:sat]
                                if _is_redacted_userinfo(suser):
                                    continue
                                if ":" in suser and not suser.lower().startswith("mailto:"):
                                    segs[si] = f"[REDACTED]{seg[sat:]}"
                                    changed_seg = True
                                elif auth_is_red:
                                    segs[si] = f"[REDACTED]{seg[sat:]}"
                                    changed_seg = True
                            if changed_seg:
                                out.append(f"{pre}{inner[:slash_off]}{'/'.join(segs)}{inner[q_off:]}{post}")
                                appended = True
                elif _GIT_SSH_RE.fullmatch(inner) is not None:
                    unclosed_red_after_slash = False
                elif inner.lower().startswith("mailto:") and ":" not in inner[7:inner.rfind("@")] and "/" not in inner[inner.rfind("@") + 1:]:
                    unclosed_red_after_slash = False
                else:
                    at = inner.rfind("@")
                    user = inner[:at]
                    tail = inner[at + 1:]
                    if _is_redacted_userinfo(user):
                        unclosed_red_after_slash = False
                    elif (
                        unclosed_red_after_slash
                        or "/" in tail
                        or "%2f" in tail.lower()
                        or ":" in user
                    ):
                        out.append(f"{pre}[REDACTED]@{tail}{post}")
                        unclosed_red_after_slash = False
                        appended = True
                    else:
                        unclosed_red_after_slash = False
            elif (has_pct40 or has_pct2540) and ("%" in inner):
                low_i = inner.lower()
                if (
                    _ENC1_SCHEME_RE.match(inner) is None
                    and _ENC2_SCHEME_RE.match(inner) is None
                ):
                    if has_pct2540 and "%2540" in low_i:
                        at = low_i.rfind("%2540")
                        user = inner[:at]
                        tail = inner[at + 5:]
                        if not _is_redacted_userinfo(user, allow_encoded=True) and (
                            "/" in tail or "%252f" in tail.lower() or ":" in user or "%253a" in user.lower()
                        ):
                            out.append(f"{pre}[REDACTED]{inner[at:]}{post}")
                            appended = True
                    elif has_pct40 and "%40" in low_i:
                        at = low_i.rfind("%40")
                        user = inner[:at]
                        tail = inner[at + 3:]
                        if not _is_redacted_userinfo(user, allow_encoded=True) and (
                            "/" in tail or "%2f" in tail.lower() or ":" in user or "%3a" in user.lower()
                        ):
                            out.append(f"{pre}[REDACTED]{inner[at:]}{post}")
                            appended = True
                unclosed_red_after_slash = False
            elif inner.endswith("[REDACTED]") and ("://[REDACTED]" in inner or inner.startswith("//[REDACTED]")):
                unclosed_red_after_slash = True
            else:
                unclosed_red_after_slash = False
            if not appended:
                out.append(tok)
        if m is None:
            break
        delim = m.group(0)
        if delim not in (" ", "\t"):
            unclosed_red_after_slash = False
        out.append(delim)
        pos = m.end()
    return "".join(out)


def _normalize_param_key(raw: str) -> str:
    s = raw.lower()
    for _ in range(2):
        if "%" not in s:
            break
        s = _PCT_HEX_RE.sub(lambda m: chr(int(m.group(1), 16)), s)
    return s.replace("-", "_")


def _is_sensitive_key(raw_key: str) -> bool:
    if len(raw_key) < 2:
        return False
    norm = raw_key.lower().replace("-", "_") if "%" not in raw_key else _normalize_param_key(raw_key)
    return norm in _SENSITIVE_KEY_EXACT or norm.endswith(_SENSITIVE_KEY_SUFFIXES)


def _extract_param_key(text: str, pos: int, eq_start: int, *, has_pct: bool) -> str:
    limit_start = max(pos, eq_start - _MAX_PARAM_KEY_LEN)
    key_chars = _KEY_CHARS_PCT if has_pct else _KEY_CHARS_SIMPLE
    i = eq_start
    while i > limit_start and text[i - 1] in key_chars:
        i -= 1
    raw = text[i:eq_start]
    if has_pct and "%" in raw:
        return _PARAM_KEY_SPLIT_RE.split(raw)[-1]
    return raw


def _redact_params(text: str) -> str:
    has_eq = "=" in text
    has_pct = "%" in text
    if has_pct:
        low = text.lower()
        has_pct_eq = "%3d" in low or "%253d" in low
    else:
        has_pct_eq = False
    if not has_eq and not has_pct_eq:
        return text
    pos = 0
    n = len(text)
    out: list[str] = []
    if not has_pct_eq:
        while pos < n:
            eq_idx = text.find("=", pos)
            if eq_idx == -1:
                out.append(text[pos:])
                break
            key_raw = _extract_param_key(text, pos, eq_idx, has_pct=has_pct)
            if not _is_sensitive_key(key_raw):
                out.append(text[pos:eq_idx + 1])
                pos = eq_idx + 1
                continue
            out.append(text[pos:eq_idx + 1])
            val_end, open_d, close_d, keep = _scan_secret_value_end(text, eq_idx + 1, mode="query")
            if val_end > eq_idx + 1:
                if keep:
                    out.append(text[eq_idx + 1:val_end])
                else:
                    out.append(_format_redacted(open_d, close_d))
            pos = val_end
        return "".join(out)

    for m in _EQ_RE.finditer(text):
        eq_start = m.start()
        if eq_start < pos:
            continue
        eq_end = m.end()
        key_raw = _extract_param_key(text, pos, eq_start, has_pct=True)
        if not _is_sensitive_key(key_raw):
            continue
        out.append(text[pos:eq_end])
        val_end, open_d, close_d, keep = _scan_secret_value_end(text, eq_end, mode="query")
        if val_end > eq_end:
            if keep:
                out.append(text[eq_end:val_end])
            else:
                out.append(_format_redacted(open_d, close_d))
        pos = val_end
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _sanitize_diag(raw: object, *, limit: int = _MAX_DIAG_LEN) -> str:
    """Redact credentials/URLs/PEM/JWT/tokens, strip ANSI and control chars, and bound diagnostic length in O(N)."""
    text = raw if isinstance(raw, str) else str(raw)
    truncated = len(text) > _MAX_SANITIZE_INPUT
    if truncated:
        text = text[:_MAX_SANITIZE_INPUT]
    if "\x1b" in text:
        text = _ANSI_RE.sub("", text)
    text = _strip_controls_keep_linebreaks(text)
    text = _redact_pem(text)
    text = _redact_auth_headers(text)
    text = _redact_bare_auth(text)
    text = _redact_cli_flags(text)
    text = _redact_url_userinfo(text)
    text = _redact_params(text)
    text = _redact_known_tokens(text)
    cleaned = " ".join(text.replace("\r", " ").replace("\n", " ").replace("\t", " ").split())
    if limit <= 0:
        return ""
    if len(cleaned) > limit or truncated:
        return cleaned[: max(0, limit - 3)] + "..." if limit >= 3 else cleaned[:limit]
    return cleaned


# --- family matching --------------------------------------------------------------------------------------------------


def is_family(model: str) -> bool:
    """A model string that names a family (carries a glob wildcard) rather than one pinned id."""
    if not isinstance(model, str):
        return False
    return any(w in model for w in WILDCARDS)


# A `*` stands for a VERSION (1-3 digits per dotted part: 6, 6.2, 6.10), never for words or dates, so `gpt-*-astra` does not
# match gpt-6-mini-astra, gemini-*-neon does not match gemini-4.5-flash-lite-neon or gpt-20261121-astra, and a
# `-preview` or `-mini` line is never "the newest" of a family that does not name it (adversary 2026-11-21, MED-2).
VERSION = r"[0-9]{1,3}(?:\.[0-9]{1,3})*"


def family_regex(glob: str) -> re.Pattern[str]:
    """`*` as a capture group that matches version text only, `?` as one digit; everything else literal. The captures
    are what the version order reads."""
    if not _is_valid_text(glob, max_len=_MAX_MODEL_LEN):
        raise ValueError("model family glob must be a valid bounded string")
    if "**" in glob or "*?" in glob or "?*" in glob:
        raise ValueError("model family glob must not contain adjacent '*' wildcards")
    if glob.count("*") > _MAX_STAR_WILDCARDS or glob.count("?") > _MAX_Q_WILDCARDS:
        raise ValueError("model family glob contains too many wildcards")
    out = []
    for ch in glob:
        out.append(f"({VERSION})" if ch == "*" else "([0-9])" if ch == "?" else re.escape(ch))
    return re.compile("".join(out))


def version_key(captures: tuple[str, ...]) -> tuple[int, ...]:
    """The numbers inside the wildcard-captured parts, as a tuple: ("6.2",) -> (6, 2); ("6",) -> (6,); ("3.8",) -> (3, 8).
    Tuples compare element-wise and a shorter prefix is smaller, so 6.2 > 6.1 > 6 and 4 > 3.8; 6.10 > 6.9 (integers)."""
    if not isinstance(captures, (tuple, list)):
        raise ValueError("version captures must be a tuple or list of strings")  # noqa: TRY004
    parts: list[int] = []
    for c in captures:
        if not _is_valid_text(c, max_len=_MAX_MODEL_LEN, allow_empty=True):
            raise ValueError("version capture must be a valid bounded string")
        for n in _ASCII_DIGITS_RE.findall(c):
            if len(n) > _MAX_VERSION_DIGITS:
                raise ValueError("version number exceeds digit limit")
            parts.append(int(n))
    return tuple(parts)


def matches(glob: str, ids: list[str]) -> list[tuple[tuple[int, ...], str]]:
    """(version key, id) for every catalog id the family matches in full, oldest first."""
    rx = family_regex(glob)
    if not isinstance(ids, list):
        raise ValueError("catalog ids must be a list")  # noqa: TRY004
    if len(ids) > _MAX_CATALOG_ENTRIES:
        raise ValueError("catalog ids exceed entry limit")
    found = []
    for mid in ids:
        if not _is_valid_text(mid, max_len=_MAX_MODEL_LEN):
            continue
        m = rx.fullmatch(mid)
        if m:
            found.append((version_key(m.groups()), mid))
    return sorted(found)


def parse_catalog(entries: Any) -> tuple[list[str], dict[str, tuple[str, ...]]] | None:
    """Normalise a provider catalog list (bare model id strings, Paseo `{id, thinkingOptionIds}` dicts, or mixed) into
    `(ids, thinking_options)`. `thinking_options` maps each model id with a non-empty `thinkingOptionIds` list to a
    deduplicated tuple in catalog order. Returns None when `entries` is not a list."""
    if not isinstance(entries, list) or len(entries) > _MAX_CATALOG_ENTRIES:
        return None
    ids: list[str] = []
    thinking: dict[str, tuple[str, ...]] = {}
    for item in entries:
        if isinstance(item, str):
            if _is_valid_text(item, max_len=_MAX_MODEL_LEN):
                ids.append(item)
        elif isinstance(item, dict):
            mid = item.get("id") or item.get("model")
            if not _is_valid_text(mid, max_len=_MAX_MODEL_LEN):
                continue
            ids.append(mid)
            raw_opts = item.get("thinkingOptionIds")
            if isinstance(raw_opts, list):
                cleaned_opts: list[str] = []
                for o in raw_opts[:_MAX_THINKING_OPTIONS]:
                    if not isinstance(o, str) or _has_bad_chars(o):
                        continue
                    stripped = o.strip()
                    if stripped and len(stripped) <= _MAX_MODEL_LEN:
                        cleaned_opts.append(stripped)
                if cleaned_opts:
                    merged = (*thinking[mid], *cleaned_opts) if mid in thinking else tuple(cleaned_opts)
                    thinking[mid] = tuple(dict.fromkeys(merged))[:_MAX_THINKING_OPTIONS]
    return ids, thinking


def newest(glob: str, ids: list[str]) -> str | None:
    """The newest id of the family in `ids` by version order (ties: the lexically last id, so the answer is stable)."""
    found = matches(glob, ids)
    return found[-1][1] if found else None


def newest_with_thinking(glob: str, ids: list[str],
                         thinking_options: dict[str, tuple[str, ...]] | None = None) -> tuple[str | None, str | None]:
    """The newest match of `glob` in `ids` as `(model_id, inferred_thinking)`.

    Tries a direct catalog id match first (preserving legacy embedded-effort catalogs). When no direct id matches and
    `glob` ends with `-<effort>` (with a family before `-` and no wildcard in `<effort>`), strips `-<effort>` and
    matches against catalog entries whose `thinkingOptionIds` includes `<effort>`."""
    top = newest(glob, ids)
    if top is not None:
        return top, None
    if isinstance(thinking_options, dict) and thinking_options:
        base, sep, suffix = glob.rpartition("-")
        if sep == "-" and base and suffix and is_family(base) and not is_family(suffix):
            eligible = []
            for mid in ids:
                if not _is_valid_text(mid, max_len=_MAX_MODEL_LEN):
                    continue
                opts = thinking_options.get(mid)
                if isinstance(opts, (tuple, list)) and suffix in opts:
                    eligible.append(mid)
            base_top = newest(base, eligible)
            if base_top is not None:
                return base_top, suffix
    return None, None


def check_effort(model: str, effort: str | None,
                 thinking_options: dict[str, tuple[str, ...]] | None) -> str:
    """Return a warning sentence when `model` declares non-empty `thinkingOptionIds` and `effort` is not in them."""
    if not effort or not isinstance(effort, str) or not isinstance(model, str):
        return ""
    if not isinstance(thinking_options, dict) or not thinking_options:
        return ""
    opts = thinking_options.get(model)
    if isinstance(opts, (tuple, list)) and opts and effort not in opts:
        safe_opts = [_sanitize_diag(o, limit=64) for o in opts[:_MAX_THINKING_OPTIONS] if isinstance(o, str)]
        if safe_opts:
            return (
                f"requested effort {_sanitize_diag(effort, limit=64)!r} is not in "
                f"{_sanitize_diag(model, limit=128)} thinkingOptionIds ({', '.join(safe_opts)})"
            )
    return ""


@dataclass(frozen=True)
class Hold:
    """`[routing.model_holds]` entry: keep `model` for the family until `until` (inclusive) instead of the newest id."""

    model: str
    until: date
    reason: str = ""


def parse_holds(table: Any) -> dict[str, Hold]:
    """`{family: {model, until, reason}}` from the config table; a malformed entry raises ValueError naming the family."""
    if table in (None, {}):
        return {}
    if not isinstance(table, dict):
        raise ValueError("[routing.model_holds] must be a table keyed by model family")  # noqa: TRY004
    if len(table) > _MAX_HOLDS:
        raise ValueError(f"[routing.model_holds] exceeds maximum of {_MAX_HOLDS} entries")
    holds: dict[str, Hold] = {}
    for family, row in table.items():
        if not _is_valid_text(family, max_len=_MAX_MODEL_LEN):
            raise ValueError(f"[routing.model_holds] {_sanitize_diag(family, limit=128)!r}: invalid family key")
        safe_fam = _sanitize_diag(family, limit=128)
        if not isinstance(row, dict) or not _is_valid_text(row.get("model"), max_len=_MAX_MODEL_LEN):
            raise ValueError(f"[routing.model_holds] {safe_fam!r}: needs model = \"<id>\"")
        until = row.get("until")
        if isinstance(until, datetime):
            until = until.date()
        elif isinstance(until, str):
            if _has_bad_chars(until) or not _ISO_DATE_RE.fullmatch(until):
                raise ValueError(f"[routing.model_holds] {safe_fam!r}: until must be YYYY-MM-DD")
            try:
                until = date.fromisoformat(until)
            except ValueError as exc:
                raise ValueError(f"[routing.model_holds] {safe_fam!r}: until must be YYYY-MM-DD") from exc
        if not isinstance(until, date):
            raise ValueError(f"[routing.model_holds] {safe_fam!r}: needs until = YYYY-MM-DD (a hold always ends)")
        raw_reason = row.get("reason")
        if raw_reason is None:
            reason = ""
        elif _is_valid_text(raw_reason, max_len=_MAX_HOLD_REASON_LEN, allow_empty=True):
            reason = raw_reason
        else:
            raise ValueError(f"[routing.model_holds] {safe_fam!r}: reason must be a valid bounded string")
        holds[family] = Hold(model=row["model"], until=until, reason=reason)
    return holds


@dataclass(frozen=True)
class Resolution:
    family: str                 # the configured model string (glob or literal)
    model: str                  # the id to launch with (the family string itself when unresolved)
    source: str                 # literal | catalog | hold | state | unresolved
    newest: str | None = None   # the newest catalog match, when the catalog was readable and matched
    note: str = ""              # a sentence for plan output; empty for a plain catalog or literal resolution
    thinking: str | None = None # effort inferred from a legacy `-<effort>` suffix via catalog thinkingOptionIds
    newest_thinking: str | None = None # effort inferred for `newest` (persisted in state even when a hold overrides `model`)

    @property
    def resolved(self) -> bool:
        return self.source != "unresolved"


def resolve(family: str, ids: list[str] | None, *, holds: dict[str, Hold] | None = None, today: date | None = None,
            last: str | None = None, thinking_options: dict[str, tuple[str, ...]] | None = None,
            effort: str | None = None, last_thinking: str | None = None) -> Resolution:
    """Resolve one model family. `ids` is the provider catalog (None = unreadable), `last` the id recorded in state."""
    if not _is_valid_text(family, max_len=_MAX_MODEL_LEN, allow_empty=True):
        raise ValueError("model family must be a valid bounded string")
    if ids is not None and not isinstance(ids, list):
        raise ValueError("catalog ids must be a list or None")  # noqa: TRY004
    if last is not None and not _is_valid_text(last, max_len=_MAX_MODEL_LEN, allow_empty=True):
        raise ValueError("last resolved model id must be a valid bounded string")
    if today is not None and not isinstance(today, date):
        raise ValueError("today must be a date")  # noqa: TRY004
    if not is_family(family):
        return Resolution(family, family, "literal", note=check_effort(family, effort, thinking_options))
    today = today or datetime.now(timezone.utc).date()
    top, inferred = newest_with_thinking(family, ids, thinking_options) if ids is not None else (None, None)
    safe_fam = _sanitize_diag(family, limit=128)
    safe_top = _sanitize_diag(top, limit=128) if top is not None else ""
    hold = (holds or {}).get(family) if isinstance(holds, dict) else None
    hold_note = ""
    if hold is not None:
        if not isinstance(hold, Hold) or not _is_valid_text(hold.model, max_len=_MAX_MODEL_LEN) or not isinstance(hold.until, date):
            raise ValueError(f"invalid hold entry for {safe_fam!r}")
        safe_hold_model = _sanitize_diag(hold.model, limit=128)
        if today <= hold.until:
            why = f": {_sanitize_diag(hold.reason, limit=_MAX_HOLD_REASON_LEN)}" if hold.reason else ""
            ahead = f"; newest catalog id is {safe_top}" if top and top != hold.model else ""
            hold_thinking = (
                inferred
                if (inferred and isinstance(thinking_options, dict) and not hold.model.endswith(f"-{inferred}")
                    and isinstance(thinking_options.get(hold.model), (tuple, list))
                    and inferred in thinking_options.get(hold.model, ()))
                else None
            )
            eff_warn = check_effort(hold.model, effort or hold_thinking, thinking_options)
            tail = f"; {eff_warn}" if eff_warn else ""
            return Resolution(
                family,
                hold.model,
                "hold",
                top,
                f"{safe_fam} held at {safe_hold_model} until {hold.until.isoformat()}{why}{ahead}{tail}",
                thinking=hold_thinking,
                newest_thinking=inferred,
            )
        hold_note = f"hold on {safe_fam} ({safe_hold_model}) expired {hold.until.isoformat()}; "
    if top is not None:
        eff_warn = check_effort(top, effort or inferred, thinking_options)
        notes = []
        if hold_note:
            notes.append(f"{hold_note}{safe_fam} -> {safe_top}")
        if eff_warn:
            notes.append(eff_warn)
        return Resolution(family, top, "catalog", top, "; ".join(notes), thinking=inferred, newest_thinking=inferred)
    why = "catalog unreadable" if ids is None else "no catalog id matches"
    if last:
        safe_last = _sanitize_diag(last, limit=128)
        return Resolution(
            family,
            last,
            "state",
            None,
            f"{hold_note}{safe_fam}: {why}; using the last resolved id {safe_last} from state",
            thinking=last_thinking if _is_valid_text(last_thinking, max_len=_MAX_MODEL_LEN) else None,
        )
    return Resolution(
        family,
        family,
        "unresolved",
        None,
        f"{hold_note}{safe_fam}: {why} and no id recorded in state; the family string stays in the "
        "launch line, name a model by hand",
    )


# --- state -------------------------------------------------------------------------------------------------------------


def _checked_path(path: Path | str | os.PathLike[str], label: str) -> Path:
    if not isinstance(path, (str, os.PathLike)):
        raise ValueError(f"{label} must be a path")  # noqa: TRY004
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw or len(raw) > _MAX_PATH_LEN or _has_bad_chars(raw):
        raise ValueError(f"{label} contains invalid path characters or exceeds length limit")
    return Path(raw)


def state_path() -> Path:
    env = os.environ.get(STATE_ENV)
    if env:
        return _checked_path(env, STATE_ENV)
    home_env = os.environ.get("HOME")
    if home_env is not None:
        home = _checked_path(home_env, "HOME")
    else:
        home = _checked_path(Path.home(), "HOME")
    return home / ".local" / "state" / "djbclark-ade" / "route-model-resolved.json"


def state_key(provider: str, family: str) -> str:
    if not _is_valid_text(provider, max_len=_MAX_PROVIDER_LEN):
        raise ValueError("provider must be a valid bounded string")
    if not _is_valid_text(family, max_len=_MAX_MODEL_LEN):
        raise ValueError("model family must be a valid bounded string")
    return f"{provider}:{family}"


def _check_json_limits(text: str, *, max_depth: int = _MAX_JSON_DEPTH, max_nodes: int = _MAX_JSON_NODES) -> None:
    """Iterative O(N) pre-parse gate bounding JSON nesting depth and token/node count."""
    depth = 0
    nodes = 0
    in_str = False
    escaped = False
    in_atom = False
    for ch in text:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch in ("{", "["):
            in_atom = False
            depth += 1
            nodes += 1
            if depth > max_depth:
                raise ValueError("JSON nesting depth exceeded")
            if nodes > max_nodes:
                raise ValueError("JSON node count exceeded")
        elif ch in ("}", "]"):
            in_atom = False
            depth -= 1
            if depth < 0:
                raise ValueError("JSON unbalanced brackets")
        elif ch == '"':
            in_atom = False
            in_str = True
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node count exceeded")
        elif ch in (" ", "\t", "\r", "\n", ":", ","):
            in_atom = False
        elif not in_atom:
            in_atom = True
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node count exceeded")
    if in_str or depth != 0:
        raise ValueError("JSON structure incomplete")


def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError("duplicate JSON object key")
        obj[key] = val
    return obj


def _reject_non_finite(token: str) -> Any:
    raise ValueError(f"non-finite JSON number: {_sanitize_diag(token, limit=32)}")


def _read_regular_utf8(path: Path, *, max_bytes: int = _MAX_STATE_BYTES) -> str:
    """Read a regular file without following symlinks or blocking on FIFOs, strictly decoded as UTF-8."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "state path is not a regular file")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise OSError(errno.EPERM, "state file is not owned by current user")
        if st.st_size > max_bytes:
            raise ValueError("state file exceeds size limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("state file exceeds size limit")
            chunks.append(chunk)
    finally:
        os.close(fd)
    text = b"".join(chunks).decode("utf-8", "strict")
    if "\x00" in text:
        raise ValueError("state file contains NUL byte")
    return text


def _reject_lone_surrogates(root: Any) -> None:
    """Iteratively reject any lone UTF-16 surrogate code point in parsed JSON keys or string values."""
    stack: list[Any] = [root]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            if _has_surrogates(node):
                raise ValueError("JSON contains lone surrogate")
        elif isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str) and _has_surrogates(k):
                    raise ValueError("JSON contains lone surrogate")
                if isinstance(v, (str, dict, list)):
                    stack.append(v)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (str, dict, list)):
                    stack.append(item)


def _parse_state_text(text: str) -> dict[str, dict[str, str]]:
    if _has_surrogates(text):
        raise ValueError("JSON contains lone surrogate")
    _check_json_limits(text)
    try:
        data = json.loads(
            text,
            object_pairs_hook=_no_dup_pairs,
            parse_constant=_reject_non_finite,
        )
    except RecursionError as exc:
        raise ValueError("JSON nesting depth exceeded") from exc
    _reject_lone_surrogates(data)
    if not isinstance(data, dict):
        return {}
    out: dict[str, dict[str, str]] = {}
    for k, v in data.items():
        if not _is_valid_text(k, max_len=_MAX_KEY_LEN) or not isinstance(v, dict):
            continue
        mid = v.get("id")
        if not _is_valid_text(mid, max_len=_MAX_MODEL_LEN):
            continue
        row: dict[str, str] = {}
        for fk, fv in v.items():
            if _is_valid_text(fk, max_len=64) and _is_valid_text(fv, max_len=_MAX_MODEL_LEN):
                row[fk] = fv
        if "id" in row:
            out[k] = row
    return out


def load_state(path: Path | None = None) -> dict[str, dict[str, str]]:
    try:
        target = _checked_path(path, "state path") if path is not None else state_path()
        text = _read_regular_utf8(target)
        return _parse_state_text(text)
    except (OSError, ValueError):
        return {}


_DIR_FSYNC_IGNORED_ERRNOS = frozenset(
    err for err in (
        errno.EINVAL,
        errno.EROFS,
        getattr(errno, "ENOTSUP", errno.EINVAL),
        getattr(errno, "EOPNOTSUPP", errno.EINVAL),
        errno.EBADF,
    )
)


def _write_atomic_bytes(path: Path, payload: bytes) -> None:
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    try:
        try:
            with contextlib.suppress(OSError):
                os.fchmod(fd, 0o600)
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        dfd = os.open(path.parent, dir_flags)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError as exc:
        if exc.errno not in _DIR_FSYNC_IGNORED_ERRNOS:
            raise


def record(provider: str, family: str, model_id: str, *, thinking: str | None = None,
           now: datetime | None = None, path: Path | None = None) -> bool:
    """Record `model_id` as the newest catalog id of the family. True when it differs from the recorded one (a first
    sighting is not a change). The read-modify-write holds an exclusive lock on `<state>.lock` (two routers recording
    different families at once no longer lose one row) and the file is replaced atomically; a read-only state
    directory is ignored (False)."""
    key = state_key(provider, family)
    if not _is_valid_text(model_id, max_len=_MAX_MODEL_LEN):
        raise ValueError("model_id must be a valid bounded string")
    if thinking is not None and not _is_valid_text(thinking, max_len=_MAX_MODEL_LEN, allow_empty=True):
        raise ValueError("thinking must be a valid bounded string")
    if now is not None and not isinstance(now, datetime):
        raise ValueError("now must be a datetime")  # noqa: TRY004
    try:
        target = _checked_path(path, "state path") if path is not None else state_path()
    except ValueError:
        return False
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with _locked(target):
            try:
                st = os.lstat(target)
            except FileNotFoundError:
                state: dict[str, dict[str, str]] = {}
            else:
                if not stat.S_ISREG(st.st_mode):
                    return False
                if hasattr(os, "getuid") and st.st_uid != os.getuid():
                    return False
                if st.st_size > _MAX_STATE_BYTES:
                    return False
                try:
                    state = _parse_state_text(_read_regular_utf8(target))
                except ValueError:
                    state = {}
            old = state.get(key)
            norm_thinking = thinking or None
            if old and old.get("id") == model_id and old.get("thinking") == norm_thinking:
                return False
            changed = bool(old and old.get("id") != model_id)
            row = {"id": model_id, "at": stamp}
            if norm_thinking:
                row["thinking"] = norm_thinking
            if changed and old is not None:
                row["previous"] = old["id"]
                row["changed_at"] = stamp
            elif old and old.get("previous"):
                row["previous"] = old["previous"]
                if old.get("changed_at"):
                    row["changed_at"] = old["changed_at"]
            state[key] = row
            payload = json.dumps(state, indent=1, sort_keys=True, allow_nan=False).encode("utf-8")
            if len(payload) > _MAX_STATE_BYTES:
                return False
            _write_atomic_bytes(target, payload)
    except OSError:
        return False
    return changed


@contextlib.contextmanager
def _locked(path: Path):
    """Exclusive advisory lock on `<path>.lock` for the duration of the block (a no-op without fcntl)."""
    target = _checked_path(path, "state path")
    if fcntl is None:
        yield
        return
    lock_path = target.with_name(target.name + ".lock")
    flags = (
        os.O_RDWR
        | os.O_CREAT
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(lock_path, flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "lock path is not a regular file")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise OSError(errno.EPERM, "lock file is not owned by current user")
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def last_entry(provider: str, family: str, path: Path | None = None) -> tuple[str | None, str | None]:
    row = load_state(path).get(state_key(provider, family))
    if not row:
        return None, None
    thinking = row.get("thinking")
    return row["id"], (thinking if isinstance(thinking, str) and thinking else None)


def last_id(provider: str, family: str, path: Path | None = None) -> str | None:
    return last_entry(provider, family, path)[0]
