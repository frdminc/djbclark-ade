#!/usr/bin/env python3
"""Execute one bounded wake pass for a single role under admission.lock."""
from __future__ import annotations

import argparse
import errno
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
from typing import NoReturn

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_INTERRUPTED = 130

MAX_PATH_LEN = 4096
MAX_HOME_LEN = 4096
MAX_ENV_LEN = 4096
MAX_DIAG_LEN = 1024
MAX_MODULE_BYTES = 2 * 1024 * 1024
MAX_JSON_BYTES = 1 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_INT_DIGITS = 4300
MAX_OUTPUT_BYTES = 256 * 1024
MAX_READ_CHUNK = 65536

_ROLE_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}\Z")
_ERROR_CODE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}\Z")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_BAD_PATH_CTRL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\ud800-\udfff]"
)
_BAD_TEXT_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]")
_RED_MARKER = "[REDACTED]"
_RED_ATOM = r"\[+REDACTED\]+"
_RED_SEP_CHAR = r"(?:[ \t]|//|%2[fF]%2[fF]|%252[fF]%252[fF])*"
_RED_RUN = _RED_ATOM + r"(?:" + _RED_SEP_CHAR + _RED_ATOM + r")*"

_SLASH_PAT = r"(?:/|%2[fF]|%252[fF])"
_COLON_PAT = r"(?::|%3[aA]|%253[aA])"
_AT_PAT = r"(?:@|%40|%2540)"
_EQ_PAT = r"(?:=|%3[dD]|%253[dD])"
_CRLF_ENC_PAT = r"(?:\r\n|\r|\n|%250[dD]%250[aA]|%250[aAdD]|%0[dD]%0[aA]|%0[aAdD])"

_PEM_BEGIN_RE = re.compile(
    r"-----BEGIN [A-Z0-9 _-]{0,64}PRIVATE KEY(?: BLOCK)?-----"
)
_PEM_END_RE = re.compile(
    r"-----END [A-Z0-9 _-]{0,64}PRIVATE KEY(?: BLOCK)?-----"
)
_PPK_BEGIN_RE = re.compile(r"PuTTY-User-Key-File-\d+:")
_PPK_MAC_RE = re.compile(r"Private-MAC:[ \t]*[0-9A-Fa-f]+")
_PPK_SENSITIVE_FIELD_RE = re.compile(
    r"(?i)(?:^|(?<=[\r\n]))("
    r"Private-(?:Lines|MAC|Key|Encryption|Comment)"
    r"):[ \t]*([^\r\n]*)"
)
_AGE_SECRET_RE = re.compile(r"(?<![A-Za-z0-9_-])AGE-SECRET-KEY-1[A-Z0-9]{10,}")
_DER_PRIVKEY_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])(?:"
    r"MII[A-Za-z0-9+/_-]{48,}={0,2}|"
    r"MIGH[A-Za-z0-9+/_-]{36,}={0,2}|"
    r"MHcC[A-Za-z0-9+/_-]{36,}={0,2}|"
    r"MC4C[A-Za-z0-9+/_-]{32,}={0,2}"
    r")"
)

_SLACK_WEBHOOK_RE = re.compile(
    r"(?i)(hooks\.slack(?:-gov)?\.com"
    + _SLASH_PAT
    + r"(?:services|triggers|workflows)"
    + _SLASH_PAT
    + r")(?!\[REDACTED\])[A-Za-z0-9_-]{6,}"
    + _SLASH_PAT
    + r"[A-Za-z0-9_-]{6,}"
    + _SLASH_PAT
    + r"[A-Za-z0-9_-]{12,}"
)
_DISCORD_WEBHOOK_RE = re.compile(
    r"(?i)((?:canary\.|ptb\.)?discord(?:app)?\.com"
    + _SLASH_PAT
    + r"api"
    + _SLASH_PAT
    + r"(?:v[0-9]+"
    + _SLASH_PAT
    + r")?webhooks"
    + _SLASH_PAT
    + r")[0-9]+"
    + _SLASH_PAT
    + r"(?!\[REDACTED\])[^\s\"'<>&#?;,)\]\[]+"
)
_DISCORD_REL_WEBHOOK_RE = re.compile(
    r"(?i)((?:"
    + _SLASH_PAT
    + r"api|(?<![A-Za-z0-9_])api)"
    + _SLASH_PAT
    + r"(?:v[0-9]+"
    + _SLASH_PAT
    + r")?webhooks"
    + _SLASH_PAT
    + r")[0-9]+"
    + _SLASH_PAT
    + r"(?!\[REDACTED\])[^\s\"'<>&#?;,)\]\[]+"
)

_NEEDS_STRIP_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\ud800-\udfff]"
)
_SCHEME_SEP_RE = re.compile(
    r"(?i)(?::" + _SLASH_PAT + _SLASH_PAT + r"|%3[aA]%2[fF]%2[fF]|%253[aA]%252[fF]%252[fF])"
)
_RED_AT_BARE_TOK_RE = re.compile(
    r"(?i)(\[+REDACTED\]+)([ \t]*)("
    + _AT_PAT
    + r")("
    + _SLASH_PAT
    + r"?)(?!\[REDACTED\]|/|%2[fF]|%252[fF])([^\s\"'<>&#?;,)/@]+)"
)
_USERINFO_DELIMS = frozenset(" \t\r\n\"'<>(),;")

_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]{8,})?|"
    r"github_pat_[A-Za-z0-9_]{12,}|"
    r"gh[pousr]_[A-Za-z0-9_]{10,}|"
    r"sk-ant-[A-Za-z0-9_-]{10,}|"
    r"sk-proj-[A-Za-z0-9_-]{10,}|"
    r"sk-svcacct-[A-Za-z0-9_-]{10,}|"
    r"sk-admin-[A-Za-z0-9_-]{10,}|"
    r"sk_(?:live|test)_[A-Za-z0-9]{12,}|"
    r"rk_(?:live|test)_[A-Za-z0-9]{12,}|"
    r"whsec_[A-Za-z0-9]{12,}|"
    r"sk-[A-Za-z0-9_-]{16,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"xapp-\d-[A-Za-z0-9-]{12,}|"
    r"(?:AKIA|ASIA|AROA|AIDA|AGPA|ANPA|ANVA)[A-Z0-9]{16}(?![A-Z0-9])|"
    r"AIza[A-Za-z0-9_-]{20,}|"
    r"ya29\.[A-Za-z0-9._-]{16,}|"
    r"gl(?:pat|dt|rt)-[A-Za-z0-9_-]{10,}|"
    r"hf_[A-Za-z0-9]{10,}|"
    r"npm_[A-Za-z0-9]{10,}|"
    r"pypi-[A-Za-z0-9_-]{10,}|"
    r"do[por]_v1_[A-Fa-f0-9]{16,}|"
    r"lin_api_[A-Za-z0-9]{10,}|"
    r"ntn_[A-Za-z0-9]{16,}|"
    r"pscale_tkn_[A-Za-z0-9_]{12,}|"
    r"sbp_[A-Za-z0-9]{16,}|"
    r"r8_[A-Za-z0-9]{16,}|"
    r"gsk_[A-Za-z0-9]{16,}|"
    r"pplx-[A-Za-z0-9]{16,}|"
    r"xai-[A-Za-z0-9]{16,}|"
    r"cfut_[A-Za-z0-9_-]{16,}|"
    r"dapi[0-9a-f]{32}(?![0-9a-f])|"
    r"shpat_[0-9a-f]{32}(?![0-9a-f])|"
    r"LTAI[A-Za-z0-9]{16,}|"
    r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|"
    r"[0-9]{8,12}:AA[A-Za-z0-9_-]{20,}"
    r")"
)

_SENSITIVE_HEADER_NAMES = (
    "proxy-authorization",
    "authorization",
    "x-ovh-application",
    "x-ovh-consumer",
    "x-ovh-signature",
    "x-auth-token",
    "x-api-key",
    "x-access-token",
    "x-session-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-gitlab-token",
    "x-vault-token",
    "x-consul-token",
    "x-nomad-token",
    "x-webhook-secret",
    "x-hub-signature-256",
    "x-hub-signature",
    "x-signature",
    "private-token",
    "client-secret",
    "access-token",
    "auth-token",
    "api-key",
    "set-cookie",
    "cookie",
)
_SENSITIVE_HDR_PAT = "|".join(re.escape(name) for name in _SENSITIVE_HEADER_NAMES)
_CRLF_HDR_RE = re.compile(
    r"(?i)("
    + _CRLF_ENC_PAT
    + r"[ \t]*(?:"
    + _SENSITIVE_HDR_PAT
    + r")(?:"
    + _COLON_PAT
    + r"[ \t]*|[ \t]+))(?P<val>[^\r\n\"'<>]+)"
)
_HDR_COLON_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])((?:"
    + _SENSITIVE_HDR_PAT
    + r")"
    + _COLON_PAT
    + r"[ \t]*)(?P<val>[^\r\n\"'<>]+)"
)
_HDR_NOCOLON_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])((?:"
    + _SENSITIVE_HDR_PAT
    + r")[ \t]+)(?!:|%3[aA]|%253[aA])(?P<val>[^\s\"'<>&#;,)]+)"
)
_DIGEST_LEAD_RE = re.compile(r"(?i)(?<![A-Za-z0-9_-])digest[ \t]+")
_DIGEST_PARAM_RE = re.compile(
    r"(?i)([A-Za-z0-9_-]+[ \t]*=[ \t]*)"
    r"(?:\"([^\"]*)\"|'([^']*)'|(?P<bq>\\+\")((?:[^\"\\]|\\(?!\"))*)(?P=bq)|\"([^\"]*)$|([^\s,;\"']+))"
)
_AUTH_SCHEME_RE = re.compile(
    r"(?i)\b(bearer|token|basic)([ \t]*[:=][ \t]*|[ \t]+)(?P<val>[^\s\"'<>&#;,)\r\n]+)"
)
_PROSE_TOK_RE = re.compile(
    r"(?i)\b((?:bearer|api|access|auth|session|refresh|id|secret|private|client)[ \t]+token"
    r"(?:[ \t]+(?:is|was|equals))?|token[ \t]+(?:is|was|equals))([ \t]+)"
    r"(?P<val>[^\s\"'<>&#;,)\r\n]+)"
)

_CLI_USER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(?P<flag>-[uU]|--(?:proxy-)?user)(?:"
    r"(?P<sep1>[ \t]*=[ \t]*|[ \t]+)(?P<qu>\"[^\"]*\"|'[^']*')"
    r"|(?P<sep2>[ \t]*=[ \t]*|[ \t]+)(?P<uval>[^\s\"']+)"
    r"|(?P<attached>[^\s\"'=]+)"
    r")"
)
_GIT_PUSH_PREFIX_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])git[ \t]+(?:[^\r\n;&|]*[ \t])?push[ \t]+\Z"
)
_CLI_USER_TAIL_SEP_RE = re.compile(r"[ \t]*(?::|%3[aA]|%253[aA])[ \t]*")
_CLI_USER_TAIL_VAL_RE = re.compile(r"\"[^\"]*\"|'[^']*'|[^\s\"']+")
_CLI_SECRET_FLAG_NAMES = (
    "password",
    "passwd",
    "passphrase",
    "pass",
    "pw",
    "token",
    "access-token",
    "auth-token",
    "api-key",
    "apikey",
    "secret",
    "client-secret",
    "bearer",
    "private-key",
    "signing-key",
    "consumer-key",
    "application-secret",
)
_CLI_SECRET_FLAG_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(--(?:"
    + "|".join(_CLI_SECRET_FLAG_NAMES)
    + r"))(?:(=|[ \t]+)(?:\"([^\"]*)\"|'([^']*)'|([^\s\"']+)))"
)

_ENV_EXPORT_RE = re.compile(
    r"(?i)\b(export[ \t]+)([A-Za-z_][A-Za-z0-9_]*)(=[ \t]*)"
    r"(?:\"([^\"]*)\"|'([^']*)'|([^\s\"';&#,)]+))"
)
_SECRET_KEY_EXACT = frozenset({
    "token",
    "secret",
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "pass",
    "pw",
    "apikey",
    "api_key",
    "api-key",
    "access_key",
    "access-key",
    "secret_key",
    "secret-key",
    "private_key",
    "private-key",
    "signing_key",
    "signing-key",
    "auth_key",
    "auth-key",
    "auth",
    "sig",
    "signature",
    "hmac",
    "sas",
    "credential",
    "credentials",
    "session",
    "sessionid",
    "session_id",
    "session-id",
    "sid",
    "cookie",
    "set_cookie",
    "set-cookie",
    "ovh_application_key",
    "ovh-application-key",
    "ovh_application_secret",
    "ovh-application-secret",
    "ovh_consumer_key",
    "ovh-consumer-key",
    "redirect_uri",
    "redirect-uri",
    "redirect_url",
    "redirect-url",
    "return_url",
    "return-url",
    "next_url",
    "next-url",
    "callback_url",
    "callback-url",
    "webhook_url",
    "webhook-url",
    "callback",
    "redirect",
    "href",
    "url",
})
_SECRET_KEY_SUFFIXES = (
    "_token", "-token",
    "_secret", "-secret",
    "_password", "-password",
    "_passwd", "-passwd",
    "_passphrase", "-passphrase",
    "_pwd", "-pwd",
    "_pass", "-pass",
    "_pw", "-pw",
    "_api_key", "-api-key",
    "_apikey", "-apikey",
    "_access_key", "-access-key",
    "_secret_key", "-secret-key",
    "_private_key", "-private-key",
    "_signing_key", "-signing-key",
    "_auth_key", "-auth-key",
    "_app_key", "-app-key",
    "_application_key", "-application-key",
    "_application_secret", "-application-secret",
    "_consumer_key", "-consumer-key",
    "_credential", "-credential",
    "_credentials", "-credentials",
    "_signature", "-signature",
    "_hmac", "-hmac",
)
_SECRET_KEY_TRIGGERS = (
    "token", "secret", "pass", "pwd", "_pw", "-pw", "key",
    "cred", "sig", "hmac", "session", "sid", "sas", "auth", "ovh",
    "webhook", "url", "href", "callback", "redirect", "cookie",
)
_SECRET_KEY_TRIGGER_RE = re.compile("|".join(re.escape(tok) for tok in _SECRET_KEY_TRIGGERS))
_JSON_KV_RE = re.compile(
    r'"([A-Za-z0-9_-]+)"([ \t]*:[ \t]*)(?:"((?:[^"\\]|\\.)*)"|([^\s,}\]]+))'
)
_JSON_ESC_KV_RE = re.compile(
    r'(?P<pre>(?P<bs>\\+)"(?P<key>[A-Za-z0-9_-]+)(?P=bs)"[ \t]*:[ \t]*(?P=bs)")'
    r'(?P<val>(?:[^"\\]|\\\\|\\(?!"))*)'
    r'(?P<end>(?P=bs)")'
)
_QUERY_KV_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(%25(?:26|3[fFbB])|%(?:26|3[fFbB])|[?&;])?([A-Za-z0-9_-]+)("
    + _EQ_PAT
    + r")[ \t]*(?:\"([^\"]*)\"|'([^']*)'|((?:(?!%26|%2526|%3[bB]|%253[bB])[^\s\"'<>&#;),])+))"
)
_YAML_COLON_KV_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])([A-Za-z0-9_-]+)("
    + _COLON_PAT
    + r"[ \t]+)(?:\"([^\"]*)\"|'([^']*)'|([^\s\"'<>&#;,)\r\n]+))"
)
_WS_COLLAPSE_RE = re.compile(r"[\r\n\t]+")

_PROSE_STOPWORDS = frozenset({
    "a", "an", "and", "are", "absent", "accepted", "already", "always",
    "appeared", "appears", "arrived", "attached", "bad", "be", "by", "can",
    "changed", "check", "cleanly", "cleared", "completed", "configured",
    "correctly", "could", "created", "deleted", "denied", "detected", "did",
    "disabled", "do", "does", "dropped", "empty", "enabled", "error",
    "excluded", "exist", "exists", "expected", "expired", "failed", "false",
    "field", "file", "finished", "for", "forbidden", "format", "found", "from",
    "given", "good", "granted", "had", "has", "have", "header", "headers",
    "help", "ignored", "in", "inactive", "included", "invalid", "is", "issued",
    "loaded", "logged", "long", "malformed", "masked", "matched", "mismatch",
    "missing", "must", "needed", "never", "news", "none", "not", "null", "of",
    "ok", "okay", "omitted", "on", "only", "option", "or", "parsed", "passed",
    "path", "pending", "please", "present", "properly", "provided", "ready",
    "received", "redacted", "refreshed", "rejected", "remained", "remains",
    "removed", "required", "retry", "returned", "revoked", "role", "rotated",
    "safely", "saved", "scheme", "see", "set", "short", "should", "skipped",
    "stored", "stripped", "succeeded", "successfully", "the", "to", "too",
    "true", "try", "type", "unavailable", "undefined", "unknown", "unset",
    "updated", "usage", "use", "used", "using", "valid", "validated", "value",
    "values", "verified", "via", "was", "well", "were", "will", "with",
    "worked", "would",
})
_AUTH_SCHEME_PROSE_WORDS = frozenset({
    "token", "tokens", "auth", "authentication", "authorization",
    "scheme", "schemes", "flow", "credential", "credentials",
    "header", "headers", "prefix", "format", "type", "param", "parameter",
})
_SCHEME_SP_AT_STOPWORDS = frozenset({
    "and", "or", "to", "from", "at", "via", "for", "with", "in", "on", "by",
    "email", "mail", "contact", "see",
})
_BENIGN_AT_HOSTS = frozenset({
    "localhost", "127.0.0.1", "example.com", "example.org", "example.net",
})
_COLON_SEPS = ("%253a", "%3a", ":")
_SLASH_SEPS = ("%252f", "%2f", "/")
_LINE_CTRL_KEEP = frozenset({"\t", "\n", "\r"})
_BIDI_ZERO_WIDTH = frozenset({
    "\u061c", "\u200b", "\u200c", "\u200d", "\u200e", "\u200f",
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069", "\ufeff",
})


class _WakeGuardError(ValueError):
    """Fail-closed guard error carrying an opaque diagnostic code."""

    def __init__(self, code: str) -> None:
        safe = code if _ERROR_CODE_RE.fullmatch(code) else "UNKNOWN"
        super().__init__(safe)
        self.code = safe


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_redacted_marker(val: str) -> bool:
    if not val or val[0] != "[" or val[-1] != "]":
        return False
    return val == _RED_MARKER or _redacted_marker_len(val, 0) == len(val)


def _redacted_marker_len(text: str, pos: int) -> int:
    """Return length of `[+REDACTED]+` starting at pos, or 0 if not matched."""
    n = len(text)
    if pos >= n or text[pos] != "[":
        return 0
    if text[pos : pos + 10] == _RED_MARKER:
        return 10
    i = pos
    while i < n and text[i] == "[":
        i += 1
    if text[i : i + 8].upper() != "REDACTED":
        return 0
    i += 8
    if i >= n or text[i] != "]":
        return 0
    while i < n and text[i] == "]":
        i += 1
    return i - pos


def _consume_line_sep(text: str, pos: int) -> int:
    """Advance past CRLF, bare CR, or LF line separator."""
    n = len(text)
    if pos < n and text[pos] == "\r":
        pos += 1
        if pos < n and text[pos] == "\n":
            pos += 1
        return pos
    if pos < n and text[pos] == "\n":
        return pos + 1
    return pos


def _is_tail_secret(word: str) -> bool:
    if not word or word.startswith("--"):
        return False
    if _is_redacted_marker(word):
        return False
    stripped = word.strip(".,:;!?'\")(")
    if not stripped:
        return False
    return stripped.lower() not in _PROSE_STOPWORDS


def _is_secret_key(key: str) -> bool:
    if len(key) < 2:
        return False
    low = key.lower()
    if low in _SECRET_KEY_EXACT:
        return True
    if _SECRET_KEY_TRIGGER_RE.search(low) is None:
        return False
    if low.endswith(_SECRET_KEY_SUFFIXES):
        return True
    if low.startswith(("ovh_", "ovh-", "x_ovh_", "x-ovh-")):
        return True
    return low in (
        "api_token", "api-token", "auth_token", "auth-token",
        "access_token", "access-token", "refresh_token", "refresh-token",
        "id_token", "id-token", "bearer_token", "bearer-token",
        "session_token", "session-token", "csrf_token", "csrf-token",
        "client_secret", "client-secret", "webhook_secret", "webhook-secret",
        "db_password", "db-password", "database_url", "database-url",
    )


def _preserve_trailing_punct(val: str) -> tuple[str, str]:
    """Separate trailing sentence punctuation (`.`/`?`/`,`) from a secret value."""
    if len(val) > 1 and val[-1] in (".", "?"):
        return val[:-1], val[-1]
    return val, ""


def _strip_ansi_and_controls(text: str) -> str:
    """Strip surrogates, ANSI/OSC/DCS/SOS/PM/APC/CSI/ISO-2022, C0/C1, and bidi in O(N)."""
    if not text:
        return ""
    if _NEEDS_STRIP_RE.search(text) is None:
        return text
    if _SURROGATE_RE.search(text) is not None:
        text = _SURROGATE_RE.sub("", text)
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        oc = ord(ch)
        if ch == "\x1b":
            if i + 1 < n:
                nxt = text[i + 1]
                if nxt in ("]", "P", "X", "^", "_"):
                    i += 2
                    while i < n:
                        c = text[i]
                        if c == "\x07" or c == "\x9c":
                            i += 1
                            break
                        if c == "\x1b" and i + 1 < n and text[i + 1] == "\\":
                            i += 2
                            break
                        i += 1
                    continue
                if nxt == "[":
                    i += 2
                    while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                        i += 1
                    while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                        i += 1
                    if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                        i += 1
                    continue
                if 0x20 <= ord(nxt) <= 0x2F:
                    i += 2
                    while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                        i += 1
                    if i < n and 0x30 <= ord(text[i]) <= 0x7E:
                        i += 1
                    continue
                if 0x30 <= ord(nxt) <= 0x7E:
                    i += 2
                    continue
            i += 1
            continue
        if oc in (0x90, 0x98, 0x9D, 0x9E, 0x9F):
            i += 1
            while i < n:
                c = text[i]
                if c == "\x07" or c == "\x9c":
                    i += 1
                    break
                if c == "\x1b" and i + 1 < n and text[i + 1] == "\\":
                    i += 2
                    break
                i += 1
            continue
        if oc == 0x9B:
            i += 1
            while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                i += 1
            while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                i += 1
            if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                i += 1
            continue
        if (oc < 0x20 and ch not in _LINE_CTRL_KEEP) or (0x7F <= oc <= 0x9F):
            i += 1
            continue
        if ch in _BIDI_ZERO_WIDTH:
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _redact_pem_ppk_age_der(text: str) -> str:
    """Redact PEM/OpenSSH/PPK blocks (including bare CR), AGE keys, and DER PKCS#8."""
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        pem_m = _PEM_BEGIN_RE.search(text, pos)
        ppk_m = _PPK_BEGIN_RE.search(text, pos)
        if pem_m is None and ppk_m is None:
            out.append(text[pos:])
            break
        if pem_m is not None and (ppk_m is None or pem_m.start() <= ppk_m.start()):
            out.append(text[pos : pem_m.start()])
            out.append(_RED_MARKER)
            end_m = _PEM_END_RE.search(text, pem_m.end())
            if end_m is None:
                break
            pos = end_m.end()
        elif ppk_m is not None:
            out.append(text[pos : ppk_m.start()])
            out.append(_RED_MARKER)
            mac_m = _PPK_MAC_RE.search(text, ppk_m.end())
            if mac_m is None:
                break
            pos = mac_m.end()
    result = "".join(out)
    result = _PEM_END_RE.sub(_RED_MARKER, result)
    # Redact orphan PPK sensitive lines (Private-Lines body honors CR, LF, CRLF).
    if "private-" in result.lower():
        res_out: list[str] = []
        cursor = 0
        rlen = len(result)
        while cursor < rlen:
            m = _PPK_SENSITIVE_FIELD_RE.search(result, cursor)
            if m is None:
                res_out.append(result[cursor:])
                break
            res_out.append(result[cursor : m.start()])
            label = m.group(1)
            val = m.group(2)
            parts = val.split()
            last_idx = len(parts) - 1
            already_clean = bool(parts) and all(
                _is_redacted_marker(tok)
                or (tok.endswith(":") and tok.lower().startswith("private-"))
                or (
                    idx == last_idx
                    and any(
                        p_lbl.startswith(tok.lower())
                        for p_lbl in (
                            "private-lines:",
                            "private-mac:",
                            "private-key:",
                            "private-encryption:",
                            "private-comment:",
                        )
                    )
                )
                for idx, tok in enumerate(parts)
            )
            if already_clean:
                res_out.append(m.group(0))
            else:
                res_out.append(f"{label}: {_RED_MARKER}")
            cursor = m.end()
            if label.lower() == "private-lines":
                digits = val.strip()
                if digits.isdigit():
                    count = min(int(digits), 128)
                    for _ in range(count):
                        nxt = _consume_line_sep(result, cursor)
                        if nxt == cursor or nxt >= rlen:
                            break
                        line_end = nxt
                        while line_end < rlen and result[line_end] not in ("\r", "\n"):
                            line_end += 1
                        cursor = line_end
        result = "".join(res_out)
    result = _AGE_SECRET_RE.sub(_RED_MARKER, result)
    return _DER_PRIVKEY_RE.sub(_RED_MARKER, result)


def _first_sep(lower: str, seps: tuple[str, ...], start: int = 0) -> tuple[int, int]:
    best_i = -1
    best_len = 0
    for sep in seps:
        idx = lower.find(sep, start)
        if idx != -1 and (best_i == -1 or idx < best_i):
            best_i = idx
            best_len = len(sep)
    return best_i, (best_i + best_len if best_i != -1 else -1)


def _last_sep(lower: str, seps: tuple[str, ...]) -> tuple[int, int]:
    best_i = -1
    best_len = 0
    for sep in seps:
        idx = lower.rfind(sep)
        if idx > best_i:
            best_i = idx
            best_len = len(sep)
    return best_i, (best_i + best_len if best_i != -1 else -1)


def _is_benign_host(host: str) -> bool:
    low = host.lower().strip(".,:;!?'\")(")
    if not low:
        return True
    if low in _BENIGN_AT_HOSTS:
        return True
    if "." in low:
        labels = low.split(".")
        if len(labels[-1]) >= 2 and labels[-1].isalpha() and all(lbl for lbl in labels):
            return False
    return low in _PROSE_STOPWORDS


def _redact_bare_at_slash(text: str) -> str:
    """Redact URI/bare userinfo before `@`/`%40`/`%2540` in strict O(N) with monotonic floor."""
    next_at = text.find("@")
    next_40 = text.find("%40")
    next_2540 = text.find("%2540")
    if next_at == -1 and next_40 == -1 and next_2540 == -1:
        return text

    out: list[str] = []
    floor = 0
    emit_pos = 0
    n = len(text)
    delims = _USERINFO_DELIMS
    while True:
        if next_at != -1 and next_at < floor:
            next_at = text.find("@", floor)
        if next_40 != -1 and next_40 < floor:
            next_40 = text.find("%40", floor)
        if next_2540 != -1 and next_2540 < floor:
            next_2540 = text.find("%2540", floor)

        if next_40 == -1 and next_2540 == -1:
            if next_at == -1:
                break
            at_pos = next_at
            at_len = 1
        else:
            at_pos = -1
            at_len = 0
            if next_at != -1:
                at_pos = next_at
                at_len = 1
            if next_40 != -1 and (at_pos == -1 or next_40 < at_pos):
                at_pos = next_40
                at_len = 3
            if next_2540 != -1 and (at_pos == -1 or next_2540 < at_pos):
                at_pos = next_2540
                at_len = 5
            if at_pos == -1:
                break
        at_end = at_pos + at_len

        # Fast check if `@` is followed by `/` (raw or 1x/2x pct-encoded).
        if at_end < n:
            ac = text[at_end]
            if ac == "/":
                at_followed_by_slash = True
            elif ac == "%":
                after_low = text[at_end : at_end + 5].lower()
                at_followed_by_slash = after_low.startswith("%2f") or after_low.startswith("%252f")
            else:
                at_followed_by_slash = False
        else:
            at_followed_by_slash = False

        # Walk backward to token start, strictly clamped at monotonic floor.
        start = at_pos
        while start > floor and text[start - 1] not in delims:
            start -= 1
        if start == at_pos:
            floor = at_end
            continue

        body = text[start:at_pos]
        has_pct = "%" in body
        prefix_end = start
        scheme_found = False
        if "://" in body or (has_pct and ("%2f%2f" in body.lower() or "%252f%252f" in body.lower())):
            scheme_m = None
            for m in _SCHEME_SEP_RE.finditer(body):
                scheme_m = m
            if scheme_m is not None:
                prefix_end = start + scheme_m.end()
                body = text[prefix_end:at_pos]
                has_pct = "%" in body
                scheme_found = True

        redact = False
        redact_from = prefix_end
        if scheme_found and body:
            redact = True
        elif at_followed_by_slash and body:
            redact = True
        elif body:
            has_colon = ":" in body
            has_slash = "/" in body
            if has_colon or has_slash or has_pct:
                if has_pct:
                    body_low = body.lower()
                    c_start, c_end = _first_sep(body_low, _COLON_SEPS)
                    s_start, s_end = _first_sep(body_low, _SLASH_SEPS)
                else:
                    c_start = body.find(":") if has_colon else -1
                    c_end = c_start + 1 if c_start != -1 else -1
                    s_start = body.find("/") if has_slash else -1
                    s_end = s_start + 1 if s_start != -1 else -1
                    body_low = body
                if c_start != -1 and (s_start == -1 or c_start < s_start):
                    before_col = body_low[:c_start].lower() if not has_pct and c_start == 6 else body_low[:c_start]
                    after_col = body[c_end:]
                    if before_col != "mailto" and (after_col or c_end == len(body)):
                        redact = True
                elif s_start != -1:
                    before_sl = body_low[:s_start]
                    after_sl = body[s_end:]
                    if before_sl and after_sl and not before_sl.startswith((".", "-")):
                        if c_start != -1:
                            redact = True
                        else:
                            if has_pct:
                                _, last_sl_e = _last_sep(body_low, _SLASH_SEPS)
                            else:
                                last_idx = body.rfind("/")
                                last_sl_e = last_idx + 1 if last_idx != -1 else 0
                            if 0 < last_sl_e < len(body):
                                redact_from = prefix_end + last_sl_e
                                redact = True

        if redact and (text[redact_from] != "[" or not _is_redacted_marker(text[redact_from:at_pos])):
            if redact_from > emit_pos:
                out.append(text[emit_pos:redact_from])
            out.append(_RED_MARKER)
            emit_pos = at_pos

        floor = at_end

    if emit_pos == 0:
        return text
    out.append(text[emit_pos:])
    return "".join(out)


def _redact_spaced_red_at(text: str) -> str:
    """Collapse spaced `[REDACTED] <secret>@host` and `[REDACTED] <secret> @/` in O(N)."""
    if (" " not in text and "\t" not in text) or "redacted" not in text.lower():
        return text
    n = len(text)
    out: list[str] = []
    emit = 0
    i = 0
    while i < n:
        pos = text.find("[", i)
        if pos == -1:
            break
        i = pos
        mlen = _redacted_marker_len(text, i)
        if mlen == 0:
            while i < n and text[i] == "[":
                i += 1
            continue
        m_end = i + mlen
        sp = m_end
        while sp < n and text[sp] in (" ", "\t"):
            sp += 1
        if sp > m_end and sp < n:
            if text[sp] == "[" and _redacted_marker_len(text, sp) > 0:
                i = sp
                continue
            tok_end = sp
            while tok_end < n and text[tok_end] not in " \t\r\n\"'<>(),;@":
                if text[tok_end] == "%":
                    low3 = text[tok_end : tok_end + 5].lower()
                    if low3.startswith("%40") or low3.startswith("%2540"):
                        break
                tok_end += 1
            if tok_end > sp:
                tok_text = text[sp:tok_end]
                tok_low = tok_text.lower()
                if "[redacted]" in tok_low or "://" in tok_low:
                    i = sp
                    continue
                tail_low = text[tok_end : tok_end + 5].lower()
                if tail_low.startswith(("@", "%40", "%2540")):
                    out.append(text[emit:i])
                    out.append(_RED_MARKER)
                    emit = tok_end
                    i = tok_end
                    continue
                sp2 = tok_end
                while sp2 < n and text[sp2] in (" ", "\t"):
                    sp2 += 1
                if sp2 > tok_end and sp2 < n and _is_tail_secret(tok_text):
                    t2 = text[sp2 : sp2 + 10].lower()
                    if t2.startswith(("@", "%40", "%2540")):
                        out.append(text[emit:i])
                        out.append(_RED_MARKER)
                        emit = sp2
                        i = sp2
                        continue
        i = m_end
    if emit == 0:
        return text
    out.append(text[emit:])
    return "".join(out)


def _redact_scheme_sp_at_linear(text: str) -> str:
    """Redact URI userinfo separated from scheme or `@` by spaces/tabs in strict O(N)."""
    next_scheme_m = _SCHEME_SEP_RE.search(text, 0)
    if next_scheme_m is None:
        return text
    next_at = text.find("@")
    next_40 = text.find("%40")
    next_2540 = text.find("%2540")
    n = len(text)
    out: list[str] = []
    emit_pos = 0
    hard_delims = frozenset("\r\n\"'<>#?(),;")

    while next_scheme_m is not None:
        s_end = next_scheme_m.end()
        after_m = _SCHEME_SEP_RE.search(text, s_end)
        if next_at != -1 and next_at < s_end:
            next_at = text.find("@", s_end)
        if next_40 != -1 and next_40 < s_end:
            next_40 = text.find("%40", s_end)
        if next_2540 != -1 and next_2540 < s_end:
            next_2540 = text.find("%2540", s_end)
        at_pos = -1
        if next_at != -1:
            at_pos = next_at
        if next_40 != -1 and (at_pos == -1 or next_40 < at_pos):
            at_pos = next_40
        if next_2540 != -1 and (at_pos == -1 or next_2540 < at_pos):
            at_pos = next_2540
        if at_pos == -1:
            break

        limit = min(at_pos, after_m.start()) if after_m is not None else at_pos
        i = s_end
        hit_stop = False
        while i < limit:
            if text[i] in hard_delims:
                hit_stop = True
                break
            i += 1
        if hit_stop or i != at_pos:
            next_scheme_m = after_m
            continue

        lead = s_end
        while lead < at_pos and text[lead] in (" ", "\t"):
            lead += 1
        trim_end = at_pos
        while trim_end > lead and text[trim_end - 1] in (" ", "\t"):
            trim_end -= 1
        if lead >= trim_end:
            next_scheme_m = after_m
            continue

        inner = text[lead:trim_end]
        has_ws = " " in inner or "\t" in inner
        if not has_ws and lead == s_end and trim_end == at_pos:
            next_scheme_m = after_m
            continue
        if inner[0] == "[" and _is_redacted_marker(inner):
            next_scheme_m = after_m
            continue

        should_redact = True
        if has_ws:
            tokens = inner.split()
            for tok in tokens:
                if tok.strip(".,:;!?'\")(").lower() in _SCHEME_SP_AT_STOPWORDS:
                    should_redact = False
                    break
            if should_redact and len(tokens) >= 2:
                t0 = tokens[0]
                t0_low = t0.lower()
                t1_low = tokens[1].lower()
                has_col = (
                    ":" in t0
                    or "%3a" in t0_low
                    or "%253a" in t0_low
                    or t1_low.startswith((":", "%3a", "%253a"))
                )
                if not has_col:
                    if lead == s_end and ("/" in t0 or ("." in t0 and not t0.startswith("."))):
                        should_redact = False
                    elif lead > s_end and "/" in t0 and "." in t0:
                        should_redact = False
        if should_redact:
            if lead > emit_pos:
                out.append(text[emit_pos:lead])
            out.append(_RED_MARKER)
            emit_pos = trim_end
        next_scheme_m = after_m

    if emit_pos == 0:
        return text
    if emit_pos < n:
        out.append(text[emit_pos:])
    return "".join(out)


def _replace_red_at_bare_tok(m: re.Match[str]) -> str:
    red, sp, at, sl, val = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)
    if _is_redacted_marker(val):
        return m.group(0)
    if sl:
        if not sp and val.strip(".,:;!?'\")(").lower() in _PROSE_STOPWORDS:
            return m.group(0)
        return f"{red}{sp}{at}{sl}{_RED_MARKER}"
    if _is_benign_host(val):
        return m.group(0)
    return f"{red}{sp}{at}{_RED_MARKER}"


def _redact_userinfo(text: str) -> str:
    next_at = text.find("@")
    next_40 = text.find("%40")
    next_2540 = text.find("%2540")
    if next_at == -1 and next_40 == -1 and next_2540 == -1:
        return text
    if (" " in text or "\t" in text) and (
        "://" in text or "%2f%2f" in text.lower() or "%252f%252f" in text.lower()
    ):
        text = _redact_scheme_sp_at_linear(text)
    text = _redact_spaced_red_at(text)
    text = _redact_bare_at_slash(text)
    if "redacted" not in text.lower():
        return text
    return _RED_AT_BARE_TOK_RE.sub(_replace_red_at_bare_tok, text)


def _redact_digest_linear(text: str) -> str:
    """Redact RFC 7616 Digest parameter chains (header or standalone) in strict O(N)."""
    if "digest" not in text.lower():
        return text
    out: list[str] = []
    emit = 0
    cursor = 0
    n = len(text)
    while cursor < n:
        lm = _DIGEST_LEAD_RE.search(text, cursor)
        if lm is None:
            break
        p = lm.end()
        # Skip leading redacted markers before Digest parameter list.
        while p < n and text[p] == "[":
            mlen = _redacted_marker_len(text, p)
            if mlen == 0:
                break
            p += mlen
            while p < n and text[p] in (" ", "\t", ","):
                p += 1
        matched_any = False
        while p < n:
            pm = _DIGEST_PARAM_RE.match(text, p)
            if pm is None:
                break
            matched_any = True
            key_eq, dq, sq, bq, bqv, unclosed, uq = pm.groups()
            if dq is not None:
                rep = None if _is_redacted_marker(dq) else f'{key_eq}"{_RED_MARKER}"'
            elif sq is not None:
                rep = None if _is_redacted_marker(sq) else f"{key_eq}'{_RED_MARKER}'"
            elif bq is not None and bqv is not None:
                rep = None if _is_redacted_marker(bqv) else f"{key_eq}{bq}{_RED_MARKER}{bq}"
            elif unclosed is not None:
                rep = None if _is_redacted_marker(unclosed) else f'{key_eq}"{_RED_MARKER}'
            elif uq is not None:
                rep = None if _is_redacted_marker(uq) else f"{key_eq}{_RED_MARKER}"
            else:
                rep = None
            if rep is not None:
                out.append(text[emit : pm.start()])
                out.append(rep)
                emit = pm.end()
            p = pm.end()
            nxt = p
            while nxt < n and text[nxt] in (" ", "\t"):
                nxt += 1
            if nxt < n and text[nxt] == ",":
                nxt += 1
                while nxt < n and text[nxt] in (" ", "\t"):
                    nxt += 1
                p = nxt
            elif nxt > p and _DIGEST_PARAM_RE.match(text, nxt) is not None:
                p = nxt
            else:
                break
        cursor = p if matched_any and p > lm.end() else lm.end()
    if emit == 0:
        return text
    out.append(text[emit:])
    return "".join(out)


def _replace_auth_scheme(m: re.Match[str]) -> str:
    scheme, sep, raw_val = m.group(1), m.group(2), m.group("val")
    val, trail = _preserve_trailing_punct(raw_val)
    if _is_redacted_marker(val):
        return m.group(0)
    if ":" not in sep and "=" not in sep:
        low_val = val.strip(".,:;!?'\")(").lower()
        if (
            low_val in _PROSE_STOPWORDS
            or low_val in _AUTH_SCHEME_PROSE_WORDS
            or (low_val.startswith("token=") and "[redacted]" in low_val)
        ):
            return m.group(0)
    return f"{scheme}{sep}{_RED_MARKER}{trail}"


def _replace_prose_tok(m: re.Match[str]) -> str:
    lead, sp, raw_val = m.group(1), m.group(2), m.group("val")
    val, trail = _preserve_trailing_punct(raw_val)
    if _is_redacted_marker(val):
        return m.group(0)
    if val.strip(".,:;!?'\")(").lower() in _PROSE_STOPWORDS:
        return m.group(0)
    return f"{lead}{sp}{_RED_MARKER}{trail}"


def _redact_cli_user_token(tok: str) -> str:
    if len(tok) >= 2 and tok[0] == '"' and tok[-1] == '"':
        return f'"{_RED_MARKER}"'
    if len(tok) >= 2 and tok[0] == "'" and tok[-1] == "'":
        return f"'{_RED_MARKER}'"
    val, trail = _preserve_trailing_punct(tok)
    if _is_redacted_marker(val):
        return tok
    return f"{_RED_MARKER}{trail}"


def _redact_cli_user_linear(text: str, low: str | None = None) -> str:
    """Redact CLI `-u`/`-U`/`--user`/`--proxy-user` (spaced, quoted, attached) in O(N)."""
    if low is None:
        low = text.lower()
    has_git = "git" in low
    has_pct = "%" in text
    has_col = ":" in text or (has_pct and ("%3a" in low or "%253a" in low))
    out: list[str] = []
    emit = 0
    cursor = 0
    n = len(text)
    while cursor < n:
        m = _CLI_USER_RE.search(text, cursor)
        if m is None:
            break
        flag = m.group("flag")
        qu = m.group("qu")
        uval = m.group("uval")
        attached = m.group("attached")
        if attached is not None and len(flag) != 2:
            cursor = m.start("attached")
            continue
        sep = m.group("sep1") if qu is not None else (m.group("sep2") if uval is not None else "")
        first = qu if qu is not None else (uval if uval is not None else attached or "")
        end_pos = m.end()

        # Preserve `git push -u <remote> <branch>` when unquoted and credential-free.
        if (
            has_git
            and flag == "-u"
            and uval is not None
            and "=" not in sep
            and ":" not in uval
            and "@" not in uval
            and "%" not in uval
            and not _is_redacted_marker(uval)
            and _GIT_PUSH_PREFIX_RE.search(text[max(0, m.start() - 120) : m.start()]) is not None
        ):
            sep_m = _CLI_USER_TAIL_SEP_RE.match(text, end_pos) if has_col else None
            if sep_m is None:
                cursor = end_pos
                continue

        if qu is not None:
            rep = f"{flag}{sep}{_redact_cli_user_token(qu)}"
            sep_m = _CLI_USER_TAIL_SEP_RE.match(text, end_pos) if has_col else None
            if sep_m is not None:
                pm = _CLI_USER_TAIL_VAL_RE.match(text, sep_m.end())
                if pm is not None:
                    pw_tok = pm.group(0)
                    if not (text[sep_m.end() - 1] in (" ", "\t") and pw_tok.startswith("-")):
                        rep = f"{rep}{sep_m.group(0)}{_redact_cli_user_token(pw_tok)}"
                        end_pos = pm.end()
        else:
            if has_col and "%" in first:
                c_idx, c_end = _first_sep(first.lower(), _COLON_SEPS)
            elif has_col and ":" in first:
                c_idx = first.find(":")
                c_end = c_idx + 1
            else:
                c_idx = -1
                c_end = -1
            if c_idx != -1:
                u_part = first[:c_idx]
                col_part = first[c_idx:c_end]
                p_part = first[c_end:]
                u_rep = "" if not u_part else _redact_cli_user_token(u_part)
                if p_part:
                    p_rep = _redact_cli_user_token(p_part)
                    rep = f"{flag}{sep}{u_rep}{col_part}{p_rep}"
                else:
                    ws_end = end_pos
                    while ws_end < n and text[ws_end] in (" ", "\t"):
                        ws_end += 1
                    pm = _CLI_USER_TAIL_VAL_RE.match(text, ws_end)
                    if pm is not None and not (ws_end > end_pos and pm.group(0).startswith("-")):
                        rep = f"{flag}{sep}{u_rep}{col_part}{_redact_cli_user_token(pm.group(0))}"
                        end_pos = pm.end()
                    else:
                        rep = f"{flag}{sep}{u_rep}{col_part}"
            else:
                u_rep = _redact_cli_user_token(first)
                sep_m = _CLI_USER_TAIL_SEP_RE.match(text, end_pos) if has_col else None
                if sep_m is not None:
                    pm = _CLI_USER_TAIL_VAL_RE.match(text, sep_m.end())
                    if pm is not None and not (text[sep_m.end() - 1] in (" ", "\t") and pm.group(0).startswith("-")):
                        rep = f"{flag}{sep}{u_rep}{sep_m.group(0)}{_redact_cli_user_token(pm.group(0))}"
                        end_pos = pm.end()
                    else:
                        rep = f"{flag}{sep}{u_rep}"
                elif uval is not None and end_pos < n and text[end_pos] in (" ", "\t"):
                    tok_s = end_pos
                    while tok_s < n and text[tok_s] in (" ", "\t"):
                        tok_s += 1
                    if tok_s < n and text[tok_s] not in "-\"' \t\r\n":
                        tok_e = tok_s
                        while tok_e < n and text[tok_e] not in " \t\r\n\"'":
                            tok_e += 1
                        tok = text[tok_s:tok_e]
                        if (
                            "://" not in tok
                            and not _is_redacted_marker(tok)
                            and tok.strip(".,:;!?'\")(").lower() not in _PROSE_STOPWORDS
                            and not _is_benign_host(tok)
                        ):
                            rep = f"{flag}{sep}{u_rep} {_redact_cli_user_token(tok)}"
                            end_pos = tok_e
                        else:
                            rep = f"{flag}{sep}{u_rep}"
                    else:
                        rep = f"{flag}{sep}{u_rep}"
                else:
                    rep = f"{flag}{sep}{u_rep}"

        orig = text[m.start() : end_pos]
        if rep != orig:
            out.append(text[emit : m.start()])
            out.append(rep)
            emit = end_pos
        cursor = max(end_pos, m.end())
    if emit == 0:
        return text
    out.append(text[emit:])
    return "".join(out)


def _replace_cli_secret(m: re.Match[str]) -> str:
    flag, sep, dq, sq, uq = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)
    if dq is not None:
        return f'{flag}{sep}"{_RED_MARKER}"'
    if sq is not None:
        return f"{flag}{sep}'{_RED_MARKER}'"
    val, trail = _preserve_trailing_punct(uq)
    if _is_redacted_marker(val):
        return m.group(0)
    return f"{flag}{sep}{_RED_MARKER}{trail}"


def _replace_hdr_val(m: re.Match[str]) -> str:
    prefix, raw_val = m.group(1), m.group("val")
    if _is_redacted_marker(raw_val.strip()):
        return m.group(0)
    if _DIGEST_LEAD_RE.match(raw_val) is not None and raw_val.rstrip().endswith(("=", "=\\", "=\\\\")):
        after = m.string[m.end("val") : m.end("val") + 16]
        if after.startswith(('"[REDACTED]', "'[REDACTED]")):
            return m.group(0)
    low_first = raw_val.strip().split(" ", 1)[0].strip(".,:;!?'\")(").lower()
    if ":" not in prefix and "%3a" not in prefix.lower() and "%253a" not in prefix.lower():
        if low_first in _PROSE_STOPWORDS:
            return m.group(0)
    val, trail = _preserve_trailing_punct(raw_val)
    return f"{prefix}{_RED_MARKER}{trail}"


def _replace_env_export(m: re.Match[str]) -> str:
    exp, key, eq, dq, sq, uq = m.groups()
    if not _is_secret_key(key):
        return m.group(0)
    if dq is not None:
        return f'{exp}{key}{eq}"{_RED_MARKER}"'
    if sq is not None:
        return f"{exp}{key}{eq}'{_RED_MARKER}'"
    val, trail = _preserve_trailing_punct(uq)
    if _is_redacted_marker(val):
        return m.group(0)
    return f"{exp}{key}{eq}{_RED_MARKER}{trail}"


def _replace_json_kv(m: re.Match[str]) -> str:
    key, sep, qv, uq = m.group(1), m.group(2), m.group(3), m.group(4)
    if not _is_secret_key(key):
        return m.group(0)
    if qv is not None:
        if _is_redacted_marker(qv):
            return m.group(0)
        return f'"{key}"{sep}"{_RED_MARKER}"'
    if uq.lower() in ("null", "true", "false") or _is_redacted_marker(uq):
        return m.group(0)
    return f'"{key}"{sep}{_RED_MARKER}'


def _replace_json_esc_kv(m: re.Match[str]) -> str:
    if not _is_secret_key(m.group("key")):
        return m.group(0)
    val = m.group("val")
    if _is_redacted_marker(val):
        return m.group(0)
    return f"{m.group('pre')}{_RED_MARKER}{m.group('end')}"


def _replace_query_kv(m: re.Match[str]) -> str:
    lead, key, eq, dq, sq, uq = m.groups()
    if not _is_secret_key(key):
        return m.group(0)
    lead_s = lead or ""
    if dq is not None:
        return f'{lead_s}{key}{eq}"{_RED_MARKER}"'
    if sq is not None:
        return f"{lead_s}{key}{eq}'{_RED_MARKER}'"
    val, trail = _preserve_trailing_punct(uq)
    if _is_redacted_marker(val):
        return m.group(0)
    return f"{lead_s}{key}{eq}{_RED_MARKER}{trail}"


def _replace_yaml_colon_kv(m: re.Match[str]) -> str:
    key, sep, dq, sq, uq = m.groups()
    if not _is_secret_key(key):
        return m.group(0)
    if dq is not None:
        return f'{key}{sep}"{_RED_MARKER}"'
    if sq is not None:
        return f"{key}{sep}'{_RED_MARKER}'"
    val, trail = _preserve_trailing_punct(uq)
    if _is_redacted_marker(val) or val.strip(".,:;!?'\")(").lower() in _PROSE_STOPWORDS:
        return m.group(0)
    return f"{key}{sep}{_RED_MARKER}{trail}"


def _skip_red_run(text: str, start: int) -> int:
    """Advance past 1+ `[REDACTED]` markers separated by spaces/tabs or slashes in O(N)."""
    n = len(text)
    mlen = _redacted_marker_len(text, start)
    if mlen == 0:
        return start
    pos = start + mlen
    while pos < n:
        scan = pos
        while scan < n:
            ch = text[scan]
            if ch in (" ", "\t", "/"):
                scan += 1
            elif ch == "%":
                low6 = text[scan : scan + 5].lower()
                if low6.startswith("%252f"):
                    scan += 5
                elif low6.startswith("%2f"):
                    scan += 3
                else:
                    break
            else:
                break
        if scan == pos or scan >= n or text[scan] != "[":
            break
        nlen = _redacted_marker_len(text, scan)
        if nlen == 0:
            break
        pos = scan + nlen
    return pos


def _has_chained_tail_trigger(text: str, run_start: int, has_pct: bool) -> bool:
    """Return True if a `[REDACTED]` run sits in a context where trailing tokens may be smuggled."""
    p = run_start
    while p > 0 and text[p - 1] in (" ", "\t"):
        p -= 1
    if p >= 2 and text[p - 2 : p] == "//":
        return True
    if p > 0 and text[p - 1] == "=":
        return True
    if has_pct:
        if p >= 6 and text[p - 6 : p].lower() == "%2f%2f":
            return True
        if p >= 10 and text[p - 10 : p].lower() == "%252f%252f":
            return True
        if p >= 3 and text[p - 3 : p].lower() == "%3d":
            return True
        if p >= 5 and text[p - 5 : p].lower() == "%253d":
            return True
    col_end = -1
    if p > 0 and text[p - 1] == ":":
        col_end = p - 1
    elif has_pct and p >= 3 and text[p - 3 : p].lower() == "%3a":
        col_end = p - 3
    elif has_pct and p >= 5 and text[p - 5 : p].lower() == "%253a":
        col_end = p - 5
    if col_end != -1:
        ks = col_end
        while ks > 0 and col_end - ks < 64 and (text[ks - 1].isalnum() or text[ks - 1] in "_-"):
            ks -= 1
        key_low = text[ks:col_end].lower()
        if key_low and (
            _is_secret_key(key_low)
            or key_low in _SENSITIVE_HEADER_NAMES
            or key_low in ("bearer", "token", "basic", "digest")
        ):
            return True
    if p < run_start:
        ws = p
        while ws > 0 and p - ws < 32 and (text[ws - 1].isalnum() or text[ws - 1] in "_-"):
            ws -= 1
        word_low = text[ws:p].lower()
        if word_low in ("bearer", "token", "basic", "digest", "authorization", "proxy-authorization"):
            return True
    # Check if the current non-whitespace token contains a URI scheme separator before run_start.
    ts = run_start
    while ts > 0 and run_start - ts < 256 and text[ts - 1] not in " \t\r\n\"'<>(),;@":
        ts -= 1
    if ts < run_start:
        tok_prefix = text[ts:run_start]
        if "://" in tok_prefix:
            return True
        if has_pct and "%" in tok_prefix:
            tp_low = tok_prefix.lower()
            if "%2f%2f" in tp_low or "%252f%252f" in tp_low:
                return True
    return False


def _redact_chained_tails_linear(text: str) -> str:
    """Redact smuggled tails after redacted markers in keys, headers, URIs, and `//` in O(N)."""
    if " " not in text and "\t" not in text and "//" not in text:
        return text
    if "redacted" not in text.lower():
        return text
    has_pct = "%" in text
    n = len(text)
    out: list[str] = []
    emit = 0
    i = 0
    while i < n:
        pos = text.find("[", i)
        if pos == -1:
            break
        mlen = _redacted_marker_len(text, pos)
        if mlen == 0:
            i = pos + 1
            while i < n and text[i] == "[":
                i += 1
            continue
        run_start = pos
        run_end = _skip_red_run(text, run_start)
        has_q_dot = run_end < n and text[run_end] in (".", "?")
        has_dbl_slash_after = run_end + 1 < n and text[run_end] == "/" and text[run_end + 1] == "/"
        has_ws_after = run_end < n and text[run_end] in (" ", "\t")
        has_q_dot_ws = has_q_dot and run_end + 1 < n and text[run_end + 1] in (" ", "\t")
        if not has_dbl_slash_after and not has_q_dot_ws and not has_ws_after:
            i = run_end
            continue
        is_trigger = has_q_dot_ws or has_dbl_slash_after or _has_chained_tail_trigger(text, run_start, has_pct)
        if not is_trigger:
            i = run_end
            continue

        if has_dbl_slash_after:
            cur = run_end + 2
            t_end = cur
            while t_end < n and text[t_end] not in " \t\r\n\"'<>&#?;,)":
                t_end += 1
            if t_end < n and text[t_end] in "?&#;" and "://" in text[cur:t_end].lower():
                while t_end < n and text[t_end] not in " \t\r\n\"'<>),":
                    t_end += 1
            tail = text[cur:t_end]
            if (
                tail
                and "[redacted]" not in tail.lower()
                and not tail.lower().startswith(("@", "%40", "%2540"))
                and _is_tail_secret(tail)
            ):
                _, trail = _preserve_trailing_punct(tail)
                out.append(text[emit:cur])
                out.append(_RED_MARKER + trail)
                emit = t_end
                cur = t_end
            else:
                i = run_end
                continue
        else:
            cur = run_end + 1 if has_q_dot_ws else run_end

        redacted_any = has_dbl_slash_after
        while cur < n:
            tok_start = cur
            while tok_start < n and text[tok_start] in (" ", "\t"):
                tok_start += 1
            if tok_start == cur or tok_start >= n:
                break
            if text[tok_start] == "[":
                nlen = _redacted_marker_len(text, tok_start)
                if nlen > 0 and redacted_any:
                    cur = tok_start + nlen
                    continue
                if nlen > 0:
                    break
            t_end = tok_start
            while t_end < n and text[t_end] not in " \t\r\n\"'<>&#?;,)":
                t_end += 1
            if t_end < n and text[t_end] in "?&#;" and "://" in text[tok_start:t_end].lower():
                while t_end < n and text[t_end] not in " \t\r\n\"'<>),":
                    t_end += 1
            tail = text[tok_start:t_end]
            if not tail:
                break
            tail_low = tail.lower()
            if (
                "[redacted]" in tail_low
                or tail_low.startswith(("@", "%40", "%2540"))
                or (
                    t_end == n
                    and tail_low.startswith(("//", "%2f%2f", "%252f%252f"))
                    and tail_low.endswith("=")
                )
                or not _is_tail_secret(tail)
            ):
                break
            _, trail = _preserve_trailing_punct(tail)
            out.append(text[emit:tok_start])
            out.append(_RED_MARKER + trail)
            emit = t_end
            cur = t_end
            redacted_any = True
        i = max(cur, run_end)
    if emit == 0:
        return text
    out.append(text[emit:])
    return "".join(out)


def _collapse_brackets_linear(text: str) -> str:
    """Collapse `[+REDACTED]+` and adjacent `[REDACTED]` runs in strict O(N)."""
    if "[[" not in text and "]]" not in text and "][" not in text:
        return text
    if "redacted" not in text.lower():
        return text
    n = len(text)
    out: list[str] = []
    emit = 0
    i = 0
    while i < n:
        pos = text.find("[", i)
        if pos == -1:
            break
        i = pos
        mlen = _redacted_marker_len(text, i)
        if mlen == 0:
            while i < n and text[i] == "[":
                i += 1
            continue
        end = i + mlen
        while end < n and text[end] == "[":
            next_len = _redacted_marker_len(text, end)
            if next_len == 0:
                break
            end += next_len
        if text[i:end] != _RED_MARKER:
            out.append(text[emit:i])
            out.append(_RED_MARKER)
            emit = end
        i = end
    if emit == 0:
        return text
    out.append(text[emit:])
    return "".join(out)


def _truncate_utf8(text: str, max_chars: int, max_bytes: int | None = None) -> str:
    """Truncate text without splitting multi-byte UTF-8 sequences or leaving surrogates."""
    if _SURROGATE_RE.search(text) is not None:
        text = text.encode("utf-8", errors="replace").decode("utf-8")
    if len(text) > max_chars:
        text = text[:max_chars]
    if max_bytes is not None:
        encoded = text.encode("utf-8")
        if len(encoded) > max_bytes:
            end = max_bytes
            while end > 0 and (encoded[end] & 0xC0) == 0x80:
                end -= 1
            text = encoded[:end].decode("utf-8")
    return text


def _sanitize_diag(raw: object, max_len: int = MAX_DIAG_LEN) -> str:
    """Sanitize diagnostic text in O(N), idempotently, without splitting UTF-8."""
    text = raw if isinstance(raw, str) else str(raw)
    text = _strip_ansi_and_controls(text)
    if not text:
        return ""

    low = text.lower()
    if (
        "private key" in low
        or "putty-" in low
        or "private-" in low
        or "age-secret-key-" in low
        or "MII" in text
        or "MIGH" in text
        or "MHcC" in text
        or "MC4C" in text
    ):
        text = _redact_pem_ppk_age_der(text)
        low = text.lower()
    if "slack" in low:
        text = _SLACK_WEBHOOK_RE.sub(r"\g<1>" + _RED_MARKER, text)
    if "discord" in low:
        text = _DISCORD_WEBHOOK_RE.sub(r"\g<1>" + _RED_MARKER, text)
    if "webhooks" in low:
        text = _DISCORD_REL_WEBHOOK_RE.sub(r"\g<1>" + _RED_MARKER, text)
    # Run Digest before header regexes so quoted Digest parameters are not truncated at `"`.
    if "digest" in low:
        text = _redact_digest_linear(text)
    if "\r" in text or "\n" in text or "%0" in low or "%250" in low:
        text = _CRLF_HDR_RE.sub(_replace_hdr_val, text)
    if any(tok in low for tok in ("auth", "cookie", "key", "token", "secret", "sig", "ovh")):
        if ":" in text or "%3a" in low or "%253a" in low:
            text = _HDR_COLON_RE.sub(_replace_hdr_val, text)
        if " " in text or "\t" in text:
            text = _HDR_NOCOLON_RE.sub(_replace_hdr_val, text)
    if "-u" in low or "--user" in low or "--proxy-user" in low:
        text = _redact_cli_user_linear(text, low)
    if "--" in text:
        text = _CLI_SECRET_FLAG_RE.sub(_replace_cli_secret, text)
    if "export" in low:
        text = _ENV_EXPORT_RE.sub(_replace_env_export, text)
    if '\\"' in text:
        text = _JSON_ESC_KV_RE.sub(_replace_json_esc_kv, text)
    if '"' in text and ":" in text:
        text = _JSON_KV_RE.sub(_replace_json_kv, text)
    if "=" in text or "%3d" in low or "%253d" in low:
        text = _QUERY_KV_RE.sub(_replace_query_kv, text)
    if ":" in text or "%3a" in low or "%253a" in low:
        text = _YAML_COLON_KV_RE.sub(_replace_yaml_colon_kv, text)
    if "bearer" in low or "token" in low or "basic" in low:
        text = _PROSE_TOK_RE.sub(_replace_prose_tok, text)
        text = _AUTH_SCHEME_RE.sub(_replace_auth_scheme, text)
    if "@" in text or "%40" in text or "%2540" in text:
        text = _redact_userinfo(text)
    if any(
        tok in text
        for tok in (
            "eyJ", "github_pat_", "gh", "sk-", "sk_", "rk_", "whsec_",
            "xox", "xapp-", "AKIA", "ASIA", "AROA", "AIDA", "AGPA", "ANPA",
            "ANVA", "AIza", "ya29.", "gl", "hf_", "npm_", "pypi-", "do",
            "lin_api_", "ntn_", "pscale_tkn_", "sbp_", "r8_", "gsk_", "pplx-",
            "xai-", "cfut_", "dapi", "shpat_", "LTAI", "SG.", ":AA",
        )
    ):
        text = _TOKEN_PREFIX_RE.sub(_RED_MARKER, text)
    if "redacted" in text.lower():
        text = _redact_chained_tails_linear(text)

    # Collapse line/tab separators and defer bracket collapse to the end for idempotency.
    if "\r" in text or "\n" in text or "\t" in text:
        text = _WS_COLLAPSE_RE.sub(" ", text)
    text = _collapse_brackets_linear(text)

    if len(text) > max_len or len(text.encode("utf-8")) > max_len:
        text = _truncate_utf8(text, max_len, max_len)
        # Avoid leaving a torn `[REDACTED]` fragment at the truncation boundary.
        tail_idx = text.rfind("[")
        if tail_idx != -1 and "]" not in text[tail_idx:]:
            fragment = text[tail_idx:].upper()
            if _RED_MARKER.startswith(fragment):
                text = text[:tail_idx]
    return text


class _SanitizingArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that passes emitted diagnostics through `_sanitize_diag`."""

    def _print_message(self, message: str, file: object | None = None) -> None:
        if not message:
            return
        target = sys.stderr if file is None else file
        safe = _sanitize_diag(message)
        try:
            writer = getattr(target, "write", None)
            if callable(writer):
                writer(safe + ("\n" if not safe.endswith("\n") else ""))
            flush = getattr(target, "flush", None)
            if callable(flush):
                flush()
        except (BrokenPipeError, OSError):
            pass

    def error(self, message: str) -> NoReturn:
        self._print_message(f"{self.prog}: error: {message}", sys.stderr)
        raise SystemExit(EXIT_USAGE)


def _validate_bounded_str(
    value: object,
    *,
    max_len: int,
    code: str,
    require_abs: bool = False,
    reject_bidi: bool = True,
) -> str:
    if not isinstance(value, str) or not value:
        raise _WakeGuardError(code)
    if len(value) > max_len:
        raise _WakeGuardError(code)
    pat = _BAD_PATH_CTRL_RE if reject_bidi else _BAD_TEXT_CTRL_RE
    if pat.search(value) is not None:
        raise _WakeGuardError(code)
    try:
        encoded = value.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        raise _WakeGuardError(code) from None
    if len(encoded) > max_len:
        raise _WakeGuardError(code)
    if require_abs and not os.path.isabs(value):
        raise _WakeGuardError(code)
    return value


def _validate_role(value: object) -> str:
    if not isinstance(value, str) or _BAD_PATH_CTRL_RE.search(value) is not None:
        raise _WakeGuardError("INVALID_ROLE")
    if _ROLE_RE.fullmatch(value) is None:
        raise _WakeGuardError("INVALID_ROLE")
    return value


def _validate_env() -> None:
    if "HOME" in os.environ:
        _validate_bounded_str(
            os.environ["HOME"],
            max_len=MAX_HOME_LEN,
            code="INVALID_HOME",
            require_abs=True,
        )
    for key, code in (
        ("ADE_COORD_CONFIG", "INVALID_CONFIG_PATH"),
        ("ADE_COORD_ENROLLMENT_MARKER", "INVALID_MARKER_PATH"),
        ("ADE_COORD_BUNDLE_ROOT", "INVALID_BUNDLE_PATH"),
        ("ADE_COORD_METRICS", "INVALID_METRICS_PATH"),
    ):
        val = os.environ.get(key)
        if val:
            _validate_bounded_str(val, max_len=MAX_PATH_LEN, code=code, require_abs=True)
    paseo_bin = os.environ.get("ADE_PASEO_BIN")
    if paseo_bin:
        _validate_bounded_str(
            paseo_bin, max_len=MAX_PATH_LEN, code="INVALID_PASEO_BIN", require_abs=False
        )
    agent_id = os.environ.get("PASEO_AGENT_ID")
    if agent_id:
        _validate_bounded_str(
            agent_id, max_len=MAX_ENV_LEN, code="INVALID_ENV", require_abs=False
        )


def _open_regular_nofollow_bytes(
    path: Path,
    *,
    max_bytes: int,
    error_code: str,
    check_trusted_mode: bool = True,
    anchor_dir: bool = True,
) -> bytes:
    """Open a regular file safely with O_NOFOLLOW | O_NONBLOCK, fstat checks, and bounded read."""
    path_str = str(path)
    _validate_bounded_str(path_str, max_len=MAX_PATH_LEN, code=error_code, require_abs=True)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)
    leaf_flags = os.O_RDONLY | o_nofollow | o_nonblock | o_cloexec
    euid = os.geteuid() if hasattr(os, "geteuid") else None

    dir_fd = -1
    fd = -1
    try:
        if anchor_dir:
            try:
                lst = os.lstat(path)
            except OSError:
                raise _WakeGuardError(error_code) from None
            if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
                raise _WakeGuardError(error_code)
            try:
                parent_real = path.parent.resolve(strict=True)
            except (OSError, RuntimeError):
                raise _WakeGuardError(error_code) from None
            dir_fd = os.open(parent_real, os.O_RDONLY | o_directory | o_nofollow | o_cloexec)
            dst = os.fstat(dir_fd)
            if not stat.S_ISDIR(dst.st_mode):
                raise _WakeGuardError(error_code)
            if check_trusted_mode and euid is not None:
                sticky = bool(dst.st_mode & stat.S_ISVTX)
                if not sticky and ((dst.st_mode & 0o022) != 0 or dst.st_uid not in (0, euid)):
                    raise _WakeGuardError(error_code)
            fd = os.open(path.name, leaf_flags, dir_fd=dir_fd)
        else:
            fd = os.open(path, leaf_flags)

        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise _WakeGuardError(error_code)
        if check_trusted_mode and euid is not None:
            if fst.st_uid not in (0, euid) or (fst.st_mode & 0o022) != 0:
                raise _WakeGuardError(error_code)
        if fst.st_size > max_bytes:
            raise _WakeGuardError(error_code)

        chunks: list[bytes] = []
        total = 0
        while True:
            try:
                chunk = os.read(fd, min(MAX_READ_CHUNK, max_bytes - total + 1))
            except InterruptedError:
                continue
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    raise _WakeGuardError(error_code) from None
                raise _WakeGuardError(error_code) from None
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise _WakeGuardError(error_code)
            chunks.append(chunk)
        return b"".join(chunks)
    except _WakeGuardError:
        raise
    except OSError:
        raise _WakeGuardError(error_code) from None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if dir_fd >= 0:
            try:
                os.close(dir_fd)
            except OSError:
                pass


def _check_json_depth(text: str, max_depth: int, error_code: str) -> None:
    """Iterative O(N) JSON nesting check to prevent RecursionError on Python 3.10+."""
    depth = 0
    in_str = False
    escape = False
    for ch in text:
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{" or ch == "[":
            depth += 1
            if depth > max_depth:
                raise _WakeGuardError(error_code)
        elif ch == "}" or ch == "]":
            depth -= 1
            if depth < 0:
                raise _WakeGuardError(error_code)


def _parse_strict_json(
    raw: bytes,
    *,
    error_code: str,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_int_digits: int = MAX_INT_DIGITS,
) -> object:
    """Strictly parse JSON with size, depth, digit-count, constant, and duplicate-key guards."""
    if len(raw) > max_bytes or b"\x00" in raw:
        raise _WakeGuardError(error_code)
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise _WakeGuardError(error_code) from None
    if text.startswith("\ufeff") or _SURROGATE_RE.search(text) is not None:
        raise _WakeGuardError(error_code)
    _check_json_depth(text, max_depth, error_code)

    def _parse_int(token: str) -> int:
        digits = token[1:] if token.startswith("-") else token
        if len(digits) > max_int_digits:
            raise ValueError("INT_TOO_LONG")
        return int(token)

    def _parse_float(token: str) -> float:
        if len(token) > max_int_digits:
            raise ValueError("FLOAT_TOO_LONG")
        val = float(token)
        if not math.isfinite(val):
            raise ValueError("NON_FINITE_FLOAT")
        return val

    def _reject_constant(_name: str) -> NoReturn:
        raise ValueError("INVALID_CONSTANT")

    def _no_dup_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
        obj: dict[str, object] = {}
        for key, value in pairs:
            if "\x00" in key or _SURROGATE_RE.search(key) is not None:
                raise ValueError("INVALID_KEY")
            if key in obj:
                raise ValueError("DUPLICATE_KEY")
            obj[key] = value
        return obj

    try:
        return json.loads(
            text,
            parse_int=_parse_int,
            parse_float=_parse_float,
            parse_constant=_reject_constant,
            object_pairs_hook=_no_dup_keys,
        )
    except (ValueError, RecursionError, TypeError):
        raise _WakeGuardError(error_code) from None


def _validate_roles_map(roles: object, error_code: str) -> None:
    if not isinstance(roles, dict):
        raise _WakeGuardError(error_code)
    for role_id, entry in roles.items():
        if not isinstance(role_id, str) or _ROLE_RE.fullmatch(role_id) is None:
            raise _WakeGuardError(error_code)
        if not isinstance(entry, dict):
            raise _WakeGuardError(error_code)
        if "wake" in entry and not isinstance(entry["wake"], bool):
            raise _WakeGuardError(error_code)
        if "ownership_epoch" in entry and not _is_strict_int(entry["ownership_epoch"]):
            raise _WakeGuardError(error_code)


def _prevalidate_coord_files() -> None:
    """Safely read and pre-validate enrollment marker, config, manifest, and registry JSON."""
    cfg_path_env = os.environ.get("ADE_COORD_CONFIG")
    marker_env = os.environ.get("ADE_COORD_ENROLLMENT_MARKER")
    cfg_path_str: str | None = cfg_path_env if cfg_path_env else None

    if not cfg_path_str:
        try:
            marker_path = Path(
                marker_env if marker_env else str(Path.home() / ".local/state/ade-coord/enrollment.json")
            )
        except (RuntimeError, KeyError, OSError):
            return
        try:
            os.lstat(marker_path)
        except FileNotFoundError:
            return
        except OSError:
            raise _WakeGuardError("ENROLLMENT_MARKER_INVALID") from None
        raw_marker = _open_regular_nofollow_bytes(
            marker_path,
            max_bytes=MAX_JSON_BYTES,
            error_code="ENROLLMENT_MARKER_INVALID",
            check_trusted_mode=True,
        )
        marker_obj = _parse_strict_json(raw_marker, error_code="ENROLLMENT_MARKER_INVALID")
        if not isinstance(marker_obj, dict):
            raise _WakeGuardError("ENROLLMENT_MARKER_INVALID")
        cfg_path_str = _validate_bounded_str(
            marker_obj.get("config"),
            max_len=MAX_PATH_LEN,
            code="ENROLLMENT_MARKER_INVALID",
            require_abs=True,
        )

    raw_cfg = _open_regular_nofollow_bytes(
        Path(cfg_path_str),
        max_bytes=MAX_JSON_BYTES,
        error_code="INVALID_ENROLLMENT_OR_GENERATION",
        check_trusted_mode=True,
    )
    cfg_obj = _parse_strict_json(raw_cfg, error_code="INVALID_ENROLLMENT_OR_GENERATION")
    if not isinstance(cfg_obj, dict):
        raise _WakeGuardError("INVALID_ENROLLMENT_OR_GENERATION")

    generation = _validate_bounded_str(
        cfg_obj.get("generation"),
        max_len=128,
        code="INVALID_ENROLLMENT_OR_GENERATION",
        reject_bidi=True,
    )
    manifest_str = _validate_bounded_str(
        cfg_obj.get("generation_manifest"),
        max_len=MAX_PATH_LEN,
        code="INVALID_ENROLLMENT_OR_GENERATION",
        require_abs=True,
    )
    state_dir_str = _validate_bounded_str(
        cfg_obj.get("state_dir"),
        max_len=MAX_PATH_LEN,
        code="INVALID_ENROLLMENT_OR_GENERATION",
        require_abs=True,
    )
    identity = cfg_obj.get("identity")
    if not isinstance(identity, dict) or set(identity.keys()) != {"host", "server"}:
        raise _WakeGuardError("INVALID_ENROLLMENT_OR_GENERATION")
    _validate_bounded_str(identity["host"], max_len=128, code="INVALID_ENROLLMENT_OR_GENERATION")
    _validate_bounded_str(identity["server"], max_len=128, code="INVALID_ENROLLMENT_OR_GENERATION")

    for section in ("roles", "claims", "aliases", "assignments"):
        if not isinstance(cfg_obj.get(section), dict):
            raise _WakeGuardError("INVALID_ENROLLMENT_OR_GENERATION")
    _validate_roles_map(cfg_obj["roles"], "INVALID_ENROLLMENT_OR_GENERATION")

    raw_manifest = _open_regular_nofollow_bytes(
        Path(manifest_str),
        max_bytes=MAX_JSON_BYTES,
        error_code="INVALID_ENROLLMENT_OR_GENERATION",
        check_trusted_mode=True,
    )
    manifest_obj = _parse_strict_json(raw_manifest, error_code="INVALID_ENROLLMENT_OR_GENERATION")
    if (
        not isinstance(manifest_obj, dict)
        or manifest_obj.get("generation") != generation
        or manifest_obj.get("reconciled") is not True
    ):
        raise _WakeGuardError("INVALID_ENROLLMENT_OR_GENERATION")

    reg_path = Path(state_dir_str) / "enrolled_registry.json"
    try:
        os.lstat(reg_path)
    except FileNotFoundError:
        return
    except OSError:
        raise _WakeGuardError("INVALID_ENROLLMENT_OR_GENERATION") from None
    raw_reg = _open_regular_nofollow_bytes(
        reg_path,
        max_bytes=MAX_JSON_BYTES,
        error_code="INVALID_ENROLLMENT_OR_GENERATION",
        check_trusted_mode=True,
    )
    reg_obj = _parse_strict_json(raw_reg, error_code="INVALID_ENROLLMENT_OR_GENERATION")
    if (
        not isinstance(reg_obj, dict)
        or not _is_strict_int(reg_obj.get("version"))
        or reg_obj.get("version") != 1
        or reg_obj.get("generation") != generation
        or not all(isinstance(reg_obj.get(k), dict) for k in ("roles", "aliases", "assignments", "claims"))
    ):
        raise _WakeGuardError("INVALID_ENROLLMENT_OR_GENERATION")
    _validate_roles_map(reg_obj["roles"], "INVALID_ENROLLMENT_OR_GENERATION")


def _coord():
    """Load sibling ade_coord.py safely via O_NOFOLLOW | O_NONBLOCK and bounded read."""
    try:
        path = Path(__file__).resolve(strict=True).with_name("ade_coord.py")
    except (OSError, RuntimeError):
        raise _WakeGuardError("COORD_LOAD_FAILED") from None
    name = "ade_coord"
    found = sys.modules.get(name)
    if found is not None:
        found_file = getattr(found, "__file__", None)
        if isinstance(found_file, str) and found_file and _BAD_PATH_CTRL_RE.search(found_file) is None:
            try:
                if Path(found_file).resolve(strict=False) == path:
                    return found
            except (OSError, RuntimeError, ValueError):
                pass
    raw = _open_regular_nofollow_bytes(
        path,
        max_bytes=MAX_MODULE_BYTES,
        error_code="COORD_LOAD_FAILED",
        check_trusted_mode=True,
    )
    if b"\x00" in raw:
        raise _WakeGuardError("COORD_LOAD_FAILED")
    try:
        source = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise _WakeGuardError("COORD_LOAD_FAILED") from None

    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None:
        raise _WakeGuardError("COORD_LOAD_FAILED")
    module = importlib.util.module_from_spec(spec)
    module.__file__ = str(path)
    sys.modules[name] = module
    try:
        code = compile(source, str(path), "exec")
        exec(code, module.__dict__)
    except (
        SyntaxError,
        ImportError,
        OSError,
        ValueError,
        TypeError,
        NameError,
        AttributeError,
        RuntimeError,
        LookupError,
        ArithmeticError,
        AssertionError,
        RecursionError,
        MemoryError,
    ):
        sys.modules.pop(name, None)
        raise _WakeGuardError("COORD_LOAD_FAILED") from None
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def _write_json_stdout(payload: dict[str, object]) -> bool:
    """Serialize bounded JSON line to stdout without leaking tracebacks."""
    try:
        line = json.dumps(payload, allow_nan=False, ensure_ascii=True)
    except (TypeError, ValueError):
        line = json.dumps({"ok": False, "error": {"code": "UNKNOWN"}}, ensure_ascii=True)
        try:
            sys.stdout.write(line + "\n")
            sys.stdout.flush()
        except (BrokenPipeError, OSError):
            pass
        return False
    if len(line.encode("utf-8")) > MAX_OUTPUT_BYTES:
        line = json.dumps({"ok": False, "error": {"code": "RESPONSE_TOO_LARGE"}}, ensure_ascii=True)
        try:
            sys.stdout.write(line + "\n")
            sys.stdout.flush()
        except (BrokenPipeError, OSError):
            pass
        return False
    try:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()
        return True
    except (BrokenPipeError, OSError):
        return False


def main(argv: list[str] | None = None) -> int:
    parser = _SanitizingArgumentParser(description=__doc__)
    parser.add_argument("--role", required=True)
    coord = None
    try:
        args = parser.parse_args(argv)
        role = _validate_role(args.role)
        _validate_env()
        _prevalidate_coord_files()
        coord = _coord()
        cfg = coord.config()
        if not isinstance(cfg, dict) or not isinstance(cfg.get("roles"), dict) or role not in cfg["roles"]:
            raise coord.CoordinationError("ROLE_NOT_ENROLLED")
        wake_mod = coord._sibling("ade_coord_wake")
        res = wake_mod.wake(cfg, role)
        if not isinstance(res, dict):
            raise coord.CoordinationError("UNKNOWN")
        if res.get("status") == "deferred-busy":
            try:
                cur = coord.call("role get", {"role_id": role}, cfg=cfg)
                owner_agent = cur["record"]["owner"]["agent"]
                if (
                    isinstance(owner_agent, str)
                    and owner_agent
                    and len(owner_agent) <= MAX_ENV_LEN
                    and _BAD_TEXT_CTRL_RE.search(owner_agent) is None
                ):
                    res = {**res, "owner_agent": owner_agent}
            except Exception:  # noqa: BLE001 - the owner lookup is an optional annotation of the result
                pass
        return EXIT_OK if _write_json_stdout({"ok": True, "result": res}) else EXIT_ERROR
    except KeyboardInterrupt:
        _write_json_stdout({"ok": False, "error": {"code": "INTERRUPTED"}})
        return EXIT_INTERRUPTED
    except SystemExit as exc:
        if exc.code is None:
            return EXIT_OK
        if _is_strict_int(exc.code):
            return exc.code
        return EXIT_ERROR
    except _WakeGuardError as error:
        _write_json_stdout({"ok": False, "error": {"code": error.code}})
        return EXIT_ERROR
    except Exception as error:  # noqa: BLE001 - CLI boundary: every failure becomes an opaque JSON error code, never a traceback
        coord_err_cls = getattr(coord, "CoordinationError", None) if coord is not None else None
        raw_code = str(error) if coord_err_cls is not None and isinstance(error, coord_err_cls) else "UNKNOWN"
        code = raw_code if _ERROR_CODE_RE.fullmatch(raw_code) else "UNKNOWN"
        _write_json_stdout({"ok": False, "error": {"code": code}})
        return EXIT_ERROR


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(EXIT_INTERRUPTED) from None
