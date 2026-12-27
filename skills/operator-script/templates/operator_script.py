#!/usr/bin/env python3
"""Starter template for deterministic, operator-runnable Python scripts (skills/operator-script).

Copy this file into your repository, rename it, and customize:
  1. SCRIPT_NAME, DEFAULT_REASON, and your preflight checks (`preflight_checks`).
  2. The deterministic work step (`execute`).
  3. The post-flight measurement step (`measure`) — always measure real runtime properties
     (expiry, file mode, live probe) rather than assuming exit 0 implies durability.

Secret invariant: secrets move `vault -> process memory -> vault` via `sudo-secretspec get`
(captured stdout, never echoed) and `sudo-secretspec set` (stdin only, never argv/file/log).

Exit codes:
  0    ok (preflight, execute, and post-flight measurement passed)
  2    usage or invalid input argument/file
  3    preflight failed (named cause + exact fix line printed)
  4    operator cancelled, denied, or timed out
  5    external operation or protocol exchange failed
  6    storing credential or persisting state failed
  7    post-flight verification / measurement failed
  130  interrupted by operator (SIGINT / KeyboardInterrupt)
"""
from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import math
import os
import re
import secrets
import selectors
import shutil
import stat
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, NoReturn, Sequence


def _load_toml_module() -> Any:
    for mod_name in ("tomllib", "tomli"):
        try:
            return importlib.import_module(mod_name)
        except ModuleNotFoundError:
            continue
    return None


tomllib: Any = _load_toml_module()

SCRIPT_NAME = "operator-script-template"
DEFAULT_REASON = f"{SCRIPT_NAME}: operator-run workflow"
DEFAULT_TIMEOUT_SEC = 45
MAX_TIMEOUT_SEC = 600
MAX_READ_BYTES = 1024 * 1024
MAX_BROKER_STDOUT_BYTES = 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 10_000
_READ_CHUNK_BYTES = 65_536

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_PREFLIGHT = 3
EXIT_CANCELLED = 4
EXIT_OPERATION = 5
EXIT_STORE = 6
EXIT_VERIFY = 7
EXIT_SIGINT = 130

_REDACTED = "[REDACTED]"
_REDACTED_LOWER = _REDACTED.lower()
_VAULT_KEY_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,127}$")
_PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_RAW_DIAG_CAP = 65_536
_STR_ERRORS = (
    ArithmeticError, AttributeError, BufferError, EOFError, LookupError,
    OSError, RuntimeError, TypeError, UnicodeError, ValueError,
)
_INVISIBLE_BIDI_RE = re.compile(
    r"[\u00ad\u034f\u0600-\u0605\u061c\u06dd\u070f\u0890-\u0891\u08e2"
    r"\u115f-\u1160\u17b4-\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e"
    r"\u2060-\u206f\u3164\ud800-\udfff\ufe00-\ufe0f\ufeff\uffa0"
    r"\ufff9-\ufffb\U000110bd\U000110cd\U00013430-\U0001343f"
    r"\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e007f\U000e0100-\U000e01ef]+"
)
_ANSI_ISO_RE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x18\x1a\x1b\x9c\r\n]*(?:\x07|\x18|\x1a|\x1b\\|\x9c|(?=\x1b|\r|\n|$))"
    r"|(?:\x1b[PX^_]|\x90|\x98|\x9e|\x9f)[^\x07\x18\x1a\x1b\x9c\r\n]*(?:\x07|\x18|\x1a|\x1b\\|\x9c|(?=\x1b|\r|\n|$))"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?|\x1b[ -/]*[0-~]|\x1b|\x9c"
)
_ANSI_START_CHARS = "\x1b\x90\x98\x9b\x9c\x9d\x9e\x9f"
_CTRL_STRIP_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]+")
_COLLAPSE_WS_RE = re.compile(r"[ \t\n]+")
_UNSAFE_PATH_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_PPK_HEADER_RE = re.compile(r"(?i)PuTTY-User-Key-File-[23]:")
_PPK_LINES_HEAD_RE = re.compile(r"(?i)Private-Lines:[ \t]*(\d+)")
_PPK_MAC_HEAD_RE = re.compile(r"(?i)Private-(?:MAC|Hash):[ \t]*")
_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:sk-(?:(?:ant|proj|svcacct|admin|live|test|or-v1)-[A-Za-z0-9_-]{12,}|[A-Za-z0-9_-]{20,})"
    r"|(?:rk|pk|sk)_(?:live|test)_[A-Za-z0-9]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|AIza[0-9A-Za-z_-]{20,}|ya29\.[A-Za-z0-9._-]{20,}|GOCSPX-[A-Za-z0-9_-]{20,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9_])|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|ey[IJ][A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*"
    r"|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}|bot[0-9]{6,15}:[A-Za-z0-9_-]{20,}"
    r"|(?i:AGE-SECRET-KEY-[0-9A-Z]{20,}))"
    r"|(?<![0-9])[0-9]{8,11}:AA[A-Za-z0-9_-]{18,}"
)
_DER_PK_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])(?:"
    r"(?:MII|MIG|MIH)[A-Za-z0-9+/_-]{77,}={0,2}"
    r"|M[C-H][A-Za-z0-9+/_-]CAQ(?:Aw|EE)[A-Za-z0-9+/_-]{52,}={0,2}"
    r")"
)
_WEBHOOK_PATH_RE = re.compile(
    r"(?i)(/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/)[A-Za-z0-9._-]+"
    r"|(/api/(?:v\d+/)?webhooks/\d+/)[A-Za-z0-9._-]+|(/hooks/catch/\d+/)[A-Za-z0-9._-]+"
)
_URL_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{1,15}://")
_HDR_NAME_PREFIX_RE = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,63}:[ \t]*")
_CLI_HEAD_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"(?P<hdr>(?i:--header)|-H)(?:[ \t]*=[ \t]*|[ \t]+(?!=)|(?:\\\"|[\"'])[ \t]*,[ \t]*(?=\\\"|[\"'])|(?<=-H)(?=\\\"|[\"']))"
    r"|(?P<flg>(?i:--(?:(?:auth|access|refresh|id|session|bearer|private|csrf|oauth|bot)[-_]token"
    r"|(?:client|webhook|signing|api|consumer|application)[-_]secret"
    r"|(?:secret|access|signing|api|consumer|application)[-_]key"
    r"|oauth2[-_]bearer|session[-_]id|webhook[-_]url"
    r"|token|apikey|password|passwd|passphrase|secret|auth|bearer)))(?:[ \t]*=[ \t]*|[ \t]+(?!=)|(?:\\\"|[\"'])[ \t]*,[ \t]*(?=\\\"|[\"']))"
    r"|(?P<usr>(?i:--user)|-u)(?:[ \t]*=[ \t]*|[ \t]+(?!=)|(?:\\\"|[\"'])[ \t]*,[ \t]*(?=\\\"|[\"'])|(?<=-u)(?=(?:\\\"|[\"'])?[^\s\"'`,;):]*:))"
    r")"
)
_AUTH_SCHEME_RE = re.compile(r"(?i)\b(Bearer|Basic)([ \t]+)([A-Za-z0-9._~+/=%:-]{6,}|\[REDACTED\])")
_HEADER_SCHEME_PREFIX_RE = re.compile(r"(?i)(?:Bearer|Basic|Digest)[ \t]+")
_KV_HEAD_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(?:(?P<q>\\\"|[\"'])(?P<qk>[A-Za-z][A-Za-z0-9_.-]{0,63})(?P=q)"
    r"|(?P<k>[A-Za-z][A-Za-z0-9_.-]{0,63}))(?P<sep>[ \t]*[=:][ \t]*)"
)
_HEADER_KEYS = frozenset({
    "authorization", "proxy_authorization", "cookie", "set_cookie", "x_api_key", "x_auth_token",
    "x_access_token", "private_token", "x_csrf_token", "x_session_token", "http.extraheader",
    "http.extra_header",
})
_EXACT_SECRET_KEYS = _HEADER_KEYS | frozenset({
    "password", "passwd", "passphrase", "pwd", "secret", "secret_key", "secretkey", "token",
    "apikey", "api_key", "access_key", "accesskey", "signing_key", "signingkey",
    "session_id", "sessionid", "bearer", "webhook_url", "private_key", "consumer_key",
    "application_key", "credential", "credentials", "authtoken", "accesstoken", "refreshtoken",
    "idtoken", "sessiontoken", "clientsecret", "privatekey", "signingsecret", "webhooksecret",
    "consumerkey", "applicationsecret", "applicationkey",
})
_SECRET_KEY_SUFFIXES = (
    "_password", "_passwd", "_passphrase", "_pwd", "_secret", "_secret_key", "_token", "_api_key",
    "_apikey", "_access_key", "_signing_key", "_session_id",
    "_private_key", "_signing_secret", "_webhook_secret", "_webhook_url", "_consumer_key",
    "_application_secret", "_application_key", "_secret_access_key", "_credential", "_credentials",
)
_PLACEHOLDERS = frozenset({"[redacted]", "<redacted>", "redacted", "***", "none", "null", "true", "false", '""', "''"})
_PROSE_AFTER_AUTH = frozenset({
    "token", "tokens", "auth", "authentication", "authorization", "header", "headers", "scheme",
    "credential", "credentials", "value", "values", "flow", "mode", "grant", "format", "string",
    "missing", "required", "invalid", "expired", "failed", "error", "realm", "challenge", "access",
    "default", "custom", "standard", "prefix", "enabled", "disabled", "supported", "expected",
    "provided", "rejected", "denied",
})


class StepError(RuntimeError):
    """Structured failure with a deterministic exit code and optional operator fix hint."""

    def __init__(self, code: int, message: str, *, fix: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.fix = fix


@dataclass(frozen=True)
class Measurement:
    """One verified post-flight fact (non-secret) and optional operator warning."""

    label: str
    value: str
    warning: str | None = None


def _is_placeholder(value: str) -> bool:
    stripped = value.strip()
    if not stripped or stripped.lower() in _PLACEHOLDERS:
        return True
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in ('"', "'"):
        inner = stripped[1:-1].strip()
        return not inner or inner.lower() in _PLACEHOLDERS
    return False


_CAMEL_BOUNDARY_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def _norm_key(key: str) -> str:
    return _CAMEL_BOUNDARY_RE.sub("_", key).lower().replace("-", "_")


def _redact_pem_blocks(text: str) -> str:
    lower = text.lower()
    if "-----begin " not in lower:
        return text
    out: list[str] = []
    pos = 0
    while (start := lower.find("-----begin ", pos)) != -1:
        hdr_end = text.find("-----", start + 11)
        if hdr_end == -1 or hdr_end - start > 80:
            out.append(text[pos : start + 11])
            pos = start + 11
            continue
        label = lower[start + 11 : hdr_end]
        if "\n" in label or ("private key" not in label and "nats user jwt" not in label):
            out.append(text[pos : hdr_end + 5])
            pos = hdr_end + 5
            continue
        out.append(text[pos:start] + _REDACTED)
        end_idx = lower.find("-----end ", hdr_end + 5)
        close_idx = -1 if end_idx == -1 else text.find("-----", end_idx + 9)
        if close_idx == -1 or close_idx - end_idx > 80:
            return "".join(out)
        pos = close_idx + 5
    out.append(text[pos:])
    return "".join(out)


def _quote_at(text: str, pos: int) -> str:
    if pos < len(text):
        if text.startswith('\\"', pos):
            return '\\"'
        if text[pos] in ('"', "'"):
            return text[pos]
    return ""


def _scan_quoted(text: str, start: int, limit: int) -> tuple[int, bool]:
    q = _quote_at(text, start)
    qlen = len(q)
    i = start + qlen
    while i < limit:
        ch = text[i]
        if ch == "\n":
            return i, False
        if qlen == 2:
            if ch == "\\" and i + 1 < limit:
                if text[i + 1] == '"':
                    return i + 2, True
                if i + 3 < limit and text[i + 1] == "\\" and text[i + 2] == "\\" and text[i + 3] in ("\\", '"'):
                    i += 4
                    continue
                if text[i + 1] not in "\r\n":
                    i += 2
                    continue
        elif ch == "\\" and i + 1 < limit and text[i + 1] not in "\r\n":
            i += 2
            continue
        elif ch == q:
            return i + 1, True
        i += 1
    return limit, False


def _scan_unquoted_value(text: str, start: int, limit: int) -> int:
    red_len = len(_REDACTED)
    val_end = start
    brace_depth = 0
    bracket_depth = 0
    while val_end < limit:
        ch = text[val_end]
        if ch == "[" and text[val_end : val_end + red_len].lower() == _REDACTED_LOWER:
            val_end += red_len
            continue
        if ch == "{":
            brace_depth += 1
            val_end += 1
            continue
        if ch == "}":
            if brace_depth > 0:
                brace_depth -= 1
                val_end += 1
                continue
            break
        if ch == "[":
            bracket_depth += 1
            val_end += 1
            continue
        if ch == "]":
            if bracket_depth > 0:
                bracket_depth -= 1
                val_end += 1
                continue
            break
        if ch in " \t\n\"'`,;)":
            break
        val_end += 1
    return val_end


def _scan_ppk_value(text: str, start: int, limit: int) -> tuple[int, str, bool]:
    q = _quote_at(text, start)
    if q:
        end, closed = _scan_quoted(text, start, limit)
        return end, q, closed
    i = start
    while i < limit:
        ch = text[i]
        if ch in " \t\n\"'`,;)":
            break
        if ch == "\\" and (
            text.startswith("\\r\\n", i) or text.startswith("\\n", i) or text.startswith('\\"', i)
        ):
            break
        i += 1
    return i, "", True


def _skip_ppk_sep(text: str, pos: int, limit: int) -> tuple[int, bool]:
    i = pos
    saw_nl = False
    while i < limit:
        if text[i] in " \t":
            i += 1
        elif text[i] == "\n":
            saw_nl = True
            i += 1
            break
        elif text.startswith("\\r\\n", i):
            saw_nl = True
            i += 4
            break
        elif text.startswith("\\n", i):
            saw_nl = True
            i += 2
            break
        else:
            break
    return i, saw_nl


def _redact_ppk_blocks(text: str) -> str:
    n = len(text)
    if "putty-user-key-file-" in text.lower():
        out: list[str] = []
        pos = 0
        while (match := _PPK_HEADER_RE.search(text, pos)) is not None:
            out.append(text[pos : match.start()] + _REDACTED)
            next_hdr = _PPK_HEADER_RE.search(text, match.end())
            limit = n if next_hdr is None else next_hdr.start()
            term = _PPK_MAC_HEAD_RE.search(text, match.end(), limit)
            pos = limit if term is None else _scan_ppk_value(text, term.end(), limit)[0]
        out.append(text[pos:])
        text = "".join(out)
        n = len(text)
    if "private-lines:" in text.lower():
        out = []
        pos = 0
        while (match := _PPK_LINES_HEAD_RE.search(text, pos)) is not None:
            out.append(text[pos : match.start()] + _REDACTED)
            raw_count = match.group(1)
            count = int(raw_count) if len(raw_count) <= 6 else n
            cur = match.end()
            consumed = 0
            sp = cur
            while sp < n and text[sp] in " \t":
                sp += 1
            if sp < n and text[sp] != "\n" and not text.startswith("\\r\\n", sp) and not text.startswith("\\n", sp):
                if _PPK_MAC_HEAD_RE.match(text, sp) is None and _PPK_LINES_HEAD_RE.match(text, sp) is None:
                    tok_end, _, _ = _scan_ppk_value(text, sp, n)
                    if tok_end > sp:
                        cur = tok_end
                        consumed = 1
            while consumed < count and cur < n:
                nxt, saw_nl = _skip_ppk_sep(text, cur, n)
                if not saw_nl or nxt >= n:
                    break
                if _PPK_MAC_HEAD_RE.match(text, nxt) is not None or _PPK_LINES_HEAD_RE.match(text, nxt) is not None:
                    break
                tok_end, _, _ = _scan_ppk_value(text, nxt, n)
                if tok_end == nxt:
                    break
                cur = tok_end
                consumed += 1
            nxt, _ = _skip_ppk_sep(text, cur, n)
            term_m = _PPK_MAC_HEAD_RE.match(text, nxt)
            if term_m is not None:
                cur = _scan_ppk_value(text, term_m.end(), n)[0]
            pos = cur
        out.append(text[pos:])
        text = "".join(out)
        n = len(text)
    if "private-mac:" in text.lower() or "private-hash:" in text.lower():
        out = []
        pos = 0
        last_non_ws = len(text.rstrip())
        while (match := _PPK_MAC_HEAD_RE.search(text, pos)) is not None:
            out.append(text[pos : match.end()])
            val_start = match.end()
            val_end, q, closed = _scan_ppk_value(text, val_start, n)
            qlen = len(q)
            inner = text[val_start + qlen : val_end - (qlen if closed else 0)]
            if _is_placeholder(inner):
                if not q and not inner and val_end < last_non_ws and val_end < n and text[val_end] == "\n":
                    out.append('""')
                else:
                    out.append(text[val_start:val_end] if closed else f"{text[val_start:val_end]}{q}")
            else:
                out.append(f"{q}{_REDACTED}{q}")
            pos = val_end
        out.append(text[pos:])
        text = "".join(out)
    return text


def _redact_url_userinfo(text: str) -> str:
    if "://" not in text or "@" not in text:
        return text
    out: list[str] = []
    pos, n = 0, len(text)
    while pos < n and (match := _URL_SCHEME_RE.search(text, pos)) is not None:
        auth_start = match.end()
        auth_end = auth_start
        while auth_end < n and not text[auth_end].isspace() and text[auth_end] not in "/?#\"'<>":
            auth_end += 1
        authority = text[auth_start:auth_end]
        at = authority.rfind("@")
        out.append(text[pos:auth_start])
        if at > 0 and authority[:at].lower() != _REDACTED_LOWER:
            out.append(f"{_REDACTED}{authority[at:]}")
        else:
            out.append(authority)
        pos = auth_end
    out.append(text[pos:])
    return "".join(out)


def _redact_kv_and_headers(text: str) -> str:
    out: list[str] = []
    pos, n = 0, len(text)
    last_non_ws = len(text.rstrip())
    while pos < n and (match := _KV_HEAD_RE.search(text, pos)) is not None:
        norm = _norm_key(match.group("qk") or match.group("k"))
        val_start = match.end()
        out.append(text[pos:val_start])
        is_header = norm in _HEADER_KEYS
        if (
            (norm not in _EXACT_SECRET_KEYS and not norm.endswith(_SECRET_KEY_SUFFIXES))
            or val_start >= n
            or (not is_header and text[val_start] == "\n")
        ):
            pos = val_start
            continue
        q = _quote_at(text, val_start)
        if q:
            qlen = len(q)
            val_end, closed = _scan_quoted(text, val_start, n)
            inner = text[val_start + qlen : val_end - (qlen if closed else 0)]
            scheme_m = _HEADER_SCHEME_PREFIX_RE.match(inner) if is_header else None
            if _is_placeholder(inner) or (scheme_m is not None and _is_placeholder(inner[scheme_m.end() :])):
                out.append(text[val_start:val_end] if closed else f"{text[val_start:val_end]}{q}")
            else:
                prefix = scheme_m.group(0) if scheme_m is not None else ""
                out.append(f"{q}{prefix}{_REDACTED}{q}")
            pos = val_end
        elif is_header:
            val_end = text.find("\n", val_start)
            if val_end == -1:
                val_end = n
            raw_val = text[val_start:val_end]
            scheme_m = _HEADER_SCHEME_PREFIX_RE.match(raw_val)
            is_ph = _is_placeholder(raw_val) or (
                scheme_m is not None and _is_placeholder(raw_val[scheme_m.end() :])
            )
            has_more = val_end < last_non_ws
            if is_ph:
                trimmed = raw_val.rstrip(" \t")
                out.append(f'"{trimmed}"' if has_more else raw_val)
            else:
                prefix = scheme_m.group(0) if scheme_m is not None else ""
                out.append(f'"{prefix}{_REDACTED}"' if has_more else f"{prefix}{_REDACTED}")
            pos = val_end
        else:
            val_end = _scan_unquoted_value(text, val_start, n)
            raw_val = text[val_start:val_end]
            out.append(raw_val if _is_placeholder(raw_val) else _REDACTED)
            pos = val_end
    out.append(text[pos:])
    return "".join(out)


def _scan_unquoted_cli_header(text: str, start: int, limit: int) -> int:
    hdr_m = _HDR_NAME_PREFIX_RE.match(text, start)
    if hdr_m is None:
        return start
    cur = hdr_m.end()
    is_digest = text[cur : cur + 6].lower() == "digest" and cur + 6 < limit and text[cur + 6] in " \t"
    if is_digest:
        cur += 7
    else:
        scheme_m = _HEADER_SCHEME_PREFIX_RE.match(text, cur)
        if scheme_m is not None:
            cur = scheme_m.end()
    val_origin = cur
    while cur < limit:
        ch = text[cur]
        if ch == "\n":
            break
        if not is_digest and ch == ",":
            break
        if _quote_at(text, cur):
            if not is_digest and cur > val_origin:
                break
            cur, _ = _scan_quoted(text, cur, limit)
            continue
        if ch in " \t":
            nxt = cur
            while nxt < limit and text[nxt] in " \t":
                nxt += 1
            if nxt >= limit or text[nxt] == "\n" or text.startswith("--", nxt):
                break
            cur = nxt
            continue
        cur += 1
    return cur


def _redact_cli_flags(text: str) -> str:
    out: list[str] = []
    pos, n = 0, len(text)
    while pos < n and (match := _CLI_HEAD_RE.search(text, pos)) is not None:
        val_start = match.end()
        out.append(text[pos:val_start])
        if val_start >= n:
            pos = val_start
            continue
        hdr_tok = match.group("hdr")
        is_hdr = hdr_tok is not None
        is_short_hdr = hdr_tok == "-H"
        is_usr = match.group("usr") is not None
        q = _quote_at(text, val_start)
        if q:
            qlen = len(q)
            val_end, closed = _scan_quoted(text, val_start, n)
            inner = text[val_start + qlen : val_end - (qlen if closed else 0)]
            keep = (
                inner.startswith("--")
                or _is_placeholder(inner)
                or (is_usr and (":" not in inner or "://" in inner))
                or (is_short_hdr and ":" not in inner and _HEADER_SCHEME_PREFIX_RE.match(inner) is None)
            )
            if keep:
                out.append(text[val_start:val_end] if closed else f"{text[val_start:val_end]}{q}")
            else:
                out.append(f"{q}{_REDACTED}{q}")
            pos = val_end
        elif is_hdr:
            hdr_end = _scan_unquoted_cli_header(text, val_start, n)
            if hdr_end > val_start:
                out.append(_REDACTED)
                pos = hdr_end
            elif is_short_hdr:
                pos = val_start
            else:
                val_end = _scan_unquoted_value(text, val_start, n)
                raw_val = text[val_start:val_end]
                if raw_val.startswith("-") or _is_placeholder(raw_val):
                    pos = val_start
                else:
                    out.append(_REDACTED)
                    pos = val_end
        else:
            val_end = _scan_unquoted_value(text, val_start, n)
            raw_val = text[val_start:val_end]
            keep = (
                val_end == val_start
                or raw_val.startswith("--")
                or _is_placeholder(raw_val)
                or (is_usr and (":" not in raw_val or "://" in raw_val))
            )
            if keep:
                pos = val_start
            else:
                out.append(_REDACTED)
                pos = val_end
    out.append(text[pos:])
    return "".join(out)


def _auth_scheme_repl(match: re.Match[str]) -> str:
    tok = match.group(3)
    return match.group(0) if _is_placeholder(tok) or tok.lower() in _PROSE_AFTER_AUTH else f"{match.group(1)}{match.group(2)}{_REDACTED}"


def _cap_at_ws(text: str, cap: int) -> tuple[str, bool]:
    if len(text) <= cap:
        return text, False
    cut = max(text.rfind(ch, 0, cap) for ch in (" ", "\t", "\r", "\n"))
    return (text[:cut] if cut != -1 else ""), True


def _cap_bytes_at_ws(raw: bytes | bytearray, cap: int) -> tuple[bytes | bytearray, bool]:
    if len(raw) <= cap:
        return raw, False
    cut = max(raw.rfind(ch, 0, cap) for ch in (b" ", b"\t", b"\r", b"\n"))
    return (raw[:cut] if cut != -1 else b""), True


def _truncate_diagnostic(text: str, max_len: int, *, truncated_raw: bool = False) -> str:
    if max_len <= 0:
        return ""
    if len(text) <= max_len:
        if not truncated_raw:
            return text
        if max_len < 3:
            return text[:max_len]
        if len(text) + 3 <= max_len:
            return text.rstrip() + "..."
    cut = max_len if max_len < 3 else max_len - 3
    start = text.rfind(_REDACTED, 0, min(len(text), cut + len(_REDACTED) - 1))
    if start != -1 and start < cut < start + len(_REDACTED):
        cut = start
    return text[:cut] if max_len < 3 else text[:cut].rstrip() + "..."


def sanitize_diagnostic(value: object, *, max_len: int | None = None) -> str:
    """Scrub terminal/Unicode controls and redact common secrets in linear O(N) time."""
    if max_len is not None and (isinstance(max_len, bool) or not isinstance(max_len, int)):
        raise StepError(EXIT_USAGE, "max_len must be an integer or None")
    if max_len is not None and max_len <= 0:
        return ""
    if value is None:
        return ""
    raw_cap = max(_RAW_DIAG_CAP, max_len) if max_len is not None else 0
    truncated_raw = False
    if isinstance(value, str):
        text = value
    elif isinstance(value, (bytes, bytearray, memoryview)):
        try:
            raw: bytes | bytearray = value.tobytes() if isinstance(value, memoryview) else value
        except _STR_ERRORS:
            return "<unprintable>"
        if max_len is not None:
            raw, truncated_raw = _cap_bytes_at_ws(raw, raw_cap * 4)
        text = raw.decode("utf-8", errors="replace")
    else:
        try:
            text = str(value)
        except _STR_ERRORS:
            return "<unprintable>"
    if max_len is not None:
        text, tr = _cap_at_ws(text, raw_cap)
        truncated_raw = truncated_raw or tr
    if not text:
        return _truncate_diagnostic("", max_len, truncated_raw=True) if max_len is not None and truncated_raw else ""

    text = _INVISIBLE_BIDI_RE.sub("", text)
    if any(ch in text for ch in _ANSI_START_CHARS):
        text = _ANSI_ISO_RE.sub("", text)
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    if "\u2028" in text or "\u2029" in text:
        text = text.replace("\u2028", "\n").replace("\u2029", "\n")
    text = _CTRL_STRIP_RE.sub("", text)

    text = _redact_pem_blocks(text)
    text = _redact_ppk_blocks(text)
    text = _TOKEN_RE.sub(_REDACTED, text)
    text = _DER_PK_RE.sub(_REDACTED, text)
    text = _WEBHOOK_PATH_RE.sub(lambda m: f"{m.group(1) or m.group(2) or m.group(3)}{_REDACTED}", text)
    text = _redact_url_userinfo(text)
    text = _redact_cli_flags(text)
    text = _redact_kv_and_headers(text)
    text = _AUTH_SCHEME_RE.sub(_auth_scheme_repl, text)
    text = _COLLAPSE_WS_RE.sub(" ", text).strip()
    return _truncate_diagnostic(text, max_len, truncated_raw=truncated_raw) if max_len is not None else text


def _has_unsafe_text(value: str) -> bool:
    return (
        _UNSAFE_PATH_RE.search(value) is not None
        or _INVISIBLE_BIDI_RE.search(value) is not None
    )


def _validate_timeout(timeout: object) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise StepError(EXIT_USAGE, "timeout must be a positive number")
    val = float(timeout)
    if not math.isfinite(val) or val <= 0 or val > MAX_TIMEOUT_SEC:
        raise StepError(EXIT_USAGE, f"timeout must be in (0, {MAX_TIMEOUT_SEC}] seconds")
    return val


def _validate_reason(reason: str) -> str:
    if not isinstance(reason, str) or not reason.strip() or reason.startswith("-") or _has_unsafe_text(reason):
        raise StepError(EXIT_USAGE, "invalid --reason string (empty, option-like, or contains control/bidi chars)")
    return reason


def _validate_positive_int(value: object, *, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise StepError(EXIT_USAGE, f"{label} must be a positive integer")
    return value


def validate_path(
    raw: str | os.PathLike[str],
    *,
    label: str = "path",
    allowed_root: str | os.PathLike[str] | None = None,
    reject_dotdot: bool = False,
) -> Path:
    """Validate a filesystem path against control/bidi chars, bad tilde/HOME, and optional root."""
    if not isinstance(raw, (str, os.PathLike)):
        raise StepError(EXIT_USAGE, f"invalid {label}: expected path string")
    raw_str = os.fspath(raw)
    if not isinstance(raw_str, str) or not raw_str:
        raise StepError(EXIT_USAGE, f"invalid {label}: path must be non-empty")
    if _has_unsafe_text(raw_str):
        raise StepError(EXIT_USAGE, f"invalid {label}: path contains control, bidi, or surrogate characters")
    if raw_str.startswith("-"):
        raise StepError(EXIT_USAGE, f"invalid {label}: path must not start with '-'")
    if raw_str == "~" or raw_str.startswith("~/"):
        home = os.environ.get("HOME", "")
        if not home or not os.path.isabs(home) or _has_unsafe_text(home) or not os.path.isdir(home):
            raise StepError(EXIT_USAGE, f"invalid {label}: HOME is unset, invalid, or not an existing directory")
        rest = raw_str[2:]
        if rest.startswith("/") or os.path.isabs(rest):
            raise StepError(EXIT_USAGE, f"invalid {label}: tilde path remainder must be relative")
        expanded = home if raw_str == "~" else os.path.join(home, rest)
    elif raw_str.startswith("~"):
        raise StepError(EXIT_USAGE, f"invalid {label}: refusing foreign-user tilde expansion")
    else:
        expanded = raw_str
    path = Path(expanded)
    if reject_dotdot and ".." in path.parts:
        raise StepError(EXIT_USAGE, f"invalid {label}: parent traversal ('..') is not allowed")
    if allowed_root is not None:
        root_path = validate_path(allowed_root, label="allowed_root", reject_dotdot=False)
        resolve_err: str | None = None
        resolved_root: Path | None = None
        resolved_target: Path | None = None
        try:
            resolved_root = root_path.resolve(strict=False)
            resolved_target = path.resolve(strict=False)
        except (OSError, RuntimeError) as exc:
            resolve_err = type(exc).__name__
        if resolve_err is not None or resolved_root is None or resolved_target is None:
            raise StepError(EXIT_USAGE, f"invalid {label}: unable to resolve path ({resolve_err or 'ResolveError'})")
        if not resolved_target.is_relative_to(resolved_root):
            raise StepError(EXIT_USAGE, f"invalid {label}: path escapes allowed root directory")
    return path


def read_bounded_bytes(
    path: str | os.PathLike[str],
    *,
    max_bytes: int = MAX_READ_BYTES,
    require_private: bool = False,
    allowed_root: str | os.PathLike[str] | None = None,
) -> bytes:
    """Read a regular file safely via O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC with strict size bounds."""
    limit = _validate_positive_int(max_bytes, label="max_bytes")
    target = validate_path(path, label="input path", allowed_root=allowed_root, reject_dotdot=False)
    safe_target = sanitize_diagnostic(str(target))
    fd = -1
    err_msg: str | None = None
    data = b""
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        fd = os.open(target, flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            err_msg = f"refusing non-regular file: {safe_target}"
        elif require_private and (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            err_msg = f"refusing file with non-private permissions ({oct(stat.S_IMODE(st.st_mode))}): {safe_target}"
        elif require_private and st.st_uid != os.geteuid():
            err_msg = f"refusing file not owned by current user: {safe_target}"
        elif st.st_size > limit:
            err_msg = f"file exceeds {limit} byte limit: {safe_target}"
        else:
            chunks: list[bytes] = []
            total = 0
            while True:
                to_read = min(_READ_CHUNK_BYTES, limit - total + 1)
                chunk = os.read(fd, to_read)
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    err_msg = f"file exceeds {limit} byte limit while reading: {safe_target}"
                    break
                chunks.append(chunk)
            if err_msg is None:
                data = b"".join(chunks)
    except OSError as exc:
        err_msg = f"failed to read {safe_target} ({type(exc).__name__})"
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    if err_msg is not None:
        raise StepError(EXIT_PREFLIGHT, err_msg)
    return data


def read_bounded_text(
    path: str | os.PathLike[str],
    *,
    max_bytes: int = MAX_READ_BYTES,
    require_private: bool = False,
    allowed_root: str | os.PathLike[str] | None = None,
) -> str:
    """Read a UTF-8 regular file safely with O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC and size bounds."""
    raw = read_bounded_bytes(
        path,
        max_bytes=max_bytes,
        require_private=require_private,
        allowed_root=allowed_root,
    )
    decode_failed = False
    text = ""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        decode_failed = True
    if decode_failed:
        raise StepError(EXIT_PREFLIGHT, f"input file is not valid UTF-8: {sanitize_diagnostic(str(path))}")
    return text


def _reject_json_constant(token: str) -> NoReturn:
    raise ValueError(f"non-standard JSON constant rejected: {token}")


def _parse_json_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON float rejected")
    return val


def _validate_json_shape(obj: Any, *, max_depth: int, max_nodes: int) -> None:
    stack: list[tuple[Any, int]] = [(obj, 0)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes:
            raise ValueError("JSON node count limit exceeded")
        if depth > max_depth:
            raise ValueError("JSON nesting depth limit exceeded")
        if isinstance(current, dict):
            for k, v in current.items():
                if not isinstance(k, str):
                    raise ValueError("JSON object keys must be strings")
                stack.append((v, depth + 1))
        elif isinstance(current, list):
            for item in current:
                stack.append((item, depth + 1))
        elif isinstance(current, float) and not math.isfinite(current):
            raise ValueError("non-finite JSON float rejected")


def parse_json_strict(
    raw_text: str,
    *,
    max_bytes: int = MAX_READ_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> Any:
    """Parse JSON strictly: reject NaN/Infinity, enforce byte/depth/node limits, detach errors."""
    limit = _validate_positive_int(max_bytes, label="max_bytes")
    depth_limit = _validate_positive_int(max_depth, label="max_depth")
    node_limit = _validate_positive_int(max_nodes, label="max_nodes")
    if not isinstance(raw_text, str):
        raise StepError(EXIT_USAGE, "JSON input must be text")
    enc_err: str | None = None
    byte_len = 0
    try:
        byte_len = len(raw_text.encode("utf-8"))
    except UnicodeEncodeError as exc:
        enc_err = type(exc).__name__
    if enc_err is not None:
        raise StepError(EXIT_USAGE, f"JSON input is not valid UTF-8 ({enc_err})")
    if byte_len > limit:
        raise StepError(EXIT_USAGE, f"JSON input exceeds {limit} byte limit")

    err_kind: str | None = None
    parsed: Any = None
    try:
        parsed = json.loads(raw_text, parse_constant=_reject_json_constant, parse_float=_parse_json_float)
        _validate_json_shape(parsed, max_depth=depth_limit, max_nodes=node_limit)
    except (json.JSONDecodeError, ValueError, RecursionError, TypeError) as exc:
        err_kind = type(exc).__name__
    if err_kind is not None:
        raise StepError(EXIT_USAGE, f"invalid JSON payload ({err_kind})")
    return parsed


def load_json_private(
    path: str | os.PathLike[str],
    *,
    max_bytes: int = MAX_READ_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
    require_private: bool = True,
    expected_type: type[Any] | tuple[type[Any], ...] | None = dict,
    allowed_root: str | os.PathLike[str] | None = None,
) -> Any:
    """Safely read and strictly parse a private JSON file with root-type validation."""
    text = read_bounded_text(
        path,
        max_bytes=max_bytes,
        require_private=require_private,
        allowed_root=allowed_root,
    )
    doc = parse_json_strict(text, max_bytes=max_bytes, max_depth=max_depth, max_nodes=max_nodes)
    if expected_type is not None and not isinstance(doc, expected_type):
        raise StepError(EXIT_USAGE, f"JSON root has unexpected type ({type(doc).__name__})")
    return doc


def _run_bounded(
    argv: Sequence[str],
    *,
    input_bytes: bytes | None = None,
    timeout: float = DEFAULT_TIMEOUT_SEC,
    max_stdout_bytes: int = MAX_BROKER_STDOUT_BYTES,
    capture_stdout: bool = True,
) -> tuple[int, bytes, str | None]:
    """Run subprocess with DEVNULL stdin (when non-interactive), bounded timeout and stdout cap.

    Returns (returncode, stdout_bytes, err_kind). Never raises with captured bytes attached.
    """
    deadline_sec = _validate_timeout(timeout)
    stdout_limit = _validate_positive_int(max_stdout_bytes, label="max_stdout_bytes")
    if input_bytes is not None and capture_stdout:
        raise StepError(EXIT_USAGE, "internal error: _run_bounded does not mix stdin payload and captured stdout")

    proc: subprocess.Popen[bytes] | None = None
    sel: selectors.BaseSelector | None = None
    stdout_chunks: list[bytes] = []
    stdout_total = 0
    err_kind: str | None = None
    rc = -1

    try:
        proc = subprocess.Popen(
            list(argv),
            stdin=subprocess.DEVNULL if input_bytes is None else subprocess.PIPE,
            stdout=subprocess.PIPE if capture_stdout else subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if not capture_stdout:
            proc.communicate(input=input_bytes, timeout=deadline_sec)
            rc = proc.returncode
        else:
            stdout_pipe = proc.stdout
            if stdout_pipe is None:
                err_kind = "MissingStdoutPipe"
            else:
                out_fd = stdout_pipe.fileno()
                os.set_blocking(out_fd, False)
                sel = selectors.DefaultSelector()
                sel.register(out_fd, selectors.EVENT_READ)
                deadline = time.monotonic() + deadline_sec
                eof = False
                while not eof:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        err_kind = "TimeoutExpired"
                        break
                    events = sel.select(timeout=remaining)
                    if not events:
                        err_kind = "TimeoutExpired"
                        break
                    try:
                        to_read = min(_READ_CHUNK_BYTES, stdout_limit - stdout_total + 1)
                        chunk = os.read(out_fd, to_read)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        eof = True
                        break
                    stdout_total += len(chunk)
                    if stdout_total > stdout_limit:
                        err_kind = "OutputTooLarge"
                        break
                    stdout_chunks.append(chunk)
                if err_kind is None:
                    remaining = max(0.001, deadline - time.monotonic())
                    rc = proc.wait(timeout=remaining)
    except subprocess.TimeoutExpired:
        err_kind = "TimeoutExpired"
    except OSError as exc:
        err_kind = type(exc).__name__
    finally:
        if sel is not None:
            try:
                sel.close()
            except OSError:
                pass
        if proc is not None:
            if err_kind is not None or proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=5)
                except (OSError, subprocess.TimeoutExpired):
                    pass
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
            if proc.stdin is not None:
                try:
                    proc.stdin.close()
                except OSError:
                    pass

    if err_kind is not None:
        return -1, b"", err_kind
    return rc, b"".join(stdout_chunks), None


def say(msg: str) -> None:
    print(msg, flush=True)


def die(code: int, msg: str, *, fix: str | None = None) -> NoReturn:
    print(f"{SCRIPT_NAME}: {sanitize_diagnostic(msg)}", file=sys.stderr, flush=True)
    if fix:
        print(f"  fix: {sanitize_diagnostic(fix)}", file=sys.stderr, flush=True)
    sys.exit(code)


def sha8(value: str) -> str:
    """Return a short non-secret SHA-256 fingerprint prefix (8 lowercase hex chars)."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:8]


def _validate_vault_key_name(name: str) -> str:
    if not isinstance(name, str) or not _VAULT_KEY_NAME_RE.fullmatch(name):
        got = f"len={len(name)}" if isinstance(name, str) else "non-str"
        raise StepError(EXIT_USAGE, f"invalid secret name (expected [A-Z][A-Z0-9_]{{1,127}}, got {got})")
    return name


def validate_agent_id(agent_id: str) -> str:
    """Accept only canonical lowercase/standard UUID strings; reject options and whitespace."""
    if not isinstance(agent_id, str) or agent_id != agent_id.strip() or agent_id.startswith("-"):
        raise StepError(EXIT_USAGE, f"invalid Paseo agent id: {sanitize_diagnostic(repr(agent_id))}")
    invalid_uuid = False
    parsed: uuid.UUID | None = None
    try:
        parsed = uuid.UUID(agent_id)
    except ValueError:
        invalid_uuid = True
    if invalid_uuid or parsed is None:
        raise StepError(EXIT_USAGE, f"invalid Paseo agent id (not a UUID): {sanitize_diagnostic(repr(agent_id))}")
    if str(parsed) != agent_id.lower():
        raise StepError(EXIT_USAGE, f"non-canonical Paseo agent id: {sanitize_diagnostic(repr(agent_id))}")
    return str(parsed)


def _is_executable_regular_file(candidate: str) -> bool:
    if not candidate or candidate.startswith("-") or _has_unsafe_text(candidate):
        return False
    try:
        st = os.stat(candidate)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and os.access(candidate, os.X_OK)


def ss_cmd(override: str | None = None) -> str:
    """Resolve the trusted sudo-secretspec binary (caller PATH / override is trusted input)."""
    if override is not None:
        override_path = str(validate_path(override, label="secretspec binary"))
        candidates: list[str | None] = [override_path]
    else:
        candidates = [
            shutil.which("sudo-secretspec"),
            "/usr/local/bin/sudo-secretspec",
            "/opt/homebrew/bin/sudo-secretspec",
            "/run/current-system/sw/bin/sudo-secretspec",
        ]
    for candidate in candidates:
        if candidate and _is_executable_regular_file(candidate):
            return candidate
    raise StepError(
        EXIT_PREFLIGHT,
        "sudo-secretspec executable not found",
        fix="install sudo-secretspec or pass --secretspec-bin PATH",
    )


def _strip_single_trailing_newline(raw: bytes) -> bytes:
    """Strip at most one broker framing LF, preserving payload CR and whitespace."""
    if raw.endswith(b"\n"):
        return raw[:-1]
    return raw


def ss_get(
    name: str,
    reason: str,
    *,
    secretspec_bin: str | None = None,
    timeout: int = DEFAULT_TIMEOUT_SEC,
    max_bytes: int = MAX_BROKER_STDOUT_BYTES,
) -> str:
    """Read one declared UTF-8 secret into memory (stdin /dev/null, stderr discarded, never echoed).

    `reason` and `secretspec_bin` are trusted non-secret inputs. Raises detached categorical
    StepError (no chained exception) so captured broker bytes never leak through __cause__/__context__.
    """
    _validate_vault_key_name(name)
    _validate_reason(reason)
    exe = ss_cmd(secretspec_bin)
    rc, stdout_raw, err_kind = _run_bounded(
        [exe, "get", name, "--reason", reason],
        timeout=timeout,
        max_stdout_bytes=max_bytes,
        capture_stdout=True,
    )
    if err_kind is not None:
        raise StepError(
            EXIT_PREFLIGHT,
            f"failed to read {name} via sudo-secretspec ({err_kind})",
            fix=f"verify sudo-secretspec health and that {name} is declared/set",
        )
    if rc != 0:
        raise StepError(
            EXIT_PREFLIGHT,
            f"sudo-secretspec get {name} exited {rc}",
            fix=f"declare and set {name} via sudo-secretspec add/set before re-running",
        )
    raw = _strip_single_trailing_newline(stdout_raw)
    decode_failed = False
    val = ""
    try:
        val = raw.decode("utf-8")
    except UnicodeDecodeError:
        decode_failed = True
    if decode_failed:
        raise StepError(
            EXIT_PREFLIGHT,
            f"{name} returned non-UTF-8 bytes from sudo-secretspec",
            fix=f"verify {name} is stored as valid UTF-8 text",
        )
    if not val:
        raise StepError(
            EXIT_PREFLIGHT,
            f"{name} is declared but empty in sudo-secretspec",
            fix=f"populate {name} via sudo-secretspec set {name} --reason ...",
        )
    return val


def _parse_declared_names(toml_text: str, profile: str) -> frozenset[str]:
    """Extract exact declared secret names for `profile` using a real TOML parser (fail-closed)."""
    if tomllib is None:
        raise StepError(
            EXIT_PREFLIGHT,
            "cannot parse sudo-secretspec declarations without a real TOML parser (Python 3.11+ tomllib or tomli)",
            fix="run under Python 3.11+ or install tomli (`uv run --with tomli ...`)",
        )
    if not isinstance(toml_text, str):
        raise ValueError("declarations payload must be text")
    if len(toml_text.encode("utf-8")) > MAX_BROKER_STDOUT_BYTES:
        raise ValueError("declarations payload exceeds size limit")
    doc = tomllib.loads(toml_text)
    if not isinstance(doc, dict):
        raise ValueError("declarations root must be a table")
    profiles = doc.get("profiles")
    if profiles is None:
        return frozenset()
    if not isinstance(profiles, dict):
        raise ValueError("declarations 'profiles' must be a table")
    prof_table = profiles.get(profile)
    if prof_table is None:
        return frozenset()
    if not isinstance(prof_table, dict):
        raise ValueError("declarations profile entry must be a table")
    return frozenset(k for k in prof_table.keys() if isinstance(k, str) and _VAULT_KEY_NAME_RE.fullmatch(k))


def ss_declared_names(
    reason: str,
    *,
    profile: str = "default",
    secretspec_bin: str | None = None,
    timeout: int = DEFAULT_TIMEOUT_SEC,
    max_bytes: int = MAX_BROKER_STDOUT_BYTES,
) -> frozenset[str]:
    """Return the exact set of declared secret names for `profile` via `export-declarations` (names only).

    Match a declaration, never an error-message phrase: friendly prose changes across CLI
    versions, whereas `export-declarations` is structured data.
    """
    if not isinstance(profile, str) or not _PROFILE_NAME_RE.fullmatch(profile):
        raise StepError(EXIT_USAGE, "invalid sudo-secretspec profile name")
    _validate_reason(reason)
    exe = ss_cmd(secretspec_bin)
    rc, stdout_raw, err_kind = _run_bounded(
        [exe, "export-declarations", "--reason", reason],
        timeout=timeout,
        max_stdout_bytes=max_bytes,
        capture_stdout=True,
    )
    if err_kind is not None:
        raise StepError(
            EXIT_PREFLIGHT,
            f"failed to read vault declarations via sudo-secretspec ({err_kind})",
            fix="verify sudo-secretspec health and broker connectivity",
        )
    if rc != 0:
        raise StepError(
            EXIT_PREFLIGHT,
            f"sudo-secretspec export-declarations exited {rc}",
            fix="verify sudo-secretspec health and declarations store",
        )
    parse_err: str | None = None
    names: frozenset[str] = frozenset()
    try:
        text = stdout_raw.decode("utf-8")
        names = _parse_declared_names(text, profile)
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError) as exc:
        parse_err = type(exc).__name__
    if parse_err is not None:
        raise StepError(
            EXIT_PREFLIGHT,
            f"sudo-secretspec export-declarations returned unreadable TOML ({parse_err})",
            fix="verify sudo-secretspec declarations manifest syntax",
        )
    return names


def ss_assert_declared(
    name: str,
    reason: str,
    *,
    profile: str = "default",
    secretspec_bin: str | None = None,
    timeout: int = DEFAULT_TIMEOUT_SEC,
) -> None:
    """Fail preflight (EXIT_PREFLIGHT) if `name` is not an exact declared entry in `profile`.

    Call this for every write target BEFORE spending any one-shot human interaction (e.g. an
    OAuth consent code). Exact set membership avoids both error-phrase drift and substring
    false positives (`MY_NAME` vs `MY_NAME_SUFFIX`).
    """
    _validate_vault_key_name(name)
    declared = ss_declared_names(reason, profile=profile, secretspec_bin=secretspec_bin, timeout=timeout)
    if name not in declared:
        raise StepError(
            EXIT_PREFLIGHT,
            f"{name} is not declared in sudo-secretspec profile {profile!r}",
            fix=f'sudo-secretspec add {name} --optional --description "..." --reason "..."',
        )


def ss_set(
    name: str,
    value: str,
    reason: str,
    *,
    secretspec_bin: str | None = None,
    dry_run: bool = False,
    timeout: int = DEFAULT_TIMEOUT_SEC,
) -> None:
    """Store one UTF-8 secret via stdin only (never argv, never temp file, never echoed).

    Rejects values with leading/trailing whitespace or embedded NULs because sudo-secretspec's
    piped `set` trims outer whitespace and would otherwise store an altered credential.
    """
    _validate_vault_key_name(name)
    _validate_reason(reason)
    if not isinstance(value, str) or not value:
        raise StepError(EXIT_STORE, f"refusing to store empty value for {name}")
    if value != value.strip() or "\x00" in value:
        raise StepError(
            EXIT_USAGE,
            f"refusing to store {name}: leading/trailing whitespace or NUL would not round-trip via piped sudo-secretspec set",
        )
    enc_failed = False
    payload = b""
    try:
        payload = value.encode("utf-8")
    except UnicodeEncodeError:
        enc_failed = True
    if enc_failed:
        raise StepError(EXIT_USAGE, f"refusing to store {name}: value is not valid UTF-8")
    if dry_run:
        say(f"  [dry-run] vault: would store {name} ({len(value)} chars, sha8 {sha8(value)})")
        return
    exe = ss_cmd(secretspec_bin)
    rc, _, err_kind = _run_bounded(
        [exe, "set", name, "--reason", reason],
        input_bytes=payload,
        timeout=timeout,
        capture_stdout=False,
    )
    if err_kind is not None:
        raise StepError(
            EXIT_STORE,
            f"storing {name} via sudo-secretspec failed ({err_kind})",
        )
    if rc != 0:
        raise StepError(
            EXIT_STORE,
            f"sudo-secretspec set {name} exited {rc}",
            fix=f"ensure {name} is declared (`sudo-secretspec add {name} --optional ...`) and retry",
        )
    say(f"  vault: stored {name} ({len(value)} chars, sha8 {sha8(value)})")


def atomic_write_private(
    target: Path,
    content: str,
    *,
    mode: int = 0o600,
    dry_run: bool = False,
    allowed_root: str | os.PathLike[str] | None = None,
) -> None:
    """Atomically stage (O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC 0o600), fsync, replace, and fsync parent."""
    if isinstance(mode, bool) or not isinstance(mode, int) or mode <= 0 or (mode & ~0o700) != 0:
        shown = oct(mode) if isinstance(mode, int) and not isinstance(mode, bool) else repr(mode)
        raise StepError(
            EXIT_USAGE,
            f"atomic_write_private requires an owner-only mode (<=0o700), got {shown}",
        )
    validated_target = validate_path(target, label="target path", allowed_root=allowed_root, reject_dotdot=False)
    target_name = validated_target.name
    if not target_name or target_name in (".", ".."):
        raise StepError(EXIT_USAGE, "atomic_write_private target must name a file")
    enc_err: str | None = None
    encoded = b""
    try:
        encoded = content.encode("utf-8")
    except UnicodeEncodeError as exc:
        enc_err = type(exc).__name__
    if enc_err is not None:
        raise StepError(EXIT_STORE, f"atomic write to {sanitize_diagnostic(str(validated_target))} failed ({enc_err})")
    if dry_run:
        say(f"  [dry-run] would write {sanitize_diagnostic(str(validated_target))} ({len(encoded)} bytes, mode {oct(mode)})")
        return

    parent = validated_target.parent
    dir_fd = -1
    fd = -1
    tmp_name: str | None = None
    replaced = False
    err_msg: str | None = None
    safe_target = sanitize_diagnostic(str(validated_target))
    try:
        os.makedirs(parent, mode=0o700, exist_ok=True)
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        dir_fd = os.open(parent, dir_flags)
        try:
            existing_st = os.lstat(target_name, dir_fd=dir_fd)
            if stat.S_ISLNK(existing_st.st_mode):
                err_msg = f"refusing to overwrite symlink target {safe_target}"
        except FileNotFoundError:
            pass
        if err_msg is None:
            open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
            for _ in range(16):
                candidate_name = f".{target_name}.{secrets.token_hex(12)}.tmp"
                try:
                    fd = os.open(candidate_name, open_flags, 0o600, dir_fd=dir_fd)
                    tmp_name = candidate_name
                    break
                except FileExistsError:
                    continue
            if tmp_name is None or fd < 0:
                err_msg = f"atomic write to {safe_target} failed (unable to allocate unique temp file)"
            else:
                os.fchmod(fd, mode)
                with os.fdopen(fd, "wb") as fh:
                    fd = -1
                    fh.write(encoded)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_name, target_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                replaced = True
                os.fsync(dir_fd)
    except OSError as exc:
        err_msg = f"atomic write to {safe_target} failed ({type(exc).__name__})"
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name is not None and not replaced and dir_fd >= 0:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        if dir_fd >= 0:
            try:
                os.close(dir_fd)
            except OSError:
                pass
    if err_msg is not None:
        raise StepError(EXIT_STORE, err_msg)


def notify_agent(
    agent_id: str | None,
    message: str,
    *,
    paseo_bin: str | None = None,
    dry_run: bool = False,
    timeout: int = 15,
) -> bool:
    """Send a boring non-secret summary (state, lengths, sha8 only) to the owning Paseo agent."""
    if not agent_id:
        return False
    canonical_id = validate_agent_id(agent_id)
    clean_msg = sanitize_diagnostic(message)
    if not clean_msg or clean_msg.startswith("-"):
        clean_msg = f"{SCRIPT_NAME}: {clean_msg}"
    if dry_run:
        say(f"  [dry-run] notify {canonical_id}: {clean_msg}")
        return True
    if paseo_bin is not None:
        try:
            exe = str(validate_path(paseo_bin, label="paseo binary"))
        except StepError as exc:
            say(f"  warning: invalid paseo CLI path ({sanitize_diagnostic(str(exc))}); skipped notification to {canonical_id}")
            return False
    else:
        exe = shutil.which("paseo") or "/opt/homebrew/bin/paseo"
    if not _is_executable_regular_file(exe):
        say(f"  warning: paseo CLI not found ({sanitize_diagnostic(exe)}); skipped notification to {canonical_id}")
        return False
    rc, _, err_kind = _run_bounded(
        [exe, "send", "--json", "--no-wait", "--", canonical_id, clean_msg],
        timeout=timeout,
        capture_stdout=False,
    )
    if err_kind is not None:
        say(f"  warning: paseo send to {canonical_id} timed out or failed ({err_kind})")
        return False
    # Paseo returns 0 (delivered) or 5 (accepted and queued for delivery).
    if rc not in (0, 5):
        say(f"  warning: paseo send to {canonical_id} exited {rc}")
        return False
    say(f"  notify: queued summary to {canonical_id}")
    return True


def run_preflight(checks: Sequence[tuple[str, Callable[[], None]]]) -> None:
    """Run named preflight checks in order; fail closed with EXIT_PREFLIGHT on the first error."""
    say("[1/3] Preflight")
    if sys.version_info < (3, 9):
        raise StepError(EXIT_PREFLIGHT, f"requires Python 3.9+, found {sys.version.split()[0]}")
    for label, fn in checks:
        fn()
        say(f"  ok: {sanitize_diagnostic(label)}")


def report_measurements(measurements: Sequence[Measurement]) -> None:
    """Print every measured post-flight property and surface warnings loudly."""
    say("[3/3] Post-flight measurement")
    for item in measurements:
        say(f"  measured {sanitize_diagnostic(item.label)}: {sanitize_diagnostic(item.value)}")
        if item.warning:
            say(f"  WARNING ({sanitize_diagnostic(item.label)}): {sanitize_diagnostic(item.warning)}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=SCRIPT_NAME,
        description="Deterministic operator-runnable script template (skills/operator-script).",
    )
    parser.add_argument("--dry-run", action="store_true", help="Preview side effects without mutating state.")
    parser.add_argument(
        "--notify-agent",
        default=None,
        help="Optional Paseo agent UUID to notify with a non-secret summary on completion.",
    )
    parser.add_argument("--secretspec-bin", default=None, help="Override path to sudo-secretspec binary.")
    parser.add_argument("--paseo-bin", default=None, help="Override path to paseo CLI binary.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
        if args.notify_agent is not None:
            validate_agent_id(args.notify_agent)

        # 1. Preflight — replace with your script's concrete prerequisite checks.
        run_preflight(
            [
                ("python-version", lambda: None),
            ]
        )

        # 2. Execute — replace with your idempotent workflow steps.
        say("[2/3] Execute")
        if args.dry_run:
            say("  [dry-run] no-op template execution")
        else:
            say("  ok: template step complete")

        # 3. Measure — never assume exit 0 proves durability; report observed facts.
        measurements = [
            Measurement(label="mode", value="dry-run" if args.dry_run else "live"),
        ]
        report_measurements(measurements)

        summary = sanitize_diagnostic(
            f"{SCRIPT_NAME}: ok ({', '.join(f'{sanitize_diagnostic(m.label)}={sanitize_diagnostic(m.value)}' for m in measurements)})"
        )
        notify_agent(args.notify_agent, summary, paseo_bin=args.paseo_bin, dry_run=args.dry_run)
        say(f"VERDICT: {summary}")
        return EXIT_OK
    except StepError as exc:
        die(exc.code, str(exc), fix=exc.fix)
    except KeyboardInterrupt:
        die(EXIT_SIGINT, "cancelled by operator (SIGINT)")


if __name__ == "__main__":
    raise SystemExit(main())
