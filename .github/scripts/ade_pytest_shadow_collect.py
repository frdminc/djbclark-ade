"""Opt-in pytest outcome capture for ADE shadow evidence; never selects tests."""
from __future__ import annotations

import errno
import functools
import importlib.util
import json
import math
import os
import re
import selectors
import signal
import stat
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

PLUGIN = "ade_pytest_shadow_collect"
SPEC = importlib.util.spec_from_file_location(
    "shadow_evidence", Path(__file__).with_name("pytest-shadow-evidence.py")
)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("unable to load shadow evidence module")
evidence = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(evidence)

MAX_HOME_LEN = 4096
MAX_PATH_LEN = 4096
MAX_ENV_VAL_LEN = 4096
MAX_BYTES = int(evidence.MAX_INPUT)
MAX_IDENTITY_BYTES = 64 * 1024
MAX_JSON_DEPTH = 32
MAX_JSON_INT_DIGITS = 1024
MAX_JSON_FLOAT_LEN = 64
GIT_TIMEOUT_SECONDS = 2.0
MAX_TIMEOUT_SECONDS = 30.0
KILL_GRACE_SECONDS = 0.05
WAIT_REAP_SECONDS = 1.0
MAX_CMD_OUTPUT_BYTES = 4096
MAX_STDERR_BYTES = 4096

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

_MARKER = "[REDACTED]"
_MARKER_WORD = "REDACTED"


def _join(*parts: str) -> str:
    return "".join(parts)


# ---- Diagnostic sanitizer (strictly O(N)) ------------------------------------

# 7-bit + 8-bit C1 ANSI/OSC/DCS/SOS/PM/APC, ISO-2022 designations, and 2-byte ESC.
_ANSI_RE = re.compile(
    r"\x9b[0-?]*[ -/]*[@-~]"
    r"|[\x90\x98\x9d\x9e\x9f][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b[\]PX^_][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)"
    r"|\x1b\$(?:[()*+\-./][ -~]|[@-B])"
    r"|\x1b[()*+\-./%#][ -~]"
    r"|\x1b(?:[@-Z\\^_`~]|[78<=>c])"
)
# Remaining C0 (except \n, \t), DEL, C1, bidi overrides/isolates, zero-width controls, lone surrogates.
_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    r"\u061c\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ud800-\udfff\ufeff]"
)

_PEM_BEGIN = _join("-" * 5, "BEG", "IN ")
_PEM_END = _join("-" * 5, "EN", "D ")
_PEM_HDR_RE = re.compile(
    _join(
        r"(?:RSA|DSA|EC|ED25519|OPEN",
        r"SSH|ENCRY",
        r"PTED|PGP|PRI",
        r"VATE|SSH2|PKCS\d*)[A-Z0-9 \-]{0,40}-----",
        r"|[A-Z0-9 \-]{0,32}(?:PRI",
        r"VATE|KEY)(?: BLOCK)?-----",
    )
)
_PEM_END_TAIL_RE = re.compile(r"[A-Z0-9 \-]{1,64}-----")

_PPK_PREFIX = _join("PuT", "TY-", "User-", "Key-", "File-")
_PPK_HDR_TAIL_RE = re.compile(r"\d{1,2}:")
_PPK_MAC_MARKER = _join("Pri", "vate-", "MAC:")
_PPK_LINES_RE = re.compile(
    _join(
        r"(?:(?:Pri",
        r"vate|Pub",
        r"lic)-",
        r"Lines:\s*\d+(?:\\r\\n|\\r|\\n|\n)(?:[A-Za-z0-9+/=_\-]{8,}(?:\\r\\n|\\r|\\n|\n|$))+",
        r"|(?:(?<![A-Za-z0-9+/=])[A-Za-z0-9+/=]{12,}(?:\\r\\n|\\r|\\n|\n))?",
        r"Pri",
        r"vate-",
        r"MAC:\s*[0-9a-fA-F]{8,})",
    )
)

_SEP_SLASH = r"(?:/|%2[fF]|%252[fF])"
_DISCORD_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)((?:canary\.|ptb\.)?dis",
        r"cord(?:app)?\.com",
        _SEP_SLASH,
        r"api",
        _SEP_SLASH,
        r"(?:v\d{1,2}",
        _SEP_SLASH,
        r")?web",
        r"hooks",
        _SEP_SLASH,
        r")\d+",
        _SEP_SLASH,
        r"[A-Za-z0-9_.\-]+",
    )
)
_DISCORD_REL_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)(",
        _SEP_SLASH,
        r"api",
        _SEP_SLASH,
        r"(?:v\d{1,2}",
        _SEP_SLASH,
        r")?web",
        r"hooks",
        _SEP_SLASH,
        r")\d+",
        _SEP_SLASH,
        r"[A-Za-z0-9_.\-]+",
    )
)
_SLACK_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)(hooks\.sla",
        r"ck(?:-gov)?\.com",
        _SEP_SLASH,
        r"ser",
        r"vices",
        _SEP_SLASH,
        r")[A-Za-z0-9]+",
        _SEP_SLASH,
        r"[A-Za-z0-9]+",
        _SEP_SLASH,
        r"[A-Za-z0-9]{8,}",
    )
)

_RAW_TOKEN_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9+/_\-])(?:",
        r"b3Bl",
        r"bnNzaC",
        r"1rZXktdjE[A-Za-z0-9+/_\-]{16,}={0,2}",
        r"|(?:MI",
        r"[IG][A-Za-z0-9+/]|MH",
        r"cC|MF",
        r"EC|MC",
        r"4C|ME",
        r"EC)[A-Za-z0-9+/_\-]{60,}={0,2}",
        r"|gh",
        r"[pousr]_[A-Za-z0-9]{20,}",
        r"|git",
        r"hub_",
        r"pat_[A-Za-z0-9_]{20,}",
        r"|gl",
        r"pat-[A-Za-z0-9_\-]{20,}",
        r"|xo",
        r"x[baprs]-[A-Za-z0-9\-]{16,}",
        r"|AK",
        r"IA[0-9A-Z]{16}",
        r"|AS",
        r"IA[0-9A-Z]{16}",
        r"|AI",
        r"za[0-9A-Za-z_\-]{35}",
        r"|sk",
        r"-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{20,}",
        r"|ey",
        r"J[A-Za-z0-9_\-]{8,}\.ey",
        r"J[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}",
        r"|AG",
        r"E-SEC",
        r"RET-K",
        r"EY-1[0-9A-Z]{20,}",
        r")(?![A-Za-z0-9+/_\-])",
    )
)

_PROSE_WORDS = frozenset({
    "a", "after", "again", "already", "an", "and", "are", "arrived", "auth", "authentication",
    "authorization", "be", "before", "bucket", "can", "cannot", "check", "client",
    "code", "config", "count", "credential", "credentials", "denied", "disabled",
    "done", "empty", "enabled", "error", "exceeded", "expected", "expired", "failed",
    "failure", "flow", "for", "format", "found", "from", "grant", "granted", "has",
    "have", "header", "headers", "here", "ignored", "in", "invalid", "is", "issued",
    "key", "keys", "later", "limit", "loaded", "logged", "matched", "may", "method",
    "mismatched", "missing", "mode", "must", "needed", "no", "not", "none", "now",
    "null", "of", "ok", "omitted", "on", "only", "optional", "or", "parse", "parsing",
    "passed", "payload", "pending", "prefix", "present", "provided", "rate",
    "received", "refresh", "rejected", "removed", "renewed", "replaced", "request",
    "requests", "required", "reset", "response", "retry", "revoked", "rotated",
    "rotation", "safely", "saved", "scheme", "scope", "scopes", "sent", "should", "skipped",
    "state", "status", "still", "stored", "string", "support", "supported", "the",
    "there", "timeout", "to", "token", "tokens", "type", "unavailable", "undefined",
    "unknown", "unsupported", "updated", "usage", "use", "used", "using", "valid",
    "validate", "validation", "value", "values", "verified", "was", "were", "will",
    "window", "with", "without", "wrong", "quota",
})

_NONSECRET_SUFFIX_RE = re.compile(
    r"(?i)_(?:file|path|dir|len|length|count|type|ttl|expiry|expires|limit"
    r"|min|max|mode|enabled|required|header|name|env|var|ref|format|alg|algo"
    r"|size|url)$"
)

_SECRET_KEY_CORE = _join(
    r"(?:pass", r"word|pass", r"wd|pass", r"phrase|pw", r"d",
    r"|api[_\-]?k", r"ey|access[_\-]?k", r"ey|secret[_\-]?k", r"ey",
    r"|private[_\-]?k", r"ey|signing[_\-]?k", r"ey|auth[_\-]?k", r"ey",
    r"|session[_\-]?k", r"ey|encryption[_\-]?k", r"ey|master[_\-]?k", r"ey",
    r"|webhook[_\-]?k", r"ey|client[_\-]?k", r"ey|consumer[_\-]?k", r"ey",
    r"|applicat", r"ion[_\-]?k", r"ey|app[_\-]?k", r"ey",
    r"|ovh[_\-]applicat", r"ion(?:[_\-]k", r"ey)?|ovh[_\-]app[_\-]k", r"ey",
    r"|ovh[_\-]consum", r"er(?:[_\-]k", r"ey)?",
    r"|client[_\-]?sec", r"ret|webhook[_\-]?sec", r"ret|signing[_\-]?sec", r"ret",
    r"|sec", r"ret|tok", r"en|session[_\-]?id|sessionid|s", r"id",
    r"|cred", r"ential|cred", r"entials|sig", r"nature|si", r"g",
    r"|cook", r"ie|set[_\-]cook", r"ie|proxy[_\-]author", r"ization",
    r"|author", r"ization|bearer|pat|x[_\-]amz[_\-]security[_\-]tok", r"en",
    r"|x[_\-]amz[_\-]sig", r"nature|x[_\-]amz[_\-]cred", r"ential",
    r"|x[_\-]goog[_\-]api[_\-]k", r"ey|x[_\-]api[_\-]k", r"ey",
    r"|x[_\-]auth[_\-]tok", r"en|x[_\-]access[_\-]tok", r"en",
    r"|private[_\-]tok", r"en|job[_\-]tok", r"en)",
)

_SECRET_KEY_FULL_RE = re.compile(
    r"^(?:[A-Za-z0-9_.\-]*" + _SECRET_KEY_CORE + r"|(?:[A-Za-z0-9_.\-]*[_\-.])?pa" + "ss)$",
    re.IGNORECASE,
)

# JSON-escaped \"key\":\"val\" (double-encoded JSON strings).
_JSON_ESC_KV_RE = re.compile(
    r'(\\"([A-Za-z0-9_.\-]{1,64})\\"[ \t]*:[ \t]*\\")'
)
# Normal JSON "key": "val" or 'key': 'val'.
_JSON_KV_RE = re.compile(
    r'((["\'])([A-Za-z0-9_.\-]{1,64})\2[ \t]*:[ \t]*\2)'
)

_HEADER_NAMES = _join(
    r"(?:proxy[_\-]author", r"ization|author", r"ization",
    r"|x[_\-]api[_\-]k", r"ey|x[_\-]auth[_\-]tok", r"en|x[_\-]access[_\-]tok", r"en",
    r"|x[_\-]secret[_\-]k", r"ey|x[_\-]secret[_\-]tok", r"en|x[_\-]session[_\-]tok", r"en",
    r"|x[_\-]csrf[_\-]tok", r"en|x[_\-]xsrf[_\-]tok", r"en|x[_\-]goog[_\-]api[_\-]k", r"ey",
    r"|x[_\-]amz[_\-]security[_\-]tok", r"en|x[_\-]amz[_\-]sig", r"nature",
    r"|x[_\-]webhook[_\-]sec", r"ret|x[_\-]hub[_\-]sig", r"nature(?:[_\-]256)?",
    r"|x[_\-]slack[_\-]sig", r"nature|x[_\-]github[_\-]tok", r"en|x[_\-]gitlab[_\-]tok", r"en",
    r"|x[_\-]ovh[_\-]applicat", r"ion(?:[_\-]k", r"ey)?|x[_\-]ovh[_\-]consum", r"er(?:[_\-]k", r"ey)?",
    r"|x[_\-]ovh[_\-]signat", r"ure|x[_\-]ovh[_\-]app[_\-]k", r"ey|x[_\-]ovh[_\-]app[_\-]sec", r"ret",
    r"|private[_\-]tok", r"en|job[_\-]tok", r"en|api[_\-]k", r"ey|apikey",
    r"|auth[_\-]tok", r"en|access[_\-]tok", r"en|set[_\-]cook", r"ie|cook", r"ie)",
)
_HEADER_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])(" + _HEADER_NAMES + r")([ \t]*:[ \t]*|[ \t]+)",
    re.IGNORECASE,
)

_DIGEST_RE = re.compile(
    _join(r"(?<![A-Za-z0-9_\-])(", "Dig", "est", r")([ \t]+)"),
    re.IGNORECASE,
)
_DIGEST_PARAM_RE = re.compile(
    r'(?i)(?:username|realm|nonce|uri|qop|nc|cnonce|response|opaque|algorithm|userhash)[ \t]*='
)
_DIGEST_PAIR_RE = re.compile(
    r'(?i)([A-Za-z][A-Za-z0-9_\-]*)[ \t]*=[ \t]*(?:"(?:\\.|[^"\\])*"|[^\s,;)"\']+)'
)

_SCHEME_NAMES = _join(
    r"(?:Bea", r"rer|To", r"ken|Ba", r"sic|OAu", r"th|NT", r"LM",
    r"|Api", r"Key|Bo", r"t|JW", r"T|Neg", r"otiate|AWS4\-HMAC\-SHA256)",
)
_SCHEME_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])(" + _SCHEME_NAMES + r")([ \t]+)",
    re.IGNORECASE,
)

_CLI_FLAG_NAMES = _join(
    r"--(?:bea", r"rer(?:[_\-]tok", r"en)?|oauth2[_\-]bea", r"rer",
    r"|auth[_\-]bea", r"rer(?:[_\-]tok", r"en)?|access[_\-]tok", r"en",
    r"|refresh[_\-]tok", r"en|id[_\-]tok", r"en|api[_\-]?k", r"ey",
    r"|auth[_\-]?tok", r"en|tok", r"en|pass", r"word|pass", r"wd",
    r"|pass", r"phrase|client[_\-]sec", r"ret|webhook[_\-]sec", r"ret",
    r"|signing[_\-]sec", r"ret|sec", r"ret|private[_\-]?k", r"ey",
    r"|author", r"ization|proxy[_\-]us", r"er|us", r"er)",
)
_CLI_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])(" + _CLI_FLAG_NAMES + r")(=|[ \t]+)",
    re.IGNORECASE,
)
_SHORT_USER_FLAG_RE = re.compile(r"(?:(?<=^)|(?<=[\s'\"(=;,]))(-[uU])([ \t]*)")

_KV_EQ_RE = re.compile(
    r"(?<![A-Za-z0-9_.\-])([A-Za-z0-9_.\-]{1,64})(=|%3[dD]|%253[dD])"
)
_YAML_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_.\-])([A-Za-z0-9_.\-]{1,64})([ \t]*:(?:[ \t]+|(?=\[)))"
)
_DOUBLE_SLASH_CHAIN_RE = re.compile(r"//([ \t]*(?:=[ \t]*)?)(?=\[)")

_USERINFO_SCHEME_TAILS = ("://", "%3a%2f%2f", "%253a%252f%252f")
_URI_SCHEMES = frozenset({
    "amqp", "amqps", "docker", "file", "ftp", "ftps", "git", "grpc", "grpcs",
    "hg", "http", "https", "imap", "imaps", "kafka", "ldap", "ldaps", "mariadb",
    "mongodb", "mssql", "mysql", "nats", "oracle", "pop3", "pop3s", "postgres",
    "postgresql", "redis", "rediss", "rsync", "sftp", "smtp", "smtps", "socks",
    "socks4", "socks4a", "socks5", "socks5h", "sqlite", "ssh", "ssl", "svn",
    "tcp", "telnet", "tls", "udp", "ws", "wss",
})
_HOST_START_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:[]"
)
_SAFE_HOST_RE = re.compile(
    r"^(?:localhost"
    r"|(?:\d{1,3}\.){3}\d{1,3}"
    r"|\[[0-9a-fA-F:]+\]"
    r"|(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,12})"
    r"(?::\d{1,5})?$"
)
_UNQUOTED_STOP_CHARS = frozenset(" \t\r\n&;,\"')}>\x00")
_EMPTY_BRACKET_STOP_CHARS = frozenset(" \t\r\n&;,)]}>\x00")
_UNQUOTED_SCAN_RE = re.compile(r"(?:[^ \t\r\n&;,\"')}>\x00%]|%(?!(?:25)?26))+")
_AFTER_AT_TOK_RE = re.compile(r"(?:[^ \t\r\n&;,\"')}>\x00/?#@%]|%(?!(?:25)?(?:2[fF]|40|26)))+")
_SLASH_ONLY_RE = re.compile(r"(?i)^(?:/|%2f|%252f)+$")
_PROTO_REL_LEFT_DELIMS = frozenset(" \t\r\n\"'(=,;{[|<>")
_VALUE_ASSIGN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]*=(?:[A-Za-z0-9\[]|//|[ \t]|$)")
_NEXT_HEADER_COLON_RE = re.compile(r"[A-Za-z][A-Za-z0-9_\-]*:(?:[ \t]|$)")
_CLI_URL_OR_FLAG_RE = re.compile(r"(?i)(?:https?|ftp|ssh)://|-")
_PCT_AMP_RE = re.compile(r"(?i)%(?:25)?26")
_PCT_COLON_RE = re.compile(r"(?i)%(?:25)?3a")
_PCT_SLASH_RE = re.compile(r"(?i)%(?:25)?2f")
_PCT_SPACE_RE = re.compile(r"(?i)%(?:25)?20")


def _redacted_marker_len(text: str, pos: int) -> int:
    """Length of `[+REDACTED]+` starting at pos, or 0 if not a marker."""
    n = len(text)
    if pos >= n or text[pos] != "[":
        return 0
    k = 0
    while pos + k < n and text[pos + k] == "[":
        k += 1
    body = pos + k
    if text[body : body + 8] != _MARKER_WORD:
        return 0
    end = body + 8
    m = 0
    while end + m < n and text[end + m] == "]":
        m += 1
    if m == 0:
        return 0
    return k + 8 + m


def _skip_non_marker_brackets(text: str, pos: int) -> int:
    """Advance past a contiguous `[` run when no marker starts at pos."""
    n = len(text)
    while pos < n and text[pos] == "[":
        pos += 1
    return pos


def _collapse_redacted_brackets(text: str) -> str:
    """Single linear pass collapsing `[+REDACTED]+` (and adjacent repeats) to `[REDACTED]`."""
    if _MARKER_WORD not in text:
        return text
    out: list[str] = []
    n = len(text)
    cursor = 0
    while cursor < n:
        idx = text.find(_MARKER_WORD, cursor)
        if idx == -1:
            out.append(text[cursor:])
            break
        left = idx
        while left > cursor and text[left - 1] == "[":
            left -= 1
        right = idx + 8
        while right < n and text[right] == "]":
            right += 1
        if left < idx and right > idx + 8:
            # Also fold immediately adjacent `[+REDACTED]+` runs without spaces.
            scan = right
            while scan < n and text[scan] == "[":
                mlen = _redacted_marker_len(text, scan)
                if mlen == 0:
                    break
                scan += mlen
            out.append(text[cursor:left])
            out.append(_MARKER)
            cursor = scan
        else:
            out.append(text[cursor : idx + 8])
            cursor = idx + 8
    return "".join(out)


@functools.lru_cache(maxsize=256)
def _is_secret_key(name: str) -> bool:
    if not name or _NONSECRET_SUFFIX_RE.search(name):
        return False
    return bool(_SECRET_KEY_FULL_RE.match(name))


def _redact_pem_and_ppk(text: str) -> str:
    """Linear-time redaction for PEM/OpenSSH and PuTTY PPK (multiline and JSON-escaped)."""
    if _PEM_BEGIN not in text and _PPK_PREFIX not in text and "MAC:" not in text and "Lines:" not in text:
        return text

    # Pass A: PEM / OpenSSH blocks with cached next_end sentinel.
    if _PEM_BEGIN in text:
        out: list[str] = []
        n = len(text)
        cursor = 0
        next_end = text.find(_PEM_END, 0)
        while cursor < n:
            start = text.find(_PEM_BEGIN, cursor)
            if start == -1:
                out.append(text[cursor:])
                break
            hdr_start = start + len(_PEM_BEGIN)
            hdr_m = _PEM_HDR_RE.match(text, hdr_start)
            if not hdr_m:
                out.append(text[cursor:hdr_start])
                cursor = hdr_start
                continue
            hdr_end = hdr_m.end()
            if next_end != -1 and next_end < hdr_end:
                next_end = text.find(_PEM_END, hdr_end)
            end_pos = -1
            if next_end != -1:
                tail_m = _PEM_END_TAIL_RE.match(text, next_end + len(_PEM_END))
                if tail_m:
                    end_pos = tail_m.end()
                else:
                    search_from = next_end + len(_PEM_END)
                    while search_from < n:
                        alt = text.find(_PEM_END, search_from)
                        if alt == -1:
                            next_end = -1
                            break
                        tail_m = _PEM_END_TAIL_RE.match(text, alt + len(_PEM_END))
                        if tail_m:
                            next_end = alt
                            end_pos = tail_m.end()
                            break
                        search_from = alt + len(_PEM_END)
                    else:
                        next_end = -1
            if end_pos == -1:
                # Truncated PEM: stop at closing quote for JSON-escaped single-line form.
                if text[hdr_end : hdr_end + 2] == "\\n" or text[hdr_end : hdr_end + 4] == "\\r\\n":
                    q = hdr_end
                    while q < n:
                        if text[q] == "\\":
                            q += 2
                            continue
                        if text[q] == '"':
                            break
                        q += 1
                    end_pos = q
                else:
                    end_pos = n
            out.append(text[cursor:start])
            out.append(_MARKER)
            cursor = end_pos
        text = "".join(out)

    # Pass B: PuTTY PPK blocks (multiline and JSON-escaped single-line).
    if _PPK_PREFIX in text:
        out = []
        n = len(text)
        cursor = 0
        next_mac = text.find(_PPK_MAC_MARKER, 0)
        while cursor < n:
            start = text.find(_PPK_PREFIX, cursor)
            if start == -1:
                out.append(text[cursor:])
                break
            hdr_m = _PPK_HDR_TAIL_RE.match(text, start + len(_PPK_PREFIX))
            if not hdr_m:
                out.append(text[cursor : start + len(_PPK_PREFIX)])
                cursor = start + len(_PPK_PREFIX)
                continue
            body_start = hdr_m.end()
            if next_mac != -1 and next_mac < body_start:
                next_mac = text.find(_PPK_MAC_MARKER, body_start)
            end_pos = -1
            hdr_window = text[body_start : min(n, body_start + 160)]
            json_escaped = ("\\n" in hdr_window or "\\r" in hdr_window) and "\n" not in hdr_window
            if next_mac != -1:
                mac_scan = next_mac + len(_PPK_MAC_MARKER)
                while mac_scan < n and text[mac_scan] in " \t":
                    mac_scan += 1
                hex_start = mac_scan
                while mac_scan < n and text[mac_scan] in "0123456789abcdefABCDEF":
                    mac_scan += 1
                if mac_scan > hex_start:
                    # Ensure MAC actually belongs to this block (no intervening unescaped quote for JSON).
                    segment = text[body_start:next_mac]
                    if not (json_escaped and re.search(r'(?<!\\)"', segment)):
                        end_pos = mac_scan
            if end_pos == -1:
                if json_escaped:
                    q = body_start
                    while q < n:
                        if text[q] == "\\":
                            q += 2
                            continue
                        if text[q] == '"':
                            break
                        q += 1
                    end_pos = q
                else:
                    blank = text.find("\n\n", body_start)
                    end_pos = blank if blank != -1 else n
            out.append(text[cursor:start])
            out.append(_MARKER)
            cursor = end_pos
        text = "".join(out)

    text = _PPK_LINES_RE.sub(_MARKER, text)
    return text


def _match_slash_len(text: str, pos: int) -> int:
    """Return length of `/`, `%2f`, or `%252f` (case-insensitive) at pos, else 0."""
    n = len(text)
    if pos >= n:
        return 0
    ch = text[pos]
    if ch == "/":
        return 1
    if ch == "%":
        if pos + 3 <= n and text[pos + 1 : pos + 3] in ("2f", "2F"):
            return 3
        if pos + 5 <= n and text[pos + 1 : pos + 3] == "25" and text[pos + 3 : pos + 5] in ("2f", "2F"):
            return 5
    return 0


def _is_known_scheme_before(text: str, scheme_at: int) -> bool:
    s = scheme_at
    while s > 0 and text[s - 1].isascii() and (text[s - 1].isalnum() or text[s - 1] in "+.-"):
        s -= 1
    if s == scheme_at:
        return False
    return text[s:scheme_at].lower() in _URI_SCHEMES


def _has_scheme_before(text: str, pos: int) -> int:
    """If text[:pos] ends with `://` (raw, 1x, 2x pct-encoded) or protocol-relative `//`, return start."""
    if pos < 2:
        return -1
    last = text[pos - 1]
    if last == "/":
        if pos >= 3 and text[pos - 3 : pos] == "://":
            return pos - 3
        if text[pos - 2] == "/" and (pos == 2 or text[pos - 3] in _PROTO_REL_LEFT_DELIMS):
            return pos - 2
        return -1
    if last in "fF":
        if pos >= 9 and text[pos - 9 : pos].lower() == "%3a%2f%2f":
            return pos - 9
        if pos >= 15 and text[pos - 15 : pos].lower() == "%253a%252f%252f":
            return pos - 15
    return -1


def _has_payload_after_brackets(text: str, pos: int) -> tuple[bool, int]:
    """Check whether non-marker `[` run at pos is followed by non-empty payload bytes."""
    skip_end = _skip_non_marker_brackets(text, pos)
    if skip_end >= len(text) or text[skip_end] in _EMPTY_BRACKET_STOP_CHARS:
        return False, skip_end
    return True, skip_end


def _userinfo_left_boundary(
    text: str,
    at_pos: int,
    floor: int,
    *,
    scheme_at_cursor: int = -1,
) -> tuple[int, bool, bool]:
    """Scan backward from at_pos to `floor`.

    Returns (left_start, has_scheme, spaced_redacted).
    """
    pos = at_pos
    has_scheme = False
    spaced_redacted = False
    while pos > floor:
        ch = text[pos - 1]
        if ch in "\"'`<>?#\r\n\x00()[]{}":
            if ch != "]":
                break
            # Allow `[REDACTED]` inside authority (e.g. `https://[REDACTED]:[REDACTED]@host`).
            r_end = pos
            ws = pos
            while ws > floor and text[ws - 1] == "]":
                ws -= 1
            if ws - 8 >= floor and text[ws - 8 : ws] == _MARKER_WORD:
                l_start = ws - 8
                while l_start > floor and text[l_start - 1] == "[":
                    l_start -= 1
                if l_start < ws - 8 and r_end > ws:
                    pos = l_start
                    continue
            break
        if ch in " \t":
            ws = pos - 1
            while ws > floor and text[ws - 1] in " \t":
                ws -= 1
            # Check for spaced `[REDACTED] <secret>@host` chain immediately before whitespace.
            if ws > floor and text[ws - 1] == "]":
                r_end = ws
                while ws > floor and text[ws - 1] == "]":
                    ws -= 1
                if ws - 8 >= floor and text[ws - 8 : ws] == _MARKER_WORD:
                    l_start = ws - 8
                    while l_start > floor and text[l_start - 1] == "[":
                        l_start -= 1
                    if l_start < ws - 8 and r_end > ws:
                        spaced_redacted = True
                        pos = l_start
                        continue
            # Allow slash-only password with whitespace around `/` (e.g. `user: /@host`, `user:/ @host`, `user:/ <S>@host`).
            if ws > floor and text[ws - 1] == "/":
                sl = ws - 1
                while sl > floor and text[sl - 1] == "/":
                    sl -= 1
                pre_sl = sl
                while pre_sl > floor and text[pre_sl - 1] in " \t":
                    pre_sl -= 1
                if pre_sl > floor and text[pre_sl - 1] == ":" and (
                    ws - sl == 1 or not _is_known_scheme_before(text, pre_sl - 1)
                ):
                    pos = pre_sl - 1
                    continue
            if pos < at_pos and text[pos] == "/" and ws > floor and text[ws - 1] == ":":
                pos = ws - 1
                continue
            # Allow scheme followed by whitespace (`https:// secret@host` or `https:// user secret@host`).
            scheme_at = _has_scheme_before(text, ws)
            if scheme_at != -1 and scheme_at >= floor:
                has_scheme = True
                break
            if pos == at_pos and ws > floor:
                # Trailing space right before `@`: `https://secret @host` (skip non-dot single token).
                tok_start = ws
                while tok_start > floor and text[tok_start - 1] not in " \t\r\n\"'`<>?#\x00()[]{}/,":
                    tok_start -= 1
                tok = text[tok_start:ws]
                if tok and (":" in tok or "." not in tok):
                    pre = tok_start
                    while pre > floor and text[pre - 1] in " \t":
                        pre -= 1
                    pre_scheme = _has_scheme_before(text, pre)
                    if pre_scheme != -1 and pre_scheme >= floor:
                        has_scheme = True
                        pos = tok_start
                        break
            elif ws > floor:
                # One non-dot word after `://`: `https://user secret@host` (preserves `see https://example.com a@b`).
                tok_start = ws
                while tok_start > floor and text[tok_start - 1] not in " \t\r\n\"'`<>?#\x00()[]{}/,":
                    tok_start -= 1
                tok = text[tok_start:ws]
                if tok and "." not in tok:
                    pre = tok_start
                    while pre > floor and text[pre - 1] in " \t":
                        pre -= 1
                    pre_scheme = _has_scheme_before(text, pre)
                    if pre_scheme != -1 and pre_scheme >= floor:
                        has_scheme = True
                        pos = tok_start
                        break
            break
        if ch == "/":
            scheme_at = _has_scheme_before(text, pos)
            if scheme_at != -1 and scheme_at >= floor:
                # Treat `alice://@host`, `alice://pw@host`, `alice:///pw@host` as bare slash-only password when not a URI scheme.
                if (
                    text[pos - 3 : pos] == "://"
                    and not _is_known_scheme_before(text, scheme_at)
                    and ":" not in text[pos:at_pos]
                ):
                    pos = scheme_at
                    continue
                has_scheme = True
                break
            # Allow slash-only password (`user:/@host`).
            if pos - 2 >= floor and text[pos - 2] == ":":
                pos -= 2
                continue
            # Keep scanning inside `scheme://host/` so caller can distinguish `@alice` path.
            pos -= 1
            continue
        if ch in "fF":
            scheme_at = _has_scheme_before(text, pos)
            if scheme_at != -1 and scheme_at >= floor:
                has_scheme = True
                break
            pos -= 1
            continue
        if ch == ",":
            break
        pos -= 1
    if not has_scheme and scheme_at_cursor != -1 and pos == scheme_at_cursor:
        has_scheme = True
    return pos, has_scheme, spaced_redacted


def _first_colon_before_slash(segment: str) -> bool:
    """True if segment contains `:` (raw/1x/2x) before any unencoded `/`."""
    i = 0
    n = len(segment)
    while i < n:
        ch = segment[i]
        if ch == ":":
            return True
        if ch == "/":
            return False
        if ch == "%" and i + 2 < n:
            if segment[i + 1 : i + 3] in ("3a", "3A"):
                return True
            if segment[i + 1 : i + 3] in ("2f", "2F"):
                return False
            if i + 4 < n and segment[i + 1 : i + 3] == "25":
                if segment[i + 3 : i + 5] in ("3a", "3A"):
                    return True
                if segment[i + 3 : i + 5] in ("2f", "2F"):
                    return False
        i += 1
    return False


def _has_unencoded_slash(segment: str) -> bool:
    return "/" in segment


def _has_colon_any(segment: str) -> bool:
    if ":" in segment:
        return True
    if "%" in segment:
        return bool(_PCT_COLON_RE.search(segment))
    return False


def _redact_userinfo(text: str) -> str:
    """O(N) redactor for raw and 1x/2x pct-encoded URI and bare userinfo."""
    next_at = text.find("@")
    next_40 = text.find("%40")
    next_2540 = text.find("%2540")
    if next_at == -1 and next_40 == -1 and next_2540 == -1:
        return text

    out: list[str] | None = None
    emit_from = 0
    n = len(text)
    cursor = 0
    host_chars = _HOST_START_CHARS
    scheme_at_cursor = -1
    last_marker_sep_end = -1
    while True:
        best_pos = n
        best_sep = ""
        if next_at != -1 and next_at < best_pos:
            best_pos = next_at
            best_sep = "@"
        if next_40 != -1 and next_40 < best_pos:
            best_pos = next_40
            best_sep = "%40"
        if next_2540 != -1 and next_2540 < best_pos:
            best_pos = next_2540
            best_sep = "%2540"
        if not best_sep:
            break

        sep_end = best_pos + len(best_sep)
        # Skip contiguous `@` runs in O(1) amortized (an `@` followed by `@` is not a host).
        if best_sep == "@" and sep_end < n and text[sep_end] == "@":
            pre_scheme = _has_scheme_before(text, best_pos)
            while sep_end < n and text[sep_end] == "@":
                sep_end += 1
            next_at = text.find("@", sep_end)
            if next_40 != -1 and next_40 < sep_end:
                next_40 = text.find("%40", sep_end)
            if next_2540 != -1 and next_2540 < sep_end:
                next_2540 = text.find("%2540", sep_end)
            scheme_at_cursor = sep_end if pre_scheme != -1 else -1
            cursor = sep_end
            continue

        # Advance cached pointers strictly past sep_end when passed.
        if next_at != -1 and next_at < sep_end:
            next_at = text.find("@", sep_end)
        if next_40 != -1 and next_40 < sep_end:
            next_40 = text.find("%40", sep_end)
        if next_2540 != -1 and next_2540 < sep_end:
            next_2540 = text.find("%2540", sep_end)

        if best_pos < cursor:
            cursor = sep_end
            continue

        if (
            scheme_at_cursor == -1
            and sep_end < n
            and text[sep_end] in " \t"
            and (best_pos == cursor or (best_pos == cursor + 1 and text[cursor] in " \t"))
        ):
            cursor = sep_end
            continue

        slash_len = _match_slash_len(text, sep_end) if sep_end < n else 0
        host_is_slash = slash_len > 0
        nxt = text[sep_end] if sep_end < n else ""
        nxt_is_space = nxt in " \t" or (nxt == "%" and bool(_PCT_SPACE_RE.match(text, sep_end)))

        if (
            not host_is_slash
            and (
                best_pos == cursor
                or (scheme_at_cursor == -1 and best_pos == cursor + 1 and text[cursor] in " \t")
            )
        ):
            left = best_pos
            has_scheme = scheme_at_cursor == best_pos
            spaced_redacted = False
        else:
            left, has_scheme, spaced_redacted = _userinfo_left_boundary(
                text, best_pos, cursor, scheme_at_cursor=scheme_at_cursor,
            )
            if not has_scheme and scheme_at_cursor != -1 and left > scheme_at_cursor:
                if text[scheme_at_cursor:left].strip(" \t") == "":
                    has_scheme = True
        between = text[left:best_pos]
        between_is_marker = bool(between) and between[0] == "[" and _redacted_marker_len(between, 0) == len(between)

        # Collapse repeated empty / slash-only userinfo chains (e.g. `%252f%2540` repeated).
        if (
            out is not None
            and left == last_marker_sep_end
            and (not between or _SLASH_ONLY_RE.match(between))
        ):
            emit_from = sep_end
            last_marker_sep_end = sep_end
            if host_is_slash:
                scan = sep_end
                while scan < n:
                    step = _match_slash_len(text, scan)
                    if step == 0:
                        break
                    scan += step
                tok_m = _AFTER_AT_TOK_RE.match(text, scan)
                if tok_m:
                    tok = tok_m.group(0)
                    if _redacted_marker_len(text, scan) == 0 and not _SAFE_HOST_RE.match(tok):
                        out.append(text[emit_from:scan])
                        out.append(_MARKER)
                        emit_from = tok_m.end()
                        cursor = tok_m.end()
                        scheme_at_cursor = -1
                        continue
            elif sep_end < n and nxt in host_chars:
                tok_m = _AFTER_AT_TOK_RE.match(text, sep_end)
                if tok_m:
                    tok = tok_m.group(0)
                    if _redacted_marker_len(text, sep_end) == 0 and not _SAFE_HOST_RE.match(tok):
                        out.append(_MARKER)
                        emit_from = tok_m.end()
                        cursor = tok_m.end()
                        scheme_at_cursor = -1
                        continue
            cursor = sep_end
            scheme_at_cursor = -1
            continue

        # Track empty `https://@<secret>@host` / `https://@<secret>` scheme continuity.
        if not between and has_scheme and not host_is_slash:
            tok_scan = sep_end
            while tok_scan < n:
                ch_s = text[tok_scan]
                if ch_s in " \t":
                    tok_scan += 1
                elif ch_s == "@" and (tok_scan + 1 >= n or text[tok_scan + 1] in " \t@"):
                    tok_scan += 1
                else:
                    break
            if tok_scan > sep_end:
                if next_at != -1 and next_at < tok_scan:
                    next_at = text.find("@", tok_scan)
                if next_40 != -1 and next_40 < tok_scan:
                    next_40 = text.find("%40", tok_scan)
                if next_2540 != -1 and next_2540 < tok_scan:
                    next_2540 = text.find("%2540", tok_scan)
            tok_m = _AFTER_AT_TOK_RE.match(text, tok_scan) if tok_scan < n else None
            if tok_m and _redacted_marker_len(text, tok_scan) == 0 and not _SAFE_HOST_RE.match(tok_m.group(0)):
                if out is None:
                    out = []
                out.append(text[emit_from:tok_scan])
                out.append(_MARKER)
                emit_from = tok_m.end()
                cursor = tok_m.end()
                scheme_at_cursor = -1
                last_marker_sep_end = -1
                continue
            scheme_at_cursor = (
                tok_scan
                if tok_scan == sep_end or (tok_scan < n and text[tok_scan] == "@")
                else -1
            )
            cursor = tok_scan
            continue

        if not host_is_slash and not nxt_is_space and sep_end < n and nxt not in host_chars:
            cursor = sep_end
            scheme_at_cursor = -1
            continue

        if not host_is_slash and (sep_end >= n or nxt_is_space):
            # Allow trailing/space-followed `@` only when a scheme, marker, or `user:pw` colon is present.
            if not (has_scheme or spaced_redacted or between_is_marker or _first_colon_before_slash(between)):
                cursor = sep_end
                scheme_at_cursor = -1
                continue
            if between.lower().startswith("mailto:") and ":" not in between[7:]:
                cursor = sep_end
                scheme_at_cursor = -1
                continue

        should_redact = False
        if host_is_slash:
            if not between_is_marker:
                should_redact = True
        elif between and not between_is_marker:
            if has_scheme:
                if (
                    spaced_redacted
                    or not _has_unencoded_slash(between.lstrip("/"))
                    or _first_colon_before_slash(between)
                ):
                    should_redact = True
            else:
                if spaced_redacted:
                    should_redact = True
                elif _first_colon_before_slash(between):
                    # Preserve `mailto:user@host` (single scheme colon at prefix end).
                    if not (between.lower().startswith("mailto:") and ":" not in between[7:]):
                        should_redact = True
                elif best_sep in ("%40", "%2540") and _has_colon_any(between):
                    should_redact = True

        # Check token after `@/` (always redact non-marker segment) or `[REDACTED]@<bare_tok>`.
        after_start = -1
        after_end = -1
        if host_is_slash:
            scan = sep_end
            while scan < n:
                step = _match_slash_len(text, scan)
                if step == 0:
                    break
                scan += step
            tok_m = _AFTER_AT_TOK_RE.match(text, scan)
            if tok_m and _redacted_marker_len(text, scan) == 0:
                after_start = scan
                after_end = tok_m.end()
        elif (between_is_marker or should_redact) and sep_end < n:
            tok_scan = sep_end
            if nxt_is_space:
                while tok_scan < n:
                    if text[tok_scan] in " \t":
                        tok_scan += 1
                    elif text[tok_scan] == "%":
                        pm = _PCT_SPACE_RE.match(text, tok_scan)
                        if not pm:
                            break
                        tok_scan = pm.end()
                    else:
                        break
            if tok_scan < n and text[tok_scan] in host_chars:
                tok_m = _AFTER_AT_TOK_RE.match(text, tok_scan)
                if tok_m and _redacted_marker_len(text, tok_scan) == 0 and not _SAFE_HOST_RE.match(tok_m.group(0)):
                    after_start = tok_scan
                    after_end = tok_m.end()

        if should_redact or after_start != -1:
            if out is None:
                out = []
            if should_redact:
                out.append(text[emit_from:left])
                out.append(_MARKER)
                out.append(best_sep)
                last_marker_sep_end = sep_end
                emit_from = sep_end
            else:
                out.append(text[emit_from:sep_end])
                last_marker_sep_end = -1
                emit_from = sep_end
            if after_start != -1:
                out.append(text[emit_from:after_start])
                out.append(_MARKER)
                emit_from = after_end
                cursor = after_end
                last_marker_sep_end = -1
            else:
                cursor = sep_end
            scheme_at_cursor = -1
        else:
            cursor = sep_end
            scheme_at_cursor = -1
    if out is None:
        return text
    out.append(text[emit_from:])
    return "".join(out)


def _consume_token_value(
    text: str,
    start: int,
    *,
    allow_double_slash: bool = True,
    stop_at_assign: bool = True,
    stop_at_url_or_flag: bool = False,
    stop_at_prose: bool = False,
    quote_delim: str | None = None,
    json_escaped: bool = False,
) -> tuple[int, bool, bool]:
    """Consume chained `[+REDACTED]+` / `//` prefixes and one secret value from `start`.

    Returns (end_pos, saw_marker, saw_value). Strictly O(N) forward scan.
    """
    n = len(text)
    pos = start
    saw_marker = False
    saw_value = False
    last_marker_end = -1
    skipped_single_slash = False

    # Phase 1: consume chained markers, optional `/` / `//` (raw, 1x/2x pct-encoded), and spaces.
    while pos < n:
        before = pos
        while pos < n and text[pos] in " \t":
            pos += 1
        if pos < n and text[pos] in "/%":
            sl = _match_slash_len(text, pos)
            if sl > 0:
                after_sl = pos + sl
                sl2 = _match_slash_len(text, after_sl) if after_sl < n else 0
                if sl2 > 0 and (allow_double_slash or saw_marker):
                    if not saw_marker or pos == start or text[pos - 1] in " \t=]/":
                        pos = after_sl + sl2
                        continue
                if saw_marker and (
                    after_sl >= n
                    or text[after_sl] in " \t"
                    or (text[after_sl] == "[" and _redacted_marker_len(text, after_sl) > 0)
                ):
                    skipped_single_slash = True
                    pos = after_sl
                    continue
                if allow_double_slash and pos == start and after_sl < n:
                    probe = after_sl
                    while probe < n and text[probe] in " \t":
                        probe += 1
                    if probe < n and text[probe] == "[" and _redacted_marker_len(text, probe) > 0:
                        pos = probe
                        continue
        if pos < n and text[pos] == "[":
            mlen = _redacted_marker_len(text, pos)
            if mlen > 0:
                saw_marker = True
                pos += mlen
                last_marker_end = pos
                skipped_single_slash = False
                continue
            # Non-marker `[` run: break so we don't rescan inside phase 1.
            break
        if pos == before:
            break

    if (
        skipped_single_slash
        and last_marker_end != -1
        and not json_escaped
        and quote_delim is None
        and (pos >= n or text[pos] in _UNQUOTED_STOP_CHARS)
    ):
        return last_marker_end, saw_marker, False

    # If quotes are handled explicitly (JSON / JSON-escaped):
    if json_escaped:
        val_start = pos
        while pos < n:
            if text[pos] == "\\" and pos + 1 < n:
                if text[pos + 1] == '"':
                    break
                pos += 2
                continue
            if text[pos] == '"':
                break
            pos += 1
        if pos > val_start:
            saw_value = True
        return pos, saw_marker, saw_value

    if quote_delim is not None:
        val_start = pos
        while pos < n:
            if text[pos] == "\\" and pos + 1 < n:
                pos += 2
                continue
            if text[pos] == quote_delim:
                break
            pos += 1
        if pos > val_start:
            saw_value = True
        return pos, saw_marker, saw_value

    # Unquoted value: don't eat into a separate `param=val`, URL, CLI flag, or prose word after marker+space.
    if saw_marker and pos > start and text[pos - 1] in " \t":
        if pos < n:
            qpos = pos
            qskip = 0
            while qskip < 3 and qpos < n and text[qpos] in "\"'([":
                qpos += 1
                qskip += 1
            if (
                _VALUE_ASSIGN_RE.match(text, pos)
                or _NEXT_HEADER_COLON_RE.match(text, pos)
                or (
                    stop_at_url_or_flag
                    and (
                        _CLI_URL_OR_FLAG_RE.match(text, qpos)
                        or text[pos : pos + 2] == "()"
                    )
                )
            ):
                while pos > start and text[pos - 1] in " \t":
                    pos -= 1
                return pos, saw_marker, False
            if stop_at_prose:
                pm = _UNQUOTED_SCAN_RE.match(text, pos)
                if pm and _looks_like_prose_token(pm.group(0)):
                    while pos > start and text[pos - 1] in " \t":
                        pos -= 1
                    return pos, saw_marker, False

    if pos < n and text[pos] == "[":
        if _redacted_marker_len(text, pos) == 0:
            has_payload, skip_end = _has_payload_after_brackets(text, pos)
            if not has_payload:
                if saw_marker:
                    while pos > start and text[pos - 1] in " \t":
                        pos -= 1
                    return pos, saw_marker, False
                return skip_end, saw_marker, False
            if text[skip_end] in "\"'":
                q = text[skip_end]
                q_count = 0
                while skip_end + q_count < n and text[skip_end + q_count] == q:
                    q_count += 1
                if q_count in (1, 2):
                    inner = skip_end + q_count
                    end_q = text.find(q * q_count, inner, min(n, inner + 4096))
                    if end_q != -1:
                        end_pos = end_q + q_count
                        while end_pos < n and text[end_pos] == "]":
                            end_pos += 1
                        return end_pos, saw_marker, end_q > inner
            val_start = pos
            scan = _UNQUOTED_SCAN_RE.match(text, skip_end)
            end_pos = scan.end() if scan else skip_end
            return end_pos, saw_marker, end_pos > val_start

    # Optional doubled/single wrapping quotes around unquoted CLI/header token.
    # If immediately after a `[REDACTED]` marker (no space), the quote closes the outer string.
    if pos < n and text[pos] in "\"'":
        if saw_marker and pos > start and text[pos - 1] not in " \t":
            return pos, saw_marker, False
        q = text[pos]
        q_count = 0
        while pos + q_count < n and text[pos + q_count] == q:
            q_count += 1
        if q_count in (1, 2):
            inner = pos + q_count
            end_q = text.find(q * q_count, inner, min(n, inner + 4096))
            if end_q != -1:
                return end_q + q_count, saw_marker, end_q > inner

    val_start = pos
    if stop_at_assign and saw_marker and pos < n and _VALUE_ASSIGN_RE.match(text, pos):
        while pos > start and text[pos - 1] in " \t":
            pos -= 1
        return pos, saw_marker, False
    scan = _UNQUOTED_SCAN_RE.match(text, pos)
    pos = scan.end() if scan else pos
    # Handle CLI `-u user:"pass"` where quote follows colon immediately.
    if stop_at_url_or_flag and pos > val_start and pos < n and text[pos - 1] == ":" and text[pos] in "\"'":
        q = text[pos]
        end_q = text.find(q, pos + 1, min(n, pos + 4097))
        if end_q != -1:
            pos = end_q + 1
    saw_value = pos > val_start
    if saw_marker and not saw_value:
        while pos > start and text[pos - 1] in " \t":
            pos -= 1
    return pos, saw_marker, saw_value


def _looks_like_prose_token(token: str) -> bool:
    if not token:
        return True
    stripped = token.strip(".,;:!?()[]{}\"'")
    if not stripped:
        return True
    return stripped.lower() in _PROSE_WORDS


_DISCORD_HINT = _join("dis", "cord")
_WEBHOOK_HINT = _join("web", "hooks")
_SLACK_HINT = _join("hooks.sla", "ck")
_HEADER_HINTS = (
    _join("author", "ization"),
    "x-",
    "x_",
    _join("private", "-tok"),
    _join("private", "_tok"),
    _join("job-", "tok"),
    _join("job_", "tok"),
    _join("api", "-k"),
    _join("api", "_k"),
    _join("api", "key"),
    _join("auth-", "tok"),
    _join("auth_", "tok"),
    _join("access-", "tok"),
    _join("access_", "tok"),
    _join("cook", "ie"),
)
_SCHEME_HINTS = (
    _join("bea", "rer"),
    _join("to", "ken"),
    _join("ba", "sic"),
    _join("oau", "th"),
    _join("nt", "lm"),
    _join("api", "key"),
    _join("bo", "t"),
    _join("jw", "t"),
    _join("neg", "otiate"),
    _join("aws4-", "hmac"),
)
_ANSI_LEAD_CHARS = ("\x1b", "\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f")


def _redact_structured_secrets(text: str, low: str | None = None) -> str:
    """Single-pass-per-family O(N) redaction for JSON, YAML, env, query, headers, Digest, auth, CLI."""
    if low is None:
        low = text.lower()
    # 1. JSON-escaped \"key\":\"val\"
    if '\\"' in text and ":" in text:
        out: list[str] = []
        cursor = 0
        for m in _JSON_ESC_KV_RE.finditer(text):
            if m.start() < cursor:
                continue
            key = m.group(2)
            if not _is_secret_key(key):
                continue
            val_start = m.end()
            end_pos, saw_marker, saw_value = _consume_token_value(
                text, val_start, json_escaped=True,
            )
            if saw_marker or saw_value:
                out.append(text[cursor:val_start])
                out.append(_MARKER)
                cursor = end_pos
        if cursor:
            out.append(text[cursor:])
            text = "".join(out)
            low = text.lower()

    # 2. Normal JSON / quoted "key": "val"
    if (":" in text) and ('"' in text or "'" in text):
        out = []
        cursor = 0
        for m in _JSON_KV_RE.finditer(text):
            if m.start() < cursor:
                continue
            quote = m.group(2)
            key = m.group(3)
            if not _is_secret_key(key):
                continue
            val_start = m.end()
            end_pos, saw_marker, saw_value = _consume_token_value(
                text, val_start, quote_delim=quote,
            )
            if saw_marker or saw_value:
                out.append(text[cursor:val_start])
                out.append(_MARKER)
                cursor = end_pos
        if cursor:
            out.append(text[cursor:])
            text = "".join(out)
            low = text.lower()

    # 3. RFC 7616 Digest auth (standalone, header, and double-bracketed marker chains).
    if "igest" in low:
        out = []
        cursor = 0
        n = len(text)
        for m in _DIGEST_RE.finditer(text):
            if m.start() < cursor:
                continue
            pos = m.end()
            saw_marker = False
            saw_param = False
            while pos < n:
                while pos < n and text[pos] in " \t":
                    pos += 1
                if pos < n and text[pos] == "[":
                    mlen = _redacted_marker_len(text, pos)
                    if mlen > 0:
                        saw_marker = True
                        pos += mlen
                        continue
                    break
                if _DIGEST_PARAM_RE.match(text, pos):
                    pm = _DIGEST_PAIR_RE.match(text, pos)
                    if pm:
                        saw_param = True
                        pos = pm.end()
                        while pos < n and text[pos] in " \t,":
                            pos += 1
                        continue
                if saw_param or saw_marker:
                    pm = _DIGEST_PAIR_RE.match(text, pos)
                    if pm:
                        saw_param = True
                        pos = pm.end()
                        while pos < n and text[pos] in " \t,":
                            pos += 1
                        continue
                break
            if saw_param or saw_marker:
                # Trim trailing spaces/commas so delimiters stay intact.
                while pos > m.end() and text[pos - 1] in " \t,":
                    pos -= 1
                out.append(text[cursor : m.end()])
                out.append(_MARKER)
                cursor = pos
        if cursor:
            out.append(text[cursor:])
            text = "".join(out)
            low = text.lower()

    # 4. Authorization / API-key headers (with OR without colon!).
    if any(hint in low for hint in _HEADER_HINTS):
        out = []
        cursor = 0
        skip_until = 0
        n = len(text)
        for m in _HEADER_RE.finditer(text):
            if m.start() < cursor or m.start() < skip_until:
                continue
            sep = m.group(2)
            val_start = m.end()
            has_colon = ":" in sep
            if not has_colon:
                if val_start < n and text[val_start] == "[" and _redacted_marker_len(text, val_start) == 0:
                    has_payload, skip_end = _has_payload_after_brackets(text, val_start)
                    if not has_payload:
                        skip_until = skip_end
                        continue
                sm = _SCHEME_RE.match(text, val_start)
                if sm:
                    end_pos, saw_marker, saw_value = _consume_token_value(
                        text, sm.end(), allow_double_slash=False,
                    )
                    if saw_marker or saw_value:
                        out.append(text[cursor : sm.end()])
                        out.append(_MARKER)
                        cursor = end_pos
                    continue
                p = val_start
                while p < n and text[p] in " \t":
                    p += 1
                if p < n and text[p] == "[" and _redacted_marker_len(text, p) == 0:
                    has_payload, skip_end = _has_payload_after_brackets(text, p)
                    if not has_payload:
                        skip_until = skip_end
                        continue
                tok_end = p
                while tok_end < n and text[tok_end] not in _UNQUOTED_STOP_CHARS:
                    tok_end += 1
                if p < n and text[p] != "[" and _looks_like_prose_token(text[p:tok_end]):
                    continue
                end_pos, saw_marker, saw_value = _consume_token_value(
                    text, val_start, allow_double_slash=False,
                )
                if saw_marker or saw_value:
                    out.append(text[cursor:val_start])
                    out.append(_MARKER)
                    cursor = end_pos
                continue

            dm = _DIGEST_RE.match(text, val_start)
            if dm and dm.end() < n and _redacted_marker_len(text, dm.end()) > 0:
                end_pos, saw_marker, saw_value = _consume_token_value(
                    text, dm.end(), allow_double_slash=False,
                )
                if saw_marker or saw_value:
                    out.append(text[cursor : dm.end()])
                    out.append(_MARKER)
                    cursor = end_pos
                continue
            sm = _SCHEME_RE.match(text, val_start)
            if sm:
                end_pos, saw_marker, saw_value = _consume_token_value(
                    text, sm.end(), allow_double_slash=False,
                )
                if saw_marker or saw_value:
                    out.append(text[cursor : sm.end()])
                    out.append(_MARKER)
                    cursor = end_pos
                continue
            end_pos, saw_marker, saw_value = _consume_token_value(
                text, val_start, allow_double_slash=False,
            )
            if saw_marker or saw_value:
                out.append(text[cursor:val_start])
                out.append(_MARKER)
                cursor = end_pos
        if cursor:
            out.append(text[cursor:])
            text = "".join(out)
            low = text.lower()

    def _same_cmd_has_curl(idx: int) -> bool:
        lo = max(0, idx - 128)
        seg = text[lo:idx]
        for sep in ("\n", ";", "&&", "||", "|"):
            cut = seg.rfind(sep)
            if cut != -1:
                seg = seg[cut + len(sep) :]
        return bool(re.search(r"(?<![A-Za-z0-9_\-])curl(?![A-Za-z0-9_\-])", seg, re.IGNORECASE))

    def _peek_cli_cand(start: int) -> tuple[str, bool]:
        n_txt = len(text)
        p = start
        while p < n_txt and text[p] in " \t":
            p += 1
        if p >= n_txt:
            return "", False
        if text[p] in "\"'":
            q = text[p]
            q_count = 0
            while p + q_count < n_txt and text[p + q_count] == q:
                q_count += 1
            if q_count in (1, 2):
                inner = p + q_count
                end_q = text.find(q * q_count, inner, min(n_txt, inner + 4096))
                if end_q != -1:
                    return text[inner:end_q], _redacted_marker_len(text, inner) > 0
            end_p = p + q_count
            while end_p < n_txt and text[end_p] not in _UNQUOTED_STOP_CHARS:
                end_p += 1
            return text[p + q_count : end_p], _redacted_marker_len(text, p + q_count) > 0
        tok_end = p
        while tok_end < n_txt and text[tok_end] not in _UNQUOTED_STOP_CHARS:
            tok_end += 1
        return text[p:tok_end], _redacted_marker_len(text, p) > 0

    # 5. CLI secret flags (`--bearer`, `--token`, `--password`, etc., and `-u`/`-U`).
    if "--" in text:
        out = []
        cursor = 0
        for m in _CLI_FLAG_RE.finditer(text):
            if m.start() < cursor:
                continue
            flag = m.group(1).lower()
            val_start = m.end()
            if flag in (_join("--", "us", "er"), _join("--proxy-", "us", "er")):
                cand, has_marker = _peek_cli_cand(val_start)
                if not (":" in cand or has_marker or (_same_cmd_has_curl(m.start()) and cand and not cand.startswith("-"))):
                    continue
            end_pos, saw_marker, saw_value = _consume_token_value(
                text, val_start, stop_at_url_or_flag=True,
            )
            if saw_marker or saw_value:
                out.append(text[cursor:val_start])
                out.append(_MARKER)
                cursor = end_pos
        if cursor:
            out.append(text[cursor:])
            text = "".join(out)
            low = text.lower()

    if "-u" in text or "-U" in text:
        out = []
        cursor = 0
        for m in _SHORT_USER_FLAG_RE.finditer(text):
            if m.start() < cursor:
                continue
            val_start = m.end()
            if val_start >= len(text):
                continue
            cand, has_marker = _peek_cli_cand(val_start)
            if not (":" in cand or has_marker or (_same_cmd_has_curl(m.start()) and cand and not cand.startswith("-"))):
                continue
            end_pos, saw_marker, saw_value = _consume_token_value(
                text, val_start, stop_at_url_or_flag=True,
            )
            if saw_marker or saw_value:
                out.append(text[cursor:val_start])
                out.append(_MARKER)
                cursor = end_pos
        if cursor:
            out.append(text[cursor:])
            text = "".join(out)
            low = text.lower()

    # 6. Standalone auth schemes (`Bearer`, `Token`, `Basic`, ...), preserving prose.
    if any(hint in low for hint in _SCHEME_HINTS):
        out = []
        cursor = 0
        skip_until = 0
        n = len(text)
        for m in _SCHEME_RE.finditer(text):
            if m.start() < cursor or m.start() < skip_until:
                continue
            val_start = m.end()
            if val_start >= n:
                continue
            if text[val_start] == "[":
                if _redacted_marker_len(text, val_start) == 0:
                    has_payload, skip_end = _has_payload_after_brackets(text, val_start)
                    if not has_payload:
                        skip_until = skip_end
                        continue
                end_pos, saw_marker, saw_value = _consume_token_value(
                    text, val_start, allow_double_slash=False, stop_at_prose=True,
                )
                if saw_marker or saw_value:
                    out.append(text[cursor:val_start])
                    out.append(_MARKER)
                    cursor = end_pos
                continue
            tok_end = val_start
            while tok_end < n and text[tok_end] not in _UNQUOTED_STOP_CHARS:
                tok_end += 1
            first_tok = text[val_start:tok_end]
            if _looks_like_prose_token(first_tok):
                continue
            end_pos, saw_marker, saw_value = _consume_token_value(
                text, val_start, allow_double_slash=False, stop_at_prose=True,
            )
            if saw_marker or saw_value:
                out.append(text[cursor:val_start])
                out.append(_MARKER)
                cursor = end_pos
        if cursor:
            out.append(text[cursor:])
            text = "".join(out)

    # 7. Query/param/env assignments (`key=value`, 1x/2x `%3D`, chained `// [REDACTED] <S>`).
    if "=" in text or "%3" in text or "%253" in text:
        out = []
        cursor = 0
        skip_until = 0
        for m in _KV_EQ_RE.finditer(text):
            if m.start() < cursor or m.start() < skip_until:
                continue
            key = m.group(1)
            if not _is_secret_key(key):
                continue
            val_start = m.end()
            if val_start >= len(text) or text[val_start] in "&;,\r\n)>":
                continue
            if text[val_start] in "\"'":
                q = text[val_start]
                if (
                    (m.start() >= 1 and text[m.start() - 1] == q)
                    or val_start + 1 >= len(text)
                    or text[val_start + 1] in "\r\n"
                    or (
                        text[val_start + 1] in ",}])"
                        and (val_start + 2 >= len(text) or text[val_start + 2] in " \t\r\n\"'")
                    )
                ):
                    continue
                inner_start = val_start + 1
                end_pos, saw_marker, saw_value = _consume_token_value(
                    text,
                    inner_start,
                    allow_double_slash=True,
                    stop_at_prose=True,
                    quote_delim=q,
                )
                if saw_marker or saw_value:
                    out.append(text[cursor:inner_start])
                    out.append(_MARKER)
                    cursor = end_pos
                continue
            if text[val_start] == "[" and _redacted_marker_len(text, val_start) == 0:
                has_payload, skip_end = _has_payload_after_brackets(text, val_start)
                if not has_payload:
                    skip_until = skip_end
                    continue
            end_pos, saw_marker, saw_value = _consume_token_value(
                text, val_start, allow_double_slash=True, stop_at_prose=True,
            )
            if saw_marker or saw_value:
                out.append(text[cursor:val_start])
                out.append(_MARKER)
                cursor = end_pos
        if cursor:
            out.append(text[cursor:])
            text = "".join(out)

    # 8. YAML-style `password: value` / `token: value` (including `token:[[secret`).
    if ":" in text:
        out = []
        cursor = 0
        skip_until = 0
        for m in _YAML_KV_RE.finditer(text):
            if m.start() < cursor or m.start() < skip_until:
                continue
            if m.start() >= 1 and text[m.start() - 1] in "\"'":
                continue
            if _HEADER_RE.match(text, m.start()):
                continue
            key = m.group(1)
            if not _is_secret_key(key):
                continue
            val_start = m.end()
            if val_start >= len(text) or text[val_start] in "\r\n":
                continue
            if text[val_start] == "[" and _redacted_marker_len(text, val_start) == 0:
                has_payload, skip_end = _has_payload_after_brackets(text, val_start)
                if not has_payload:
                    skip_until = skip_end
                    continue
            end_pos, saw_marker, saw_value = _consume_token_value(
                text, val_start, allow_double_slash=True, stop_at_prose=True,
            )
            if saw_marker or saw_value:
                out.append(text[cursor:val_start])
                out.append(_MARKER)
                cursor = end_pos
        if cursor:
            out.append(text[cursor:])
            text = "".join(out)

    # 9. Bare chained `// [REDACTED] <S>` tails (skip URL scheme `://[REDACTED]`).
    if "//" in text and _MARKER_WORD in text:
        out = []
        cursor = 0
        for m in _DOUBLE_SLASH_CHAIN_RE.finditer(text):
            if m.start() < cursor:
                continue
            if m.start() >= 1 and text[m.start() - 1] == ":":
                continue
            val_start = m.end()
            if _redacted_marker_len(text, val_start) == 0:
                continue
            end_pos, saw_marker, saw_value = _consume_token_value(
                text, val_start, allow_double_slash=True, stop_at_prose=True,
            )
            if saw_marker or saw_value:
                out.append(text[cursor:val_start])
                out.append(_MARKER)
                cursor = end_pos
        if cursor:
            out.append(text[cursor:])
            text = "".join(out)

    return text


def sanitize_diagnostic(text: str) -> str:
    """Strip terminal controls and redact credentials in strictly O(N) time."""
    if not isinstance(text, str):
        text = str(text)
    if not text:
        return ""
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    if any(lead in text for lead in _ANSI_LEAD_CHARS):
        text = _ANSI_RE.sub("", text)
    text = _CTRL_RE.sub("", text)
    text = _redact_pem_and_ppk(text)
    low = text.lower()
    if _DISCORD_HINT in low:
        text = _DISCORD_WEBHOOK_RE.sub(r"\1" + _MARKER, text)
    if _WEBHOOK_HINT in low:
        text = _DISCORD_REL_WEBHOOK_RE.sub(r"\1" + _MARKER, text)
    if _SLACK_HINT in low:
        text = _SLACK_WEBHOOK_RE.sub(r"\1" + _MARKER, text)
    if len(text) >= 20:
        text = _RAW_TOKEN_RE.sub(_MARKER, text)
    prev = text
    text = _redact_userinfo(text)
    if text is not prev:
        low = text.lower()
    text = _redact_structured_secrets(text, low)
    text = _collapse_redacted_brackets(text)
    return text


# ---- Path, file I/O, JSON & atomic write guards ------------------------------


def _validate_path(raw: object, *, require_abs: bool = False) -> Path:
    if not isinstance(raw, (str, Path)):
        raise ValueError("invalid-path")
    text = os.fspath(raw)
    if not isinstance(text, str) or not text or len(text) > MAX_PATH_LEN:
        raise ValueError("invalid-path")
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("invalid-path") from exc
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or 0x80 <= ord(ch) <= 0x9F for ch in text):
        raise ValueError("invalid-path")
    if require_abs and not os.path.isabs(text):
        raise ValueError("relative-path-refused")
    return Path(text)


def _open_parent_dir(parent: Path) -> int:
    return os.open(
        parent,
        os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC,
    )


def _fsync_dir(dir_fd: int) -> None:
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.EROFS):
            raise


def _check_json_depth(text: str, max_depth: int) -> None:
    depth = 0
    in_str = False
    escaped = False
    for ch in text:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            elif ord(ch) < 0x20:
                raise ValueError("json-control-char")
        else:
            if ch == '"':
                in_str = True
            elif ch in "{[":
                depth += 1
                if depth > max_depth:
                    raise ValueError("json-depth-exceeded")
            elif ch in "}]":
                depth -= 1
                if depth < 0:
                    raise ValueError("json-malformed")
    if in_str or depth != 0:
        raise ValueError("json-malformed")


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate-json-key")
        result[key] = value
    return result


def _parse_json_int(raw: str) -> int:
    digits = raw[1:] if raw.startswith("-") else raw
    if len(digits) > MAX_JSON_INT_DIGITS:
        raise ValueError("json-int-too-large")
    return int(raw)


def _parse_json_float(raw: str) -> float:
    if len(raw) > MAX_JSON_FLOAT_LEN:
        raise ValueError("json-float-too-large")
    value = float(raw)
    if not math.isfinite(value):
        raise ValueError("json-non-finite")
    return value


def _reject_json_constant(_raw: str) -> object:
    raise ValueError("json-non-finite")


def _reject_surrogates(obj: object) -> None:
    stack: list[object] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            try:
                cur.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ValueError("json-surrogate") from exc
        elif isinstance(cur, dict):
            for key, value in cur.items():
                stack.append(key)
                stack.append(value)
        elif isinstance(cur, list):
            stack.extend(cur)


def parse_json_bounded(
    raw: bytes | str,
    *,
    max_bytes: int = MAX_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
) -> object:
    """Decode JSON with byte cap, pre-parse depth check, duplicate-key and py3.10 int guards."""
    if isinstance(raw, bytes):
        if len(raw) > max_bytes:
            raise ValueError("oversized-input")
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("invalid-utf8") from exc
    elif isinstance(raw, str):
        try:
            encoded = raw.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("json-surrogate") from exc
        if len(encoded) > max_bytes:
            raise ValueError("oversized-input")
        text = raw
    else:
        raise ValueError("invalid-json-input")

    _check_json_depth(text, max_depth)
    try:
        obj = json.loads(
            text,
            strict=True,
            object_pairs_hook=_no_duplicate_keys,
            parse_int=_parse_json_int,
            parse_float=_parse_json_float,
            parse_constant=_reject_json_constant,
        )
    except RecursionError as exc:
        raise ValueError("json-depth-exceeded") from exc
    _reject_surrogates(obj)
    return obj


def read_json_file(
    path: str | Path,
    *,
    max_bytes: int = MAX_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
) -> object:
    """Read a regular non-symlink, single-link file with bounded I/O and strict JSON decoding."""
    target = _validate_path(path)
    name = target.name
    if name in ("", ".", ".."):
        raise ValueError("invalid-path")
    dir_fd = _open_parent_dir(target.parent)
    fd = -1
    try:
        fd = os.open(name, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("not-regular-file")
        if st.st_nlink != 1:
            raise ValueError("hardlink-refused")
        if st.st_size > max_bytes:
            raise ValueError("oversized-input")
        buf = bytearray()
        limit = max_bytes + 1
        while len(buf) < limit:
            chunk = os.read(fd, min(65536, limit - len(buf)))
            if not chunk:
                break
            buf.extend(chunk)
        if len(buf) > max_bytes:
            raise ValueError("oversized-input")
    finally:
        if fd != -1:
            os.close(fd)
        os.close(dir_fd)
    return parse_json_bounded(bytes(buf), max_bytes=max_bytes, max_depth=max_depth)


def _atomic_write_bytes(path: str | Path, data: bytes, *, replace: bool = False) -> None:
    """Write bytes atomically via 0o600 mkstemp, fsync, dir_fd link/replace, parent fsync, cleanup."""
    target = _validate_path(path)
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("invalid-write-data")
    if len(data) > MAX_BYTES:
        raise ValueError("oversized-output")
    name = target.name
    if name in ("", ".", ".."):
        raise ValueError("invalid-path")

    dir_fd = _open_parent_dir(target.parent)
    fd = -1
    temp_path: str | None = None
    temp_name: str | None = None
    temp_id: tuple[int, int] | None = None
    dir_matched = False
    replaced = False
    try:
        dir_st = os.fstat(dir_fd)
        try:
            dst_st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            dst_st = None
        if dst_st is not None:
            if not replace:
                raise FileExistsError(errno.EEXIST, "destination exists", str(target))
            if not stat.S_ISREG(dst_st.st_mode):
                raise ValueError("not-regular-file")
            if dst_st.st_nlink != 1:
                raise ValueError("hardlink-refused")

        fd, temp_path = tempfile.mkstemp(prefix=".ade-shadow-", dir=target.parent)
        temp_name = Path(temp_path).name
        fd_st = os.fstat(fd)
        if not stat.S_ISREG(fd_st.st_mode) or fd_st.st_nlink != 1:
            raise ValueError("invalid-temp-file")
        temp_id = (fd_st.st_dev, fd_st.st_ino)

        parent_st = os.lstat(target.parent)
        if (parent_st.st_dev, parent_st.st_ino) != (dir_st.st_dev, dir_st.st_ino):
            raise ValueError("parent-dir-changed")
        dir_matched = True
        linked_st = os.stat(temp_name, dir_fd=dir_fd, follow_symlinks=False)
        if (linked_st.st_dev, linked_st.st_ino) != temp_id:
            raise ValueError("temp-file-changed")

        os.fchmod(fd, 0o600)
        view = memoryview(data)
        written = 0
        while written < len(view):
            count = os.write(fd, view[written:])
            if count <= 0:
                raise OSError("short-write")
            written += count
        os.fsync(fd)
        os.close(fd)
        fd = -1

        if replace:
            os.replace(temp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            replaced = True
        else:
            os.link(temp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd, follow_symlinks=False)
        _fsync_dir(dir_fd)
    finally:
        if fd != -1:
            os.close(fd)
        if temp_name is not None and not replaced:
            if dir_matched:
                try:
                    os.unlink(temp_name, dir_fd=dir_fd)
                except FileNotFoundError:
                    pass
                except OSError:
                    pass
            elif temp_path is not None and temp_id is not None:
                try:
                    cur = os.lstat(temp_path)
                    if (cur.st_dev, cur.st_ino) == temp_id:
                        os.unlink(temp_path)
                except OSError:
                    pass
        os.close(dir_fd)


# ---- Subprocess guards -------------------------------------------------------


def _valid_env_dir(raw: object, max_len: int) -> str | None:
    if not isinstance(raw, str) or not raw or len(raw) > max_len:
        return None
    if not os.path.isabs(raw):
        return None
    try:
        raw.encode("utf-8")
    except UnicodeEncodeError:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or 0x80 <= ord(ch) <= 0x9F for ch in raw):
        return None
    return raw


def _scrubbed_git_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    src = os.environ if base_env is None else base_env
    raw_path = src.get("PATH", "")
    parts: list[str] = []
    if isinstance(raw_path, str):
        for entry in raw_path.split(os.pathsep):
            clean = _valid_env_dir(entry, MAX_PATH_LEN)
            if clean is not None:
                parts.append(clean)
    safe_path = os.pathsep.join(parts)
    if not safe_path or len(safe_path) > MAX_ENV_VAL_LEN:
        safe_path = os.pathsep.join(("/usr/local/bin", "/usr/bin", "/bin"))

    env = {
        "PATH": safe_path,
        "LANG": "C",
        "LC_ALL": "C",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_PAGER": "cat",
        "GIT_NO_REPLACE_OBJECTS": "1",
    }
    home = _valid_env_dir(src.get("HOME"), MAX_HOME_LEN)
    if home is not None:
        env["HOME"] = home
    tmpdir = _valid_env_dir(src.get("TMPDIR"), MAX_PATH_LEN)
    if tmpdir is not None:
        env["TMPDIR"] = tmpdir
    return env


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Terminate and SIGKILL the child process group only when pgid == proc.pid."""
    pid = getattr(proc, "pid", None)
    try:
        if isinstance(pid, int) and pid > 0 and proc.poll() is None:
            try:
                pgid = os.getpgid(pid)
            except OSError:
                pgid = None
            if pgid == pid:
                try:
                    os.killpg(pgid, signal.SIGTERM)
                except OSError:
                    pass
                time.sleep(KILL_GRACE_SECONDS)
                if proc.poll() is None:
                    try:
                        if os.getpgid(pid) == pid:
                            os.killpg(pgid, signal.SIGKILL)
                    except OSError:
                        pass
            else:
                try:
                    proc.kill()
                except OSError:
                    pass
    finally:
        try:
            proc.wait(timeout=WAIT_REAP_SECONDS)
        except (OSError, subprocess.SubprocessError):
            pass


def _run_bounded(
    argv: list[str] | tuple[str, ...],
    *,
    cwd: str | Path,
    env: dict[str, str] | None = None,
    timeout: float = GIT_TIMEOUT_SECONDS,
    max_stdout: int = MAX_CMD_OUTPUT_BYTES,
    max_stderr: int = MAX_STDERR_BYTES,
) -> str:
    """Run argv with shell=False, bounded pipes, new session, killpg reap, and sanitized errors."""
    if not isinstance(argv, (list, tuple)) or not argv:
        raise ValueError("invalid-argv")
    clean_argv: list[str] = []
    for arg in argv:
        if not isinstance(arg, str) or not arg or len(arg) > MAX_PATH_LEN or "\x00" in arg:
            raise ValueError("invalid-argv")
        try:
            arg.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("invalid-argv") from exc
        clean_argv.append(arg)

    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout):
        raise ValueError("invalid-timeout")
    if timeout <= 0 or timeout > MAX_TIMEOUT_SECONDS:
        raise ValueError("invalid-timeout")

    cwd_path = _validate_path(cwd)
    cwd_st = os.lstat(cwd_path)
    if not stat.S_ISDIR(cwd_st.st_mode):
        raise ValueError("invalid-cwd")

    child_env = _scrubbed_git_env() if env is None else env
    proc = subprocess.Popen(
        clean_argv,
        cwd=cwd_path,
        env=child_env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        start_new_session=True,
        close_fds=True,
    )
    out_buf = bytearray()
    err_buf = bytearray()
    deadline = time.monotonic() + float(timeout)
    reaped = False
    try:
        with selectors.DefaultSelector() as sel:
            streams = (("stdout", proc.stdout), ("stderr", proc.stderr))
            for label, stream in streams:
                if stream is not None:
                    sel.register(stream, selectors.EVENT_READ, data=label)
            while sel.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    _kill_process_group(proc)
                    reaped = True
                    raise subprocess.TimeoutExpired(
                        clean_argv,
                        timeout,
                        output=sanitize_diagnostic(out_buf.decode("utf-8", errors="replace")),
                        stderr=sanitize_diagnostic(err_buf.decode("utf-8", errors="replace")),
                    )
                events = sel.select(timeout=remaining)
                if not events:
                    _kill_process_group(proc)
                    reaped = True
                    raise subprocess.TimeoutExpired(
                        clean_argv,
                        timeout,
                        output=sanitize_diagnostic(out_buf.decode("utf-8", errors="replace")),
                        stderr=sanitize_diagnostic(err_buf.decode("utf-8", errors="replace")),
                    )
                for key, _mask in events:
                    stream = key.fileobj
                    chunk = os.read(stream.fileno(), 4096)
                    if not chunk:
                        sel.unregister(stream)
                        stream.close()
                        continue
                    if key.data == "stdout":
                        if len(out_buf) + len(chunk) > max_stdout:
                            _kill_process_group(proc)
                            reaped = True
                            raise ValueError("command-output-limit")
                        out_buf.extend(chunk)
                    else:
                        if len(err_buf) < max_stderr:
                            room = max_stderr - len(err_buf)
                            err_buf.extend(chunk[:room])
        remaining = max(0.05, deadline - time.monotonic())
        try:
            returncode = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            _kill_process_group(proc)
            reaped = True
            raise subprocess.TimeoutExpired(
                clean_argv,
                timeout,
                output=sanitize_diagnostic(out_buf.decode("utf-8", errors="replace")),
                stderr=sanitize_diagnostic(err_buf.decode("utf-8", errors="replace")),
            ) from None
    except BaseException:
        if not reaped:
            _kill_process_group(proc)
        raise
    finally:
        for stream in (proc.stdout, proc.stderr):
            if stream is not None and not stream.closed:
                try:
                    stream.close()
                except OSError:
                    pass

    out_text = out_buf.decode("utf-8", errors="replace")
    err_text = err_buf.decode("utf-8", errors="replace")
    if returncode != 0:
        raise subprocess.CalledProcessError(
            returncode,
            clean_argv,
            output=sanitize_diagnostic(out_text),
            stderr=sanitize_diagnostic(err_text),
        )
    return out_text


def checked_head(root):
    head = _run_bounded(
        ["git", "--no-replace-objects", "rev-parse", "--verify", "HEAD"],
        cwd=root,
        timeout=GIT_TIMEOUT_SECONDS,
        max_stdout=MAX_CMD_OUTPUT_BYTES,
        max_stderr=MAX_STDERR_BYTES,
    ).strip()
    if not evidence.sha(head):
        raise ValueError("invalid-head-sha")
    return head


def full_invocation(config):
    """Only the normal named suite and explicit collector invocation qualify."""
    return (
        config.invocation_params.dir == config.rootpath
        and tuple(config.invocation_params.args) in (("tests/", "-q"), ("tests/", "-q", "-p", PLUGIN))
        and not os.environ.get("PYTEST_ADDOPTS")
        and not config.getini("addopts")
        and not config.getoption("numprocesses", default=0)
    )


def terminal(phases):
    if not isinstance(phases, dict):
        return None
    setup, call, teardown = (phases.get(phase) for phase in ("setup", "call", "teardown"))
    if any(value not in (None, "passed", "failed", "skipped") for value in (setup, call, teardown)):
        return None
    if setup is None or teardown is None or (setup == "passed") != (call is not None):
        return None
    if setup == "failed" or teardown == "failed":
        return "error"
    if call == "failed":
        return "failed"
    if "skipped" in (setup, call, teardown):
        return "skipped"
    return "passed"


def publish_once(path, record):
    # A stalled/failed writer must never replace evidence for another attempt.
    data = json.dumps(
        record, separators=(",", ":"), sort_keys=True, allow_nan=False,
    ).encode("utf-8")
    if len(data) > evidence.MAX_INPUT:
        return
    _atomic_write_bytes(path, data, replace=False)


class Collector:
    def __init__(self, identity, path, before_run=None):
        self.before_run = before_run
        self.identity = identity
        self.path = path
        self.catalog = None
        self.invalid = False
        self.finished_collection = False
        self.phases = {}

    def ids(self, items):
        if not 0 < len(items) <= evidence.MAX_COLLECTED:
            self.invalid = True
            return set()
        if not all(evidence.valid_node(item.nodeid) for item in items):
            self.invalid = True
            return set()
        ids = {evidence.digest(item.nodeid) for item in items}
        if len(ids) != len(items):
            self.invalid = True
        return ids

    @pytest.hookimpl(hookwrapper=True, tryfirst=True)
    def pytest_collection_modifyitems(self, items):
        if self.catalog is not None:
            self.invalid = True
        self.catalog = self.ids(items)
        yield
        if self.ids(items) != self.catalog:
            self.invalid = True

    @pytest.hookimpl(hookwrapper=True, tryfirst=True)
    def pytest_collection_finish(self, session):
        yield
        self.finished_collection = bool(self.catalog) and self.ids(session.items) == self.catalog
        if self.before_run is not None and self.finished_collection and not self.invalid:
            try:
                # Same observed full invocation, before test results are known.
                # The raw catalogue never leaves process memory.
                self.before_run(session.config.rootpath, [item.nodeid for item in session.items])
            except Exception:  # noqa: BLE001 - optional predictor failure cannot change required pytest
                pass

    def pytest_collectreport(self, report):
        # Module/collector skip/failure is not a per-item skip. Its missing
        # nodes cannot certify full-suite collection.
        if report.outcome != "passed":
            self.invalid = True

    def pytest_deselected(self, items):
        if items:
            self.invalid = True

    def pytest_runtest_logreport(self, report):
        if self.invalid:
            return
        if not evidence.valid_node(report.nodeid):
            self.invalid = True
            return
        node = evidence.digest(report.nodeid)
        if (not self.finished_collection or not self.catalog or node not in self.catalog
                or report.outcome not in ("passed", "failed", "skipped")
                or report.when not in ("setup", "call", "teardown")):
            # A retry/repeated phase is not a proven terminal history yet.
            self.invalid = True
            return
        phases = self.phases.setdefault(node, {})
        if report.when in phases:
            self.invalid = True
            return
        phases[report.when] = report.outcome

    @pytest.hookimpl(hookwrapper=True, tryfirst=True)
    def pytest_sessionfinish(self, session):
        yield
        try:
            if isinstance(session.exitstatus, bool):
                return
            exit_code = int(session.exitstatus)
            complete = (
                not self.invalid and self.finished_collection and self.catalog is not None
                and session.testscollected == len(self.catalog)
                and self.phases.keys() == self.catalog and exit_code in (0, 1)
                and checked_head(session.config.rootpath) == self.identity["tested_sha"]
            )
            results = []
            if complete:
                for node, phases in sorted(self.phases.items()):
                    status = terminal(phases)
                    if status is None:
                        complete = False
                        results = []
                        break
                    results.append([node, status])
            publish_once(self.path, {
                "schema": evidence.SCHEMA, "identity": self.identity, "node_encoding": "sha256",
                "session_complete": complete, "pytest_exit": exit_code,
                "collected": len(self.catalog or ()), "results": results,
            })
        except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
            # Missing or unsuitable evidence is unknown, without changing pytest.
            return


class Enrollment:
    """Programmatic plugin loading without extra pytest CLI arguments or PYTHONPATH."""
    def __init__(self, record, path, before_run=None):
        self.before_run = before_run
        self.record = record
        self.path = path

    def pytest_configure(self, config):
        if not full_invocation(config):
            return
        try:
            _validate_path(self.path)
            evidence.validate_identity(self.record)
            if checked_head(config.rootpath) != self.record["tested_sha"]:
                return
        except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
            return
        config.pluginmanager.register(Collector(self.record, self.path, self.before_run))


def pytest_configure(config):
    identity = os.environ.get("ADE_SHADOW_IDENTITY")
    outcome = os.environ.get("ADE_SHADOW_OUTCOME")
    if not identity or not outcome or not full_invocation(config):
        return
    try:
        identity_path = _validate_path(identity, require_abs=True)
        outcome_path = _validate_path(outcome, require_abs=True)
        record = read_json_file(identity_path, max_bytes=MAX_IDENTITY_BYTES)
    except (OSError, ValueError, RecursionError):
        return
    Enrollment(record, outcome_path).pytest_configure(config)
