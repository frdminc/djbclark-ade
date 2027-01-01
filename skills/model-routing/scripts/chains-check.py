#!/usr/bin/env python3
"""Print live fallback layers and fail on known-bad shapes.

Exit 0 only when every checked layer is linear, consecutive hops use different
vendors, an enabled MoA default preset exists when MoA is on, and
ai-model-switch cannot write the Hermes chain. Prints provider, model, and
host only. Does not print secrets.

Hermes runs on the Hermes host (not every host). Override the local root with
`--hermes-home` / `HERMES_HOME` (and `--litellm-config` / `LITELLM_CONFIG`),
or read from the Hermes host over SSH with `--hermes-host HOST` / `HERMES_HOST`.
Local path overrides check the copied files and `ai-model-switch.py` only and
report launchd status as `unknown` (skipped) because `launchctl` is host-local;
use `--hermes-host` / `HERMES_HOST` to check live launchd on the Hermes host.
"""

from __future__ import annotations

import argparse
import errno
import json
import math
import os
import pwd
import re
import selectors
import shlex
import signal
import stat
import subprocess
import sys
import time
import unicodedata
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

_SAFE_HOST_RE = re.compile(
    r"^(?:[A-Za-z0-9_][A-Za-z0-9._-]{0,63}@)?[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z"
)
_SSH_TIMEOUT_S = 20.0
_LAUNCHCTL_TIMEOUT_S = 15.0
_MAX_TIMEOUT_S = 120.0
_REAP_TIMEOUT_S = 2.0

_MAX_PATH_BYTES = 4096
_MAX_YAML_BYTES = 2 * 1024 * 1024
_MAX_JSON_BYTES = 4 * 1024 * 1024
_MAX_SWITCH_BYTES = 1 * 1024 * 1024
_MAX_LAUNCHCTL_BYTES = 2 * 1024 * 1024
_MAX_STDERR_BYTES = 64 * 1024
_READ_CHUNK_BYTES = 65536

_MAX_DEPTH = 64
_MAX_NODES = 100_000
_MAX_INT_DIGITS = 100
_MAX_FLOAT_EXP = 308

_SUBPROCESS_ENV_ALLOWLIST = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TMPDIR",
        "SSH_AUTH_SOCK",
        "XDG_RUNTIME_DIR",
    }
)
_DEFAULT_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
_MACOS_ROOT_ALIASES = frozenset({"var", "tmp", "etc"})

# Captured at import time so caller test suites that monkeypatch `mod.subprocess.run`
# (for example shared triage tests) keep working while production always executes
# streaming `Popen` + `selectors` bounded capture.
_ORIG_SUBPROCESS_RUN = subprocess.run

_ALLOWED_YAML_TAGS = frozenset(
    {
        None,
        "tag:yaml.org,2002:str",
        "tag:yaml.org,2002:int",
        "tag:yaml.org,2002:float",
        "tag:yaml.org,2002:bool",
        "tag:yaml.org,2002:null",
        "tag:yaml.org,2002:map",
        "tag:yaml.org,2002:seq",
    }
)
_CANONICAL_BOOL_RE = re.compile(r"^(?:true|True|TRUE|false|False|FALSE)\Z")
_YAML_RADIX_INT_RE = re.compile(r"^[+-]?0([xXoObB])([0-9a-fA-F_]+)\Z")
_YAML_DEC_INT_RE = re.compile(r"^[+-]?[0-9][0-9_]*\Z")
_YAML_FLOAT_EXP_RE = re.compile(r"[eE]([+-]?[0-9_]+)\Z")
_YAML_BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?[0-9]*[+-]?[ \t]*(?:#.*)?\Z")

_ASCII_BAD_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_RAW_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_HEX4_RE = re.compile(r"^[0-9a-fA-F]{4}\Z")

_REDACTED = "[REDACTED]"

_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy authorization",
        "cookie",
        "set cookie",
        "www authenticate",
        "proxy authenticate",
        "api key",
        "apikey",
        "x api key",
        "x auth token",
        "x access token",
        "x csrf token",
        "x xsrf token",
        "x session token",
        "x goog api key",
        "x goog signature",
        "x goog credential",
        "x amz signature",
        "x amz security token",
        "x amz credential",
        "private token",
        "x secret",
        "x vault token",
        "x token",
    }
)

_SECRET_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "secret_key",
        "client_secret",
        "api_key",
        "apikey",
        "api_token",
        "apitoken",
        "api_secret",
        "api_pass",
        "app_key",
        "app_secret",
        "access_key",
        "access_secret",
        "access_token",
        "auth_token",
        "refresh_token",
        "id_token",
        "session_token",
        "oauth_token",
        "bot_token",
        "service_token",
        "client_token",
        "private_key",
        "signing_key",
        "signing_secret",
        "encryption_key",
        "master_key",
        "token",
        "bearer_token",
        "webhook_secret",
        "webhook_token",
        "webhook_url",
        "db_password",
        "proxy_password",
        "cookie",
        "set_cookie",
        "authorization",
        "proxy_authorization",
        "www_authenticate",
        "proxy_authenticate",
        "x_api_key",
        "x_api_token",
        "x_auth_token",
        "x_access_token",
        "x_csrf_token",
        "x_xsrf_token",
        "x_session_token",
        "x_goog_api_key",
        "x_goog_signature",
        "x_goog_credential",
        "x_amz_signature",
        "x_amz_security_token",
        "x_amz_credential",
        "private_token",
        "x_secret",
        "x_vault_token",
        "x_token",
        "credential",
        "credentials",
        "hmac",
        "signature",
        "sig",
        "otp",
        "totp",
        "auth_code",
    }
)

_QUERY_ONLY_PARAMS = frozenset({"code", "state", "session", "sid", "pass", "key", "auth"})
_SECRET_PARAMS = frozenset(
    _SECRET_KEYS
    | {
        "x_goog_sig",
        "jwt",
        "bearer",
        "sessionid",
        "jsessionid",
        "next",
    }
)
_ALL_PARAM_NAMES = _SECRET_PARAMS | _QUERY_ONLY_PARAMS

_NON_CRED_BARE_PREFIXES = frozenset(
    {
        "mailto",
        "http",
        "https",
        "ftp",
        "ssh",
        "file",
        "urn",
        "tel",
        "data",
        "cid",
        "mid",
        "acct",
        "sha256",
        "sha512",
        "sha384",
        "md5",
    }
)
_DIGEST_PREFIXES = ("sha256:", "sha512:", "sha384:", "md5:")

_CLI_SECRET_FLAGS = frozenset(
    {
        "--token",
        "--bearer",
        "--oauth2-bearer",
        "--oauth-token",
        "--bearer-token",
        "--api-key",
        "--apikey",
        "--api-token",
        "--password",
        "--passwd",
        "--passphrase",
        "--http-password",
        "--proxy-password",
        "--ftp-password",
        "--secret",
        "--client-secret",
        "--access-token",
        "--auth-token",
        "--refresh-token",
        "--session-token",
        "--id-token",
        "--private-token",
        "--proxy-user",
    }
)
_PYTHON_CMD_RE = re.compile(r"^python(?:3(?:\.[0-9]+)?)?\Z")
_BARE_USER_SKIP_CMDS = frozenset({"id", "sudo", "chmod", "chown", "git", "adb"})

_HEADER_SEP_RE = re.compile(r"[ \t_-]+")
_AUTH_SCHEME_RE = re.compile(
    r"(?<![A-Za-z0-9_])(Bearer|Basic|Digest|Hawk|AWS4-HMAC-SHA256)([ \t]+)",
    re.IGNORECASE,
)
_WEBHOOK_RE = re.compile(
    r"https?(?:://|:\\/\\/|%3[aA]%2[fF]%2[fF])"
    r"(?:"
    r"hooks\.slack\.com(?:/|\\/|%2[fF])(?:services|workflows|triggers)(?:/|\\/|%2[fF])[A-Za-z0-9/_%-]{10,}"
    r"|"
    r"(?:ptb\.|canary\.)?discord(?:app)?\.com(?:/|\\/|%2[fF])api(?:/|\\/|%2[fF])(?:v[0-9]+(?:/|\\/|%2[fF]))?webhooks(?:/|\\/|%2[fF])[0-9]+(?:/|\\/|%2[fF])[A-Za-z0-9_-]+"
    r")",
    re.IGNORECASE,
)
_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"sk-ant-[A-Za-z0-9_-]{12,}"
    r"|sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{16,}"
    r"|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}"
    r"|glpat-[A-Za-z0-9_-]{16,}"
    r"|npm_[A-Za-z0-9]{20,}"
    r"|pypi-[A-Za-z0-9_-]{20,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"
    r")(?![A-Za-z0-9_-])"
)
_TOKEN_STRICT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"mfa\.[A-Za-z0-9_-]{20,}"
    r"|[MNO][A-Za-z0-9_-]{18,80}\.[A-Za-z0-9_-]{4,10}\.[A-Za-z0-9_-]{20,80}"
    r"|MII[A-Za-z0-9+/=_-]{32,}"
    r")(?![A-Za-z0-9_-])"
)
_URI_DELIMS: tuple[tuple[str, str], ...] = (
    ("://", "raw"),
    (":\\/\\/", "esc"),
    ("%3a%2f%2f", "pct1"),
    ("%253a%252f%252f", "pct2"),
    ("=//", "raw"),
    ("=\\/\\/", "esc"),
    ("=%2f%2f", "pct1"),
    ("=%252f%252f", "pct2"),
    ("%3d//", "pct1"),
    ("%3d%2f%2f", "pct1"),
    ("%253d%252f%252f", "pct2"),
    ("//", "raw"),
    ("\\/\\/", "esc"),
    ("%2f%2f", "pct1"),
    ("%252f%252f", "pct2"),
)
_BARE_DBL_SLASH_DELIMS = frozenset({"//", "\\/\\/", "%2f%2f", "%252f%252f"})
_SLASH_STOP_TOKENS = frozenset({"/", "\\/", "%2f", "%252f"})
_MODE_AT_TOKENS: dict[str, tuple[str, ...]] = {
    "raw": ("@", "%40", "%2540"),
    "esc": ("@", "%40", "%2540"),
    "pct1": ("%40", "@", "%2540"),
    "pct2": ("%2540", "%40", "@"),
}
_MODE_STOP_TOKENS: dict[str, tuple[str, ...]] = {
    "raw": ("/", "\\/", "%2f", "%252f", "?", "#"),
    "esc": ("\\/", "/", "%2f", "%252f", "?", "#"),
    "pct1": ("%2f", "/", "\\/", "%252f", "%3f", "%23", "?", "#"),
    "pct2": ("%252f", "%2f", "/", "\\/", "%253f", "%2523", "%3f", "%23", "?", "#"),
}
_SCHEME_MARKERS = ("://", ":\\/\\/", "%3a%2f%2f", "%253a%252f%252f")
_PCT_PARAM_DELIMS = (
    ("%253f", 5, False),
    ("%2526", 5, False),
    ("%253b", 5, True),
    ("%2523", 5, False),
    ("%3f", 3, False),
    ("%26", 3, False),
    ("%3b", 3, True),
    ("%23", 3, False),
)
_EQ_TOKENS = (("%253d", 5), ("%3d", 3), ("=", 1))
_PARAM_END_PCT = ("%2526", "%253b", "%2523", "%26", "%3b", "%23")
_REDACTED_MARKERS_LOW = ("[redacted]", "%5bredacted%5d", "%255bredacted%255d")
_SMUGGLE_PROSE_STOPWORDS = frozenset(
    {
        "a",
        "after",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "before",
        "by",
        "call",
        "clean",
        "code",
        "comment",
        "denied",
        "done",
        "during",
        "error",
        "exit",
        "expired",
        "fail",
        "failed",
        "failure",
        "false",
        "file",
        "for",
        "found",
        "from",
        "got",
        "host",
        "if",
        "ignored",
        "in",
        "into",
        "invalid",
        "is",
        "it",
        "line",
        "missing",
        "no",
        "none",
        "not",
        "note",
        "null",
        "of",
        "ok",
        "on",
        "onto",
        "or",
        "path",
        "rejected",
        "retried",
        "returned",
        "status",
        "that",
        "the",
        "this",
        "to",
        "true",
        "used",
        "using",
        "was",
        "when",
        "while",
        "with",
    }
)


class _NeedleFinder:
    """Monotonic substring finder keeping repeated forward probes amortized O(N)."""

    __slots__ = ("_text", "_needle", "_pos", "_done")

    def __init__(self, text: str, needle: str) -> None:
        self._text = text
        self._needle = needle
        self._pos = -1
        self._done = False

    def next_from(self, start: int) -> int:
        if self._done:
            return -1
        if self._pos < start:
            found = self._text.find(self._needle, start)
            if found == -1:
                self._done = True
                self._pos = -1
            else:
                self._pos = found
        return self._pos


def _split_lf_lines(text: str) -> list[str]:
    """Split strictly on LF (after CRLF/CR normalization), avoiding Unicode linebreaks."""
    if not text:
        return []
    return text.split("\n")


def _has_forbidden_ctrl(text: str) -> bool:
    """Return True if text contains NUL, C0 (including \\t/\\n/\\r), DEL, C1, Cf, Cs, Zl, or Zp."""
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or code == 0x7F or 0x80 <= code <= 0x9F:
            return True
        if code >= 0x80 and unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            return True
    return False


def _has_forbidden_doc_ctrl(text: str, *, allow_ws_controls: bool = True) -> bool:
    """Return True for NUL, surrogates, C1, or non-whitespace control chars in file content."""
    if "\x00" in text:
        return True
    if text.isascii():
        for ch in text:
            code = ord(ch)
            if code <= 0x1F or code == 0x7F:
                if allow_ws_controls and ch in ("\t", "\n", "\r"):
                    continue
                return True
        return False
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or code == 0x7F or 0x80 <= code <= 0x9F:
            if allow_ws_controls and ch in ("\t", "\n", "\r"):
                continue
            return True
        if code >= 0x80 and unicodedata.category(ch) in ("Cc", "Cs"):
            return True
    return False


def _strip_ansi_and_controls(text: str) -> str:
    """Linear-time ECMA-48 ANSI and control/format/surrogate stripper preserving \\n and \\t."""
    if not text:
        return ""
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    if text.isascii() and _ASCII_BAD_CTRL_RE.search(text) is None:
        return text

    out: list[str] = []
    n = len(text)
    i = 0
    clean_start = 0

    def flush(end: int) -> None:
        if end > clean_start:
            out.append(text[clean_start:end])

    while i < n:
        ch = text[i]
        code = ord(ch)
        if ch == "\n" or ch == "\t" or (0x20 <= code <= 0x7E):
            i += 1
            continue
        if code == 0x1B:
            flush(i)
            i = _skip_esc_sequence(text, i, n)
            clean_start = i
            continue
        if code == 0x9B:
            flush(i)
            i = _skip_csi_body(text, i + 1, n)
            clean_start = i
            continue
        if code in (0x90, 0x98, 0x9D, 0x9E, 0x9F):
            flush(i)
            i = _skip_st_body(text, i + 1, n)
            clean_start = i
            continue
        if code <= 0x1F or code == 0x7F or 0x80 <= code <= 0x9F or unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            flush(i)
            i += 1
            clean_start = i
            continue
        i += 1

    flush(n)
    return "".join(out)


def _skip_csi_body(text: str, i: int, n: int) -> int:
    while i < n:
        c = ord(text[i])
        if 0x20 <= c <= 0x3F:
            i += 1
            continue
        if 0x40 <= c <= 0x7E:
            return i + 1
        return i
    return i


def _skip_st_body(text: str, i: int, n: int) -> int:
    while i < n:
        c = ord(text[i])
        if c == 0x07 or c == 0x9C:
            return i + 1
        if c == 0x1B:
            if i + 1 < n and text[i + 1] == "\\":
                return i + 2
            return i
        i += 1
    return i


def _skip_esc_sequence(text: str, i: int, n: int) -> int:
    if i + 1 >= n:
        return n
    nxt = text[i + 1]
    if nxt == "[":
        return _skip_csi_body(text, i + 2, n)
    if nxt in ("]", "P", "X", "^", "_"):
        return _skip_st_body(text, i + 2, n)
    if nxt in ("(", ")", "*", "+", "-", ".", "#"):
        j = i + 2
        while j < n and 0x20 <= ord(text[j]) <= 0x2F:
            j += 1
        if j < n and 0x30 <= ord(text[j]) <= 0x7E:
            return j + 1
        return j
    if nxt == "/":
        # Drop ESC only so `\x1b/def` keeps `/def` intact.
        return i + 1
    nxt_ord = ord(nxt)
    if 0x30 <= nxt_ord <= 0x7E:
        return i + 2
    return i + 1


_PEM_BODY_LINE_RE = re.compile(
    r"^(?:[A-Za-z0-9+/=_-]{4,}|(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset):.*)$",
    re.IGNORECASE,
)
_PPK_HEADER_RE = re.compile(r"PuTTY-User-Key-File-[0-9]+:[ \t]*[^\n]*", re.IGNORECASE)
_PPK_FIELD_LINE_RE = re.compile(
    r"^(?:Encryption|Comment|Key-Derivation|Argon2-Memory|Argon2-Passes|Argon2-Parallelism|"
    r"Argon2-Salt|Public-Lines|Private-Lines|Private-MAC|Private-Hash):.*$",
    re.IGNORECASE,
)
_PPK_TERMINAL_LINE_RE = re.compile(r"^(?:Private-MAC|Private-Hash):.*$", re.IGNORECASE)
_PPK_B64_LINE_RE = re.compile(r"^[A-Za-z0-9+/=]{4,}$")
_PPK_STANDALONE_PRIV_RE = re.compile(
    r"^(?P<pfx>[ \t]*(?:Private-Lines|Private-MAC|Private-Hash):[ \t]*)(?P<val>.*)$",
    re.IGNORECASE,
)


def _redact_pem_blocks(text: str) -> str:
    low = text.lower()
    if "-----begin " not in low:
        return text
    begin_finder = _NeedleFinder(low, "-----begin ")
    end_finder = _NeedleFinder(low, "-----end ")
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        b = begin_finder.next_from(pos)
        if b == -1:
            out.append(text[pos:])
            break
        out.append(text[pos:b])
        line_nl = text.find("\n", b)
        line_end = n if line_nl == -1 else line_nl
        hdr_close = text.find("-----", b + 11, min(line_end, b + 139))
        if hdr_close == -1:
            label_sample = low[b + 11 : min(line_end, b + 64)]
            if any(
                kw in label_sample
                for kw in ("private", "public", "certificate", "rsa", "dsa", "ec ", "openssh", "pgp", "encrypted")
            ):
                out.append(_REDACTED)
                pos = line_end
            else:
                out.append(text[b : b + 11])
                pos = b + 11
            continue
        hdr_end = hdr_close + 5
        next_end = end_finder.next_from(hdr_end)
        next_begin = begin_finder.next_from(hdr_end)
        if next_end != -1 and (next_begin == -1 or next_end < next_begin):
            end_nl = text.find("\n", next_end)
            end_line_end = n if end_nl == -1 else end_nl
            end_close = text.find("-----", next_end + 9, min(end_line_end, next_end + 137))
            if end_close != -1:
                out.append(_REDACTED)
                pos = end_close + 5
                continue
        scan = line_end
        saw_hdr_blank = False
        while scan < n and text[scan] == "\n":
            nxt_nl = text.find("\n", scan + 1)
            nxt_end = n if nxt_nl == -1 else nxt_nl
            body_line = text[scan + 1 : nxt_end].strip()
            if not body_line:
                if not saw_hdr_blank and nxt_end < n:
                    after_nl = text.find("\n", nxt_end + 1)
                    after_end = n if after_nl == -1 else after_nl
                    after_line = text[nxt_end + 1 : after_end].strip()
                    if after_line and _PEM_BODY_LINE_RE.fullmatch(after_line) is not None:
                        saw_hdr_blank = True
                        scan = nxt_end
                        continue
                break
            if _PEM_BODY_LINE_RE.fullmatch(body_line) is None:
                break
            scan = nxt_end
        out.append(_REDACTED)
        pos = scan
    return "".join(out)


def _redact_putty_ppk(text: str) -> str:
    """Linear O(N) redactor for PuTTY PPK v1/v2/v3 blocks and standalone Private-Lines/MAC/Hash."""
    low = text.lower()
    has_hdr = "putty-user-key-file-" in low
    has_priv = "private-lines:" in low or "private-mac:" in low or "private-hash:" in low
    if not has_hdr and not has_priv:
        return text

    if has_hdr:
        out: list[str] = []
        n = len(text)
        pos = 0
        emit_from = 0
        while pos < n:
            b = low.find("putty-user-key-file-", pos)
            if b == -1:
                break
            if _PPK_HEADER_RE.match(text, b) is None:
                pos = b + 20
                continue
            line_nl = text.find("\n", b)
            line_end = n if line_nl == -1 else line_nl
            line_slice = text[b:line_end]
            if "\\n" in line_slice:
                # JSON-escaped / single-line PPK block: redact through end of string or line.
                scan = b + 20
                while scan < line_end:
                    ch = text[scan]
                    if ch in ('"', "'"):
                        break
                    if ch == "\\" and scan + 1 < line_end and text[scan + 1] in ('"', "'"):
                        break
                    scan += 1
                out.append(text[emit_from:b])
                out.append(_REDACTED)
                emit_from = scan
                pos = scan
                continue
            scan = line_end
            while scan < n and text[scan] == "\n":
                nxt_nl = text.find("\n", scan + 1)
                nxt_end = n if nxt_nl == -1 else nxt_nl
                body_line = text[scan + 1 : nxt_end].strip()
                if not body_line:
                    break
                if _PPK_TERMINAL_LINE_RE.fullmatch(body_line) is not None:
                    scan = nxt_end
                    break
                if _PPK_FIELD_LINE_RE.fullmatch(body_line) is not None or _PPK_B64_LINE_RE.fullmatch(body_line) is not None:
                    scan = nxt_end
                    continue
                break
            out.append(text[emit_from:b])
            out.append(_REDACTED)
            emit_from = scan
            pos = scan
        if emit_from > 0:
            out.append(text[emit_from:])
            text = "".join(out)
            low = text.lower()
            has_priv = "private-lines:" in low or "private-mac:" in low or "private-hash:" in low

    if not has_priv:
        return text

    lines = _split_lf_lines(text)
    lout: list[str] = []
    i = 0
    total = len(lines)
    changed = False
    while i < total:
        line = lines[i]
        m = _PPK_STANDALONE_PRIV_RE.match(line)
        if m is not None:
            val = m.group("val").strip()
            pfx = m.group("pfx")
            is_priv_lines = pfx.lstrip().lower().startswith("private-lines:")
            if val != _REDACTED:
                lout.append(f"{pfx}{_REDACTED}")
                changed = True
            else:
                lout.append(line)
            i += 1
            if is_priv_lines:
                while i < total:
                    stripped = lines[i].strip()
                    if stripped and _PPK_B64_LINE_RE.fullmatch(stripped) is not None:
                        changed = True
                        i += 1
                        continue
                    break
            continue
        lout.append(line)
        i += 1
    return "\n".join(lout) if changed else text


def _normalize_header_name(raw: str) -> str:
    s = raw.strip()
    if " " not in s and "\t" not in s and "-" not in s and "__" not in s:
        return s.lower().replace("_", " ") if "_" in s else s.lower()
    return _HEADER_SEP_RE.sub(" ", s).lower()


def _normalize_secret_key(raw: str) -> str:
    s = raw.strip()
    if " " not in s and "\t" not in s and "-" not in s and "__" not in s:
        return s.lower()
    return _HEADER_SEP_RE.sub("_", s).lower()


def _scan_quoted_value(text: str, start: int, quote: str, *, json_escaped: bool) -> int:
    """Return index immediately after matching closing quote (or len(text))."""
    n = len(text)
    i = start + (2 if json_escaped else 1)
    while i < n:
        ch = text[i]
        if ch == "\\":
            if json_escaped and i + 1 < n and text[i + 1] == quote:
                return i + 2
            i += 2 if i + 1 < n else 1
            continue
        if not json_escaped and ch == quote:
            return i + 1
        i += 1
    return n


def _is_empty_or_redacted_yaml_value(val: str) -> bool:
    s = val.strip()
    return s in ("", "''", '""', "null", "Null", "NULL", "~", "{}", "[]", "None", _REDACTED)


def _redact_header_and_secret_lines(text: str) -> str:
    """Redact line-oriented HTTP headers (incl. obs-fold, multi-space) and YAML secrets/block scalars."""
    if ":" not in text:
        return text
    lines = _split_lf_lines(text)
    out: list[str] = []
    i = 0
    total = len(lines)
    while i < total:
        line = lines[i]
        n = len(line)
        j = 0
        while j < n and line[j] in " \t":
            j += 1
        lead_indent = j
        # Handle YAML list item prefix `- `
        if j + 1 < n and line[j] == "-" and line[j + 1] in " \t":
            j += 1
            while j < n and line[j] in " \t":
                j += 1
        key_indent = j
        # Handle curl/wget header flag prefix like `-H "API  Key: secret"`
        flag_quote = ""
        flag_quote_pos = -1
        if line[j : j + 3] in ("-H ", "-H\t"):
            j += 3
            while j < n and line[j] in " \t":
                j += 1
            if j < n and line[j] in ('"', "'"):
                flag_quote = line[j]
                flag_quote_pos = j
                j += 1
        elif line[j : j + 9] in ("--header ", "--header\t"):
            j += 9
            while j < n and line[j] in " \t":
                j += 1
            if j < n and line[j] in ('"', "'"):
                flag_quote = line[j]
                flag_quote_pos = j
                j += 1
        elif line[j : j + 9] == "--header=":
            j += 9
            if j < n and line[j] in ('"', "'"):
                flag_quote = line[j]
                flag_quote_pos = j
                j += 1

        k_start = j
        key_quote = ""
        if j < n and line[j] in ('"', "'"):
            key_quote = line[j]
            k_start = j + 1
            j = k_start
        k_limit = min(n, j + 64)
        while j < k_limit and (line[j].isalnum() or line[j] in "_ \t-"):
            j += 1
        k_end = j
        if key_quote:
            if j < n and line[j] == key_quote:
                j += 1
            else:
                k_end = k_start
        while j < n and line[j] in " \t":
            j += 1
        if k_end - k_start >= 3 and j < n and line[j] == ":":
            raw_key = line[k_start:k_end]
            norm_hdr = _normalize_header_name(raw_key)
            norm_key = _normalize_secret_key(raw_key)
            is_hdr = norm_hdr in _HEADER_NAMES
            is_sec = norm_key in _SECRET_KEYS
            if is_hdr or is_sec:
                v_start = j + 1
                while v_start < n and line[v_start] in " \t":
                    v_start += 1
                prefix = line[:v_start]
                val = line[v_start:]
                if is_sec and _YAML_BLOCK_SCALAR_RE.fullmatch(val):
                    out.append(f"{prefix}{_REDACTED}")
                    i += 1
                    trailing_blanks: list[str] = []
                    block_min = max(lead_indent, key_indent)
                    while i < total:
                        nxt = lines[i]
                        if not nxt.strip():
                            trailing_blanks.append(nxt)
                            i += 1
                            continue
                        nxt_indent = 0
                        while nxt_indent < len(nxt) and nxt[nxt_indent] in " \t":
                            nxt_indent += 1
                        if nxt_indent > block_min:
                            trailing_blanks.clear()
                            i += 1
                            continue
                        break
                    out.extend(trailing_blanks)
                    continue
                if flag_quote:
                    end_q = _scan_quoted_value(line, flag_quote_pos, flag_quote, json_escaped=False)
                    if end_q > v_start and end_q <= n and line[end_q - 1] == flag_quote:
                        out.append(f"{prefix}{_REDACTED}{line[end_q - 1:]}")
                    else:
                        out.append(f"{prefix}{_REDACTED}")
                    i += 1
                    continue
                if val.startswith(('"', "'")):
                    q = val[0]
                    joined = "\n".join(lines[i:]) if q not in val[1:] else line
                    if joined is line:
                        end_idx = _scan_quoted_value(line, v_start, q, json_escaped=False)
                        out.append(f"{prefix}{q}{_REDACTED}{q}{line[end_idx:]}")
                        i += 1
                        continue
                    # Multiline quoted value: scan line by line linearly.
                    out.append(f"{prefix}{q}{_REDACTED}{q}")
                    i += 1
                    while i < total:
                        cur = lines[i]
                        c_idx = 0
                        closed = False
                        while c_idx < len(cur):
                            if cur[c_idx] == "\\":
                                c_idx += 2 if c_idx + 1 < len(cur) else 1
                                continue
                            if cur[c_idx] == q:
                                tail = cur[c_idx + 1 :]
                                if tail:
                                    out[-1] = out[-1] + tail
                                closed = True
                                break
                            c_idx += 1
                        i += 1
                        if closed:
                            break
                    continue
                if is_hdr and lead_indent == 0:
                    out.append(f"{prefix}{_REDACTED}")
                    i += 1
                    # Consume HTTP obs-fold continuation lines starting with SP/HTAB.
                    while i < total and lines[i] and lines[i][0] in " \t" and lines[i].strip():
                        i += 1
                    continue
                # YAML non-header (or indented) secret key
                if _is_empty_or_redacted_yaml_value(val):
                    out.append(line)
                    i += 1
                    continue
                out.append(f"{prefix}{_REDACTED}")
                i += 1
                continue
        out.append(line)
        i += 1
    return "\n".join(out)


def _redact_inline_json_and_escaped_headers(text: str) -> str:
    """Single-pass O(N) redactor for JSON and backslash-escaped headers/secret keys."""
    if ":" not in text:
        return text
    out: list[str] = []
    n = len(text)
    pos = 0
    emit_from = 0

    while pos < n:
        colon = text.find(":", pos)
        if colon == -1:
            break
        # Bounded lookback (<= 64 chars, never past emit_from) for key name.
        lb = colon - 1
        while lb >= emit_from and text[lb] in " \t":
            lb -= 1
        if lb < emit_from:
            pos = colon + 1
            continue
        json_esc = False
        quote = ""
        if lb - 1 >= emit_from and text[lb - 1] == "\\" and text[lb] in ('"', "'"):
            json_esc = True
            quote = text[lb]
            k_end = lb - 1
        elif text[lb] in ('"', "'"):
            quote = text[lb]
            k_end = lb
        else:
            k_end = lb + 1

        k_limit = max(emit_from, k_end - 64)
        k_start = k_end
        while k_start > k_limit and (text[k_start - 1].isalnum() or text[k_start - 1] in "_ \t-"):
            k_start -= 1
        if k_end - k_start < 3:
            pos = colon + 1
            continue

        if quote:
            if json_esc:
                if not (k_start - 2 >= emit_from and text[k_start - 2] == "\\" and text[k_start - 1] == quote):
                    pos = colon + 1
                    continue
            else:
                if not (k_start - 1 >= emit_from and text[k_start - 1] == quote):
                    pos = colon + 1
                    continue
        raw_key = text[k_start:k_end]
        norm_hdr = _normalize_header_name(raw_key)
        norm_key = _normalize_secret_key(raw_key)
        is_hdr = norm_hdr in _HEADER_NAMES
        is_sec = norm_key in _SECRET_KEYS
        if not (is_hdr or is_sec):
            pos = colon + 1
            continue
        # Avoid matching plain unquoted prose words mid-token unless preceded by a JSON/escaped boundary.
        if not quote:
            if k_start == emit_from:
                # Line-based pass already ran on start-of-line headers; skip to avoid double-touch.
                pos = colon + 1
                continue
            prev_ch = text[k_start - 1]
            is_esc_nl = k_start >= 2 and text[k_start - 2 : k_start] == "\\n"
            is_esc_r = k_start >= 2 and text[k_start - 2 : k_start] == "\\r"
            if prev_ch not in ('"', "'", "\n", "{", ",", ";", " ", "\t") and not is_esc_nl and not is_esc_r:
                pos = colon + 1
                continue
            if prev_ch in (" ", "\t") and not is_esc_nl:
                # Unquoted header inside an escaped string: verify boundary within 64 chars.
                pos = colon + 1
                continue

        v = colon + 1
        while v < n and text[v] in " \t":
            v += 1
        if v >= n:
            break

        if text[v : v + 2] in ('\\"', "\\'"):
            q = text[v + 1]
            end_v = _scan_quoted_value(text, v, q, json_escaped=True)
            out.append(text[emit_from:v])
            if text[v + 2 : end_v - 2] == _REDACTED:
                out.append(text[v:end_v])
            else:
                out.append(f"\\{q}{_REDACTED}\\{q}" if end_v <= n and text[end_v - 2 : end_v] == f"\\{q}" else f"\\{q}{_REDACTED}")
            emit_from = end_v
            pos = end_v
            continue
        if text[v] in ('"', "'"):
            q = text[v]
            end_v = _scan_quoted_value(text, v, q, json_escaped=False)
            out.append(text[emit_from:v])
            inner = text[v + 1 : end_v - 1] if end_v <= n and text[end_v - 1] == q else text[v + 1 : end_v]
            if inner == _REDACTED or (inner == "" and not is_hdr):
                out.append(text[v:end_v])
            elif end_v <= n and text[end_v - 1] == q:
                out.append(f"{q}{_REDACTED}{q}")
            else:
                out.append(f"{q}{_REDACTED}")
            emit_from = end_v
            pos = end_v
            continue
        # Unquoted value inside JSON or escaped header string.
        end_v = v + len(_REDACTED) if text.startswith(_REDACTED, v) else v
        while end_v < n:
            ch = text[end_v]
            if ch in (",", "}", "]", "\n", '"', "'"):
                if ch == "]" and end_v >= v + len(_REDACTED) - 1 and text[end_v - len(_REDACTED) + 1 : end_v + 1] == _REDACTED:
                    end_v += 1
                    continue
                break
            if ch == "\\" and end_v + 1 < n and text[end_v + 1] in ('"', "'"):
                break
            if ch == "\\" and end_v + 1 < n and text[end_v + 1] in ("n", "r"):
                # Skip JSON-escaped CRLF/LF obs-fold continuation (`\n ` or `\r\n `).
                after = end_v + 2
                if text[end_v + 1] == "r" and text[after : after + 2] == "\\n":
                    after += 2
                if is_hdr and after < n and text[after] in " \t":
                    end_v = after + 1
                    continue
                break
            end_v += 1
        raw_val = text[v:end_v].strip()
        if raw_val in ("", "null", "true", "false", _REDACTED) and not is_hdr:
            pos = end_v
            continue
        out.append(text[emit_from:v])
        out.append(_REDACTED)
        emit_from = end_v
        pos = end_v

    if emit_from == 0:
        return text
    out.append(text[emit_from:])
    return "".join(out)


def _starts_with_any(text: str, pos: int, tokens: tuple[str, ...]) -> str:
    for tok in tokens:
        if text.startswith(tok, pos):
            return tok
    return ""


def _looks_like_nested_scheme(low: str, pos: int) -> bool:
    if pos >= len(low) or not low[pos].isalpha():
        return False
    limit = min(len(low), pos + 32)
    j = pos + 1
    while j < limit:
        c = low[j]
        if c.isalnum() or c in "+.-":
            j += 1
            continue
        if _starts_with_any(low, j, _SCHEME_MARKERS):
            return True
        return False
    return False


_UNQUOTED_AUTH_VAL_RE = re.compile(r"""[^\s"',;}\]\\)]+""")
_AUTH_STOP_RE = re.compile(r"""[\s"')\]>}\\/%?#@,;]""")


def _match_redacted_marker(low: str, pos: int) -> int:
    if low.startswith("[redacted]", pos):
        return 10
    if low.startswith("%5bredacted%5d", pos):
        return 14
    if low.startswith("%255bredacted%255d", pos):
        return 18
    return 0


def _ends_with_colon_token(low: str, start: int, end: int) -> bool:
    if end > start and low[end - 1] == ":":
        return True
    if end - start >= 3 and low[end - 3 : end] == "%3a":
        return True
    if end - start >= 5 and low[end - 5 : end] == "%253a":
        return True
    return False


def _is_smuggled_tail_token(tok: str) -> bool:
    if not tok or tok.startswith("-"):
        return False
    low = tok.lower()
    if low in _REDACTED_MARKERS_LOW or low in _SMUGGLE_PROSE_STOPWORDS:
        return False
    if "=" in tok.rstrip("="):
        return False
    if low.startswith(("http://", "https://", "ftp://", "ssh://", "file://", "mailto:")):
        return False
    return any(c.isalnum() for c in tok)


def _strip_leading_slash_tokens(val_low: str) -> str:
    cur = val_low
    for _ in range(2):
        if cur.startswith("//"):
            cur = cur[2:]
        elif cur.startswith("\\/\\/"):
            cur = cur[4:]
        elif cur.startswith("%252f%252f"):
            cur = cur[10:]
        elif cur.startswith("%2f%2f"):
            cur = cur[6:]
        elif cur.startswith("/"):
            cur = cur[1:]
        elif cur.startswith("\\/"):
            cur = cur[2:]
        elif cur.startswith("%252f"):
            cur = cur[5:]
        elif cur.startswith("%2f"):
            cur = cur[3:]
        else:
            break
    return cur


def _is_redacted_prefixed_param_val(val_low: str) -> bool:
    if not val_low:
        return False
    cur = _strip_leading_slash_tokens(val_low)
    return cur.startswith(_REDACTED_MARKERS_LOW) or val_low.endswith(_REDACTED_MARKERS_LOW)


def _is_slash_prefix_param_val(val_low: str) -> bool:
    if not val_low:
        return False
    if val_low.endswith(("//", "\\/\\/", "%2f%2f", "%252f%252f")):
        return True
    return _strip_leading_slash_tokens(val_low) == ""


def _consume_smuggled_tail(text: str, low: str, end: int, *, stop_chars: str, check_param_pct: bool) -> int:
    """Linearly consume horizontal-whitespace-separated smuggled secret tail tokens (idempotent)."""
    n = len(text)
    cur = end
    scan = end
    while scan < n and text[scan] in " \t":
        ws_end = scan
        while ws_end < n and text[ws_end] in " \t":
            ws_end += 1
        if ws_end < n and (_looks_like_nested_scheme(low, ws_end) or low.startswith("mailto:", ws_end)):
            break
        tok_end = ws_end
        open_brackets = 0
        while tok_end < n:
            ch = text[tok_end]
            if ch == "[":
                open_brackets += 1
                tok_end += 1
                continue
            if ch == "]":
                if open_brackets > 0:
                    open_brackets -= 1
                    tok_end += 1
                    continue
                break
            if ch in stop_chars:
                break
            if ch == "\\" and tok_end + 1 < n and text[tok_end + 1] in ('"', "'", "n", "r"):
                break
            if check_param_pct and ch == "%" and _match_param_end_pct(low, tok_end):
                break
            tok_end += 1
        tok = text[ws_end:tok_end]
        if tok.lower() in _REDACTED_MARKERS_LOW:
            scan = tok_end
            continue
        if not _is_smuggled_tail_token(tok):
            break
        cur = tok_end
        scan = tok_end
    return cur


def _redact_uri_authorities(text: str) -> str:
    """Single-pass O(N) redactor for raw, backslash-escaped, and 1x/2x pct-encoded URI userinfo."""
    low = text.lower()
    if "@" not in low and "%40" not in low and "%2540" not in low:
        return text
    finders: list[tuple[str, str, _NeedleFinder]] = []
    for tok, mode in _URI_DELIMS:
        if tok not in low:
            continue
        if tok == "//" and low.count("//") == low.count("://") + low.count("=//") + low.count("%3d//"):
            continue
        if tok == "\\/\\/" and low.count("\\/\\/") == low.count(":\\/\\/") + low.count("=\\/\\/"):
            continue
        if tok == "%2f%2f" and low.count("%2f%2f") == low.count("%3a%2f%2f") + low.count("=%2f%2f") + low.count("%3d%2f%2f"):
            continue
        if tok == "%252f%252f" and low.count("%252f%252f") == low.count("%253a%252f%252f") + low.count("=%252f%252f") + low.count("%253d%252f%252f"):
            continue
        finders.append((tok, mode, _NeedleFinder(low, tok)))
    if not finders:
        return text
    scheme_finders = [_NeedleFinder(low, tok) for tok in _SCHEME_MARKERS if tok in low]
    out: list[str] = []
    n = len(text)
    pos = 0
    emit_from = 0

    while pos < n:
        best_idx = -1
        best_tok = ""
        best_mode = ""
        for tok, mode, finder in finders:
            idx = finder.next_from(pos)
            if idx != -1 and (best_idx == -1 or idx < best_idx or (idx == best_idx and len(tok) > len(best_tok))):
                best_idx = idx
                best_tok = tok
                best_mode = mode
        if best_idx == -1:
            break

        auth_start = best_idx + len(best_tok)
        if best_tok in _BARE_DBL_SLASH_DELIMS:
            if best_idx > 0 and text[best_idx - 1] not in " \t\n\r\"'([,{=;":
                pos = auth_start
                continue
            if best_tok == "//" and auth_start < n and text[auth_start] in " \t":
                ws = auth_start
                while ws < n and text[ws] in " \t":
                    ws += 1
                if _match_redacted_marker(low, ws) > 0:
                    auth_start = ws
                else:
                    pos = ws
                    continue

        at_tokens = _MODE_AT_TOKENS[best_mode]
        stop_tokens = _MODE_STOP_TOKENS[best_mode]
        # Track earliest upcoming scheme delimiter so nested-scheme checks only run within 32 chars of one.
        next_marker = -1
        for sf in scheme_finders:
            sidx = sf.next_from(auth_start)
            if sidx != -1 and (next_marker == -1 or sidx < next_marker):
                next_marker = sidx
        j = auth_start
        last_at_pos = -1
        last_at_len = 0
        saw_non_slash = False
        leading_slashes = 0
        at_slash_end = -1
        at_slashes = 0
        just_passed_redacted = False
        redacted_slashes = 0
        while j < n:
            m_stop = _AUTH_STOP_RE.search(low, j)
            if m_stop is None:
                j = n
                break
            k = m_stop.start()
            if next_marker != -1 and k >= next_marker - 32:
                # Scan the narrow <=32-char window before next_marker for nested scheme start.
                scan_from = max(j, next_marker - 32)
                found_nested = -1
                for cand in range(scan_from, next_marker):
                    if low[cand].isalpha() and _looks_like_nested_scheme(low, cand):
                        found_nested = cand
                        break
                if found_nested != -1:
                    j = found_nested
                    break
            if k > j:
                saw_non_slash = True
                just_passed_redacted = False
                redacted_slashes = 0
            j = k
            ch = low[j]
            if ch == "]":
                if j + 1 - auth_start >= 10 and low[j - 9 : j + 1] == "[redacted]":
                    saw_non_slash = True
                    j += 1
                    while j < n and low[j] in " \t":
                        j += 1
                    just_passed_redacted = True
                    redacted_slashes = 0
                    continue
                break
            if ch == "%":
                mlen = _match_redacted_marker(low, j)
                if mlen > 0:
                    saw_non_slash = True
                    j += mlen
                    while j < n and low[j] in " \t":
                        j += 1
                    just_passed_redacted = True
                    redacted_slashes = 0
                    continue
            if ch in " \t\n\r\"')}>}":
                break
            if ch == "\\" and j + 1 < n and text[j + 1] in ('"', "'", "n", "r", "t"):
                break
            if ch in ",;" and _looks_like_nested_scheme(low, j + 1):
                break
            if ch == "@":
                saw_non_slash = True
                just_passed_redacted = False
                redacted_slashes = 0
                last_at_pos = j
                last_at_len = 1
                j += 1
                at_slash_end = j
                at_slashes = 0
                continue
            stop_tok = ""
            if ch in "/?#":
                stop_tok = ch
            elif ch in "%\\":
                stop_tok = _starts_with_any(low, j, stop_tokens)
            if stop_tok:
                if stop_tok in _SLASH_STOP_TOKENS:
                    after_slash = j + len(stop_tok)
                    # Case 1: leading slash right after delimiter (`https:///<S>@host`).
                    if not saw_non_slash and leading_slashes < 4 and not _starts_with_any(low, after_slash, at_tokens):
                        leading_slashes += 1
                        j = after_slash
                        continue
                    # Case 2: slash immediately after `@` (`https://alice@/<S>@host`).
                    if last_at_pos != -1 and j == at_slash_end and at_slashes < 4:
                        at_slashes += 1
                        j = after_slash
                        at_slash_end = j
                        continue
                    # Case 3: slash immediately after `[REDACTED]` (`https://[REDACTED]/<S>@host`).
                    if just_passed_redacted and redacted_slashes < 4:
                        redacted_slashes += 1
                        j = after_slash
                        continue
                    # Case 4: empty-port colon-slash (`https://<S>:/@host`, `https://alice:/<S>@host`).
                    if _ends_with_colon_token(low, auth_start, j):
                        j = after_slash
                        continue
                break
            if ch == "%":
                at_tok = _starts_with_any(low, j, at_tokens)
                if at_tok:
                    saw_non_slash = True
                    just_passed_redacted = False
                    last_at_pos = j
                    last_at_len = len(at_tok)
                    j += last_at_len
                    at_slash_end = j
                    at_slashes = 0
                    continue
            saw_non_slash = True
            just_passed_redacted = False
            j += 1

        if last_at_pos != -1:
            if text[auth_start:last_at_pos] == _REDACTED:
                pos = last_at_pos + last_at_len
                continue
            out.append(text[emit_from:auth_start])
            out.append(_REDACTED)
            out.append(text[last_at_pos : last_at_pos + last_at_len])
            emit_from = last_at_pos + last_at_len
            pos = emit_from
        else:
            pos = j if j > auth_start else auth_start

    if emit_from == 0:
        return text
    out.append(text[emit_from:])
    return "".join(out)


def _match_param_end_pct(low: str, pos: int) -> int:
    for tok in _PARAM_END_PCT:
        if low.startswith(tok, pos):
            return len(tok)
    return 0


def _scan_unquoted_param_val(
    text: str, low: str, start: int, *, is_matrix: bool, has_pct: bool
) -> int:
    n = len(text)
    end_v = start
    while end_v < n:
        ch = text[end_v]
        if ch == "]":
            if end_v >= start + len(_REDACTED) - 1 and low[end_v - len(_REDACTED) + 1 : end_v + 1] == "[redacted]":
                end_v += 1
                continue
            break
        if ch in "&;# \t\n\r\"')}>,":
            break
        if is_matrix and ch == "?":
            break
        if ch == "\\" and end_v + 1 < n and text[end_v + 1] in ('"', "'", "n", "r"):
            break
        if has_pct and ch == "%" and _match_param_end_pct(low, end_v):
            break
        end_v += 1
    return end_v


def _redact_params(text: str) -> str:
    """Single-pass O(N) redactor for query, matrix, fragment, and bare secret params."""
    low = text.lower()
    has_pct_eq = "%3d" in low or "%253d" in low
    has_raw_eq = "=" in low
    if not has_raw_eq and not has_pct_eq:
        return text
    has_pct = "%" in low
    eq_finders = [(tok, ln, _NeedleFinder(low, tok)) for tok, ln in _EQ_TOKENS if tok in low] if has_pct_eq else []
    out: list[str] = []
    n = len(text)
    pos = 0
    emit_from = 0

    while pos < n:
        if has_pct_eq:
            best_idx = -1
            best_len = 0
            for _tok, ln, finder in eq_finders:
                idx = finder.next_from(pos)
                if idx != -1 and (best_idx == -1 or idx < best_idx or (idx == best_idx and ln > best_len)):
                    best_idx = idx
                    best_len = ln
        else:
            best_idx = text.find("=", pos)
            best_len = 1
        if best_idx == -1:
            break

        k_limit = max(emit_from, best_idx - 40)
        k_start = best_idx
        while k_start > k_limit and (text[k_start - 1].isalnum() or text[k_start - 1] in "_-"):
            k_start -= 1
        if best_idx - k_start < 3:
            pos = best_idx + best_len
            continue

        raw_name = low[k_start:best_idx]
        norm_name = raw_name.replace("-", "_") if "-" in raw_name else raw_name
        if norm_name not in _ALL_PARAM_NAMES:
            pos = best_idx + best_len
            continue

        is_url_delim = False
        is_matrix = False
        if k_start > 0:
            prev_ch = low[k_start - 1]
            if prev_ch in "?&#;":
                is_url_delim = True
                is_matrix = prev_ch == ";"
            elif has_pct and prev_ch in "f6b3" and k_start >= 3:
                for d_tok, d_len, d_mat in _PCT_PARAM_DELIMS:
                    if k_start >= d_len and low.startswith(d_tok, k_start - d_len):
                        is_url_delim = True
                        is_matrix = d_mat
                        break
            if not is_url_delim and prev_ch not in " \t\n\r\"'([,{":
                pos = best_idx + best_len
                continue

        should_redact = (
            (is_url_delim and (norm_name in _QUERY_ONLY_PARAMS or norm_name in _SECRET_PARAMS))
            or (not is_url_delim and norm_name in _SECRET_PARAMS)
        )
        if not should_redact:
            pos = best_idx + best_len
            continue

        v_start = best_idx + best_len
        if v_start >= n:
            break
        quote = ""
        if text[v_start] in ('"', "'"):
            quote = text[v_start]
            end_v = _scan_quoted_value(text, v_start, quote, json_escaped=False)
            inner = text[v_start + 1 : end_v - 1] if end_v <= n and text[end_v - 1] == quote else text[v_start + 1 : end_v]
            out.append(text[emit_from:v_start])
            if inner == _REDACTED:
                out.append(text[v_start:end_v])
            elif end_v <= n and text[end_v - 1] == quote:
                out.append(f"{quote}{_REDACTED}{quote}")
            else:
                out.append(f"{quote}{_REDACTED}")
            emit_from = end_v
            pos = end_v
            continue
        if text[v_start : v_start + 2] in ('\\"', "\\'"):
            quote = text[v_start + 1]
            end_v = _scan_quoted_value(text, v_start, quote, json_escaped=True)
            out.append(text[emit_from:v_start])
            if text[v_start + 2 : end_v - 2] == _REDACTED:
                out.append(text[v_start:end_v])
            elif end_v <= n and text[end_v - 2 : end_v] == f"\\{quote}":
                out.append(f"\\{quote}{_REDACTED}\\{quote}")
            else:
                out.append(f"\\{quote}{_REDACTED}")
            emit_from = end_v
            pos = end_v
            continue

        end_v = _scan_unquoted_param_val(text, low, v_start, is_matrix=is_matrix, has_pct=has_pct)
        if end_v == v_start:
            pos = v_start
            continue
        val_low = low[v_start:end_v]
        is_red_prefixed = _is_redacted_prefixed_param_val(val_low)
        if not is_red_prefixed and end_v < n and text[end_v] in " \t" and _is_slash_prefix_param_val(val_low):
            ws = end_v
            while ws < n and text[ws] in " \t":
                ws += 1
            marker_start = ws
            mlen = _match_redacted_marker(low, ws)
            if mlen == 0 and ws < n and text[ws] == "[":
                ws2 = ws
                while ws2 < n and text[ws2] == "[":
                    ws2 += 1
                if ws2 > ws:
                    marker_start = ws2 - 1
                    mlen = _match_redacted_marker(low, marker_start)
            if mlen > 0:
                end_v = _scan_unquoted_param_val(text, low, marker_start + mlen, is_matrix=is_matrix, has_pct=has_pct)
                is_red_prefixed = True
        if is_red_prefixed:
            tail_stops = "&;#? \t\n\r\"')]}>," if is_matrix else "&;# \t\n\r\"')]}>,"
            end_v = _consume_smuggled_tail(text, low, end_v, stop_chars=tail_stops, check_param_pct=has_pct)
        if text[v_start:end_v] == _REDACTED:
            pos = end_v
            continue
        out.append(text[emit_from:v_start])
        out.append(_REDACTED)
        emit_from = end_v
        pos = end_v

    if emit_from == 0:
        return text
    out.append(text[emit_from:])
    return "".join(out)


_DBL_SLASH_END_PCT = ("%40", "%2540", "%2f", "%252f", "%3f", "%253f", "%23", "%2523", "%26", "%2526", "%3b", "%253b")


def _preceded_by_dbl_slash(low: str, pos: int) -> bool:
    p = pos
    while p > 0 and low[p - 1] in " \t":
        p -= 1
    if p >= 2 and low[p - 2 : p] == "//":
        return True
    if p >= 4 and low[p - 4 : p] == "\\/\\/":
        return True
    if p >= 6 and low[p - 6 : p] == "%2f%2f":
        return True
    if p >= 10 and low[p - 10 : p] == "%252f%252f":
        return True
    return False


def _redact_dbl_slash_redacted_tail(text: str) -> str:
    """Linear O(N) redactor for bare `//[REDACTED] <S>` and `https://[REDACTED] <S>` smuggling."""
    low = text.lower()
    if "[redacted]" not in low and "%5bredacted%5d" not in low and "%255bredacted%255d" not in low:
        return text
    if "//" not in low and "\\/\\/" not in low and "%2f%2f" not in low and "%252f%252f" not in low:
        return text
    markers = [(m, len(m), _NeedleFinder(low, m)) for m in _REDACTED_MARKERS_LOW if m in low]
    has_pct = "%" in low
    out: list[str] = []
    n = len(text)
    pos = 0
    emit_from = 0

    while pos < n:
        best_idx = -1
        best_len = 0
        for _m, mln, finder in markers:
            idx = finder.next_from(pos)
            if idx != -1 and (best_idx == -1 or idx < best_idx):
                best_idx = idx
                best_len = mln
        if best_idx == -1:
            break
        marker_end = best_idx + best_len
        if not _preceded_by_dbl_slash(low, best_idx):
            pos = marker_end
            continue
        end = marker_end
        # Consume any immediately attached non-path/non-authority secret tail after marker.
        while end < n:
            ch = text[end]
            if ch in " \t\n\r/@&;#\"')]>},\\?":
                break
            if has_pct and ch == "%" and low.startswith(_DBL_SLASH_END_PCT, end):
                break
            end += 1
        end = _consume_smuggled_tail(text, low, end, stop_chars=" \t\n\r/?&;#\"')]}>,", check_param_pct=has_pct)
        if end > marker_end:
            out.append(text[emit_from:marker_end])
            emit_from = end
        pos = end

    if emit_from == 0:
        return text
    out.append(text[emit_from:])
    return "".join(out)


def _redact_bare_userpass_at(text: str) -> str:
    """Single-pass O(N) redactor for bare `user:pass@host`, `user:/pass@host`, and `user@/pass@host`."""
    if "@" not in text:
        return text
    out: list[str] = []
    n = len(text)
    pos = 0
    emit_from = 0

    while pos < n:
        at = text.find("@", pos)
        if at == -1:
            break
        if at + 1 >= n:
            break
        host_ch = text[at + 1]
        if not (host_ch.isalnum() or host_ch == "["):
            pos = at + 1
            continue
        tail_low = text[at + 1 : min(n, at + 9)].lower()
        if any(tail_low.startswith(p) for p in _DIGEST_PREFIXES):
            pos = at + 1
            continue

        lb_limit = max(emit_from, at - 128)
        start = at
        colon = -1
        at_slash = -1
        while start > lb_limit:
            ch = text[start - 1]
            if ch == "/":
                if start - 2 >= lb_limit and text[start - 2] == ":":
                    colon = start - 2
                    start -= 2
                    continue
                if start - 2 >= lb_limit and text[start - 2] == "@":
                    at_slash = start - 2
                    start -= 2
                    continue
                break
            if ch == "[" and text.startswith(_REDACTED, start - 1):
                start -= 1
                continue
            if ch in " \t\n\r\\\"'([{,;=<>&?":
                break
            if ch == ":":
                colon = start - 1
            start -= 1

        sep = colon if colon != -1 else at_slash
        if sep == -1 or sep == start or sep + 1 >= at:
            pos = at + 1
            continue
        user = text[start:sep]
        if user.lower() in _NON_CRED_BARE_PREFIXES:
            pos = at + 1
            continue
        out.append(text[emit_from:start])
        out.append(_REDACTED)
        emit_from = at
        pos = at + 1

    if emit_from == 0:
        return text
    out.append(text[emit_from:])
    return "".join(out)


def _scan_auth_scheme_value(text: str, start: int, scheme_low: str) -> int:
    """Linearly find end of Bearer/Basic/Digest/Hawk/AWS4-HMAC-SHA256 value."""
    n = len(text)
    i = start
    if i >= n:
        return i
    if scheme_low in ("bearer", "basic"):
        if text.startswith(_REDACTED, i):
            after = i + len(_REDACTED)
            m_tail = _UNQUOTED_AUTH_VAL_RE.match(text, after)
            return m_tail.end() if m_tail is not None else after
        if text[i] in ('"', "'"):
            return _scan_quoted_value(text, i, text[i], json_escaped=False)
        if text[i : i + 2] in ('\\"', "\\'"):
            return _scan_quoted_value(text, i, text[i + 1], json_escaped=True)
        m = _UNQUOTED_AUTH_VAL_RE.match(text, i)
        return m.end() if m is not None else i

    # Digest / Hawk / AWS4-HMAC-SHA256: require key=value params (avoid matching prose or OCI digests).
    sample_end = min(n, i + 128)
    sample_nl = text.find("\n", i, sample_end)
    if sample_nl != -1:
        sample_end = sample_nl
    sample = text[i:sample_end]
    if scheme_low == "digest" and sample.lower().startswith(_DIGEST_PREFIXES):
        return i
    if "=" not in sample and not sample.startswith(_REDACTED):
        return i
    if sample.startswith(_REDACTED):
        return i + len(_REDACTED)
    while i < n:
        ch = text[i]
        if ch in "\n\r;}])":
            break
        if ch in ('"', "'"):
            i = _scan_quoted_value(text, i, ch, json_escaped=False)
            continue
        if ch == "\\" and i + 1 < n and text[i + 1] in ('"', "'"):
            i = _scan_quoted_value(text, i, text[i + 1], json_escaped=True)
            continue
        if ch == "\\" and i + 1 < n and text[i + 1] in ("n", "r"):
            break
        if ch in " \t":
            # Stop once next token isn't part of a comma-separated `k=v` list.
            j = i
            while j < n and text[j] in " \t":
                j += 1
            if i > start and text[i - 1] == ",":
                i = j
                continue
            break
        i += 1
    return i


def _redact_standalone_auth(text: str) -> str:
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _AUTH_SCHEME_RE.search(text, pos)
        if m is None:
            break
        v_start = m.end()
        scheme_low = m.group(1).lower()
        v_end = _scan_auth_scheme_value(text, v_start, scheme_low)
        if v_end <= v_start:
            pos = v_start
            continue
        raw_val = text[v_start:v_end]
        if raw_val == _REDACTED:
            pos = v_end
            continue
        out.append(text[pos:v_start])
        out.append(_REDACTED)
        pos = v_end
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _cmd_basename(token: str) -> str:
    stripped = token.strip("\"'")
    slash = stripped.rfind("/")
    return (stripped[slash + 1 :] if slash != -1 else stripped).lower()


def _redact_cli_header_arg(raw_arg: str) -> str | None:
    """If raw_arg is a secret HTTP header `Key: Val` (optionally quoted), return redacted form."""
    quote = ""
    inner = raw_arg
    if len(raw_arg) >= 2 and raw_arg[0] == raw_arg[-1] and raw_arg[0] in ('"', "'"):
        quote = raw_arg[0]
        inner = raw_arg[1:-1]
    colon = inner.find(":")
    if colon < 3:
        return None
    raw_key = inner[:colon]
    if _normalize_header_name(raw_key) not in _HEADER_NAMES and _normalize_secret_key(raw_key) not in _SECRET_KEYS:
        return None
    v_start = colon + 1
    while v_start < len(inner) and inner[v_start] in " \t":
        v_start += 1
    if inner[v_start:].strip() == _REDACTED:
        return None
    redacted_inner = f"{inner[:v_start]}{_REDACTED}"
    return f"{quote}{redacted_inner}{quote}" if quote else redacted_inner


def _redact_cli_flags(text: str) -> str:
    """Linear single-pass CLI flag redactor preserving `python -u script.py` and `adb --user 0`."""
    if "-" not in text:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    emit_from = 0
    cur_cmd = ""
    cur_is_python = False
    prev_is_python = False
    at_cmd_start = True

    while i < n:
        ch = text[i]
        if ch in "\n;":
            cur_cmd = ""
            cur_is_python = False
            prev_is_python = False
            at_cmd_start = True
            i += 1
            continue
        if ch == "|" or (ch == "&" and i + 1 < n and text[i + 1] == "&"):
            cur_cmd = ""
            cur_is_python = False
            prev_is_python = False
            at_cmd_start = True
            i += 2 if ch == "&" else 1
            continue
        if ch in " \t":
            i += 1
            continue

        # Read one token.
        tok_start = i
        if ch in ('"', "'"):
            tok_end = _scan_quoted_value(text, i, ch, json_escaped=False)
        else:
            tok_end = i
            while tok_end < n and text[tok_end] not in " \t\n\r;|&":
                if text[tok_end] in ('"', "'"):
                    tok_end = _scan_quoted_value(text, tok_end, text[tok_end], json_escaped=False)
                    continue
                tok_end += 1
        tok = text[tok_start:tok_end]

        if at_cmd_start:
            at_cmd_start = False
            if not tok.startswith("-") and not (
                len(tok) >= 3 and tok[0] in ('"', "'") and tok[1] == "-"
            ):
                cur_cmd = _cmd_basename(tok)
                cur_is_python = bool(_PYTHON_CMD_RE.fullmatch(cur_cmd))
                prev_is_python = cur_is_python
                i = tok_end
                continue

        # Handle quoted `--flag=value` tokens (e.g. JSON argv lists).
        tok_quote = ""
        flag_tok = tok
        flag_offset = 0
        if len(tok) >= 3 and tok[0] == tok[-1] and tok[0] in ('"', "'") and tok[1] == "-":
            tok_quote = tok[0]
            flag_tok = tok[1:-1]
            flag_offset = 1

        if not flag_tok.startswith("-"):
            base = _cmd_basename(tok)
            prev_is_python = bool(_PYTHON_CMD_RE.fullmatch(base))
            i = tok_end
            continue

        eq_pos = flag_tok.find("=")
        flag_name = flag_tok[:eq_pos] if eq_pos != -1 else flag_tok
        flag_low = flag_name.lower()

        if flag_low in _CLI_SECRET_FLAGS or flag_low == "--user":
            if eq_pos != -1:
                v_start = tok_start + flag_offset + eq_pos + 1
                v_end = tok_end - flag_offset
                raw_val = text[v_start:v_end]
                unq = raw_val[1:-1] if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ('"', "'") else raw_val
                if not (flag_low == "--user" and cur_cmd == "adb" and unq.isascii() and unq.isdigit()) and unq != _REDACTED:
                    out.append(text[emit_from:v_start])
                    out.append(_REDACTED)
                    emit_from = v_end
                i = tok_end
                continue
            if tok_quote:
                i = tok_end
                continue
            j = tok_end
            while j < n and text[j] in " \t":
                j += 1
            if j < n and text[j] not in "\n\r;|&":
                if text[j] in ('"', "'"):
                    v_end = _scan_quoted_value(text, j, text[j], json_escaped=False)
                else:
                    v_end = j
                    while v_end < n and text[v_end] not in " \t\n\r;|&":
                        v_end += 1
                raw_val = text[j:v_end]
                unq = raw_val[1:-1] if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ('"', "'") else raw_val
                if not (flag_low == "--user" and cur_cmd == "adb" and unq.isascii() and unq.isdigit()) and unq != _REDACTED:
                    out.append(text[emit_from:j])
                    out.append(_REDACTED)
                    emit_from = v_end
                i = v_end
                continue

        if flag_name == "-H" or flag_low == "--header":
            if eq_pos != -1:
                v_start = tok_start + flag_offset + eq_pos + 1
                v_end = tok_end - flag_offset
                red = _redact_cli_header_arg(text[v_start:v_end])
                if red is not None:
                    out.append(text[emit_from:v_start])
                    out.append(red)
                    emit_from = v_end
                i = tok_end
                continue
            if not tok_quote:
                j = tok_end
                while j < n and text[j] in " \t":
                    j += 1
                if j < n and text[j] not in "\n\r;|&":
                    if text[j] in ('"', "'"):
                        v_end = _scan_quoted_value(text, j, text[j], json_escaped=False)
                    else:
                        v_end = j
                        while v_end < n and text[v_end] not in " \t\n\r;|&":
                            v_end += 1
                    red = _redact_cli_header_arg(text[j:v_end])
                    if red is not None:
                        out.append(text[emit_from:j])
                        out.append(red)
                        emit_from = v_end
                    i = v_end
                    continue

        if not tok_quote and (
            tok in ("-u", "-U")
            or (
                len(tok) > 2
                and tok[:2] in ("-u", "-U")
                and (cur_cmd in ("curl", "wget") or (":" in tok[2:] and cur_cmd not in _BARE_USER_SKIP_CMDS))
            )
        ):
            if cur_is_python or prev_is_python:
                i = tok_end
                continue
            if len(tok) > 2:
                v_start = tok_start + 2
                if text[v_start:tok_end] != _REDACTED:
                    out.append(text[emit_from:v_start])
                    out.append(_REDACTED)
                    emit_from = tok_end
                i = tok_end
                continue
            j = tok_end
            while j < n and text[j] in " \t":
                j += 1
            if j < n and text[j] not in "\n\r;|&":
                if text[j] in ('"', "'"):
                    v_end = _scan_quoted_value(text, j, text[j], json_escaped=False)
                else:
                    v_end = j
                    while v_end < n and text[v_end] not in " \t\n\r;|&":
                        v_end += 1
                raw_val = text[j:v_end]
                unq = raw_val[1:-1] if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ('"', "'") else raw_val
                should_redact_u = (
                    cur_cmd in ("curl", "wget")
                    or (":" in unq and cur_cmd not in _BARE_USER_SKIP_CMDS)
                )
                if should_redact_u and unq != _REDACTED:
                    out.append(text[emit_from:j])
                    out.append(_REDACTED)
                    emit_from = v_end
                i = v_end
                continue

        i = tok_end

    if emit_from == 0:
        return text
    out.append(text[emit_from:])
    return "".join(out)


def _collapse_redacted_brackets(text: str) -> str:
    """Linear O(N) collapse of matched outer brackets around `[REDACTED]` (e.g. `[[REDACTED]]`)."""
    if _REDACTED not in text:
        return text
    rlen = len(_REDACTED)
    n = len(text)
    out: list[str] = []
    emit_from = 0
    search_from = 0
    while search_from < n:
        pos = text.find(_REDACTED, search_from)
        if pos == -1:
            break
        end = pos + rlen
        right = 0
        while end + right < n and text[end + right] == "]":
            right += 1
        if right == 0:
            search_from = end
            continue
        left = 0
        while left < right and pos - 1 - left >= emit_from and text[pos - 1 - left] == "[":
            left += 1
        if left > 0:
            out.append(text[emit_from : pos - left])
            out.append(_REDACTED)
            emit_from = end + left
            search_from = emit_from
        else:
            search_from = end
    if emit_from == 0:
        return text
    out.append(text[emit_from:])
    return "".join(out)


def _sanitize_diagnostic(text: Any) -> str:
    """O(N) idempotent sanitizer removing ANSI/controls and redacting secrets from diagnostics/output."""
    if type(text) is not str:
        text = str(text)
    if not text:
        return ""
    cleaned = _strip_ansi_and_controls(text)
    cleaned = _redact_pem_blocks(cleaned)
    cleaned = _redact_putty_ppk(cleaned)
    cleaned = _collapse_redacted_brackets(cleaned)
    cleaned = _redact_header_and_secret_lines(cleaned)
    cleaned = _redact_inline_json_and_escaped_headers(cleaned)
    cleaned = _redact_uri_authorities(cleaned)
    cleaned = _redact_dbl_slash_redacted_tail(cleaned)
    cleaned = _redact_params(cleaned)
    cleaned = _redact_bare_userpass_at(cleaned)
    cleaned = _redact_standalone_auth(cleaned)
    cleaned = _redact_cli_flags(cleaned)
    cleaned = _WEBHOOK_RE.sub(_REDACTED, cleaned)
    cleaned = _TOKEN_PREFIX_RE.sub(_REDACTED, cleaned)
    cleaned = _TOKEN_STRICT_RE.sub(_REDACTED, cleaned)
    cleaned = _collapse_redacted_brackets(cleaned)
    return cleaned


def _validate_home(raw: Any) -> Path:
    """Validate HOME as exact str, absolute, trimmed, control-free, bounded, no `..` segments."""
    if type(raw) is not str:
        raise ValueError("HOME must be a string")
    if not raw:
        raise ValueError("HOME must not be empty")
    if raw != raw.strip():
        raise ValueError("HOME must not have leading or trailing whitespace")
    if _has_forbidden_ctrl(raw):
        raise ValueError("HOME contains forbidden control characters")
    if len(raw.encode("utf-8", errors="surrogatepass")) > _MAX_PATH_BYTES:
        raise ValueError("HOME exceeds maximum path length")
    if not raw.startswith("/") or not os.path.isabs(raw):
        raise ValueError("HOME must be an absolute path")
    if ".." in raw.split("/"):
        raise ValueError("HOME must not contain '..' path segments")
    return Path(raw)


def _validated_home() -> Path:
    if "HOME" in os.environ:
        return _validate_home(os.environ["HOME"])
    pw_dir = pwd.getpwuid(os.getuid()).pw_dir
    return _validate_home(pw_dir)


def _validate_path_str(raw: Any, *, label: str) -> str:
    if type(raw) is not str:
        raise ValueError(f"{label} must be a string")
    if not raw:
        raise ValueError(f"{label} must not be empty")
    if raw != raw.strip():
        raise ValueError(f"{label} must not have leading or trailing whitespace")
    if _has_forbidden_ctrl(raw):
        raise ValueError(f"{label} contains forbidden control characters")
    if len(raw.encode("utf-8", errors="surrogatepass")) > _MAX_PATH_BYTES:
        raise ValueError(f"{label} exceeds maximum path length")
    if raw == "~":
        return str(_validated_home())
    if raw.startswith("~/"):
        rest = raw[2:]
        if ".." in rest.split("/"):
            raise ValueError(f"{label} must not contain '..' path segments")
        return os.path.join(str(_validated_home()), rest)
    if raw.startswith("~"):
        raise ValueError(f"{label} must not use '~user' expansion")
    if ".." in raw.split("/"):
        raise ValueError(f"{label} must not contain '..' path segments")
    return raw


def _open_macos_root_alias(part: str) -> int:
    """Safely resolve macOS root aliases (/var, /tmp, /etc -> /private/<part>) with lstat+mode checks."""
    alias_path = f"/{part}"
    lst = os.lstat(alias_path)
    if not stat.S_ISLNK(lst.st_mode) or lst.st_uid != 0:
        raise OSError(errno.ELOOP, f"unsafe root alias /{part}", alias_path)
    target = os.readlink(alias_path)
    if target not in (f"private/{part}", f"/private/{part}"):
        raise OSError(errno.ELOOP, f"unexpected root alias target for /{part}", alias_path)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    private_fd = os.open("/private", dir_flags)
    try:
        pst = os.fstat(private_fd)
        if not stat.S_ISDIR(pst.st_mode) or (pst.st_mode & 0o022) != 0:
            raise OSError(errno.EPERM, "unsafe /private permissions", "/private")
        part_fd = os.open(part, dir_flags, dir_fd=private_fd)
    finally:
        os.close(private_fd)
    try:
        tst = os.fstat(part_fd)
        if not stat.S_ISDIR(tst.st_mode):
            raise OSError(errno.ENOTDIR, f"/private/{part} is not a directory", f"/private/{part}")
        if part == "tmp":
            if (tst.st_mode & 0o022) != 0 and (tst.st_mode & 0o1777) != 0o1777:
                raise OSError(errno.EPERM, "unsafe /private/tmp permissions", "/private/tmp")
        elif (tst.st_mode & 0o022) != 0:
            raise OSError(errno.EPERM, f"unsafe /private/{part} permissions", f"/private/{part}")
        return part_fd
    except BaseException:
        os.close(part_fd)
        raise


def _safe_read_text(path: Path, *, max_bytes: int, optional: bool = False) -> str:
    """Read a regular UTF-8 file strictly via O_DIRECTORY/O_NOFOLLOW/O_NONBLOCK/O_CLOEXEC."""
    raw_path = _validate_path_str(str(path), label="path")
    is_abs = raw_path.startswith("/")
    parts = [p for p in raw_path.split("/") if p and p != "."]
    if not parts:
        raise OSError(errno.EISDIR, "path is a directory", raw_path)

    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    cur_fd = -1
    leaf_fd = -1
    try:
        cur_fd = os.open("/" if is_abs else ".", dir_flags)
        for idx, part in enumerate(parts[:-1]):
            try:
                nxt_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if optional:
                    return ""
                raise
            except OSError as exc:
                if (
                    is_abs
                    and idx == 0
                    and sys.platform == "darwin"
                    and part in _MACOS_ROOT_ALIASES
                    and exc.errno in (errno.ELOOP, errno.ENOTDIR)
                ):
                    nxt_fd = _open_macos_root_alias(part)
                else:
                    raise
            os.close(cur_fd)
            cur_fd = nxt_fd

        leaf = parts[-1]
        try:
            leaf_fd = os.open(leaf, file_flags, dir_fd=cur_fd)
        except FileNotFoundError:
            if optional:
                return ""
            raise

        st = os.fstat(leaf_fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "target is not a regular file", raw_path)
        if st.st_nlink != 1:
            raise OSError(errno.EMLINK, "target must not be hardlinked", raw_path)
        if st.st_size > max_bytes:
            raise OSError(errno.EFBIG, f"file exceeds {max_bytes} byte limit", raw_path)

        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(leaf_fd, _READ_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise OSError(errno.EFBIG, f"file exceeds {max_bytes} byte limit", raw_path)
            chunks.append(chunk)
        data = b"".join(chunks)
    finally:
        if leaf_fd >= 0:
            os.close(leaf_fd)
        if cur_fd >= 0:
            os.close(cur_fd)

    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"invalid UTF-8 in {raw_path}: {exc}") from exc
    if "\x00" in text:
        raise ValueError(f"NUL byte in {raw_path}")
    return text


def _validate_timeout(timeout: Any, *, max_seconds: float = _MAX_TIMEOUT_S) -> float:
    if type(timeout) is int:
        if timeout <= 0 or timeout > max_seconds:
            raise ValueError("timeout out of bounds")
        return float(timeout)
    if type(timeout) is float:
        if not math.isfinite(timeout) or timeout <= 0.0 or timeout > max_seconds:
            raise ValueError("timeout must be finite and within bounds")
        return timeout
    raise ValueError("timeout must be an exact int or float")


def _build_subprocess_env() -> dict[str, str]:
    """Construct a strict allowlisted environment for child processes."""
    env: dict[str, str] = {}
    for key in _SUBPROCESS_ENV_ALLOWLIST:
        if key not in os.environ:
            continue
        val = os.environ[key]
        if type(val) is not str:
            raise ValueError(f"env var {key} must be a string")
        if key == "HOME":
            env[key] = str(_validate_home(val))
            continue
        if _has_forbidden_ctrl(val):
            if key in ("PATH", "SSH_AUTH_SOCK", "TMPDIR"):
                raise ValueError(f"env var {key} contains forbidden control characters")
            continue
        if key == "SSH_AUTH_SOCK" and val:
            if not val.startswith("/") or ".." in val.split("/") or val != val.strip():
                raise ValueError("SSH_AUTH_SOCK must be an absolute path without '..'")
        env[key] = val
    if "HOME" not in env:
        env["HOME"] = str(_validated_home())
    if "PATH" not in env or not env["PATH"]:
        env["PATH"] = _DEFAULT_PATH
    return env


def _terminate_process_group(proc: subprocess.Popen[bytes]) -> None:
    pid = proc.pid
    if type(pid) is int and pid > 1:
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    elif proc.poll() is None:
        try:
            proc.kill()
        except (ProcessLookupError, PermissionError):
            pass
    try:
        proc.wait(timeout=_REAP_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        pass


def _decode_bounded_stream(raw: Any, *, max_bytes: int, strict: bool, label: str) -> str:
    if type(raw) is str:
        encoded_len = len(raw.encode("utf-8", errors="surrogatepass"))
        if encoded_len > max_bytes:
            raise OSError(errno.EFBIG, f"{label} exceeds {max_bytes} byte limit")
        return raw
    if type(raw) is bytes:
        if len(raw) > max_bytes:
            raise OSError(errno.EFBIG, f"{label} exceeds {max_bytes} byte limit")
        return raw.decode("utf-8", errors="strict" if strict else "replace")
    raise OSError(errno.EIO, f"unexpected {label} type from subprocess")


def _run_bounded_subprocess(
    argv: list[str],
    *,
    timeout: float,
    max_stdout_bytes: int,
    max_stderr_bytes: int = _MAX_STDERR_BYTES,
) -> tuple[int, str, str]:
    """Run argv (list, shell=False) with streaming Popen + selectors bounded capture."""
    if type(argv) is not list or not argv:
        raise ValueError("subprocess argv must be a non-empty list")
    for item in argv:
        if type(item) is not str or not item or _has_forbidden_ctrl(item):
            raise ValueError("subprocess argv entries must be non-empty control-free strings")
    validated_timeout = _validate_timeout(timeout)
    env = _build_subprocess_env()

    if subprocess.run is not _ORIG_SUBPROCESS_RUN:
        r = subprocess.run(
            argv,
            check=False,
            capture_output=True,
            text=True,
            timeout=validated_timeout,
            env=env,
            shell=False,
        )
        if type(r.returncode) is not int:
            raise OSError(errno.EIO, "subprocess returned non-integer exit code")
        out_text = _decode_bounded_stream(r.stdout or "", max_bytes=max_stdout_bytes, strict=True, label="stdout")
        err_text = _decode_bounded_stream(r.stderr or "", max_bytes=max_stderr_bytes, strict=False, label="stderr")
        return r.returncode, out_text, err_text

    proc = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        close_fds=True,
        start_new_session=True,
        env=env,
    )
    if proc.stdout is None or proc.stderr is None:
        _terminate_process_group(proc)
        raise OSError(errno.EIO, "subprocess pipes unavailable")

    out_stream = proc.stdout
    err_stream = proc.stderr
    os.set_blocking(out_stream.fileno(), False)
    os.set_blocking(err_stream.fileno(), False)

    sel = selectors.DefaultSelector()
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    out_total = 0
    err_total = 0
    deadline = time.monotonic() + validated_timeout
    completed = False
    try:
        sel.register(out_stream, selectors.EVENT_READ, data=("stdout", out_stream.fileno()))
        sel.register(err_stream, selectors.EVENT_READ, data=("stderr", err_stream.fileno()))
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                _terminate_process_group(proc)
                raise subprocess.TimeoutExpired(argv, validated_timeout)
            events = sel.select(timeout=remaining)
            if not events:
                continue
            for key, _mask in events:
                stream_name, stream_fd = key.data
                try:
                    chunk = os.read(stream_fd, _READ_CHUNK_BYTES)
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                if stream_name == "stdout":
                    out_total += len(chunk)
                    if out_total > max_stdout_bytes:
                        _terminate_process_group(proc)
                        raise OSError(errno.EFBIG, f"stdout exceeds {max_stdout_bytes} byte limit")
                    out_chunks.append(chunk)
                else:
                    err_total += len(chunk)
                    if err_total > max_stderr_bytes:
                        _terminate_process_group(proc)
                        raise OSError(errno.EFBIG, f"stderr exceeds {max_stderr_bytes} byte limit")
                    err_chunks.append(chunk)

        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            _terminate_process_group(proc)
            raise subprocess.TimeoutExpired(argv, validated_timeout)
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            _terminate_process_group(proc)
            raise
        completed = True
    finally:
        sel.close()
        out_stream.close()
        err_stream.close()
        if not completed and proc.poll() is None:
            _terminate_process_group(proc)

    try:
        out_text = b"".join(out_chunks).decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"invalid UTF-8 on subprocess stdout: {exc}") from exc
    err_text = b"".join(err_chunks).decode("utf-8", errors="replace")
    return rc, out_text, err_text


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"disallowed JSON constant {token!r}")


def _strict_parse_int(token: str) -> int:
    digits = token.lstrip("+-")
    if len(digits) > _MAX_INT_DIGITS:
        raise ValueError("JSON integer exceeds digit bound")
    return int(token)


def _strict_parse_float(token: str) -> float:
    m = _YAML_FLOAT_EXP_RE.search(token)
    if m is not None:
        exp_digits = m.group(1).lstrip("+-0")
        if len(exp_digits) > 3 or (exp_digits and int(exp_digits) > _MAX_FLOAT_EXP):
            raise ValueError("JSON float exponent out of bounds")
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON float")
    return val


def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError("duplicate JSON object key")
        out[key] = val
    return out


def _scan_json_string(text: str, start: int, n: int) -> tuple[str, int]:
    """Scan a JSON string strictly (RFC 8259), rejecting lone surrogates and raw controls."""
    i = start + 1
    parts: list[str] = []
    seg_start = i
    while i < n:
        ch = text[i]
        code = ord(ch)
        if ch == '"':
            parts.append(text[seg_start:i])
            return "".join(parts), i + 1
        if code < 0x20:
            raise ValueError("unescaped control character in JSON string")
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("lone UTF-16 surrogate in JSON string")
        if ch == "\\":
            parts.append(text[seg_start:i])
            if i + 1 >= n:
                raise ValueError("unterminated escape in JSON string")
            esc = text[i + 1]
            if esc in ('"', "\\", "/"):
                parts.append(esc)
                i += 2
            elif esc == "b":
                parts.append("\b")
                i += 2
            elif esc == "f":
                parts.append("\f")
                i += 2
            elif esc == "n":
                parts.append("\n")
                i += 2
            elif esc == "r":
                parts.append("\r")
                i += 2
            elif esc == "t":
                parts.append("\t")
                i += 2
            elif esc == "u":
                hex_part = text[i + 2 : i + 6]
                if not _HEX4_RE.fullmatch(hex_part):
                    raise ValueError("invalid \\uXXXX escape in JSON string")
                uval = int(hex_part, 16)
                if 0xD800 <= uval <= 0xDBFF:
                    if text[i + 6 : i + 8] != "\\u":
                        raise ValueError("lone high surrogate escape in JSON string")
                    low_hex = text[i + 8 : i + 12]
                    if not _HEX4_RE.fullmatch(low_hex):
                        raise ValueError("invalid low surrogate escape in JSON string")
                    lval = int(low_hex, 16)
                    if not (0xDC00 <= lval <= 0xDFFF):
                        raise ValueError("invalid low surrogate escape in JSON string")
                    cp = 0x10000 + ((uval - 0xD800) << 10) + (lval - 0xDC00)
                    parts.append(chr(cp))
                    i += 12
                elif 0xDC00 <= uval <= 0xDFFF:
                    raise ValueError("lone low surrogate escape in JSON string")
                else:
                    parts.append(chr(uval))
                    i += 6
            else:
                raise ValueError("invalid escape character in JSON string")
            seg_start = i
            continue
        i += 1
    raise ValueError("unterminated JSON string")


def _scan_json_number(text: str, start: int, n: int) -> int:
    i = start
    if text[i] == "-":
        i += 1
        if i >= n:
            raise ValueError("invalid JSON number")
    int_start = i
    if text[i] == "0":
        i += 1
        if i < n and text[i].isdigit():
            raise ValueError("leading zero in JSON number")
    elif "1" <= text[i] <= "9":
        while i < n and "0" <= text[i] <= "9":
            i += 1
    else:
        raise ValueError("invalid JSON number")
    int_digits = i - int_start
    if int_digits > _MAX_INT_DIGITS:
        raise ValueError("JSON integer exceeds digit bound")
    if i < n and text[i] == ".":
        i += 1
        frac_start = i
        while i < n and "0" <= text[i] <= "9":
            i += 1
        if i == frac_start:
            raise ValueError("invalid JSON fraction")
        if i - frac_start > _MAX_INT_DIGITS:
            raise ValueError("JSON fraction exceeds digit bound")
    if i < n and text[i] in ("e", "E"):
        i += 1
        if i < n and text[i] in ("+", "-"):
            i += 1
        exp_start = i
        while i < n and "0" <= text[i] <= "9":
            i += 1
        if i == exp_start:
            raise ValueError("invalid JSON exponent")
        exp_digits = text[exp_start:i].lstrip("0")
        if len(exp_digits) > 3 or (exp_digits and int(exp_digits) > _MAX_FLOAT_EXP):
            raise ValueError("JSON float exponent out of bounds")
    return i


def _preparse_json_strict(text: str) -> None:
    """Iterative O(N) RFC 8259 pre-parse gate enforcing bounds, dup_key, surrogates, and exponents."""
    if type(text) is not str:
        raise ValueError("JSON source must be a string")
    if len(text) > _MAX_JSON_BYTES:
        raise ValueError("JSON exceeds byte bound")
    if _RAW_SURROGATE_RE.search(text) is not None:
        raise ValueError("raw UTF-16 surrogate in JSON")
    if len(text.encode("utf-8", errors="strict")) > _MAX_JSON_BYTES:
        raise ValueError("JSON exceeds UTF-8 byte bound")

    n = len(text)
    i = 0
    nodes = 0
    # Frame: [kind ('{' or '['), state, seen_keys_or_None]
    # Object states: 0=key_or_end, 1=colon, 2=value, 3=comma_or_end
    # Array states:  0=value_or_end, 2=value, 3=comma_or_end
    stack: list[list[Any]] = []
    done_root = False

    def skip_ws(pos: int) -> int:
        while pos < n and text[pos] in " \t\n\r":
            pos += 1
        return pos

    def count_node() -> None:
        nonlocal nodes
        nodes += 1
        if nodes > _MAX_NODES:
            raise ValueError("JSON exceeds node bound")

    def after_value() -> None:
        nonlocal done_root
        if not stack:
            done_root = True
        else:
            stack[-1][1] = 3

    while True:
        i = skip_ws(i)
        if not stack:
            if done_root:
                if i != n:
                    raise ValueError("trailing data after JSON value")
                return
            if i >= n:
                raise ValueError("empty JSON input")
            if text[i] not in "{[":
                raise ValueError("jobs.json must be a JSON object or array")
        else:
            frame = stack[-1]
            kind = frame[0]
            state = frame[1]
            if i >= n:
                raise ValueError("unterminated JSON container")
            ch = text[i]
            if kind == "{":
                if state == 0:
                    if ch == "}":
                        stack.pop()
                        i += 1
                        after_value()
                        continue
                    if ch != '"':
                        raise ValueError("expected JSON object key")
                    key, i = _scan_json_string(text, i, n)
                    seen_keys: set[str] = frame[2]
                    if key in seen_keys:
                        raise ValueError("duplicate JSON object key")
                    seen_keys.add(key)
                    frame[1] = 1
                    continue
                if state == 1:
                    if ch != ":":
                        raise ValueError("expected ':' after JSON object key")
                    i += 1
                    frame[1] = 2
                    continue
                if state == 3:
                    if ch == "}":
                        stack.pop()
                        i += 1
                        after_value()
                        continue
                    if ch == ",":
                        i += 1
                        i = skip_ws(i)
                        if i >= n or text[i] != '"':
                            raise ValueError("expected JSON object key after ','")
                        key, i = _scan_json_string(text, i, n)
                        seen_keys = frame[2]
                        if key in seen_keys:
                            raise ValueError("duplicate JSON object key")
                        seen_keys.add(key)
                        frame[1] = 1
                        continue
                    raise ValueError("expected ',' or '}' in JSON object")
            else:
                if state == 0 and ch == "]":
                    stack.pop()
                    i += 1
                    after_value()
                    continue
                if state == 3:
                    if ch == "]":
                        stack.pop()
                        i += 1
                        after_value()
                        continue
                    if ch == ",":
                        i += 1
                        frame[1] = 2
                        continue
                    raise ValueError("expected ',' or ']' in JSON array")

        ch = text[i]
        if ch == "{":
            count_node()
            if len(stack) >= _MAX_DEPTH:
                raise ValueError("JSON exceeds nesting depth bound")
            stack.append(["{", 0, set()])
            i += 1
        elif ch == "[":
            count_node()
            if len(stack) >= _MAX_DEPTH:
                raise ValueError("JSON exceeds nesting depth bound")
            stack.append(["[", 0, None])
            i += 1
        elif ch == '"':
            count_node()
            _, i = _scan_json_string(text, i, n)
            after_value()
        elif ch == "t" and text.startswith("true", i):
            count_node()
            i += 4
            after_value()
        elif ch == "f" and text.startswith("false", i):
            count_node()
            i += 5
            after_value()
        elif ch == "n" and text.startswith("null", i):
            count_node()
            i += 4
            after_value()
        elif ch == "-" or ("0" <= ch <= "9"):
            count_node()
            i = _scan_json_number(text, i, n)
            after_value()
        else:
            raise ValueError("invalid JSON token")


def _parse_json(text: str) -> Any:
    _preparse_json_strict(text)
    data = json.loads(
        text,
        strict=True,
        object_pairs_hook=_strict_object_pairs_hook,
        parse_constant=_reject_json_constant,
        parse_float=_strict_parse_float,
        parse_int=_strict_parse_int,
    )
    if type(data) not in (dict, list):
        raise ValueError("jobs.json must be a JSON object or array")
    return data


class _StrictSafeLoader(yaml.SafeLoader):
    """Restricted PyYAML SafeLoader rejecting aliases, merges, non-canonical bools, and dup/coerced keys."""


# Replace YAML 1.1 bool resolver with canonical true/false only and disable implicit timestamps.
for _first_char, _resolvers in list(_StrictSafeLoader.yaml_implicit_resolvers.items()):
    _StrictSafeLoader.yaml_implicit_resolvers[_first_char] = [
        (tag, pat)
        for tag, pat in _resolvers
        if tag not in ("tag:yaml.org,2002:bool", "tag:yaml.org,2002:merge", "tag:yaml.org,2002:timestamp")
    ]
_StrictSafeLoader.add_implicit_resolver("tag:yaml.org,2002:bool", _CANONICAL_BOOL_RE, list("tTfF"))


def _strict_yaml_int(loader: _StrictSafeLoader, node: yaml.ScalarNode) -> int:
    raw = node.value
    m_rad = _YAML_RADIX_INT_RE.fullmatch(raw)
    if m_rad is not None:
        base_ch = m_rad.group(1).lower()
        digits = m_rad.group(2).replace("_", "")
        max_len = _MAX_INT_DIGITS * 4 if base_ch == "b" else _MAX_INT_DIGITS * 2
        if len(digits) > max_len:
            raise ValueError("YAML integer exceeds digit bound")
        val = loader.construct_yaml_int(node)
        if len(str(abs(val))) > _MAX_INT_DIGITS:
            raise ValueError("YAML integer exceeds digit bound")
        return val
    if _YAML_DEC_INT_RE.fullmatch(raw) is not None:
        digits = raw.lstrip("+-").replace("_", "")
        if len(digits) > _MAX_INT_DIGITS:
            raise ValueError("YAML integer exceeds digit bound")
    return loader.construct_yaml_int(node)


def _strict_yaml_float(loader: _StrictSafeLoader, node: yaml.ScalarNode) -> float:
    raw = node.value
    m = _YAML_FLOAT_EXP_RE.search(raw)
    if m is not None:
        exp_digits = m.group(1).replace("_", "").lstrip("+-0")
        if len(exp_digits) > 3 or (exp_digits and int(exp_digits) > _MAX_FLOAT_EXP):
            raise ValueError("YAML float exponent out of bounds")
    val = loader.construct_yaml_float(node)
    if type(val) is not float or not math.isfinite(val):
        raise ValueError("non-finite YAML float")
    return val


def _strict_yaml_mapping(
    loader: _StrictSafeLoader,
    node: yaml.MappingNode,
    deep: bool = False,
) -> dict[Any, Any]:
    if type(node) is not yaml.MappingNode:
        raise ValueError("expected YAML mapping node")
    mapping: dict[Any, Any] = {}
    seen_typed: set[tuple[type[Any], Any]] = set()
    for key_node, value_node in node.value:
        if key_node.tag == "tag:yaml.org,2002:merge" or (
            isinstance(key_node, yaml.ScalarNode) and key_node.style is None and key_node.value == "<<"
        ):
            raise ValueError("YAML merge keys are disallowed")
        if not isinstance(key_node, yaml.ScalarNode):
            raise ValueError("non-scalar YAML mapping key is disallowed")
        key = loader.construct_object(key_node, deep=deep)
        if type(key) not in (str, int, float, bool, type(None)):
            raise ValueError("unsupported YAML mapping key type")
        typed_key = (type(key), key)
        if typed_key in seen_typed or key in mapping:
            raise ValueError("duplicate or coerced YAML mapping key")
        seen_typed.add(typed_key)
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_StrictSafeLoader.add_constructor("tag:yaml.org,2002:int", _strict_yaml_int)
_StrictSafeLoader.add_constructor("tag:yaml.org,2002:float", _strict_yaml_float)
_StrictSafeLoader.add_constructor("tag:yaml.org,2002:map", _strict_yaml_mapping)


def _preparse_yaml_strict(text: str) -> None:
    """Iterative YAML event gate rejecting anchors, aliases, merges, extra docs, and bombs."""
    if type(text) is not str:
        raise ValueError("YAML source must be a string")
    if len(text) > _MAX_YAML_BYTES:
        raise ValueError("YAML exceeds byte bound")
    if _RAW_SURROGATE_RE.search(text) is not None:
        raise ValueError("raw UTF-16 surrogate in YAML")
    if _has_forbidden_doc_ctrl(text, allow_ws_controls=True):
        raise ValueError("forbidden control character in YAML")
    if len(text.encode("utf-8", errors="strict")) > _MAX_YAML_BYTES:
        raise ValueError("YAML exceeds UTF-8 byte bound")

    depth = 0
    nodes = 0
    docs = 0
    for event in yaml.parse(text, Loader=_StrictSafeLoader):
        if type(event) is yaml.DocumentStartEvent:
            docs += 1
            if docs > 1:
                raise ValueError("multi-document YAML stream is disallowed")
        elif type(event) is yaml.AliasEvent:
            raise ValueError("YAML aliases are disallowed")
        elif type(event) in (yaml.SequenceStartEvent, yaml.MappingStartEvent):
            if getattr(event, "anchor", None) is not None:
                raise ValueError("YAML anchors are disallowed")
            if getattr(event, "tag", None) not in _ALLOWED_YAML_TAGS:
                raise ValueError("disallowed YAML tag")
            depth += 1
            nodes += 1
            if depth > _MAX_DEPTH:
                raise ValueError("YAML exceeds nesting depth bound")
            if nodes > _MAX_NODES:
                raise ValueError("YAML exceeds node bound")
        elif type(event) in (yaml.SequenceEndEvent, yaml.MappingEndEvent):
            depth = max(0, depth - 1)
        elif type(event) is yaml.ScalarEvent:
            if getattr(event, "anchor", None) is not None:
                raise ValueError("YAML anchors are disallowed")
            if getattr(event, "tag", None) not in _ALLOWED_YAML_TAGS:
                raise ValueError("disallowed YAML tag")
            nodes += 1
            if nodes > _MAX_NODES:
                raise ValueError("YAML exceeds node bound")


def _parse_yaml(text: str) -> dict[str, Any]:
    _preparse_yaml_strict(text)
    data = yaml.load(text, Loader=_StrictSafeLoader)
    return data if type(data) is dict else {}


def _load_yaml(path: Path) -> dict[str, Any]:
    return _parse_yaml(_safe_read_text(path, max_bytes=_MAX_YAML_BYTES, optional=False))


def _host(url: Any) -> str:
    if type(url) is not str or not url or _has_forbidden_ctrl(url):
        return ""
    try:
        return urlparse(url).hostname or ""
    except ValueError:
        return ""


def _litellm_vendor(model: str, host: str) -> str:
    model = model or ""
    if model.startswith("clinepass/"):
        return "clinepass"
    if model.startswith("gemini/"):
        return "gemini"
    if "grok" in model:
        return "xai-oauth"
    if host == "opencode.ai":
        return "opencode-go"
    if model.startswith("openai/") and host == "opencode.ai":
        return "opencode-go"
    return host or model.split("/", 1)[0] or "unknown"


def _one_cycle(graph: dict[str, list[str]]) -> list[str]:
    """Iterative DFS returning one cycle path, or [] when acyclic."""
    color: dict[str, int] = {}
    for start in list(graph):
        if color.get(start, 0) != 0:
            continue
        color[start] = 1
        stack: list[tuple[str, int]] = [(start, 0)]
        path: list[str] = [start]
        path_index: dict[str, int] = {start: 0}
        while stack:
            node, idx = stack[-1]
            neighbors = graph.get(node, [])
            if idx < len(neighbors):
                stack[-1] = (node, idx + 1)
                nxt = neighbors[idx]
                state = color.get(nxt, 0)
                if state == 1:
                    return [*path[path_index[nxt] :], nxt]
                if state == 0:
                    color[nxt] = 1
                    path_index[nxt] = len(path)
                    path.append(nxt)
                    stack.append((nxt, 0))
            else:
                stack.pop()
                path.pop()
                del path_index[node]
                color[node] = 2
    return []


def _same_vendor_pairs(hops: list[tuple[str, str]]) -> list[str]:
    bad = []
    for (v1, n1), (v2, n2) in zip(hops, hops[1:], strict=False):
        if v1 and v1 == v2:
            bad.append(f"{v1}/{n1} -> {v2}/{n2}")
    return bad


def _ssh_argv(host: str, *remote_cmd: str) -> list[str]:
    return ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "--", host, *remote_cmd]


def _validate_ssh_host(host: Any) -> str:
    if type(host) is not str or not host or _has_forbidden_ctrl(host):
        raise ValueError(f"unsafe SSH host {_sanitize_diagnostic(repr(host))}")
    if ".." in host or not _SAFE_HOST_RE.fullmatch(host):
        raise ValueError(f"unsafe SSH host {_sanitize_diagnostic(repr(host))}")
    return host


def _ssh_read_text(host: str, rel_path: str, *, required: bool = True, max_bytes: int = _MAX_JSON_BYTES) -> str:
    host = _validate_ssh_host(host)
    if (
        type(rel_path) is not str
        or not rel_path
        or rel_path.startswith(("/", "-"))
        or _has_forbidden_ctrl(rel_path)
        or ".." in rel_path.split("/")
    ):
        raise ValueError("unsafe remote relative path")
    try:
        rc, out_text, err_text = _run_bounded_subprocess(
            _ssh_argv(host, "cat", "--", shlex.quote(rel_path)),
            timeout=_SSH_TIMEOUT_S,
            max_stdout_bytes=max_bytes,
            max_stderr_bytes=_MAX_STDERR_BYTES,
        )
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        detail = _sanitize_diagnostic(str(exc))[:200]
        raise OSError(None, f"ssh read failed for {host}:{rel_path}: {detail}", f"{host}:{rel_path}") from exc
    if rc == 0:
        if "\x00" in out_text:
            raise ValueError(f"NUL byte in remote {rel_path}")
        return out_text
    if not required and rc != 255:
        return ""
    sanitized_err = _sanitize_diagnostic(err_text)
    err_lines = [ln.strip() for ln in _split_lf_lines(sanitized_err) if ln.strip()]
    detail = err_lines[0][:200] if err_lines else f"exit {rc}"
    raise OSError(None, f"ssh cat failed ({detail})", f"{host}:{rel_path}")


def _launchd_loaded(label: str, host: str | None = None) -> bool | None:
    """Whether `launchctl list` names LABEL. False on a host with no launchctl; None when it could not answer."""
    if type(label) is not str or not label or _has_forbidden_ctrl(label):
        return None
    if host is not None:
        host = _validate_ssh_host(host)
    argv = _ssh_argv(host, "launchctl", "list") if host else ["launchctl", "list"]
    try:
        rc, out_text, _err_text = _run_bounded_subprocess(
            argv,
            timeout=_SSH_TIMEOUT_S if host else _LAUNCHCTL_TIMEOUT_S,
            max_stdout_bytes=_MAX_LAUNCHCTL_BYTES,
            max_stderr_bytes=_MAX_STDERR_BYTES,
        )
    except FileNotFoundError:
        return False
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None
    if rc != 0:
        return None
    return any(line.split()[-1:] == [label] for line in _split_lf_lines(out_text.replace("\r\n", "\n").replace("\r", "\n")))


def _switch_refuses(text: str | None = None, switch_path: Path | None = None) -> bool:
    if text is None:
        path = switch_path if switch_path is not None else (_validated_home() / ".hermes/scripts/ai-model-switch.py")
        text = _safe_read_text(path, max_bytes=_MAX_SWITCH_BYTES, optional=True)
    elif type(text) is not str:
        raise ValueError("switch source must be a string")
    return "refuses to write" in text and "os.replace" not in text.split("def write_config", 1)[-1].split("def main", 1)[0]


def _resolve_paths(
    hermes_home_arg: str | None,
    litellm_arg: str | None,
) -> tuple[Path, Path, Path, Path]:
    if hermes_home_arg is not None:
        hermes_home = Path(_validate_path_str(hermes_home_arg, label="--hermes-home"))
    else:
        env_hermes = os.environ.get("HERMES_HOME")
        if env_hermes:
            hermes_home = Path(_validate_path_str(env_hermes, label="HERMES_HOME"))
        else:
            hermes_home = _validated_home() / ".hermes"

    if litellm_arg is not None:
        litellm_path = Path(_validate_path_str(litellm_arg, label="--litellm-config"))
    else:
        env_litellm = os.environ.get("LITELLM_CONFIG")
        if env_litellm:
            litellm_path = Path(_validate_path_str(env_litellm, label="LITELLM_CONFIG"))
        else:
            litellm_path = _validated_home() / ".litellm/config.yaml"

    return (
        hermes_home / "config.yaml",
        hermes_home / "cron/jobs.json",
        litellm_path,
        hermes_home / "scripts/ai-model-switch.py",
    )


def _emit(line: str) -> None:
    print(_sanitize_diagnostic(line))


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="chains-check.py", description=(__doc__ or "").split("\n", 1)[0])
    ap.add_argument(
        "--hermes-home",
        default=None,
        help="path to the Hermes home directory (default: $HERMES_HOME or ~/.hermes)",
    )
    ap.add_argument(
        "--litellm-config",
        default=None,
        help="path to LiteLLM config.yaml (default: $LITELLM_CONFIG or ~/.litellm/config.yaml)",
    )
    ap.add_argument(
        "--hermes-host",
        default=None,
        help="SSH host running Hermes (default: $HERMES_HOST; reads ~/.hermes and ~/.litellm over SSH)",
    )
    return ap


def _scalar_str(val: Any) -> str:
    if val is None:
        return ""
    if type(val) is str:
        return val
    return str(val)


def main(argv: list[str] | None = None) -> int:
    ap = _build_parser()
    args = ap.parse_args(argv)

    remote_host = args.hermes_host if args.hermes_host is not None else os.environ.get("HERMES_HOST")
    if remote_host is not None:
        try:
            remote_host = _validate_ssh_host(remote_host)
        except ValueError as exc:
            ap.error(_sanitize_diagnostic(str(exc)))

    violations: list[str] = []
    local_override = False
    if remote_host is not None:
        hermes_text = _ssh_read_text(remote_host, ".hermes/config.yaml", required=True, max_bytes=_MAX_YAML_BYTES)
        jobs_text = _ssh_read_text(remote_host, ".hermes/cron/jobs.json", required=True, max_bytes=_MAX_JSON_BYTES)
        litellm_text = _ssh_read_text(remote_host, ".litellm/config.yaml", required=True, max_bytes=_MAX_YAML_BYTES)
        switch_text: str | None = _ssh_read_text(
            remote_host,
            ".hermes/scripts/ai-model-switch.py",
            required=False,
            max_bytes=_MAX_SWITCH_BYTES,
        )
        hermes = _parse_yaml(hermes_text)
        jobs_doc = _parse_json(jobs_text)
        litellm = _parse_yaml(litellm_text)
        switch_path: Path | None = None
    else:
        local_override = args.hermes_home is not None or bool(os.environ.get("HERMES_HOME"))
        hermes_cfg, jobs_path, litellm_path, switch_path = _resolve_paths(args.hermes_home, args.litellm_config)
        hermes = _load_yaml(hermes_cfg)
        jobs_doc = _parse_json(_safe_read_text(jobs_path, max_bytes=_MAX_JSON_BYTES, optional=False))
        litellm = _load_yaml(litellm_path)
        switch_text = None

    model_raw = hermes.get("model")
    model: dict[str, Any] = model_raw if type(model_raw) is dict else {}
    primary = (_scalar_str(model.get("provider")), _scalar_str(model.get("default")))
    raw_fb = hermes.get("fallback_providers")
    fallbacks = [
        (_scalar_str(item.get("provider")), _scalar_str(item.get("model")))
        for item in (raw_fb if type(raw_fb) is list else [])
        if type(item) is dict
    ]
    hermes_hops = [primary, *fallbacks]
    _emit("a. Hermes interactive")
    for i, (vendor, name) in enumerate(hermes_hops):
        label = "primary" if i == 0 else f"fallback {i}"
        _emit(f"  {label}: {vendor} / {name}")
    for pair in _same_vendor_pairs(hermes_hops):
        violations.append(f"hermes same-vendor pair: {pair}")
    seen: set[tuple[str, str]] = set()
    for vendor, name in hermes_hops:
        key = (vendor, name)
        if key in seen:
            violations.append(f"hermes cycle: {vendor} / {name}")
        seen.add(key)

    raw_jobs = jobs_doc.get("jobs") if type(jobs_doc) is dict else jobs_doc
    jobs = [job for job in raw_jobs if type(job) is dict] if type(raw_jobs) is list else []
    script_pins = [
        job.get("name")
        for job in jobs
        if job.get("no_agent") and (job.get("model") or job.get("provider"))
    ]
    agent_pins = [
        f"{job.get('name')}: {job.get('provider')} / {job.get('model')}"
        for job in jobs
        if not job.get("no_agent") and (job.get("model") or job.get("provider"))
    ]
    _emit("b. Cron pins that still name a model")
    _emit(f"  no_agent with a model id: {len(script_pins)}")
    for name in agent_pins:
        _emit(f"  agent: {name}")
    if script_pins:
        violations.append(f"no_agent jobs still store a model pin: {len(script_pins)}")

    moa_raw = hermes.get("moa")
    moa: dict[str, Any] = moa_raw if type(moa_raw) is dict else {}
    presets_raw = moa.get("presets")
    presets: dict[str, Any] = presets_raw if type(presets_raw) is dict else {}
    enabled_presets = [
        name
        for name, preset in presets.items()
        if type(preset) is dict and preset.get("enabled", True) is not False
    ]
    moa_on = primary[0] == "moa" or bool(enabled_presets) or moa.get("enabled") is True
    default_preset = _scalar_str(moa.get("default_preset"))
    _emit("c. MoA")
    _emit(f"  provider is moa: {primary[0] == 'moa'}")
    _emit(f"  enabled presets: {enabled_presets or 'none'}")
    _emit(f"  default_preset: {default_preset or '(empty)'} exists={default_preset in presets}")
    if moa_on and default_preset not in presets:
        violations.append(f"MoA is on and default_preset {default_preset!r} does not exist")

    aliases: dict[str, tuple[str, str]] = {}
    raw_model_list = litellm.get("model_list")
    for item in raw_model_list if type(raw_model_list) is list else []:
        if type(item) is not dict:
            continue
        params_raw = item.get("litellm_params")
        params: dict[str, Any] = params_raw if type(params_raw) is dict else {}
        name = _scalar_str(item.get("model_name"))
        model_id = _scalar_str(params.get("model"))
        aliases[name] = (_litellm_vendor(model_id, _host(params.get("api_base"))), model_id)
    graph: dict[str, list[str]] = {}
    _emit("d. LiteLLM fallbacks")
    router = litellm.get("router_settings")
    fallback_entries = router.get("fallbacks") if type(router) is dict else None
    for entry in fallback_entries if type(fallback_entries) is list else []:
        if type(entry) is not dict or len(entry) != 1:
            continue
        alias, hops = next(iter(entry.items()))
        hop_names = [_scalar_str(h) for h in (hops if type(hops) is list else [])]
        graph[_scalar_str(alias)] = hop_names
        _emit(f"  {alias} -> {', '.join(hop_names)}")
        resolved = [aliases.get(h, ("unknown", h)) for h in hop_names]
        for pair in _same_vendor_pairs(resolved):
            violations.append(f"litellm same-vendor pair: {pair}")
    cycle = _one_cycle(graph)
    if cycle:
        violations.append("litellm cycle: " + " -> ".join(cycle))

    refuses = _switch_refuses(text=switch_text, switch_path=switch_path)
    _emit("f. Second writer")
    if local_override:
        _emit(
            "  ai-model-switch loaded: unknown "
            "(local --hermes-home/HERMES_HOME override; launchd not queried — use --hermes-host to check the Hermes host)"
        )
    else:
        loaded = _launchd_loaded("com.djbclark.ai-model-switch", host=remote_host)
        _emit(f"  ai-model-switch loaded: {'unknown' if loaded is None else loaded}")
        if loaded:
            violations.append("ai-model-switch is loaded in launchd")
        elif loaded is None:
            violations.append("`launchctl list` failed: whether ai-model-switch is loaded is unknown")
    _emit(f"  write_config refuses: {refuses}")
    if not refuses:
        violations.append("ai-model-switch write_config can still write the Hermes chain")

    _emit("g. Violations")
    unique: list[str] = []
    for item in violations:
        if item not in unique:
            unique.append(item)
    if not unique:
        _emit("  none")
        return 0
    for i, item in enumerate(unique, 1):
        _emit(f"  {i}. {item}")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except OSError as exc:  # a missing ~/.hermes/config.yaml, cron/jobs.json or ~/.litellm/config.yaml: a report, not a traceback
        hint = (
            " (Hermes runs on the Hermes host only; set HERMES_HOME / --hermes-home or pass --hermes-host <host> / HERMES_HOST)"
            if isinstance(exc, FileNotFoundError)
            else ""
        )
        filename = _sanitize_diagnostic(exc.filename or "a chain source")
        reason = _sanitize_diagnostic(exc.strerror or str(exc))
        print(f"chains-check: cannot read {filename}: {reason}{hint}", file=sys.stderr)
        sys.exit(1)
    except (yaml.YAMLError, ValueError) as exc:
        detail = _sanitize_diagnostic(str(exc))[:160]
        print(f"chains-check: a chain source does not parse ({exc.__class__.__name__}: {detail})", file=sys.stderr)
        sys.exit(1)
