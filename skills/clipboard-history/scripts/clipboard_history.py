#!/usr/bin/env python3
"""Read-only macOS CopyClip and OctoClip clipboard history lookup and safe single-entry recovery.

Design guarantees:
- Strictly read-only access to CopyClip (`copyclip.sqlite`) and OctoClip (`clips.db` + `.clipbundle`).
- Never reads OctoClip's `secrets/` directory (enforced by ID validation and resolved path containment).
- `list` and `find` emit metadata ONLY (timestamps, source app, byte size, `looks_secret` boolean)
  and NEVER print clipboard text into transcripts. `find` unconditionally skips `looks_secret` entries
  so search cannot be used as a character-by-character match oracle.
- `get` fetches one explicitly selected entry and refuses known secret shapes, password-manager
  entries, and concealed pasteboard items (exit 3, empty stdout; heuristic guard, not a guarantee).
- `restore --to-clipboard` pipes text through `~/ops/site-private-djbclark/bin/clip` (or `pbcopy`;
  note `bin/clip` trims trailing newlines) without echoing it to stdout; `restore --to-file` writes
  exact UTF-8 bytes atomically with mode 0600 and refuses to clobber existing files without `--force`.
"""
from __future__ import annotations

import argparse
import datetime
import errno
import json
import math
import os
import re
import selectors
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

COREDATA_EPOCH_OFFSET = 978307200  # 2001-01-01T00:00:00Z
MAX_LIMIT = 100
MAX_SCAN_LIMIT = 2000
MAX_READ_BYTES = 2_000_000
MAX_SUMMARY_BYTES = 512_000
MAX_JSON_BYTES = 512_000
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 10_000
MAX_JSON_SCALAR_CHARS = 1024
MAX_SANITIZE_INPUT_CHARS = 200_000
MAX_DIAG_LEN = 240
CLIP_SUBPROCESS_TIMEOUT = 15.0
MAX_SUBPROCESS_OUTPUT_BYTES = 65_536
DEFAULT_GET_MAX_BYTES = 65_536

COPYCLIP_ID_RE = re.compile(r"^[1-9][0-9]{0,18}$")
OCTOCLIP_ID_RE = re.compile(r"^[0-9a-fA-F-]{8,128}$")
OCTOCLIP_ITEM_ID_RE = re.compile(r"^[0-9a-fA-F]{16,128}$")

_REDACTED = "<REDACTED>"
_BAD_ENV_CATS = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_SAFE_ENV_ALLOWLIST = (
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "USER",
    "LOGNAME",
    "TERM",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR",
)

# Prebuilt ASCII translation tables for fast O(N) control stripping.
_ASCII_CTRL_DROP = {
    c: None
    for c in range(0x20)
    if c not in (0x09, 0x0A, 0x0B, 0x0C, 0x0D)
}
_ASCII_CTRL_DROP[0x7F] = None
_ASCII_CTRL_KEEP_NL = {**_ASCII_CTRL_DROP, 0x0B: " ", 0x0C: " ", 0x0D: " "}
_ASCII_CTRL_FLATTEN = {**_ASCII_CTRL_KEEP_NL, 0x09: " ", 0x0A: " "}

_ANSI_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\|$)"
    r"|\x1b[PX^_][^\x1b]*(?:\x1b\\|$)"
    r"|\x1b[@-Z\\-_]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x9d[^\x07\x9c\x1b]*(?:\x07|\x9c|\x1b\\|$)"
)
_PEM_BEGIN_HDR_RE = re.compile(r"(?i)-----BEGIN[ \t]+([A-Z0-9 ]{1,64})-----")
_PEM_END_HDR_RE = re.compile(r"(?i)-----END[ \t]+[A-Z0-9 ]{1,64}-----")
_PEM_TRUNC_RE = re.compile(r"(?i)-----BEGIN[ \t]+[A-Z0-9 ]{0,40}(?:PRIVATE|ENCRYPTED|SECRET)[ \t]+KEY")
_HEADER_KEY_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(?P<q>\\\"|\"|')?"
    r"(?P<name>"
    r"(?:proxy-)?authorization"
    r"|(?:set-)?cookie"
    r"|auth"
    r"|private[_-]token"
    r"|api[_-]?key"
    r"|access[_-]?token"
    r"|refresh[_-]?token"
    r"|auth[_-]?token"
    r"|client[_-]?secret"
    r"|session[_-]?(?:token|id)"
    r"|password|passwd|secret|token|bearer"
    r"|x-[a-z0-9-]{0,40}(?:key|token|secret|auth|signature|password|credential|session)"
    r")"
    r"(?P=q)?"
    r"[ \t]*:[ \t]*"
)
_NEXT_HDR_BOUNDARY_RE = re.compile(r"[ \t]+(?=[A-Za-z][A-Za-z0-9_-]{0,40}:(?:[ \t]|$))")
_AUTH_SCHEME_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(?P<scheme>bearer|basic|negotiate|ntlm|oauth|dpop)(?P<sep>(?:[ \t]|\n[ \t])+)"
)
_AUTH_KV_SCHEME_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(?P<scheme>digest|hawk|aws4-hmac-sha256)(?P<sep>[ \t]+)"
)
_AUTH_TOKEN_STOP_RE = re.compile(r"[ \t\n\r,;}\"'\\]")
_AUTH_KV_PAIR_RE = re.compile(r"[A-Za-z0-9_-]{1,32}[ \t]*=")
_CLI_FLAG_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])--?"
    r"(?:api[_-]?key|access[_-]?(?:key|token)|secret[_-]?key|private[_-]?(?:key|token)"
    r"|auth[_-]?token|bearer[_-]?token|refresh[_-]?token|id[_-]?token|session[_-]?(?:token|id)"
    r"|client[_-]?secret|signing[_-]?(?:secret|key)|webhook[_-]?secret"
    r"|x[_-](?:api[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|session[_-]?token"
    r"|csrf[_-]?token|xsrf[_-]?token|goog[_-]?api[_-]?key)"
    r"|password|passwd|pwd|secret|token|apikey|bearer|cookie|authorization|credential|credentials|pat)"
    r"[ \t]+"
)
_SLACK_WEBHOOK_RE = re.compile(
    r"(?i)(hooks\.slack\.com" + r"/services/)" + r"[^\s\"'<>)\]};,?#]+"
)
_EQ_OP_RE = re.compile(r"(?i)=|%253d|%3d")
_KEY_DELIM_RE = re.compile(
    r"(?i)%25(?:23|3f|26|3b|20|2f|22|27|2c|3a|0a|0d|09|28|29|5b|5d|7b|7d|5c|3c|3e|7c|2b)"
    r"|%(?:23|3f|26|3b|20|2f|22|27|2c|3a|0a|0d|09|28|29|5b|5d|7b|7d|5c|3c|3e|7c|2b)"
    r"|[ \t\n\r\"'\\?&#;,/<>()\[\]{}:|+]"
)
_VAL_DELIM_OPEN_PAREN_RE = re.compile(r"(?i)%25(?:23|3f|26|3b)|%(?:23|3f|26|3b)|[ \t\n\r&#;,\\}\"')]")
_VAL_DELIM_NO_PAREN_RE = re.compile(r"(?i)%25(?:23|3f|26|3b)|%(?:23|3f|26|3b)|[ \t\n\r&#;,\\}\"']")
_VAL_DELIM_MATRIX_RE = re.compile(r"(?i)%25(?:23|3f|26|3b|2f)|%(?:23|3f|26|3b|2f)|[ \t\n\r&#;,/\\}\"']")
_ENC_COLON_RE = re.compile(r"(?i)%253a|%3a|:")
_ENC1_SEP_RE = re.compile(r"(?i)%2f%2f")
_ENC2_SEP_RE = re.compile(r"(?i)%252f%252f")
_ENC_AUTH_TOKEN_RE = re.compile(
    r"(?i)\[REDACTED\]|<REDACTED>"
    r"|%252f%252f|%2f%2f|//"
    r"|%2540|%40|@"
    r"|%252f|%2f|/"
    r"|%253a|%3a|:"
    r"|%25(?:23|3f|26|3b|20|09|0a|0d|22|27)|%(?:23|3f|26|3b|20|09|0a|0d|22|27)"
    r"|[ \t\n\r\"'\\<>\[\](),;?#]"
)
_ENC_PREV_TOKENS = frozenset(
    {
        "%3a",
        "%3d",
        "%22",
        "%27",
        "%28",
        "%5b",
        "%3c",
        "%2c",
        "%3b",
        "%3f",
        "%26",
        "%20",
        "%09",
        "%0a",
        "%0d",
        "%253a",
        "%253d",
        "%2522",
        "%2527",
        "%2528",
        "%255b",
        "%253c",
        "%252c",
        "%253b",
        "%253f",
        "%2526",
        "%2520",
        "%2509",
        "%250a",
        "%250d",
    }
)
_UPPER_CODE_RE = re.compile(r"[A-Z_]{2,16}")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_URL_PARAM_DELIMS = frozenset(
    {"?", "&", "#", ";", "%23", "%2523", "%3f", "%253f", "%26", "%2526", "%3b", "%253b"}
)
_MATRIX_DELIMS = frozenset({";", "%3b", "%253b"})
_URL_AUTHORITY_PREVS = frozenset({":", "=", '"', "'", "(", "[", "<", ",", ";", "?", "&", " ", "\t", "\n"})
_AT_LEFT_DELIMS = frozenset({" ", "\t", "\n", "\r", '"', "'", "\\", "/", "<", ">", "(", ")", "[", "]", ",", ";", "?", "&", "="})
_URL_AUTH_STOP = frozenset({"/", "?", "#", " ", "\t", "\n", "\r", '"', "'", "\\", "<", ">", "[", "]", ")", "(", ",", ";"})
_REDACTED_MARKERS = frozenset({_REDACTED, "[REDACTED]", "[[REDACTED]]"})
_SENSITIVE_EXACT_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pass",
        "pwd",
        "secret",
        "token",
        "auth",
        "authorization",
        "apikey",
        "api_key",
        "access_key",
        "secret_key",
        "private_key",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "bearer_token",
        "session_token",
        "client_secret",
        "signing_secret",
        "signing_key",
        "master_key",
        "encryption_key",
        "credential",
        "credentials",
        "cookie",
        "set_cookie",
        "jsessionid",
        "phpsessid",
        "asp_net_sessionid",
        "aspsessionid",
        "sessionid",
        "session_id",
        "session",
        "sess",
        "sid",
        "csrf",
        "csrftoken",
        "csrf_token",
        "xsrf",
        "xsrf_token",
        "xsrftoken",
        "nonce",
        "signature",
        "hmac",
        "x_amz_signature",
        "x_amz_credential",
        "x_amz_security_token",
        "awsaccesskeyid",
        "aws_access_key_id",
        "aws_secret_access_key",
        "aws_session_token",
        "x_api_key",
        "x_auth_token",
        "x_access_token",
        "x_refresh_token",
        "x_session_token",
        "x_goog_api_key",
        "x_csrf_token",
        "x_xsrf_token",
        "private_token",
        "gitleaks_license",
        "oauth_token",
        "oauth_verifier",
        "oauth_signature",
        "jwt",
        "assertion",
        "id_token_hint",
        "pin",
        "otp",
        "totp",
        "webhook_secret",
        "pat",
        "sas",
        "bearer",
        "oauth_code",
        "auth_code",
        "authorization_code",
        "access_code",
        "device_code",
        "verification_code",
        "reset_code",
        "recovery_code",
        "secret_code",
        "invite_code",
        "otp_code",
        "passcode",
        "mfa_code",
        "id_code",
        "code_verifier",
        "client_code",
    }
)
_SENSITIVE_URL_ONLY_KEYS = frozenset({"key", "sig", "code", "basic", "sv", "se", "sp", "sr"})
_SENSITIVE_SUFFIXES = (
    "_password",
    "_passwd",
    "_secret",
    "_token",
    "_api_key",
    "_apikey",
    "_access_key",
    "_secret_key",
    "_private_key",
    "_session_id",
    "_sessionid",
    "_jsessionid",
    "_signature",
    "_credential",
    "_credentials",
    "_auth",
    "_license",
    "_key",
)

# Password manager apps and concealed pasteboard markers always count as secret.
_PASSWORD_MANAGER_APP_TOKENS = (
    "1password",
    "onepassword",
    "bitwarden",
    "keychain",
    "keepass",
    "lastpass",
    "dashlane",
    "enpass",
    "proton pass",
    "protonpass",
    "nordpass",
    "roboform",
    "apple passwords",
    "com.apple.passwords",
    "com.agilebits.onepassword",
    "com.bitwarden",
    "org.keepassxc",
)
_CONCEALED_PASTEBOARD_TYPES = frozenset(
    {
        "org.nspasteboard.ConcealedType",
        "org.nspasteboard.TransientType",
        "org.nspasteboard.AutoGeneratedType",
        "com.agilebits.onepassword",
        "com.agilebits.onepassword7",
    }
)

_TOKEN_PREFIX_PAT = (
    r"(?<![A-Za-z0-9_-])(?:"
    r"gh[pousr]_[A-Za-z0-9_]{12,}"
    r"|github_" + r"pat_[A-Za-z0-9_]{12,}"
    r"|glpat-[A-Za-z0-9_-]{12,}"
    r"|sk-[A-Za-z0-9_-]{12,}"
    r"|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9_-]{8,}"
    r"|whsec_[A-Za-z0-9_-]{12,}"
    r"|GOCSPX-[A-Za-z0-9_-]{12,}"
    r"|hf_[A-Za-z0-9]{16,}"
    r"|npm_[A-Za-z0-9]{16,}"
    r"|csp_(?:live|test)_[A-Za-z0-9_-]{8,}"
    r"|xox[bpears]-[A-Za-z0-9-]{10,}"
    r"|xapp-[A-Za-z0-9-]{10,}"
    r"|pypi-[A-Za-z0-9_-]{16,}"
    r"|SG\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}"
    r"|sbp_[A-Za-z0-9]{16,}"
    r"|dop_v1_[A-Za-z0-9]{16,}"
    r"|lin_api_[A-Za-z0-9]{16,}"
    r"|shp(?:at|ca|pa)_[A-Za-z0-9]{16,}"
    r"|xa" + r"i-[A-Za-z0-9_-]{12,}"
    r"|ya" + r"29\.[A-Za-z0-9._-]{12,}"
    r"|[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{5,10}\.[A-Za-z0-9_-]{20,}"
    r")"
)
_AWS_KEY_ID_PAT = r"\b(?:" + "AK" + "IA|" + "AS" + r"IA)[0-9A-Z]{16}\b"
_GCP_KEY_PAT = r"\bAI" + r"za[0-9A-Za-z_-]{30,}\b"
_JWT_PAT = r"\bey" + r"J[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
_PEM_MARKER_PAT = r"-----BEGIN [A-Z0-9 ]*PRIVATE " + r"KEY-----"

# Heuristic secret detectors for `looks_secret()` (never prints the matched text).
_SECRET_PATTERNS = (
    re.compile(_PEM_MARKER_PAT),
    re.compile(_TOKEN_PREFIX_PAT),
    re.compile(_AWS_KEY_ID_PAT),
    re.compile(_GCP_KEY_PAT),
    re.compile(r"(?i)\b(?:bearer|basic)[ \t]+[A-Za-z0-9._~+/=-]{12,}"),
    re.compile(r"(?i)\b(?:digest|hawk)[ \t]+[A-Za-z0-9_-]{1,32}[ \t]*="),
    re.compile(r"://[^/\s:@]+:[^@\s/]+@"),
    re.compile(
        r"(?i)(?<![A-Za-z0-9_-])(?:"
        r"[A-Za-z0-9_-]*(?:api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|"
        r"auth[_-]?token|bearer[_-]?token|client[_-]?secret|session[_-]?token|"
        r"refresh[_-]?token|gitleaks[_-]?license|password|passwd|secret|token)"
        r"|pass|pwd"
        r")[\"']?[ \t]*[:=][ \t]*[\"']?[A-Za-z0-9._~+/!@#$%^&*-]{6,}"
    ),
    re.compile(_JWT_PAT),
)
_DIAG_TOKEN_RE = re.compile(
    f"(?:{_TOKEN_PREFIX_PAT})|(?:{_AWS_KEY_ID_PAT})|(?:{_GCP_KEY_PAT})|(?:{_JWT_PAT})"
)
_URL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_HEX_SECRET_RE = re.compile(r"^[0-9a-fA-F]{32,128}$")
_AWS_SECRET_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{40}$")
_PRINTABLE_TOKEN_RE = re.compile(r"^[\x21-\x7e]{12,512}$")
_BENIGN_PUNCT = frozenset(".-_/")


def _has_bad_control_chars(value: str) -> bool:
    if value.isascii():
        return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
    return any(unicodedata.category(ch) in _BAD_ENV_CATS for ch in value)


def _strip_ansi_and_controls(text: str, *, flatten_ws: bool = False) -> str:
    if "\x1b" in text or "\x9b" in text or "\x9d" in text:
        text = _ANSI_RE.sub("", text)
    if "\r\n" in text:
        text = text.replace("\r\n", "\n")
    if text.isascii():
        return text.translate(_ASCII_CTRL_FLATTEN if flatten_ws else _ASCII_CTRL_KEEP_NL)
    out: List[str] = []
    for ch in text:
        if ch == "\n":
            out.append(" " if flatten_ws else ch)
            continue
        if ch == "\t":
            out.append(" " if flatten_ws else ch)
            continue
        if ch in ("\r", "\x0b", "\x0c"):
            out.append(" ")
            continue
        cat = unicodedata.category(ch)
        if cat in ("Zl", "Zp") or ch == "\x85":
            out.append(" ")
            continue
        if cat in ("Cc", "Cf", "Cs"):
            continue
        out.append(ch)
    return "".join(out)


def _unquote_bounded(value: str, *, rounds: int = 3) -> str:
    cur = value
    for _ in range(rounds):
        if "%" not in cur:
            break
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _scan_quoted_end(text: str, start: int, opener: str) -> Tuple[int, bool]:
    n = len(text)
    olen = len(opener)
    j = start + olen
    if opener == '\\"':
        while j < n:
            ch = text[j]
            if ch == "\n":
                return j, False
            if ch == "\\":
                if text[j : j + 4] == '\\\\\\"':
                    j += 4
                    continue
                if text[j : j + 2] == "\\\\":
                    j += 2
                    continue
                if text[j : j + 2] == '\\"':
                    return j + 2, True
                j += 2
                continue
            j += 1
        return n, False
    while j < n:
        ch = text[j]
        if ch == "\n":
            return j, False
        if ch == "\\":
            j += 2
            continue
        if ch == opener:
            return j + 1, True
        j += 1
    return n, False


def _is_after_quote_boundary(text: str, pos: int, *, url_mode: bool = False) -> bool:
    n = len(text)
    j = pos
    while j < n and text[j] in (" ", "\t"):
        j += 1
    if j >= n:
        return True
    ch = text[j]
    if ch in ("\n", ",", "}", "]", ";"):
        return True
    if url_mode and ch in ("&", "#", ")"):
        return True
    return False


def _redact_pem(text: str) -> str:
    if "-----BEGIN" not in text and "-----begin" not in text:
        return text
    n = len(text)
    pos = 0
    parts: List[str] = []
    # Find case-insensitively without regex backtracking across repeated prefixes.
    low = text.lower()
    while pos < n:
        found = low.find("-----begin", pos)
        if found == -1:
            parts.append(text[pos:])
            break
        parts.append(text[pos:found])
        m = _PEM_BEGIN_HDR_RE.match(text, found)
        if m is not None:
            label = m.group(1).upper().strip()
            is_sensitive = (
                "PRIVATE" in label
                or "ENCRYPTED" in label
                or "PGP" in label
                or "SECRET" in label
                or "TOKEN" in label
                or ("KEY" in label and label != "PUBLIC KEY")
            )
            if is_sensitive:
                end_m = _PEM_END_HDR_RE.search(text, m.end())
                parts.append(_REDACTED)
                if end_m is None:
                    break
                pos = end_m.end()
                continue
            parts.append(text[found : m.end()])
            pos = m.end()
            continue
        tm = _PEM_TRUNC_RE.match(text, found)
        if tm is not None:
            parts.append(_REDACTED)
            break
        parts.append(text[found : found + 10])
        pos = found + 10
    return "".join(parts)


def _redact_headers(text: str) -> str:
    if ":" not in text:
        return text
    n = len(text)
    pos = 0
    parts: List[str] = []
    red_len = len(_REDACTED)
    while pos < n:
        m = _HEADER_KEY_RE.search(text, pos)
        if m is None:
            parts.append(text[pos:])
            break
        parts.append(text[pos : m.end()])
        val_start = m.end()
        if val_start >= n:
            pos = n
            break
        opener = ""
        if text[val_start : val_start + 2] == '\\"':
            opener = '\\"'
        elif text[val_start] in ('"', "'"):
            opener = text[val_start]
        if opener:
            olen = len(opener)
            val_end, closed = _scan_quoted_end(text, val_start, opener)
            if closed:
                if _is_after_quote_boundary(text, val_end):
                    parts.append(opener + _REDACTED + opener)
                    pos = val_end
                    continue
                if text[val_start + olen : val_end - olen] == _REDACTED:
                    bm = _NEXT_HDR_BOUNDARY_RE.match(text, val_end)
                    if bm is not None:
                        parts.append(opener + _REDACTED + opener)
                        pos = val_end
                        continue
            # Smuggled trailing text after closing quote: redact to end of line.
            nl = text.find("\n", val_start)
            end = n if nl == -1 else nl
            parts.append(opener + _REDACTED + opener)
            pos = end
            continue
        nl = text.find("\n", val_start)
        end = n if nl == -1 else nl
        if text.startswith(_REDACTED, val_start):
            after_red = val_start + red_len
            bm = _NEXT_HDR_BOUNDARY_RE.match(text, after_red)
            if (bm is not None and bm.end() < end) or (
                after_red <= end and not text[after_red:end].strip()
            ):
                # Preserve flattened next YAML/header key or trailing whitespace for idempotency.
                fold_chk = end
                has_fold = (
                    fold_chk < n
                    and text[fold_chk] == "\n"
                    and fold_chk + 1 < n
                    and text[fold_chk + 1] in (" ", "\t")
                )
                if not has_fold:
                    parts.append(_REDACTED)
                    pos = after_red
                    continue
        # Handle RFC 7230 folded continuation lines (newline followed by space/tab),
        # whether the value starts on the current line or on the folded line.
        fold_pos = end
        while fold_pos < n and text[fold_pos] == "\n":
            nxt = fold_pos + 1
            if nxt < n and text[nxt] in (" ", "\t"):
                nxt_nl = text.find("\n", nxt)
                fold_pos = n if nxt_nl == -1 else nxt_nl
            else:
                break
        if end == val_start and fold_pos == end:
            pos = end
            continue
        parts.append(_REDACTED)
        pos = fold_pos
    return "".join(parts)


_AUTH_SCHEME_WORDS = frozenset({"bearer", "basic", "negotiate", "ntlm", "oauth", "dpop"})


def _next_auth_token_end(text: str, start: int) -> Tuple[int, str]:
    n = len(text)
    if start >= n:
        return start, ""
    if text[start : start + 2] == '\\"':
        end, _ = _scan_quoted_end(text, start, '\\"')
        return end, text[start:end]
    if text[start] in ('"', "'"):
        end, _ = _scan_quoted_end(text, start, text[start])
        return end, text[start:end]
    m = _AUTH_TOKEN_STOP_RE.search(text, start)
    end = n if m is None else m.start()
    return end, text[start:end]


def _looks_like_smuggled_auth_tail(text: str, start: int, end: int, tok: str, *, strict_marker: bool) -> bool:
    if not tok or tok in _REDACTED_MARKERS:
        return False
    if tok.lower() in _AUTH_SCHEME_WORDS:
        return False
    if tok.startswith("-") or tok.endswith(":") or "=" in tok:
        return False
    if end < len(text) and text[end] == ":":
        return False
    if strict_marker:
        return True
    if tok[0] in ('"', "'") or tok.startswith('\\"'):
        return True
    if tok.isascii() and tok.isalpha() and tok.islower() and len(tok) <= 10:
        return False
    return True


def _skip_folded_auth_sep(text: str, j: int, *, allow_punct: bool) -> int:
    n = len(text)
    while j < n:
        ch = text[j]
        if ch in (" ", "\t"):
            j += 1
            continue
        if ch == "\n" and j + 1 < n and text[j + 1] in (" ", "\t"):
            j += 2
            continue
        if allow_punct and ch in (";", ","):
            allow_punct = False
            j += 1
            continue
        break
    return j


def _scan_auth_value_end(text: str, start: int) -> Tuple[int, str]:
    n = len(text)
    if start >= n:
        return start, ""
    opener = ""
    if text[start : start + 2] == '\\"':
        opener = '\\"'
    elif text[start] in ('"', "'"):
        opener = text[start]
    if opener:
        olen = len(opener)
        val_end, closed = _scan_quoted_end(text, start, opener)
        if closed and _is_after_quote_boundary(text, val_end):
            inner = text[start + olen : val_end - olen]
            if inner in _REDACTED_MARKERS:
                sep_end = _skip_folded_auth_sep(text, val_end, allow_punct=True)
                if sep_end > val_end and sep_end < n:
                    nt_end, nt = _next_auth_token_end(text, sep_end)
                    if nt_end > sep_end and _looks_like_smuggled_auth_tail(
                        text, sep_end, nt_end, nt, strict_marker=(inner != _REDACTED)
                    ):
                        nl = text.find("\n", start)
                        return (n if nl == -1 else nl), opener
            return val_end, opener
        nl = text.find("\n", start)
        return (n if nl == -1 else nl), opener
    j = start
    end = start
    while j < n:
        m = _AUTH_TOKEN_STOP_RE.search(text, j)
        if m is None:
            end = n
            break
        ch = m.group(0)
        if ch in ('"', "'"):
            if _is_after_quote_boundary(text, m.end()):
                end = m.start()
                break
            j = m.end()
            continue
        if ch == "\\" and text[m.start() : m.start() + 2] == '\\"':
            if _is_after_quote_boundary(text, m.start() + 2):
                end = m.start()
                break
            j = m.start() + 2
            continue
        end = m.start()
        break
    first_tok = text[start:end]
    # Handle duplicate scheme (e.g. `Bearer Bearer <secret>`) and marker smuggling.
    if first_tok.lower() in _AUTH_SCHEME_WORDS:
        nxt_pos = _skip_folded_auth_sep(text, end, allow_punct=False)
        if nxt_pos > end and nxt_pos < n:
            nt_end, nt = _next_auth_token_end(text, nxt_pos)
            if nt_end > nxt_pos and nt.lower() not in _AUTH_SCHEME_WORDS:
                end = nt_end
    elif first_tok in _REDACTED_MARKERS:
        strict_marker = first_tok != _REDACTED
        cur = end
        while cur < n:
            nxt_pos = _skip_folded_auth_sep(text, cur, allow_punct=True)
            if nxt_pos == cur or nxt_pos >= n:
                break
            nt_end, nt = _next_auth_token_end(text, nxt_pos)
            if nt_end <= nxt_pos:
                break
            if not _looks_like_smuggled_auth_tail(
                text, nxt_pos, nt_end, nt, strict_marker=strict_marker
            ):
                break
            end = nt_end
            cur = nt_end
    # Consume any remaining RFC 7230 folded continuation lines.
    while end < n and text[end] == "\n" and end + 1 < n and text[end + 1] in (" ", "\t"):
        nxt_nl = text.find("\n", end + 2)
        end = n if nxt_nl == -1 else nxt_nl
    return end, ""


def _scan_kv_auth_end(text: str, start: int) -> int:
    n = len(text)
    j = start
    saw_pair = False
    while j < n:
        while j < n and text[j] in (" ", "\t"):
            j += 1
        pm = _AUTH_KV_PAIR_RE.match(text, j)
        if pm is None:
            break
        saw_pair = True
        j = pm.end()
        if j >= n:
            break
        opener = ""
        if text[j : j + 2] == '\\"':
            opener = '\\"'
        elif text[j] in ('"', "'"):
            opener = text[j]
        if opener:
            end, closed = _scan_quoted_end(text, j, opener)
            if not closed:
                nl = text.find("\n", j)
                return n if nl == -1 else nl
            j = end
        else:
            m = _AUTH_TOKEN_STOP_RE.search(text, j)
            j = n if m is None else m.start()
        while j < n and text[j] in (" ", "\t"):
            j += 1
        if j < n and text[j] == ",":
            j += 1
            continue
        break
    return j if saw_pair else start


def _redact_auth_schemes(text: str) -> str:
    # Single-pass O(N) replacement caching both scheme match cursors.
    pos = 0
    chunk_start = 0
    parts: Optional[List[str]] = None
    m1 = _AUTH_SCHEME_RE.search(text, 0)
    m2 = _AUTH_KV_SCHEME_RE.search(text, 0)
    while m1 is not None or m2 is not None:
        if m1 is not None and m1.start() < pos:
            m1 = _AUTH_SCHEME_RE.search(text, pos)
            continue
        if m2 is not None and m2.start() < pos:
            m2 = _AUTH_KV_SCHEME_RE.search(text, pos)
            continue
        if m2 is None or (m1 is not None and m1.start() <= m2.start()):
            val_end, opener = _scan_auth_value_end(text, m1.end())
            if val_end > m1.end():
                if parts is None:
                    parts = []
                parts.append(text[chunk_start : m1.end()])
                parts.append(opener + _REDACTED + opener)
                pos = val_end
                chunk_start = pos
            else:
                pos = m1.end()
            m1 = _AUTH_SCHEME_RE.search(text, pos)
        else:
            val_end = _scan_kv_auth_end(text, m2.end())
            if val_end > m2.end():
                if parts is None:
                    parts = []
                parts.append(text[chunk_start : m2.end()])
                parts.append(_REDACTED)
                pos = val_end
                chunk_start = pos
            else:
                pos = m2.end()
            m2 = _AUTH_KV_SCHEME_RE.search(text, pos)
    if parts is None:
        return text
    parts.append(text[chunk_start:])
    return "".join(parts)


def _is_host_port(authority: str) -> bool:
    sep_idx = authority.find(":")
    if sep_idx == -1:
        return False
    host = authority[:sep_idx]
    port = authority[sep_idx + 1 :]
    if not host or not port or len(port) > 5 or not port.isdigit():
        return False
    return ("." in host) or (host.lower() == "localhost")


def _is_host_port_encoded(authority: str) -> bool:
    m = _ENC_COLON_RE.search(authority)
    if m is None:
        return False
    host = authority[: m.start()]
    port = authority[m.end() :]
    if not host or not port or len(port) > 5 or not port.isdigit():
        return False
    return ("." in host) or (host.lower() == "localhost")


def _scan_next_at_in_authority(text: str, start: int) -> Tuple[int, int]:
    n = len(text)
    j = start
    end_at = -1
    end_at_len = 0
    while j < n:
        ch = text[j]
        if ch == "[" and (text.startswith("[[REDACTED]]", j) or text.startswith("[REDACTED]", j)):
            j += 12 if text.startswith("[[REDACTED]]", j) else 10
            while j < n and text[j] == "]":
                j += 1
            continue
        if ch == "<" and text.startswith("<REDACTED>", j):
            j += 10
            while j < n and text[j] == ">":
                j += 1
            continue
        if ch == "/":
            break
        if ch == "%":
            p3 = text[j : j + 3].lower()
            if p3 == "%40":
                end_at = j
                end_at_len = 3
                j += 3
                continue
            if p3 in ("%2f", "%23", "%3f", "%26", "%3b", "%20", "%09", "%0a", "%0d", "%22", "%27"):
                break
            p5 = text[j : j + 5].lower()
            if p5 == "%2540":
                end_at = j
                end_at_len = 5
                j += 5
                continue
            if p5 in ("%252f", "%2523", "%253f", "%2526", "%253b", "%2520", "%2509", "%250a", "%250d", "%2522", "%2527"):
                break
            j += 1
            continue
        if ch in _URL_AUTH_STOP:
            break
        if ch == "@":
            end_at = j
            end_at_len = 1
        j += 1
    return end_at, end_at_len


def _redact_encoded_uri_userinfo(text: str, *, sep_re: re.Pattern[str], double: bool) -> str:
    n = len(text)
    pos = 0
    chunk_start = 0
    parts: Optional[List[str]] = None
    skip_prev = "%252f" if double else "%2f"
    while pos < n:
        sm = sep_re.search(text, pos)
        if sm is None:
            break
        idx = sm.start()
        if idx == 0:
            valid_prev = True
        elif text[idx - 1] == "/" or text[idx - 5 : idx].lower() == "%252f" or text[idx - 3 : idx].lower() == skip_prev:
            valid_prev = False
        else:
            valid_prev = (
                text[idx - 1] in _URL_AUTHORITY_PREVS
                or text[idx - 3 : idx].lower() in _ENC_PREV_TOKENS
                or text[idx - 5 : idx].lower() in _ENC_PREV_TOKENS
            )
        auth_start = sm.end()
        if not valid_prev:
            pos = auth_start
            continue
        j = auth_start
        stop_pos = n
        last_at = -1
        last_at_len = 0
        saw_colon = False
        saw_slash = False
        while j < n:
            tm = _ENC_AUTH_TOKEN_RE.search(text, j)
            if tm is None:
                stop_pos = n
                break
            tok = tm.group(0)
            tok_low = tok.lower()
            if tok in _REDACTED_MARKERS:
                j = tm.end()
                while j < n and text[j] in ("]", ">"):
                    j += 1
                continue
            if tok_low in ("%40", "%2540", "@"):
                last_at = tm.start()
                last_at_len = len(tok)
                j = tm.end()
                continue
            if tok_low in ("%3a", "%253a", ":"):
                saw_colon = True
                j = tm.end()
                continue
            if tok_low in ("%2f", "%252f", "/"):
                if last_at != -1:
                    stop_pos = tm.start()
                    break
                if saw_slash:
                    j = tm.end()
                    continue
                before_slash = text[auth_start : tm.start()]
                if (saw_colon and not _is_host_port_encoded(before_slash)) or before_slash in _REDACTED_MARKERS:
                    saw_slash = True
                    j = tm.end()
                    continue
                stop_pos = tm.start()
                break
            stop_pos = tm.start()
            break
        if last_at != -1:
            cred = text[auth_start:last_at]
            if cred and cred not in _REDACTED_MARKERS:
                if parts is None:
                    parts = []
                parts.append(text[chunk_start:auth_start])
                parts.append(_REDACTED)
                parts.append(text[last_at : last_at + last_at_len])
                pos = last_at + last_at_len
                chunk_start = pos
            else:
                pos = last_at + last_at_len
        else:
            pos = max(auth_start, stop_pos)
    if parts is None:
        return text
    parts.append(text[chunk_start:])
    return "".join(parts)


def _redact_url_userinfo(text: str) -> str:
    # Pass A: scheme://... and protocol-relative //authority (incl. slash-in-pw and marker smuggling).
    if "//" in text:
        n = len(text)
        pos = 0
        chunk_start = 0
        parts: Optional[List[str]] = None
        while pos < n:
            idx = text.find("//", pos)
            if idx == -1:
                break
            prev = text[idx - 1] if idx > 0 else " "
            if prev == "/" or prev not in _URL_AUTHORITY_PREVS:
                pos = idx + 2
                continue
            auth_start = idx + 2
            j = auth_start
            last_at = -1
            last_at_len = 1
            saw_colon = False
            saw_slash = False
            while j < n:
                ch = text[j]
                if ch == "[" and (text.startswith("[[REDACTED]]", j) or text.startswith("[REDACTED]", j)):
                    j += 12 if text.startswith("[[REDACTED]]", j) else 10
                    while j < n and text[j] == "]":
                        j += 1
                    continue
                if ch == "<" and text.startswith("<REDACTED>", j):
                    j += 10
                    while j < n and text[j] == ">":
                        j += 1
                    continue
                if ch == "/":
                    if text[j : j + 2] == "//":
                        break
                    if last_at != -1:
                        break
                    if saw_slash:
                        j += 1
                        continue
                    before_slash = text[auth_start:j]
                    if (saw_colon and not _is_host_port(before_slash)) or before_slash in _REDACTED_MARKERS:
                        saw_slash = True
                        j += 1
                        continue
                    break
                if ch == "%":
                    p3 = text[j : j + 3].lower()
                    if p3 == "%40":
                        last_at = j
                        last_at_len = 3
                        j += 3
                        continue
                    if p3 == "%3a":
                        saw_colon = True
                        j += 3
                        continue
                    if p3 == "%2f":
                        if text[j : j + 6].lower() == "%2f%2f":
                            break
                        if last_at != -1:
                            break
                        if saw_slash:
                            j += 3
                            continue
                        before_slash = text[auth_start:j]
                        if (saw_colon and not _is_host_port_encoded(before_slash)) or before_slash in _REDACTED_MARKERS:
                            saw_slash = True
                            j += 3
                            continue
                        break
                    if p3 in ("%23", "%3f", "%26", "%3b", "%20", "%09", "%0a", "%0d", "%22", "%27"):
                        break
                    p5 = text[j : j + 5].lower()
                    if p5 == "%2540":
                        last_at = j
                        last_at_len = 5
                        j += 5
                        continue
                    if p5 == "%253a":
                        saw_colon = True
                        j += 5
                        continue
                    if p5 == "%252f":
                        if text[j : j + 10].lower() == "%252f%252f":
                            break
                        if last_at != -1:
                            break
                        if saw_slash:
                            j += 5
                            continue
                        before_slash = text[auth_start:j]
                        if (saw_colon and not _is_host_port_encoded(before_slash)) or before_slash in _REDACTED_MARKERS:
                            saw_slash = True
                            j += 5
                            continue
                        break
                    if p5 in ("%2523", "%253f", "%2526", "%253b", "%2520", "%2509", "%250a", "%250d", "%2522", "%2527"):
                        break
                    j += 1
                    continue
                if ch == ":":
                    saw_colon = True
                    j += 1
                    continue
                if ch in _URL_AUTH_STOP:
                    break
                if ch == "@":
                    last_at = j
                    last_at_len = 1
                j += 1
            if last_at != -1:
                cred = text[auth_start:last_at]
                if cred and cred not in _REDACTED_MARKERS:
                    if parts is None:
                        parts = []
                    parts.append(text[chunk_start:auth_start])
                    parts.append(_REDACTED)
                    parts.append(text[last_at : last_at + last_at_len])
                    pos = last_at + last_at_len
                    chunk_start = pos
                else:
                    pos = last_at + last_at_len
            else:
                pos = max(auth_start, j)
        if parts is not None:
            parts.append(text[chunk_start:])
            text = "".join(parts)

    # Pass A2: percent-encoded and double-percent-encoded URIs in strict O(N).
    if "%" in text:
        low_pct = text.lower()
        if "%2f%2f" in low_pct and ("%40" in low_pct or "%2540" in low_pct or "@" in text):
            text = _redact_encoded_uri_userinfo(text, sep_re=_ENC1_SEP_RE, double=False)
        if "%252f%252f" in low_pct and ("%2540" in low_pct or "%40" in low_pct or "@" in text):
            text = _redact_encoded_uri_userinfo(text, sep_re=_ENC2_SEP_RE, double=True)

    # Pass B: bare user:pass@host, at_slash_bare (secret@/path), and red_smug_next_at without //.
    if "@" in text:
        n = len(text)
        pos = 0
        lbound = 0
        chunk_start = 0
        parts = None
        while pos < n:
            at = text.find("@", pos)
            if at == -1:
                break
            if at > 0 and text[at - 1] == "@":
                pos = at + 1
                lbound = pos
                continue
            lstart = at
            while lstart > lbound:
                prev_ch = text[lstart - 1]
                if prev_ch == "]":
                    if lstart - lbound >= 12 and text[lstart - 12 : lstart] == "[[REDACTED]]":
                        lstart -= 12
                        continue
                    if lstart - lbound >= 10 and text[lstart - 10 : lstart] == "[REDACTED]":
                        lstart -= 10
                        continue
                elif prev_ch == ">" and lstart - lbound >= 10 and text[lstart - 10 : lstart] == "<REDACTED>":
                    lstart -= 10
                    continue
                if prev_ch in _AT_LEFT_DELIMS:
                    break
                lstart -= 1
            left = text[lstart:at]
            after = text[at + 1 : at + 2]
            left_low = left.lower()
            is_red_marker = left in _REDACTED_MARKERS
            should_redact = (
                bool(left)
                and not is_red_marker
                and not left_low.startswith("mailto:")
                and ((":" in left) or ("%3a" in left_low) or ("%253a" in left_low) or (after == "/"))
            )
            if should_redact or is_red_marker:
                end_at, end_at_len = _scan_next_at_in_authority(text, at + 1)
                if end_at != -1:
                    if parts is None:
                        parts = []
                    parts.append(text[chunk_start:lstart])
                    parts.append(_REDACTED)
                    parts.append(text[end_at : end_at + end_at_len])
                    pos = end_at + end_at_len
                    chunk_start = pos
                    lbound = pos
                    continue
                if should_redact:
                    if parts is None:
                        parts = []
                    parts.append(text[chunk_start:lstart])
                    parts.append(_REDACTED)
                    parts.append("@")
                    pos = at + 1
                    chunk_start = pos
                    lbound = pos
                    continue
            pos = at + 1
            lbound = pos
        if parts is not None:
            parts.append(text[chunk_start:])
            text = "".join(parts)

    # Pass C: Slack-style incoming webhook path.
    if "hooks.slack.com" in text.lower():
        text = _SLACK_WEBHOOK_RE.sub(r"\1" + _REDACTED, text)
    return text


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text
    n = len(text)
    pos = 0
    chunk_start = 0
    parts: Optional[List[str]] = None
    while pos < n:
        m = _CLI_FLAG_RE.search(text, pos)
        if m is None:
            break
        val_start = m.end()
        if val_start >= n or text[val_start : val_start + 2] == "--":
            pos = val_start
            continue
        val_end, opener = _scan_auth_value_end(text, val_start)
        if val_end <= val_start:
            pos = val_start
            continue
        if parts is None:
            parts = []
        parts.append(text[chunk_start:val_start])
        parts.append(opener + _REDACTED + opener)
        pos = val_end
        chunk_start = pos
    if parts is None:
        return text
    parts.append(text[chunk_start:])
    return "".join(parts)


def _normalize_param_key(raw_key: str) -> str:
    decoded = _unquote_bounded(raw_key, rounds=3).lower()
    decoded = decoded.strip("_-.*+~")
    return decoded.replace("-", "_").replace(".", "_")


def _is_sensitive_param_key(norm_key: str, *, in_url_ctx: bool) -> bool:
    if not norm_key:
        return False
    if norm_key in _SENSITIVE_EXACT_KEYS:
        return True
    if in_url_ctx and norm_key in _SENSITIVE_URL_ONLY_KEYS:
        return True
    return norm_key.endswith(_SENSITIVE_SUFFIXES)


def _scan_kv_unquoted_end(text: str, eq_end: int, delim: str) -> int:
    n = len(text)
    if delim in _MATRIX_DELIMS:
        delim_re = _VAL_DELIM_MATRIX_RE
    elif delim == "(":
        delim_re = _VAL_DELIM_OPEN_PAREN_RE
    else:
        delim_re = _VAL_DELIM_NO_PAREN_RE
    j = eq_end
    while j < n:
        vm = delim_re.search(text, j)
        if vm is None:
            return n
        tok = vm.group(0)
        if tok in ('"', "'"):
            if _is_after_quote_boundary(text, vm.end(), url_mode=True):
                return vm.start()
            j = vm.end()
            continue
        return vm.start()
    return n


_PLAIN_KEY_DELIMS = frozenset(" \t\n\r\"'\\?&#;,/<>()[]{}:|+")


def _redact_kv_params(text: str) -> str:
    has_pct = "%" in text
    has_enc_eq = False
    if has_pct:
        low_text = text.lower()
        has_enc_eq = "%3d" in low_text or "%253d" in low_text
    if "=" not in text and not has_enc_eq:
        return text
    n = len(text)
    pos = 0
    chunk_start = 0
    parts: Optional[List[str]] = None
    while pos < n:
        if has_enc_eq:
            m = _EQ_OP_RE.search(text, pos)
            if m is None:
                break
            eq_start = m.start()
            eq_end = m.end()
            eq_tok = m.group(0).lower()
        else:
            eq_start = text.find("=", pos)
            if eq_start == -1:
                break
            eq_end = eq_start + 1
            eq_tok = "="
        if eq_start == pos:
            while eq_end < n and text[eq_end] == "=":
                eq_end += 1
            pos = eq_end
            continue
        lo = max(pos, eq_start - 128)
        if not has_pct:
            kstart = eq_start
            while kstart > lo and text[kstart - 1] not in _PLAIN_KEY_DELIMS:
                kstart -= 1
            delim = text[kstart - 1] if kstart > lo else ""
            raw_key = text[kstart:eq_start]
        else:
            prefix = text[lo:eq_start]
            if lo == pos and prefix.isascii() and prefix.isalnum():
                delim = ""
                raw_key = prefix
            else:
                last_delim = None
                for dm in _KEY_DELIM_RE.finditer(prefix):
                    last_delim = dm
                if last_delim is not None:
                    delim = last_delim.group(0).lower()
                    raw_key = prefix[last_delim.end() :]
                else:
                    delim = ""
                    raw_key = prefix
        if not raw_key:
            while eq_end < n and text[eq_end] == "=":
                eq_end += 1
            pos = eq_end
            continue
        in_url_ctx = delim in _URL_PARAM_DELIMS or eq_tok in ("%3d", "%253d")
        if "%" in raw_key:
            norm_key = _normalize_param_key(raw_key)
        else:
            norm_key = raw_key.lower().strip("_-.*+~").replace("-", "_").replace(".", "_")
        is_sens = _is_sensitive_param_key(norm_key, in_url_ctx=in_url_ctx)
        if not is_sens and norm_key == "code" and eq_end < n:
            val_probe_end = _scan_kv_unquoted_end(text, eq_end, delim)
            val_inner = text[eq_end:val_probe_end].strip("\"'")
            if (
                len(val_inner) >= 6
                and not (val_inner.isdigit() and len(val_inner) <= 4)
                and _UPPER_CODE_RE.fullmatch(val_inner) is None
            ):
                is_sens = True
        if not is_sens:
            while eq_end < n and text[eq_end] == "=":
                eq_end += 1
            pos = eq_end
            continue
        if parts is None:
            parts = []
        parts.append(text[chunk_start:eq_end])
        if eq_end >= n:
            pos = n
            chunk_start = n
            break
        opener = ""
        if text[eq_end : eq_end + 2] == '\\"':
            opener = '\\"'
        elif text[eq_end] in ('"', "'"):
            opener = text[eq_end]
        if opener:
            val_end, closed = _scan_quoted_end(text, eq_end, opener)
            if closed and _is_after_quote_boundary(text, val_end, url_mode=True):
                parts.append(opener + _REDACTED + opener)
                pos = val_end
                chunk_start = pos
                continue
            nl = text.find("\n", eq_end)
            end = n if nl == -1 else nl
            parts.append(opener + _REDACTED + opener)
            pos = end
            chunk_start = pos
            continue
        val_end = _scan_kv_unquoted_end(text, eq_end, delim)
        if val_end > eq_end:
            parts.append(_REDACTED)
        pos = val_end
        chunk_start = pos
    if parts is None:
        return text
    parts.append(text[chunk_start:])
    return "".join(parts)


def _sanitize_diag(text: object, max_len: Optional[int] = MAX_DIAG_LEN) -> str:
    """Redact credentials, auth headers, URL secrets, PEM blocks, and ANSI/control chars in O(N)."""
    raw = text if isinstance(text, str) else str(text)
    if len(raw) > MAX_SANITIZE_INPUT_CHARS:
        raw = raw[:MAX_SANITIZE_INPUT_CHARS]
    cleaned = _strip_ansi_and_controls(raw, flatten_ws=False)
    cleaned = _redact_pem(cleaned)
    cleaned = _redact_headers(cleaned)
    cleaned = _redact_auth_schemes(cleaned)
    cleaned = _redact_url_userinfo(cleaned)
    cleaned = _redact_kv_params(cleaned)
    cleaned = _redact_cli_flags(cleaned)
    cleaned = _DIAG_TOKEN_RE.sub(_REDACTED, cleaned)
    cleaned = _strip_ansi_and_controls(cleaned, flatten_ws=True)
    if max_len is not None and max_len > 0 and len(cleaned) > max_len:
        return cleaned[:max_len] + "..."
    return cleaned


sanitize_diagnostic = _sanitize_diag


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"invalid JSON constant: {token}")


def _reject_dup_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    obj: Dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("duplicate JSON key (dup_key)")
        obj[k] = v
    return obj


def _preparse_json_bounds(
    text: str,
    *,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> None:
    """Iterative O(N) JSON pre-parse gate enforcing nesting depth, node count, and scalar bounds."""
    n = len(text)
    i = 0
    depth = 0
    nodes = 0
    stack: List[str] = []
    while i < n:
        ch = text[i]
        if ch in (" ", "\t", "\r", "\n"):
            i += 1
            continue
        if ch == "{":
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting exceeds depth limit ({max_depth})")
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"JSON exceeds node limit ({max_nodes})")
            stack.append("{")
            i += 1
            continue
        if ch == "[":
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting exceeds depth limit ({max_depth})")
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"JSON exceeds node limit ({max_nodes})")
            stack.append("[")
            i += 1
            continue
        if ch == "}":
            if not stack or stack[-1] != "{":
                raise ValueError("mismatched JSON brace")
            stack.pop()
            depth -= 1
            i += 1
            continue
        if ch == "]":
            if not stack or stack[-1] != "[":
                raise ValueError("mismatched JSON bracket")
            stack.pop()
            depth -= 1
            i += 1
            continue
        if ch in (",", ":"):
            i += 1
            continue
        if ch == '"':
            i += 1
            closed = False
            while i < n:
                sch = text[i]
                if sch == "\\":
                    i += 2
                    continue
                if sch == '"':
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                raise ValueError("unterminated JSON string")
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"JSON exceeds node limit ({max_nodes})")
            continue
        start = i
        while i < n and text[i] not in (" ", "\t", "\r", "\n", "{", "}", "[", "]", ",", ":", '"'):
            i += 1
        if i - start > MAX_JSON_SCALAR_CHARS:
            raise ValueError(f"JSON scalar exceeds {MAX_JSON_SCALAR_CHARS} char limit")
        nodes += 1
        if nodes > max_nodes:
            raise ValueError(f"JSON exceeds node limit ({max_nodes})")
    if stack:
        raise ValueError("unterminated JSON container")


def _reject_lone_surrogates(value: Any) -> None:
    stack: List[Any] = [value]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if not cur.isascii() and _SURROGATE_RE.search(cur) is not None:
                raise ValueError("JSON string contains lone surrogate")
        elif isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(k, str) and not k.isascii() and _SURROGATE_RE.search(k) is not None:
                    raise ValueError("JSON key contains lone surrogate")
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)


def _parse_json_strict(
    raw: Any,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> Any:
    """Parse untrusted JSON with strict UTF-8, size/depth/node pre-parse gates, and dup_key rejection."""
    if max_bytes < 0 or max_depth < 1 or max_nodes < 1:
        raise ValueError("invalid JSON parser bounds")
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > max_bytes:
            raise ValueError(f"JSON payload exceeds {max_bytes} byte limit")
        text = bytes(raw).decode("utf-8", "strict")
    elif isinstance(raw, str):
        encoded = raw.encode("utf-8", "strict")
        if len(encoded) > max_bytes:
            raise ValueError(f"JSON payload exceeds {max_bytes} byte limit")
        text = raw
    else:
        raise ValueError("JSON input must be bytes or str")
    if not text.strip():
        raise ValueError("empty JSON payload")
    _preparse_json_bounds(text, max_depth=max_depth, max_nodes=max_nodes)
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_dup_keys,
            parse_constant=_reject_json_constant,
        )
    except RecursionError:
        raise ValueError(f"JSON nesting exceeds depth limit ({max_depth})") from None
    _reject_lone_surrogates(parsed)
    return parsed


def _validated_home() -> Path:
    if "HOME" in os.environ:
        home_env = os.environ["HOME"]
        if (
            type(home_env) is not str
            or not home_env
            or _has_bad_control_chars(home_env)
            or not os.path.isabs(home_env)
        ):
            raise ValueError("invalid HOME environment variable")
        return Path(home_env)
    home = Path.home()
    home_str = str(home)
    if (
        type(home_str) is not str
        or not home_str
        or _has_bad_control_chars(home_str)
        or not os.path.isabs(home_str)
    ):
        raise ValueError("invalid HOME environment variable")
    return home


def _validate_path_env(name: str) -> Optional[str]:
    if name not in os.environ:
        return None
    raw = os.environ[name]
    if type(raw) is not str or _has_bad_control_chars(raw):
        raise ValueError(f"invalid {name} environment variable")
    val = raw.strip()
    return val or None


def _expand_user_path(raw: str) -> Path:
    if _has_bad_control_chars(raw):
        raise ValueError("path contains invalid control characters")
    if raw == "~":
        return _validated_home()
    if raw.startswith("~/"):
        return _validated_home() / raw[2:]
    if raw.startswith("~"):
        _validated_home()
    return Path(raw).expanduser()


def _is_password_manager_app(source_app: Optional[str]) -> bool:
    if not source_app:
        return False
    low = source_app.lower()
    return any(tok in low for tok in _PASSWORD_MANAGER_APP_TOKENS)


def looks_secret(
    text: Optional[str],
    *,
    source_app: Optional[str] = None,
    concealed: bool = False,
) -> bool:
    """Return True if metadata or text matches known credential/token/password heuristics."""
    if concealed or _is_password_manager_app(source_app):
        return True
    if not text:
        return False
    normalized = _strip_ansi_and_controls(text, flatten_ws=False) if ("\x1b" in text or not text.isprintable()) else text
    for pat in _SECRET_PATTERNS:
        if pat.search(text) or (normalized is not text and pat.search(normalized)):
            return True
    stripped = text.strip()
    if not stripped or any(ch.isspace() for ch in stripped):
        return False
    if _URL_RE.match(stripped) or stripped.startswith(("/", "~/", "./", "../")):
        return False
    if _HEX_SECRET_RE.fullmatch(stripped):
        return True
    if _AWS_SECRET_KEY_RE.fullmatch(stripped) and not stripped.isalpha():
        return True
    if _PRINTABLE_TOKEN_RE.fullmatch(stripped):
        has_upper = any(c.isupper() for c in stripped)
        has_lower = any(c.islower() for c in stripped)
        has_digit = any(c.isdigit() for c in stripped)
        has_symbol = any(not c.isalnum() for c in stripped)
        has_strong_symbol = any((not c.isalnum()) and (c not in _BENIGN_PUNCT) for c in stripped)
        classes = int(has_upper) + int(has_lower) + int(has_digit) + int(has_symbol)
        if len(stripped) >= 32 and classes >= 3:
            return True
        if classes >= 3 and (has_upper or has_strong_symbol):
            return True
    return False


def _utc_iso(ts_seconds: Optional[float]) -> Optional[str]:
    if ts_seconds is None:
        return None
    try:
        dt = datetime.datetime.fromtimestamp(float(ts_seconds), tz=datetime.timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OSError, OverflowError):
        return None


def _default_copyclip_db() -> Path:
    override = _validate_path_env("COPYCLIP_DB_PATH")
    if override:
        return _expand_user_path(override)
    return (
        _validated_home()
        / "Library/Containers/com.fiplab.clipboard/Data/Library/Application Support/CopyClip/copyclip.sqlite"
    )


def _default_octoclip_dir() -> Path:
    override = _validate_path_env("OCTOCLIP_APP_SUPPORT_DIR")
    if override:
        return _expand_user_path(override)
    return _validated_home() / "Library/Containers/app.octoclip.v1/Data/Library/Application Support/app.octoclip.v1"


def _is_existing_entry(path: Path) -> bool:
    try:
        os.lstat(path)
        return True
    except OSError:
        return False


def _connect_ro(db_path: Path) -> sqlite3.Connection:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(str(db_path), flags)
    except FileNotFoundError:
        raise FileNotFoundError(f"database not found: {_sanitize_diag(db_path)}") from None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"refusing symlink database: {_sanitize_diag(db_path)}") from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"database is not a regular file: {_sanitize_diag(db_path)}")
    finally:
        os.close(fd)
    uri = "file:" + urllib.parse.quote(str(db_path.resolve()), safe="/") + "?mode=ro"
    con = sqlite3.connect(uri, uri=True, timeout=2.0)
    try:
        con.execute("PRAGMA query_only = ON")
        return con
    except BaseException:
        con.close()
        raise


def _read_regular_bounded(
    path: Path | str,
    max_bytes: int = MAX_READ_BYTES,
    *,
    dir_fd: Optional[int] = None,
) -> bytes:
    if max_bytes < 0:
        raise ValueError("max_bytes must be non-negative")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(str(path), flags, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"refusing symlink: {_sanitize_diag(path)}") from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {_sanitize_diag(path)}")
        if st.st_size > max_bytes:
            raise ValueError(f"entry exceeds {max_bytes} byte limit ({st.st_size} bytes)")
        chunks: List[bytes] = []
        total = 0
        while True:
            to_read = min(65536, max_bytes - total + 1)
            chunk = os.read(fd, to_read)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"entry exceeds {max_bytes} byte limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _open_dir_nofollow(name: str, *, dir_fd: Optional[int] = None) -> int:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        return os.open(name, flags, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"refusing symlink directory: {_sanitize_diag(name)}") from None
        if exc.errno == errno.ENOTDIR:
            try:
                if stat.S_ISLNK(os.lstat(name, dir_fd=dir_fd).st_mode):
                    raise ValueError(f"refusing symlink directory: {_sanitize_diag(name)}") from None
            except OSError:
                pass
        raise


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


# ---------------------------------------------------------------- CopyClip backend


def _copyclip_fetch(
    *,
    limit: int,
    app_filter: Optional[str] = None,
    since_unix: Optional[float] = None,
    entry_id: Optional[str] = None,
    keep_text: bool = True,
) -> List[Tuple[Dict[str, Any], Optional[str]]]:
    db = _default_copyclip_db()
    con = _connect_ro(db)
    try:
        sql = (
            "SELECT c.Z_PK, c.ZDATERECORDED, COALESCE(a.ZNAME, ''), COALESCE(c.ZTYPE, ''), "
            "CASE WHEN c.ZCONTENTS IS NULL THEN 0 ELSE LENGTH(CAST(c.ZCONTENTS AS BLOB)) END, "
            "CASE WHEN c.ZCONTENTS IS NOT NULL AND LENGTH(CAST(c.ZCONTENTS AS BLOB)) <= ? "
            "THEN c.ZCONTENTS ELSE NULL END "
            "FROM ZCLIPPING c LEFT JOIN ZSOURCEAPP a ON c.ZSOURCE = a.Z_PK "
        )
        clauses: List[str] = []
        params: List[Any] = [MAX_READ_BYTES]
        if entry_id is not None:
            if not COPYCLIP_ID_RE.fullmatch(entry_id):
                raise ValueError(f"invalid CopyClip id: {_sanitize_diag(entry_id)!r}")
            pk = int(entry_id)
            clauses.append("c.Z_PK = ?")
            params.append(pk)
        if app_filter:
            if "\x00" in app_filter:
                raise ValueError("invalid --app filter")
            clauses.append("LOWER(COALESCE(a.ZNAME, '')) LIKE ? ESCAPE '\\'")
            params.append(f"%{_escape_like(app_filter.lower())}%")
        if since_unix is not None:
            clauses.append("c.ZDATERECORDED >= ?")
            params.append(since_unix - COREDATA_EPOCH_OFFSET)
        if clauses:
            sql += "WHERE " + " AND ".join(clauses) + " "
        sql += "ORDER BY c.ZDATERECORDED DESC, c.Z_PK DESC LIMIT ?"
        params.append(limit)
        out: List[Tuple[Dict[str, Any], Optional[str]]] = []
        for pk, dt_raw, app_name, ctype, blob_len, content in con.execute(sql, params):
            ts_unix = (float(dt_raw) + COREDATA_EPOCH_OFFSET) if dt_raw is not None else None
            oversized = int(blob_len or 0) > MAX_READ_BYTES
            text = content if isinstance(content, str) else None
            raw_bytes = (
                int(blob_len or 0)
                if oversized
                else (len(text.encode("utf-8", "strict")) if text is not None else 0)
            )
            ctype_low = str(ctype or "").lower()
            concealed = any(tok in ctype_low for tok in ("concealed", "transient", "password"))
            secret = looks_secret(text, source_app=app_name or None, concealed=concealed)
            meta = {
                "source": "copyclip",
                "id": str(pk),
                "timestamp_utc": _utc_iso(ts_unix),
                "timestamp_unix": ts_unix,
                "source_app": app_name or None,
                "kind": ctype or "text",
                "byte_size": raw_bytes,
                "looks_secret": secret,
                "_oversized": oversized,
            }
            out.append((meta, text if keep_text else None))
        return out
    finally:
        con.close()


# ---------------------------------------------------------------- OctoClip backend


def _octoclip_read_bundle(base_dir: Path, clip_id: str) -> Tuple[Optional[str], bool]:
    """Read UTF-8 text and concealed-pasteboard flag from an OctoClip `.clipbundle`."""
    if not OCTOCLIP_ID_RE.fullmatch(clip_id):
        raise ValueError(f"invalid OctoClip id: {_sanitize_diag(clip_id)!r}")
    base_resolved = base_dir.resolve()
    base_fd = _open_dir_nofollow(str(base_resolved))
    assets_fd: Optional[int] = None
    clips_fd: Optional[int] = None
    bundle_fd: Optional[int] = None
    items_fd: Optional[int] = None
    try:
        try:
            assets_fd = _open_dir_nofollow("assets", dir_fd=base_fd)
            clips_fd = _open_dir_nofollow("clips", dir_fd=assets_fd)
            bundle_fd = _open_dir_nofollow(f"{clip_id}.clipbundle", dir_fd=clips_fd)
        except FileNotFoundError:
            return None, False
        except ValueError as exc:
            raise ValueError(f"clip bundle is a symlink: {_sanitize_diag(clip_id)!r}") from exc
        try:
            raw_summary = _read_regular_bounded(
                "info.clipsummary", MAX_SUMMARY_BYTES, dir_fd=bundle_fd
            )
        except FileNotFoundError:
            return None, False
        doc = _parse_json_strict(
            raw_summary,
            max_bytes=MAX_SUMMARY_BYTES,
            max_depth=MAX_JSON_DEPTH,
            max_nodes=MAX_JSON_NODES,
        )
        if not isinstance(doc, dict):
            raise ValueError("clip summary must be a JSON object")
        content = doc.get("content")
        items = content.get("items") if isinstance(content, dict) else None
        if items is None:
            items = []
        if not isinstance(items, list):
            raise ValueError("clip summary content.items must be a list")
        preferred_types = ("public.utf8-plain-text", "text/plain", "public.text")
        candidates: List[Tuple[int, str]] = []
        concealed = False
        for item in items:
            if not isinstance(item, dict):
                continue
            entries = item.get("entries")
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                data_obj = entry.get("data")
                inner = data_obj.get("inner") if isinstance(data_obj, dict) else None
                if not isinstance(inner, dict):
                    continue
                iid = inner.get("id")
                desc = inner.get("descriptor") if isinstance(inner.get("descriptor"), dict) else {}
                dtype = desc.get("type")
                if isinstance(dtype, str) and (
                    dtype in _CONCEALED_PASTEBOARD_TYPES
                    or "concealed" in dtype.lower()
                    or "transient" in dtype.lower()
                ):
                    concealed = True
                if isinstance(iid, str) and OCTOCLIP_ITEM_ID_RE.fullmatch(iid) and dtype in preferred_types:
                    candidates.append((preferred_types.index(dtype), iid))
        if not candidates:
            return None, concealed
        candidates.sort(key=lambda pair: pair[0])
        try:
            items_fd = _open_dir_nofollow("items", dir_fd=bundle_fd)
        except FileNotFoundError:
            return None, concealed
        except ValueError as exc:
            raise ValueError(f"clip items directory is a symlink: {_sanitize_diag(clip_id)!r}") from exc
        for _, iid in candidates:
            for ext in (".clipdata", ".txt"):
                fname = f"{iid}{ext}"
                try:
                    raw_item = _read_regular_bounded(fname, MAX_READ_BYTES, dir_fd=items_fd)
                except FileNotFoundError:
                    continue
                return raw_item.decode("utf-8", "strict"), concealed
        return None, concealed
    finally:
        for fd in (items_fd, bundle_fd, clips_fd, assets_fd, base_fd):
            if fd is not None:
                os.close(fd)


def _octoclip_fetch(
    *,
    limit: int,
    app_filter: Optional[str] = None,
    since_unix: Optional[float] = None,
    entry_id: Optional[str] = None,
    load_text: bool = True,
    keep_text: bool = True,
) -> List[Tuple[Dict[str, Any], Optional[str]]]:
    base_dir = _default_octoclip_dir()
    db = base_dir / "clips.db"
    con = _connect_ro(db)
    try:
        sql = (
            "SELECT h.id, h.created_at, COALESCE(a.macos, h.source_app_id, ''), "
            "COALESCE(h.preview_type, h.type, 'clip'), COALESCE(h.byte_size, 0) "
            "FROM history_index h LEFT JOIN clip_apps a ON h.source_app_id = a.id "
        )
        clauses: List[str] = ["h.type = 'clip'"]
        params: List[Any] = []
        if entry_id is not None:
            if not OCTOCLIP_ID_RE.fullmatch(entry_id):
                raise ValueError(f"invalid OctoClip id: {_sanitize_diag(entry_id)!r}")
            clauses.append("h.id = ?")
            params.append(entry_id)
        if app_filter:
            if "\x00" in app_filter:
                raise ValueError("invalid --app filter")
            clauses.append("LOWER(COALESCE(a.macos, h.source_app_id, '')) LIKE ? ESCAPE '\\'")
            params.append(f"%{_escape_like(app_filter.lower())}%")
        if since_unix is not None:
            clauses.append("h.created_at >= ?")
            params.append(int(since_unix * 1000))
        sql += "WHERE " + " AND ".join(clauses) + " ORDER BY h.created_at DESC LIMIT ?"
        params.append(limit)
        out: List[Tuple[Dict[str, Any], Optional[str]]] = []
        for cid, created_ms, app_name, ptype, byte_size in con.execute(sql, params):
            ts_unix = (float(created_ms) / 1000.0) if created_ms is not None else None
            text: Optional[str] = None
            concealed = False
            oversized = int(byte_size or 0) > MAX_READ_BYTES
            if load_text and not oversized:
                try:
                    text, concealed = _octoclip_read_bundle(base_dir, str(cid))
                except (OSError, ValueError):
                    text = None
            secret = looks_secret(text, source_app=app_name or None, concealed=concealed)
            meta = {
                "source": "octoclip",
                "id": str(cid),
                "timestamp_utc": _utc_iso(ts_unix),
                "timestamp_unix": ts_unix,
                "source_app": app_name or None,
                "kind": ptype or "clip",
                "byte_size": len(text.encode("utf-8", "strict")) if text is not None else int(byte_size or 0),
                "looks_secret": secret,
                "_oversized": oversized,
            }
            out.append((meta, text if keep_text else None))
        return out
    finally:
        con.close()


def _resolve_sources(source: str) -> List[str]:
    if source == "copyclip":
        return ["copyclip"]
    if source == "octoclip":
        return ["octoclip"]
    avail: List[str] = []
    if _is_existing_entry(_default_copyclip_db()):
        avail.append("copyclip")
    if _is_existing_entry(_default_octoclip_dir() / "clips.db"):
        avail.append("octoclip")
    if not avail:
        raise FileNotFoundError("neither CopyClip nor OctoClip database is available")
    return avail


def _fetch_combined(
    source: str,
    *,
    limit: int,
    app_filter: Optional[str] = None,
    since_unix: Optional[float] = None,
    keep_text: bool = True,
) -> List[Tuple[Dict[str, Any], Optional[str]]]:
    rows: List[Tuple[Dict[str, Any], Optional[str]]] = []
    for src in _resolve_sources(source):
        if src == "copyclip":
            rows.extend(
                _copyclip_fetch(limit=limit, app_filter=app_filter, since_unix=since_unix, keep_text=keep_text)
            )
        else:
            rows.extend(
                _octoclip_fetch(
                    limit=limit,
                    app_filter=app_filter,
                    since_unix=since_unix,
                    load_text=True,
                    keep_text=keep_text,
                )
            )
    rows.sort(key=lambda pair: float(pair[0].get("timestamp_unix") or 0.0), reverse=True)
    return rows[:limit]


def _public_meta(meta: Dict[str, Any]) -> Dict[str, Any]:
    return {k: meta[k] for k in ("source", "id", "timestamp_utc", "source_app", "kind", "byte_size", "looks_secret")}


def _fetch_single(source: str, entry_id: str) -> Tuple[Dict[str, Any], Optional[str]]:
    if source == "copyclip":
        rows = _copyclip_fetch(limit=1, entry_id=entry_id, keep_text=True)
    elif source == "octoclip":
        rows = _octoclip_fetch(limit=1, entry_id=entry_id, load_text=True, keep_text=True)
    else:
        raise ValueError(f"unsupported source: {_sanitize_diag(source)!r}")
    if not rows:
        raise LookupError(f"entry not found: {_sanitize_diag(source)}:{_sanitize_diag(entry_id)}")
    return rows[0]


def _validate_executable_path(exe: str, *, label: str) -> str:
    if not exe or _has_bad_control_chars(exe) or not os.path.isabs(exe):
        raise ValueError(f"invalid {label} executable path")
    try:
        st = os.stat(exe)
    except OSError as exc:
        raise FileNotFoundError(f"{label} executable not accessible: {_sanitize_diag(exe)}") from exc
    if not stat.S_ISREG(st.st_mode) or not os.access(exe, os.X_OK):
        raise ValueError(f"{label} executable is not an executable regular file: {_sanitize_diag(exe)}")
    return exe


def _clip_argv() -> List[str]:
    if "HOME" in os.environ:
        _validated_home()
    override = _validate_path_env("CLIPBOARD_HISTORY_CLIP_BIN")
    if override:
        if os.sep not in override and "/" not in override:
            found = shutil.which(override)
            if not found:
                raise FileNotFoundError(
                    f"clipboard restore executable not found on PATH: {_sanitize_diag(override)}"
                )
            return [_validate_executable_path(found, label="clipboard restore")]
        return [_validate_executable_path(override, label="clipboard restore")]
    priv_clip = _validated_home() / "ops/site-private-djbclark/bin/clip"
    if _is_existing_entry(priv_clip):
        try:
            st = os.stat(priv_clip)
            if stat.S_ISREG(st.st_mode) and os.access(priv_clip, os.X_OK):
                return [str(priv_clip)]
        except OSError:
            pass
    return [_validate_executable_path("/usr/bin/pbcopy", label="clipboard restore")]


def _build_subprocess_env() -> Dict[str, str]:
    env: Dict[str, str] = {"LC_CTYPE": "UTF-8"}
    if "HOME" in os.environ:
        env["HOME"] = str(_validated_home())
    for key in _SAFE_ENV_ALLOWLIST:
        if key == "HOME":
            continue
        val = os.environ.get(key)
        if val is not None and not _has_bad_control_chars(val):
            env[key] = val
    if "PATH" not in env:
        env["PATH"] = os.defpath
    return env


def _run_bounded_subprocess(
    argv: List[str],
    *,
    input_bytes: bytes,
    env: Dict[str, str],
    timeout: float = CLIP_SUBPROCESS_TIMEOUT,
    max_output_bytes: int = MAX_SUBPROCESS_OUTPUT_BYTES,
) -> Tuple[int, bytes, bytes]:
    if not argv or not all(isinstance(a, str) for a in argv):
        raise ValueError("subprocess argv must be a non-empty list of strings")
    if not os.path.isabs(argv[0]) or _has_bad_control_chars(argv[0]):
        raise ValueError("subprocess executable must be a validated absolute path")
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("subprocess timeout must be positive")
    if max_output_bytes < 0:
        raise ValueError("max_output_bytes must be non-negative")

    proc = subprocess.Popen(
        list(argv),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        shell=False,
        close_fds=True,
    )
    sel = selectors.DefaultSelector()
    out_buf = bytearray()
    err_buf = bytearray()
    view = memoryview(input_bytes)
    offset = 0
    deadline = time.monotonic() + timeout

    def _safe_close(stream: Any) -> None:
        if stream is None:
            return
        try:
            sel.unregister(stream)
        except (KeyError, ValueError):
            pass
        try:
            stream.close()
        except OSError:
            pass

    def _kill_and_reap() -> None:
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass

    try:
        if proc.stdin is not None:
            if len(view) == 0:
                _safe_close(proc.stdin)
            else:
                os.set_blocking(proc.stdin.fileno(), False)
                sel.register(proc.stdin, selectors.EVENT_WRITE, "stdin")
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, "stdout")
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(proc.stderr, selectors.EVENT_READ, "stderr")

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _kill_and_reap()
                raise subprocess.TimeoutExpired(list(argv), timeout, output=b"", stderr=b"")
            events = sel.select(timeout=remaining)
            if not events:
                _kill_and_reap()
                raise subprocess.TimeoutExpired(list(argv), timeout, output=b"", stderr=b"")
            for key, _ in events:
                role = key.data
                stream = key.fileobj
                if role == "stdin":
                    try:
                        written = os.write(stream.fileno(), view[offset : offset + 65536])
                    except BlockingIOError:
                        continue
                    except OSError:
                        _safe_close(stream)
                        continue
                    offset += written
                    if offset >= len(view):
                        _safe_close(stream)
                else:
                    buf = out_buf if role == "stdout" else err_buf
                    try:
                        chunk = os.read(stream.fileno(), 65536)
                    except BlockingIOError:
                        continue
                    except OSError:
                        _safe_close(stream)
                        continue
                    if not chunk:
                        _safe_close(stream)
                        continue
                    if len(out_buf) + len(err_buf) + len(chunk) > max_output_bytes:
                        _kill_and_reap()
                        raise ValueError("clipboard restore command output exceeded limit")
                    buf.extend(chunk)

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _kill_and_reap()
            raise subprocess.TimeoutExpired(list(argv), timeout, output=b"", stderr=b"")
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            _kill_and_reap()
            raise subprocess.TimeoutExpired(list(argv), timeout, output=b"", stderr=b"") from None
        return rc, bytes(out_buf), bytes(err_buf)
    finally:
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            _safe_close(stream)
        sel.close()
        _kill_and_reap()


def _ensure_private_parent_dir(parent: Path) -> None:
    if parent.exists():
        if not parent.is_dir():
            raise NotADirectoryError(f"parent path is not a directory: {_sanitize_diag(parent)}")
        return
    missing: List[Path] = []
    cur = parent
    while not cur.exists():
        missing.append(cur)
        nxt = cur.parent
        if nxt == cur:
            break
        cur = nxt
    for d in reversed(missing):
        try:
            os.mkdir(d, 0o700)
            dfd = _open_dir_nofollow(str(d))
            try:
                os.fchmod(dfd, 0o700)
            finally:
                os.close(dfd)
        except FileExistsError:
            if not d.is_dir():
                raise NotADirectoryError(f"parent path is not a directory: {_sanitize_diag(d)}") from None


def _check_existing_leaf(parent_fd: int, leaf: str, target_display: str, *, force: bool) -> None:
    try:
        lst = os.lstat(leaf, dir_fd=parent_fd)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(lst.st_mode):
        raise ValueError(f"refusing to overwrite symlink: {target_display}")
    if not stat.S_ISREG(lst.st_mode):
        raise ValueError(f"refusing to overwrite non-regular file: {target_display}")
    if not force:
        raise ValueError(f"refusing to overwrite existing file without --force: {target_display}")


def _write_atomic_0600(target: Path, data: bytes, *, force: bool = False) -> None:
    target_str = str(target)
    target_display = _sanitize_diag(target_str)
    if not target_str or _has_bad_control_chars(target_str):
        raise ValueError("invalid target path")
    leaf = target.name
    if leaf in ("", ".", ".."):
        raise ValueError(f"invalid target filename: {target_display}")
    if target.is_symlink():
        raise ValueError(f"refusing to overwrite symlink: {target_display}")
    # Resolve only the parent so symlinked system dirs (e.g. macOS /tmp) stay supported.
    parent = target.parent.resolve()
    _ensure_private_parent_dir(parent)
    parent_fd = _open_dir_nofollow(str(parent))
    tmp_name: Optional[str] = None
    committed = False
    try:
        _check_existing_leaf(parent_fd, leaf, target_display, force=force)
        fd, tmp_path = tempfile.mkstemp(prefix=".clip-restore-", dir=str(parent))
        tmp_name = os.path.basename(tmp_path)
        try:
            os.fchmod(fd, 0o600)
            st_fd = os.fstat(fd)
            st_name = os.lstat(tmp_name, dir_fd=parent_fd)
            if (st_fd.st_dev, st_fd.st_ino) != (st_name.st_dev, st_name.st_ino):
                raise ValueError("temporary file changed during creation")
            with os.fdopen(fd, "wb") as fh:
                fd = -1
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
        finally:
            if fd >= 0:
                os.close(fd)
        _check_existing_leaf(parent_fd, leaf, target_display, force=force)
        if not force:
            try:
                os.link(tmp_name, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                committed = True
                try:
                    os.unlink(tmp_name, dir_fd=parent_fd)
                except OSError:
                    pass
                tmp_name = None
            except FileExistsError:
                _check_existing_leaf(parent_fd, leaf, target_display, force=False)
                raise ValueError(
                    f"refusing to overwrite existing file without --force: {target_display}"
                ) from None
            except OSError as exc:
                if exc.errno not in (errno.EXDEV, errno.EOPNOTSUPP, errno.ENOSYS):
                    raise
                _check_existing_leaf(parent_fd, leaf, target_display, force=False)
                os.replace(tmp_name, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                committed = True
                tmp_name = None
        else:
            os.replace(tmp_name, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            committed = True
            tmp_name = None
        try:
            os.fsync(parent_fd)
        except OSError as exc:
            if exc.errno not in (errno.EINVAL, errno.EROFS, errno.EACCES):
                raise
    finally:
        if tmp_name is not None and not committed:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
        os.close(parent_fd)


def _cmd_list(args: argparse.Namespace) -> int:
    if args.limit < 1 or args.limit > MAX_LIMIT:
        print(f"error: --limit must be between 1 and {MAX_LIMIT}", file=sys.stderr)
        return 2
    since_unix = None
    if args.since_minutes is not None:
        if not math.isfinite(args.since_minutes) or args.since_minutes <= 0:
            print("error: --since-minutes must be positive", file=sys.stderr)
            return 2
        since_unix = datetime.datetime.now(datetime.timezone.utc).timestamp() - args.since_minutes * 60.0
    rows = _fetch_combined(
        args.source, limit=args.limit, app_filter=args.app, since_unix=since_unix, keep_text=False
    )
    items = [_public_meta(meta) for meta, _ in rows]
    print(json.dumps({"count": len(items), "items": items}, indent=2))
    return 0


def _cmd_find(args: argparse.Namespace) -> int:
    if args.limit < 1 or args.limit > MAX_LIMIT:
        print(f"error: --limit must be between 1 and {MAX_LIMIT}", file=sys.stderr)
        return 2
    if args.scan_limit < 1 or args.scan_limit > MAX_SCAN_LIMIT:
        print(f"error: --scan-limit must be between 1 and {MAX_SCAN_LIMIT}", file=sys.stderr)
        return 2
    flags = re.IGNORECASE if args.ignore_case else 0
    matcher = None
    needle = None
    if args.regex is not None:
        try:
            matcher = re.compile(args.regex, flags)
        except re.error as exc:
            print(f"error: invalid regex: {_sanitize_diag(exc)}", file=sys.stderr)
            return 2
    else:
        if args.contains is None:
            print("error: missing --contains or --regex search pattern", file=sys.stderr)
            return 2
        needle = args.contains.lower() if args.ignore_case else args.contains

    rows = _fetch_combined(args.source, limit=args.scan_limit, app_filter=args.app, keep_text=True)
    matched: List[Dict[str, Any]] = []
    skipped_secret_count = 0
    for meta, text in rows:
        if meta["looks_secret"]:
            skipped_secret_count += 1
            continue
        if not text:
            continue
        if matcher is not None:
            if not matcher.search(text):
                continue
        elif needle is not None:
            hay = text.lower() if args.ignore_case else text
            if needle not in hay:
                continue
        matched.append(_public_meta(meta))
        if len(matched) >= args.limit:
            break
    print(
        json.dumps(
            {
                "count": len(matched),
                "skipped_secret_count": skipped_secret_count,
                "items": matched,
            },
            indent=2,
        )
    )
    return 0


def _cmd_get(args: argparse.Namespace) -> int:
    if args.max_bytes < 1 or args.max_bytes > MAX_READ_BYTES:
        print(f"error: --max-bytes must be between 1 and {MAX_READ_BYTES}", file=sys.stderr)
        return 2
    safe_src = _sanitize_diag(args.source)
    safe_id = _sanitize_diag(args.id)
    meta, text = _fetch_single(args.source, args.id)
    if meta.get("_oversized"):
        print(
            f"error: entry {safe_src}:{safe_id} exceeds {MAX_READ_BYTES} byte safety limit ({meta['byte_size']} bytes)",
            file=sys.stderr,
        )
        return 2
    if text is None:
        print(f"error: entry {safe_src}:{safe_id} has no UTF-8 text payload", file=sys.stderr)
        return 4
    if meta["looks_secret"]:
        print(
            f"error: refused to print {safe_src}:{safe_id} to stdout because it looks like a secret/credential; "
            "use `restore --to-clipboard` or `restore --to-file` (0600) instead",
            file=sys.stderr,
        )
        return 3
    encoded = text.encode("utf-8", "strict")
    if len(encoded) > args.max_bytes:
        print(
            f"error: entry {safe_src}:{safe_id} is {len(encoded)} bytes (> --max-bytes {args.max_bytes}); "
            "use `restore --to-file` or raise --max-bytes explicitly",
            file=sys.stderr,
        )
        return 2
    sys.stdout.write(text)
    return 0


def _cmd_restore(args: argparse.Namespace) -> int:
    safe_src = _sanitize_diag(args.source)
    safe_id = _sanitize_diag(args.id)
    meta, text = _fetch_single(args.source, args.id)
    if meta.get("_oversized"):
        print(
            f"error: entry {safe_src}:{safe_id} exceeds {MAX_READ_BYTES} byte safety limit ({meta['byte_size']} bytes)",
            file=sys.stderr,
        )
        return 2
    if text is None:
        print(f"error: entry {safe_src}:{safe_id} has no UTF-8 text payload", file=sys.stderr)
        return 4
    data = text.encode("utf-8", "strict")
    if len(data) > MAX_READ_BYTES:
        print(
            f"error: entry {safe_src}:{safe_id} exceeds {MAX_READ_BYTES} byte safety limit ({len(data)} bytes)",
            file=sys.stderr,
        )
        return 2
    if args.to_clipboard:
        env = _build_subprocess_env()
        argv = _clip_argv()
        rc, _out, _err = _run_bounded_subprocess(
            argv,
            input_bytes=data,
            env=env,
            timeout=CLIP_SUBPROCESS_TIMEOUT,
            max_output_bytes=MAX_SUBPROCESS_OUTPUT_BYTES,
        )
        if rc != 0:
            print(f"error: clipboard restore command exited {rc}", file=sys.stderr)
            return 2
        receipt = {
            "action": "restored_to_clipboard",
            **_public_meta(meta),
        }
        print(json.dumps(receipt, indent=2))
        return 0
    raw_to_file = args.to_file
    if not raw_to_file or _has_bad_control_chars(raw_to_file) or raw_to_file.endswith(("/", os.sep)):
        print("error: invalid --to-file path", file=sys.stderr)
        return 2
    target = _expand_user_path(raw_to_file)
    _write_atomic_0600(target, data, force=bool(args.force))
    receipt = {
        "action": "restored_to_file",
        "path": str(target),
        "mode": "0600",
        **_public_meta(meta),
    }
    print(json.dumps(receipt, indent=2))
    return 0


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Metadata-first macOS CopyClip/OctoClip history helper.")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_list = sub.add_parser("list", help="List recent clipboard entries (metadata only; never prints text)")
    p_list.add_argument("--source", choices=("auto", "copyclip", "octoclip"), default="auto")
    p_list.add_argument("--limit", type=int, default=15)
    p_list.add_argument("--app", default=None, help="Filter by source app substring")
    p_list.add_argument("--since-minutes", type=float, default=None, help="Only entries newer than N minutes")

    p_find = sub.add_parser("find", help="Search clipboard entries in-memory (prints metadata only; never text)")
    p_find.add_argument("--source", choices=("auto", "copyclip", "octoclip"), default="auto")
    g = p_find.add_mutually_exclusive_group(required=True)
    g.add_argument("--contains", default=None, help="Substring match")
    g.add_argument("--regex", default=None, help="Regular expression match")
    p_find.add_argument("-i", "--ignore-case", action="store_true")
    p_find.add_argument("--app", default=None, help="Filter by source app substring")
    p_find.add_argument("--limit", type=int, default=10)
    p_find.add_argument("--scan-limit", type=int, default=200)

    p_get = sub.add_parser("get", help="Print ONE non-secret entry to stdout (refuses known secret shapes)")
    p_get.add_argument("--source", choices=("copyclip", "octoclip"), required=True)
    p_get.add_argument("--id", required=True)
    p_get.add_argument("--max-bytes", type=int, default=DEFAULT_GET_MAX_BYTES)

    p_res = sub.add_parser("restore", help="Restore ONE entry to clipboard or a 0600 file without printing its value")
    p_res.add_argument("--source", choices=("copyclip", "octoclip"), required=True)
    p_res.add_argument("--id", required=True)
    dest = p_res.add_mutually_exclusive_group(required=True)
    dest.add_argument("--to-clipboard", action="store_true")
    dest.add_argument("--to-file", default=None)
    p_res.add_argument("--force", action="store_true", help="Allow overwriting an existing regular file with --to-file")

    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.cmd == "list":
            return _cmd_list(args)
        if args.cmd == "find":
            return _cmd_find(args)
        if args.cmd == "get":
            return _cmd_get(args)
        if args.cmd == "restore":
            return _cmd_restore(args)
        return 2
    except subprocess.TimeoutExpired:
        print("error: clipboard restore command timed out", file=sys.stderr)
        return 2
    except (ValueError, OSError, sqlite3.Error) as exc:
        print(f"error: {_sanitize_diag(exc)}", file=sys.stderr)
        return 2
    except LookupError as exc:
        print(f"error: {_sanitize_diag(exc)}", file=sys.stderr)
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
