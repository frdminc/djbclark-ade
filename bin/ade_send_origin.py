#!/usr/bin/env python3
"""ade_send_origin: one shared helper that gives every ADE sender with no sending agent a Paseo system origin.

Why (operator ruling 2026-12-18, "never press up-arrow"): a `paseo send` with no `PASEO_AGENT_ID` and no origin looks like
human composer input to the daemon, so after a Stop it is held until someone presses up-arrow in the GUI. Paseo Fork 15+
(frdminc/paseo#35) takes `paseo send --origin LABEL` / `PASEO_SEND_ORIGIN=LABEL` and marks such a send as a `system` message
that queues, never Stop-holds and drains on idle. Precedence in the fork: explicit `--origin` > `PASEO_AGENT_ID` > `PASEO_SEND_ORIGIN` > human.
So the environment variable is safe for any ADE tool: a tool run by an agent keeps sending as that agent.

Client compatibility is a per-host opt-in in config/ade.toml, checked before the daemon capability cache.

Feature detection (never `paseo send --help`, home rule 6): the daemon's own capability, `features.systemMessageOrigin` in
`paseo daemon status --json`. The probe is slow (about 4 s), so the verdict is cached on disk per daemon
(`~/.local/state/djbclark-ade/send-origin/capability.json`, 0600, atomic) with a TTL of 60 s for either verdict (short, so a rollback to a daemon
without the feature fails no send for long: the fork CLI errors when a marked send reaches such a daemon; the `paseo` PATH shim then clears
the cache and sends again unmarked, other senders rely on the TTL, and a rollback procedure runs `ade_send_origin.py clear`). Any failure answers False, so an old daemon, an unreadable daemon or a missing CLI leaves a send exactly
as it is today. This module never sends anything and never raises to its callers.

Library: `origin_supported(...)`, `origin_env(label, env=None, ...)`, `origin_env_for_argv(label, argv, env=None)`, `origin_args(label, ...)`, `valid_label(label)`.
CLI (for shell scripts): `ade_send_origin.py value LABEL [--host H]` prints LABEL when it is usable, else nothing (exit 0 both ways);
`ade_send_origin.py status` prints the cached verdict as JSON; `ade_send_origin.py clear` forgets every cached verdict; exit 2 is a usage error.
"""
from __future__ import annotations

import ipaddress
import json
import math
import os
from pathlib import Path
import pwd
import re
import secrets
import selectors
import socket
import stat
import subprocess
import sys
import time
import tomllib
from typing import Any, Callable, Mapping, Sequence
import unicodedata
from urllib.parse import urlsplit

FEATURE = "systemMessageOrigin"
ENV_VAR = "PASEO_SEND_ORIGIN"
POSITIVE_TTL_S = 60.0  # short on purpose: a rollback to a daemon without the feature must not fail sends for long
NEGATIVE_TTL_S = 60.0
PROBE_TIMEOUT_S = 8.0  # `daemon status --json` takes about 4 s on the fleet
# The fork rejects blank or control-character labels and caps the length; stay well inside a short, printable, lowercase form.
LABEL_RE = re.compile(r"\A[a-z0-9][a-z0-9:._-]{0,47}\Z", re.ASCII)
ADE_SEND_ORIGIN_OFF = "ADE_SEND_ORIGIN_OFF"  # operator or test switch: never add an origin

CONFIG_PATH = Path(__file__).resolve().parents[1] / "config" / "ade.toml"

_MEMO: dict[str, tuple[bool, float]] = {}  # key -> (verdict, when): one probe per process per daemon key per TTL
_warned_invalid_hosts = False

_BAD_UNICODE_CATS = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))
_MAX_PATH_LEN = 4096
_MAX_CACHE_BYTES = 1024 * 1024
_MAX_CACHE_ENTRIES = 1024
_MAX_CONFIG_BYTES = 1024 * 1024
_MAX_HOSTS = 1024
_MAX_HOST_SELECTOR_LEN = 512
_MAX_PROBE_STDOUT_BYTES = 1024 * 1024
_MAX_JSON_DEPTH = 32
_MAX_DIAG_LEN = 512
_CACHE_DIR_NAME = "send-origin"
_CACHE_FILE_NAME = "capability.json"
_CACHE_TTL_PRUNE_S = 86400.0
_LOOPBACK_NAMES = frozenset((
    "local",
    "localhost",
    "localhost.localdomain",
    "localhost6",
    "localhost6.localdomain6",
    "ip6-localhost",
    "ip6-loopback",
    "loopback",
))
_HOST_NAME_RE = re.compile(r"\A[a-z0-9][a-z0-9.-]{0,252}\Z", re.ASCII)
_ASCII_DIGITS_RE = re.compile(r"\A[0-9]{1,5}\Z", re.ASCII)
_REDACT_TAG = "[REDACTED]"
_LINE_SEP_CHARS = frozenset(("\r", "\n", "\t", "\x85", "\u2028", "\u2029"))
_DIAG_BOUNDARY_CHARS = frozenset((" ", "\t", "\"", "'", "`", "<", ">", "&", "?", "#", ";", ",", ")", "{", "}"))
_AUTH_SCHEME_RE = re.compile(
    r"(Bearer|Basic|Digest|AWS4-HMAC-SHA256|Negotiate|NTLM|Token|OAuth|HOBA|Mutual|SCRAM-SHA-256)(?:[ ]+|%20)",
    re.ASCII | re.IGNORECASE,
)
_HTTP_VERB_PREFIXES = ("GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS ")
_HEADER_NAME_START_RE = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,39}:", re.ASCII)
_AUTH_HEADER_KEYS = frozenset(("authorization", "proxy-authorization"))
_HEADER_ONLY_KEYS = frozenset((
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-session-token",
    "x-csrf-token",
    "x-gitlab-token",
    "x-vault-token",
    "private-token",
    "api-key",
    "ocp-apim-subscription-key",
))
_EQ_ONLY_KEYS = frozenset(("pass",))
_KEY_NAMES = tuple(sorted(
    _HEADER_ONLY_KEYS | _EQ_ONLY_KEYS | frozenset((
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_key",
        "secret_key",
        "secret_access_key",
        "aws_secret_access_key",
        "aws_access_key_id",
        "aws_session_token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "oauth_token",
        "session_token",
        "bearer_token",
        "private_token",
        "github_token",
        "gitlab_token",
        "slack_token",
        "token",
        "private_key",
        "signing_key",
        "signing_secret",
        "webhook_secret",
        "session_id",
        "sessionid",
        "jsessionid",
        "phpsessid",
        "credential",
        "credentials",
        "auth",
        "sig",
        "signature",
        "x-amz-signature",
        "x-amz-security-token",
        "x-amz-credential",
        "awsaccesskeyid",
    )),
    key=len,
    reverse=True,
))
_KEY_NAME_SET = frozenset(_KEY_NAMES)
_KEY_WORD_RE = re.compile(r"[A-Za-z](?:[A-Za-z0-9_-]|%(?:25)?(?:5[fF]|2[dD])){2,}", re.ASCII)
_KEY_PCT_RE = re.compile(r"%(?:25)?(5[fF]|2[dD])", re.ASCII)
_PCT_DELIM_HEX = frozenset((
    "09", "0a", "0d", "20", "22", "23", "26", "27", "28",
    "2c", "2f", "3a", "3b", "3c", "3d", "3e", "3f", "5c", "60", "7b",
))
_COLON_SEP_RE = re.compile(r":|%3[aA]|%253[aA]", re.ASCII)
_AT_RE = re.compile(r"@|%40|%2540", re.ASCII)
_JSON_STR_SPECIAL_RE = re.compile(r'["\\\x00-\x1f\ud800-\udfff]')
_ASCII_HEX4_RE = re.compile(r"[0-9A-Fa-f]{4}", re.ASCII)
_INTRO_RE = re.compile(
    r"%253[aA]%252[fF]%252[fF]|%3[aA]%2[fF]%2[fF]|://|:\\/\\/|%252[fF]%252[fF]|%2[fF]%2[fF]|//|\\/\\/",
    re.ASCII,
)
_URI_SPECIAL_RE = re.compile(r"[@:/?#&\\\%\[\] \"'`<>;,){}]", re.ASCII)
_PEM_BEGIN_MARK = "".join(("-----", "BEGIN "))
_PEM_END_MARK = "".join(("-----", "END "))
_PEM_KEY_SUFFIX = "".join(("PRIVATE ", "KEY"))
_PEM_DASH = "-----"
_PLAIN_BEARER_WORDS = frozenset((
    "token", "header", "scheme", "prefix", "value", "format",
    "missing", "invalid", "required", "auth", "credentials", "failed", "error",
))
_PLAIN_BASIC_WORDS = frozenset(("auth", "authentication", "access", "credentials", "mode", "http"))
_TOKEN_PATTERNS: tuple[tuple[tuple[str, ...], re.Pattern[str], str], ...] = (
    (("A",), re.compile(r"\b(?:" + "|".join(("AK" + "IA", "AS" + "IA", "AR" + "OA", "AI" + "DA", "AG" + "PA", "AN" + "PA", "AN" + "VA", "AP" + "KA", "AS" + "CA")) + r")[0-9A-Z]{16}\b", re.ASCII), _REDACT_TAG),
    (("gh",), re.compile(r"\b(?:" + "|".join(("gh" + "p_", "gh" + "o_", "gh" + "u_", "gh" + "s_", "gh" + "r_")) + r")[A-Za-z0-9]{20,}\b", re.ASCII), _REDACT_TAG),
    (("github" + "_pat_",), re.compile(r"\b" + "github" + "_pat_" + r"[A-Za-z0-9_]{20,}\b", re.ASCII), _REDACT_TAG),
    (("sk-",), re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}\b", re.ASCII), _REDACT_TAG),
    (("_live_", "_test_"), re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b", re.ASCII), _REDACT_TAG),
    (("AI" + "za",), re.compile(r"\b" + "AI" + "za" + r"[0-9A-Za-z_-]{35}\b", re.ASCII), _REDACT_TAG),
    (("xox",), re.compile(r"\b" + "xox" + r"[baprs]-[A-Za-z0-9-]{10,}\b", re.ASCII), _REDACT_TAG),
    (("xapp-",), re.compile(r"\b" + "xapp" + r"-[0-9A-Za-z-]{10,}\b", re.ASCII), _REDACT_TAG),
    (("/s", "/S"), re.compile(r"(" + re.escape("hooks." + "slack.com" + "/services/") + r")(?!\[REDACTED\])[A-Za-z0-9/_-]+", re.ASCII | re.IGNORECASE), r"\1" + _REDACT_TAG),
    (("glpat-",), re.compile(r"\b" + "glpat" + r"-[A-Za-z0-9_-]{16,}\b", re.ASCII), _REDACT_TAG),
    (("hf_",), re.compile(r"\b" + "hf" + r"_[A-Za-z0-9]{20,}\b", re.ASCII), _REDACT_TAG),
    (("npm_",), re.compile(r"\b" + "npm" + r"_[A-Za-z0-9]{20,}\b", re.ASCII), _REDACT_TAG),
    (("SG.",), re.compile(r"\b" + "SG" + r"\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b", re.ASCII), _REDACT_TAG),
    (("pypi-",), re.compile(r"\b" + "pypi" + r"-[A-Za-z0-9_-]{20,}\b", re.ASCII), _REDACT_TAG),
    (("dop_v1_",), re.compile(r"\b" + "dop_v1" + r"_[a-f0-9]{32,}\b", re.ASCII), _REDACT_TAG),
    (("dapi",), re.compile(r"\b" + "dapi" + r"[a-f0-9]{32,}\b", re.ASCII), _REDACT_TAG),
    (("ya29.",), re.compile(r"\b" + "ya29" + r"\.[0-9A-Za-z._-]{16,}", re.ASCII), _REDACT_TAG),
    (("1//0",), re.compile(r"1//0[0-9A-Za-z_-]{20,}", re.ASCII), _REDACT_TAG),
    (("ey" + "J",), re.compile(r"\b" + "ey" + "J" + r"[A-Za-z0-9_-]{8,}\." + "ey" + "J" + r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*", re.ASCII), _REDACT_TAG),
    (("=",), re.compile(r"\bAWS4-HMAC-SHA256[ ]+Credential=[^\s\"'<>;&]+(?:[ ]*,[ ]*(?:SignedHeaders|Signature)=[^\s\"'<>;&]+)*", re.ASCII | re.IGNORECASE), "AWS4-HMAC-SHA256 " + _REDACT_TAG),
    (("=",), re.compile(r"\bDigest[ ]+(?:username|realm|nonce|uri|response|qop|nc|cnonce|opaque)=[^;}\r\n]+", re.ASCII | re.IGNORECASE), "Digest " + _REDACT_TAG),
)
_BARE_BEARER_RE = re.compile(
    r"\b(Bearer)[ ]+(?:\[REDACTED\](?:[ ]+(?:\[REDACTED\]|[A-Za-z0-9._~+/=-]{6,}\b(?!:)|[A-Za-z0-9._~+/=-]{1,64}@[A-Za-z0-9._~+/@=-]{1,128}\b(?!:)))*|[A-Za-z0-9._~+/=-]{6,}(?:[ ]+(?:\[REDACTED\]|[A-Za-z0-9._~+/=-]{6,}\b(?!:)))*)",
    re.ASCII | re.IGNORECASE,
)
_BARE_BASIC_RE = re.compile(
    r"\b(Basic)[ ]+(?:\[REDACTED\](?:[ ]+(?:\[REDACTED\]|[A-Za-z0-9+/=_-]{6,}\b(?!:)|[A-Za-z0-9+/=_-]{1,64}@[A-Za-z0-9+/=@_-]{1,128}\b(?!:)))*|[A-Za-z0-9+/=_-]{6,}(?:[ ]+(?:\[REDACTED\]|[A-Za-z0-9+/=_-]{6,}\b(?!:)))*)",
    re.ASCII | re.IGNORECASE,
)
_BARE_FIRST_TOKEN_RE = re.compile(r"\A(?:Bearer|Basic)[ ]+(\[REDACTED\]|[A-Za-z0-9._~+/=-]{6,})", re.ASCII | re.IGNORECASE)
_HAS_ANSI_RE = re.compile(r"[\x1b\x90-\x9f]")
_BAD_CTRL_RE = re.compile(r"[^\x20-\x7e]")


def _has_bad_unicode(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if 0x20 <= code <= 0x7E:
            continue
        if code < 0x20 or 0x7F <= code <= 0x9F:
            return True
        if unicodedata.category(ch) in _BAD_UNICODE_CATS:
            return True
    return False


def _is_exact_clean_str(value: object, *, max_len: int | None = None) -> bool:
    if type(value) is not str:
        return False
    if max_len is not None and len(value) > max_len:
        return False
    return not _has_bad_unicode(value)


def _strip_ansi(text: str) -> str:
    if _HAS_ANSI_RE.search(text) is None:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        code = ord(ch)
        if ch == "\x1b":
            if i + 1 >= n:
                i += 1
                break
            nxt = text[i + 1]
            if nxt == "[":
                j = i + 2
                while j < n and 0x20 <= ord(text[j]) <= 0x3F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
                continue
            if nxt in ("]", "P", "X", "^", "_"):
                is_osc = nxt == "]"
                j = i + 2
                while j < n:
                    cj = text[j]
                    if (is_osc and cj == "\x07") or cj in ("\x9c", "\x18", "\x1a"):
                        j += 1
                        break
                    if cj == "\x1b":
                        if j + 1 < n and text[j + 1] == "\\":
                            j += 2
                        break
                    j += 1
                i = j
                continue
            j = i + 1
            while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                j += 1
            if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                j += 1
            i = j
            continue
        if code == 0x9B:
            j = i + 1
            while j < n and 0x20 <= ord(text[j]) <= 0x3F:
                j += 1
            if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                j += 1
            i = j
            continue
        if code in (0x9D, 0x90, 0x98, 0x9E, 0x9F):
            is_osc = code == 0x9D
            j = i + 1
            while j < n:
                cj = text[j]
                if (is_osc and cj == "\x07") or cj in ("\x9c", "\x18", "\x1a"):
                    j += 1
                    break
                if cj == "\x1b":
                    if j + 1 < n and text[j + 1] == "\\":
                        j += 2
                    break
                j += 1
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _replace_bad_ctrl(match: re.Match[str]) -> str:
    ch = match.group(0)
    if ch in _LINE_SEP_CHARS:
        return " "
    code = ord(ch)
    if code < 0x20 or 0x7F <= code <= 0x9F:
        return ""
    if unicodedata.category(ch) in _BAD_UNICODE_CATS:
        return ""
    return ch


def _strip_controls(text: str) -> str:
    if _BAD_CTRL_RE.search(text) is None:
        return text
    return _BAD_CTRL_RE.sub(_replace_bad_ctrl, text)


def _redact_pem_blocks(text: str) -> str:
    if _PEM_BEGIN_MARK not in text:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        pos = text.find(_PEM_BEGIN_MARK, i)
        if pos < 0:
            out.append(text[i:])
            break
        dash = text.find(_PEM_DASH, pos + len(_PEM_BEGIN_MARK))
        header = text[pos + len(_PEM_BEGIN_MARK):dash] if dash >= 0 and dash - pos <= 80 else ""
        if dash < 0 or _PEM_KEY_SUFFIX not in header:
            out.append(text[i:pos + len(_PEM_BEGIN_MARK)])
            i = pos + len(_PEM_BEGIN_MARK)
            continue
        out.append(text[i:pos])
        out.append(_REDACT_TAG)
        after_hdr = dash + len(_PEM_DASH)
        end_pos = text.find(_PEM_END_MARK, after_hdr)
        if end_pos >= 0:
            end_dash = text.find(_PEM_DASH, end_pos + len(_PEM_END_MARK))
            end_hdr = text[end_pos + len(_PEM_END_MARK):end_dash] if end_dash >= 0 and end_dash - end_pos <= 80 else ""
            if end_dash >= 0 and _PEM_KEY_SUFFIX in end_hdr:
                i = end_dash + len(_PEM_DASH)
                continue
        quote_pos = text.find('"', after_hdr)
        i = quote_pos if quote_pos >= 0 else n
    return "".join(out)


def _match_pct_token(text: str, j: int, n: int) -> tuple[str | None, int]:
    ch = text[j]
    if ch in ("@", ":", "/", "?", "#", "&"):
        return ch, 1
    if ch == "\\" and j + 1 < n and text[j + 1] == "/":
        return "/", 2
    if ch == "%" and j + 2 < n:
        c1, c2 = text[j + 1], text[j + 2]
        if c1 == "4" and c2 == "0":
            return "@", 3
        if c1 == "3" and c2 in ("a", "A"):
            return ":", 3
        if c1 == "2" and c2 in ("f", "F"):
            return "/", 3
        if c1 == "3" and c2 in ("f", "F"):
            return "?", 3
        if c1 == "2" and c2 == "3":
            return "#", 3
        if c1 == "2" and c2 == "6":
            return "&", 3
        if c1 == "2" and c2 == "5" and j + 4 < n:
            d1, d2 = text[j + 3], text[j + 4]
            if d1 == "4" and d2 == "0":
                return "@", 5
            if d1 == "3" and d2 in ("a", "A"):
                return ":", 5
            if d1 == "2" and d2 in ("f", "F"):
                return "/", 5
            if d1 == "3" and d2 in ("f", "F"):
                return "?", 5
            if d1 == "2" and d2 == "3":
                return "#", 5
            if d1 == "2" and d2 == "6":
                return "&", 5
    return None, 0


def _is_already_redacted(userinfo: str) -> bool:
    return userinfo == _REDACT_TAG or userinfo == f"{_REDACT_TAG}:{_REDACT_TAG}"


def _is_file_scheme_before(text: str, intro_start: int, intro: str) -> bool:
    if intro not in ("://", ":\\/\\/", "%3A%2F%2F", "%3a%2f%2f", "%253A%252F%252F"):
        if intro_start >= 5 and text[intro_start - 5:intro_start].lower() == "file:":
            return True
        if intro_start >= 7 and text[intro_start - 7:intro_start].lower() == "file%3a":
            return True
        if intro_start >= 9 and text[intro_start - 9:intro_start].lower() == "file%253a":
            return True
        # Check for trailing slashes after file:// (e.g. file:///path)
        k = intro_start
        while k > 0 and text[k - 1] == "/":
            k -= 1
        return k >= 5 and text[k - 5:k].lower() == "file:"
    if intro_start >= 4 and text[intro_start - 4:intro_start].lower() == "file":
        return intro_start == 4 or not (text[intro_start - 5].isalnum() or text[intro_start - 5] in "+.-")
    return False


def _has_cred_colon(seg: str) -> bool:
    m = _COLON_SEP_RE.search(seg)
    return m is not None and m.end() < len(seg)


def _is_valid_port_str(port: str) -> bool:
    return _ASCII_DIGITS_RE.fullmatch(port) is not None and 1 <= int(port) <= 65535


def _redact_uri_credentials(text: str) -> str:
    if "@" not in text and "%40" not in text and "%2540" not in text:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        match = _INTRO_RE.search(text, i)
        if match is None:
            out.append(text[i:])
            break
        intro_start = match.start()
        intro_end = match.end()
        intro = match.group(0)
        if _is_file_scheme_before(text, intro_start, intro):
            out.append(text[i:intro_end])
            i = intro_end
            continue
        j = intro_end
        seen_colon = False
        colon_pos = -1
        colon_len = 0
        seen_slash = False
        first_slash_pos = -1
        first_slash_len = 0
        last_slash_end = -1
        in_bracket = False
        at_pos = -1
        at_len = 0
        seen_multi_at = False
        next_intro_pos = -1
        starts_redacted = text.startswith(_REDACT_TAG, intro_end)
        while j < n:
            spec = _URI_SPECIAL_RE.search(text, j)
            if spec is None:
                j = n
                break
            j = spec.start()
            ch = text[j]
            # Stop before a nested introducer unless it is immediately followed by '@' (e.g. https://u://@host).
            if ch in (":", "%", "/", "\\"):
                nested = _INTRO_RE.match(text, j)
                if nested is not None and nested.group(0) not in ("//", "\\/\\/", "%2F%2F", "%2f%2f", "%252F%252F"):
                    n_end = nested.end()
                    ntok = _match_pct_token(text, n_end, n)[0] if n_end < n else None
                    if ntok != "@":
                        next_intro_pos = j
                        break
            if ch in _DIAG_BOUNDARY_CHARS and ch not in ("&", "?", "#"):
                break
            if ch == "\\":
                if j + 1 < n and text[j + 1] == "@":
                    j += 1
                    continue
                if not (j + 1 < n and text[j + 1] == "/"):
                    break
            if ch == "[" and not seen_slash:
                in_bracket = True
                j += 1
                continue
            if ch == "]" and in_bracket:
                in_bracket = False
                j += 1
                continue
            tok, tok_len = _match_pct_token(text, j, n)
            if tok in ("&", "?", "#"):
                if not starts_redacted:
                    break
                j += tok_len
                continue
            if tok == "@":
                at_pos = j
                at_len = tok_len
                # Prefer the last '@' before any slash/boundary to block double-'@' smuggling.
                k = j + tok_len
                while k < n:
                    ck = text[k]
                    if ck in _DIAG_BOUNDARY_CHARS:
                        break
                    if ck == "\\":
                        if k + 1 < n and text[k + 1] == "@":
                            k += 1
                            continue
                        if not (k + 1 < n and text[k + 1] == "/"):
                            break
                    ktok, klen = _match_pct_token(text, k, n)
                    if ktok in ("/", "&", "?", "#"):
                        break
                    if ktok == "@":
                        at_pos = k
                        at_len = klen
                        seen_multi_at = True
                    k += klen if klen else 1
                break
            if tok == ":":
                if not in_bracket and not seen_colon and not seen_slash:
                    seen_colon = True
                    colon_pos = j
                    colon_len = tok_len
                j += tok_len
                continue
            if tok == "/":
                if not seen_slash:
                    seen_slash = True
                    first_slash_pos = j
                    first_slash_len = tok_len
                last_slash_end = j + tok_len
                j += tok_len
                continue
            j += tok_len if tok_len else 1

        if at_pos < 0:
            advance = next_intro_pos if next_intro_pos >= 0 else max(j, intro_end)
            out.append(text[i:advance])
            i = advance
            continue

        userinfo = text[intro_end:at_pos]
        redact_from = intro_end
        should_redact = False
        if not seen_slash:
            should_redact = bool(userinfo) and not _is_already_redacted(userinfo)
        elif starts_redacted:
            should_redact = not _is_already_redacted(userinfo)
        elif seen_multi_at:
            should_redact = not _is_already_redacted(userinfo)
        elif seen_colon and colon_pos < first_slash_pos:
            u_part = text[intro_end:colon_pos]
            p_part = text[colon_pos + colon_len:first_slash_pos]
            after_slash = text[first_slash_pos + first_slash_len:at_pos]
            is_valid_port = _is_valid_port_str(p_part) and (
                after_slash == "" or "." in u_part or u_part.startswith("[")
            )
            if not is_valid_port:
                should_redact = not _is_already_redacted(userinfo)
            elif _has_cred_colon(after_slash):
                should_redact = True
                redact_from = last_slash_end if last_slash_end > intro_end else intro_end
        else:
            after_slash = text[first_slash_pos + first_slash_len:at_pos]
            if _has_cred_colon(after_slash):
                should_redact = True

        if should_redact:
            out.append(text[i:redact_from])
            out.append(_REDACT_TAG)
            i = at_pos
            continue

        if userinfo == _REDACT_TAG:
            after_at = at_pos + at_len
            k = after_at
            if text.startswith(_REDACT_TAG, k):
                k += len(_REDACT_TAG)
            if k < n:
                stok, slen = _match_pct_token(text, k, n)
                if stok == "/":
                    m_pos = k + slen
                    second_at = -1
                    while m_pos < n:
                        cm = text[m_pos]
                        if cm in _DIAG_BOUNDARY_CHARS or (cm == "\\" and not (m_pos + 1 < n and text[m_pos + 1] in ("/", "@"))):
                            break
                        mtok, mlen = _match_pct_token(text, m_pos, n)
                        if mtok in ("/", "&", "?", "#"):
                            break
                        if mtok == "@":
                            second_at = m_pos
                        m_pos += mlen if mlen else 1
                    if second_at >= 0 and (k > after_at or _has_cred_colon(text[k + slen:second_at])):
                        out.append(text[i:intro_end])
                        out.append(_REDACT_TAG)
                        i = second_at
                        continue
            # Also redact `[REDACTED]@user:nonport` where the colon suffix is not a port.
            seg_end = after_at
            seg_colon_end = -1
            while seg_end < n:
                cs = text[seg_end]
                if cs in _DIAG_BOUNDARY_CHARS or cs == "\\":
                    break
                ctok, clen = _match_pct_token(text, seg_end, n)
                if ctok in ("/", "&", "?", "#"):
                    break
                if ctok == ":" and seg_colon_end < 0:
                    seg_colon_end = seg_end + clen
                seg_end += clen if clen else 1
            if seg_colon_end >= 0:
                port_cand = text[seg_colon_end:seg_end]
                if port_cand and not _is_valid_port_str(port_cand):
                    out.append(text[i:after_at])
                    out.append(_REDACT_TAG)
                    i = seg_end
                    continue

        out.append(text[i:at_pos])
        i = at_pos
    return "".join(out)


def _redact_bare_at_slash(text: str) -> str:
    if "@" not in text and "%40" not in text and "%2540" not in text:
        return text
    out: list[str] = []
    n = len(text)
    emitted = 0
    floor = 0
    for m in _AT_RE.finditer(text):
        at_start, at_end = m.start(), m.end()
        if at_start < floor or at_end >= n:
            continue
        if _match_pct_token(text, at_end, n)[0] != "/":
            continue
        s = at_start
        while s > floor:
            ch = text[s - 1]
            if ch in _DIAG_BOUNDARY_CHARS or ch in ("=", "/", "\\", "[", "]"):
                break
            s -= 1
        before_at = text[s:at_start]
        floor = at_end
        if before_at and _has_cred_colon(before_at) and before_at.lower() != "file:" and not _is_already_redacted(before_at):
            out.append(text[emitted:s])
            out.append(_REDACT_TAG)
            emitted = at_start
    if not emitted and not out:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _redact_bare_redacted_at(text: str) -> str:
    if _REDACT_TAG not in text or ("@" not in text and "%40" not in text and "%2540" not in text):
        return text
    out: list[str] = []
    n = len(text)
    emitted = 0
    pos = 0
    tag_len = len(_REDACT_TAG)
    while pos < n:
        r_pos = text.find(_REDACT_TAG, pos)
        if r_pos < 0:
            break
        r_end = r_pos + tag_len
        if r_end >= n:
            break
        if _INTRO_RE.match(text, r_end) is not None:
            pos = r_end
            continue
        j = r_end
        allow_slash = True
        last_at = -1
        while j < n:
            ch = text[j]
            if ch in _DIAG_BOUNDARY_CHARS or ch == "=":
                break
            if ch == "\\":
                if j + 1 < n and text[j + 1] == "@":
                    j += 1
                    continue
                if allow_slash and j + 1 < n and text[j + 1] == "/":
                    allow_slash = False
                    j += 2
                    continue
                break
            if ch == "[" and text.startswith(_REDACT_TAG, j):
                allow_slash = True
                j += tag_len
                continue
            if ch in ("[", "]"):
                break
            tok, tok_len = _match_pct_token(text, j, n)
            if tok in ("&", "?", "#"):
                break
            if tok == "/":
                if not allow_slash:
                    break
                allow_slash = False
                j += tok_len
                continue
            if tok == "@":
                last_at = j
                allow_slash = False
                j += tok_len
                continue
            allow_slash = False
            j += tok_len if tok_len else 1
        if last_at >= 0 and not _is_already_redacted(text[r_pos:last_at]):
            out.append(text[emitted:r_pos])
            out.append(_REDACT_TAG)
            emitted = last_at
            pos = last_at
            continue
        pos = max(j, r_end)
    if not out:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _count_leading_backslashes(text: str, pos: int, floor: int) -> int:
    k = pos - 1
    count = 0
    while k >= floor and text[k] == "\\":
        count += 1
        k -= 1
    return count


def _find_matching_quote(text: str, start: int, bs_count: int, quote: str) -> int:
    n = len(text)
    j = start
    while j < n:
        pos = text.find(quote, j)
        if pos < 0:
            return n
        run = _count_leading_backslashes(text, pos, start)
        if bs_count == 0:
            if run % 2 == 0:
                return pos
        else:
            if run == bs_count:
                return pos
        j = pos + 1
    return n


def _is_header_boundary_ahead(text: str, pos: int) -> bool:
    for verb in _HTTP_VERB_PREFIXES:
        if text.startswith(verb, pos):
            return True
    return _HEADER_NAME_START_RE.match(text, pos) is not None


def _consume_unquoted_auth_end(text: str, start: int) -> int:
    n = len(text)
    j = start
    while j < n:
        ch = text[j]
        if ch in (",", ";", "}", ")", "\"", "'", "`", "<", ">", "&"):
            break
        if ch == "\\":
            break
        if ch == "]":
            if text[max(start, j - len(_REDACT_TAG) + 1):j + 1] != _REDACT_TAG:
                break
            j += 1
            while j < n and text[j] == "]":
                j += 1
            continue
        if ch == " ":
            k = j
            while k < n and text[k] == " ":
                k += 1
            if k >= n or _is_header_boundary_ahead(text, k):
                break
            j = k
            continue
        j += 1
    return j


def _consume_unquoted_structured_auth_end(text: str, start: int) -> int:
    n = len(text)
    j = start
    in_quote = ""
    while j < n:
        ch = text[j]
        if in_quote:
            if ch == "\\" and j + 1 < n:
                j += 2
                continue
            if ch == in_quote:
                in_quote = ""
            j += 1
            continue
        if ch in ('"', "'"):
            # Only enter quote if this is a k="v" pair; otherwise it closes an outer wrapper quote.
            if j > start and text[j - 1] == "=":
                in_quote = ch
                j += 1
                continue
            break
        if ch in (";", "}", ")", "<", ">", "\\"):
            break
        if ch == ",":
            k = j + 1
            while k < n and text[k] == " ":
                k += 1
            if _is_header_boundary_ahead(text, k):
                break
            j = k
            continue
        if ch == " ":
            k = j
            while k < n and text[k] == " ":
                k += 1
            if k >= n or _is_header_boundary_ahead(text, k):
                break
            j = k
            continue
        j += 1
    return j


def _consume_unquoted_kv_end(text: str, start: int) -> int:
    n = len(text)
    j = start
    while j < n:
        ch = text[j]
        if ch in (" ", "\"", "'", "`", ",", ";", ")", "}", "<", ">", "&", "#", "?"):
            break
        if ch == "\\":
            break
        if ch == "%" and j + 2 < n:
            c1, c2 = text[j + 1], text[j + 2]
            if (
                (c1 == "2" and c2 in ("2", "3", "6", "7"))
                or (c1 == "3" and c2 in ("b", "B", "c", "C", "e", "E", "f", "F"))
                or (c1 == "0" and c2 in ("9", "a", "A", "d", "D"))
            ):
                break
            if c1 == "2" and c2 == "5" and j + 4 < n:
                d1, d2 = text[j + 3], text[j + 4]
                if (
                    (d1 == "2" and d2 in ("2", "3", "6", "7"))
                    or (d1 == "3" and d2 in ("b", "B", "c", "C", "e", "E", "f", "F"))
                    or (d1 == "0" and d2 in ("9", "a", "A", "d", "D"))
                ):
                    break
        j += 1
    return j


def _is_key_boundary_before(text: str, k_start: int) -> bool:
    if k_start <= 0:
        return True
    prev = text[k_start - 1]
    if not prev.isalnum() and prev not in "_-":
        return True
    if k_start >= 3 and text[k_start - 3] == "%" and text[k_start - 2:k_start].lower() in _PCT_DELIM_HEX:
        return True
    if k_start >= 5 and text[k_start - 5:k_start - 2] == "%25" and text[k_start - 2:k_start].lower() in _PCT_DELIM_HEX:
        return True
    return False


def _decode_key_pct_match(match: re.Match[str]) -> str:
    return "_" if match.group(1)[0] == "5" else "-"


def _redact_headers_and_kv(text: str) -> str:
    if ":" not in text and "=" not in text and "%3" not in text and "%253" not in text:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    for m in _KEY_WORD_RE.finditer(text):
        k_start, k_end = m.start(), m.end()
        if k_start < i:
            continue
        raw_word = m.group(0)
        decoded_word = _KEY_PCT_RE.sub(_decode_key_pct_match, raw_word) if "%" in raw_word else raw_word
        if decoded_word and (
            (k_start >= 2 and text[k_start - 2] == "%" and text[k_start - 1:k_start + 1].lower() in _PCT_DELIM_HEX)
            or (k_start >= 4 and text[k_start - 4:k_start - 1] == "%25" and text[k_start - 1:k_start + 1].lower() in _PCT_DELIM_HEX)
        ):
            k_start += 1
            decoded_word = decoded_word[1:]
        if len(decoded_word) > 32:
            continue
        key_lower = decoded_word.lower()
        if key_lower in _KEY_NAME_SET:
            if not _is_key_boundary_before(text, k_start):
                continue
        elif len(decoded_word) >= 4 and key_lower[0] in ("n", "r", "t") and k_start > 0 and text[k_start - 1] == "\\" and key_lower[1:] in _KEY_NAME_SET:
            k_start += 1
            key_lower = key_lower[1:]
        else:
            continue
        if k_end < n and (text[k_end].isalnum() or text[k_end] in "_-"):
            continue
        open_q = ""
        open_bs = 0
        if k_start > i and text[k_start - 1] in ('"', "'"):
            open_q = text[k_start - 1]
            open_bs = _count_leading_backslashes(text, k_start - 1, i)
        j = k_end
        if open_q:
            if j + open_bs < n and text[j:j + open_bs] == "\\" * open_bs and text[j + open_bs] == open_q:
                j += open_bs + 1
            elif j < n and text[j] == open_q:
                j += 1
            else:
                # Outer quote may wrap the entire `Header: value` or `key=value` string.
                open_q = ""
                open_bs = 0
        while j < n and text[j] == " ":
            j += 1
        sep = ""
        if j < n and text[j] in (":", "="):
            sep = text[j]
            j += 1
        elif j + 2 < n and text[j] == "%" and text[j + 1] == "3" and text[j + 2] in ("a", "A", "d", "D"):
            sep = ":" if text[j + 2] in ("a", "A") else "="
            j += 3
        elif j + 4 < n and text[j:j + 3] == "%25" and text[j + 3] == "3" and text[j + 4] in ("a", "A", "d", "D"):
            sep = ":" if text[j + 4] in ("a", "A") else "="
            j += 5
        if not sep:
            continue
        if key_lower in _EQ_ONLY_KEYS and sep != "=":
            continue
        while j < n:
            if text[j] == " ":
                j += 1
            elif text[j:j + 3] == "%20":
                j += 3
            else:
                break
        if j >= n:
            continue

        is_auth = key_lower in _AUTH_HEADER_KEYS
        val_open_q = ""
        val_open_bs = 0
        val_start = j
        if text[j] in ('"', "'"):
            val_open_q = text[j]
            val_open_bs = 0
            val_start = j + 1
        elif text[j] == "\\":
            bs_end = j
            while bs_end < n and text[bs_end] == "\\":
                bs_end += 1
            if bs_end < n and text[bs_end] in ('"', "'"):
                val_open_bs = bs_end - j
                val_open_q = text[bs_end]
                val_start = bs_end + 1
            else:
                continue

        if val_open_q:
            close_pos = _find_matching_quote(text, val_start, val_open_bs, val_open_q)
            val_end = close_pos - val_open_bs if close_pos < n and val_open_bs else close_pos
            if val_end < val_start:
                val_end = close_pos
            raw_val = text[val_start:val_end]
            if not raw_val:
                continue
            if is_auth:
                sm = _AUTH_SCHEME_RE.match(raw_val)
                if sm is not None:
                    scheme_prefix = sm.group(0)
                    rest = raw_val[len(scheme_prefix):]
                    red_val = scheme_prefix + _REDACT_TAG if rest else scheme_prefix
                else:
                    red_val = _REDACT_TAG
                smug_end = 0
                if close_pos < n:
                    after_q = close_pos + 1
                    k = after_q
                    while k < n and text[k] == " ":
                        k += 1
                    if (
                        k < n
                        and text[k] not in (",", ";", "}", ")", "]", '"', "'", "`", "<", ">", "&", "\\")
                        and not _is_header_boundary_ahead(text, k)
                    ):
                        cand_end = _consume_unquoted_auth_end(text, after_q)
                        if cand_end > k:
                            smug_end = cand_end
                if smug_end:
                    out.append(text[i:j])
                    out.append(red_val)
                    i = smug_end
                else:
                    out.append(text[i:val_start])
                    out.append(red_val)
                    i = val_end
            else:
                out.append(text[i:val_start])
                out.append(_REDACT_TAG)
                i = val_end
            continue

        if is_auth:
            sm = _AUTH_SCHEME_RE.match(text, val_start)
            if sm is not None:
                scheme_end = sm.end()
                scheme_name = sm.group(1).lower()
                val_q = ""
                val_q_bs = 0
                val_q_start = scheme_end
                if scheme_end < n and text[scheme_end] in ('"', "'"):
                    val_q = text[scheme_end]
                    val_q_start = scheme_end + 1
                elif scheme_end < n and text[scheme_end] == "\\":
                    bs_end = scheme_end
                    while bs_end < n and text[bs_end] == "\\":
                        bs_end += 1
                    if bs_end < n and text[bs_end] in ('"', "'"):
                        val_q_bs = bs_end - scheme_end
                        val_q = text[bs_end]
                        val_q_start = bs_end + 1
                if val_q and scheme_name not in ("digest", "aws4-hmac-sha256"):
                    cq = _find_matching_quote(text, val_q_start, val_q_bs, val_q)
                    end_pos = cq + 1 if cq < n else n
                    if cq < n:
                        after_cq = cq + 1
                        k = after_cq
                        while k < n and text[k] == " ":
                            k += 1
                        if (
                            k < n
                            and text[k] not in (",", ";", "}", ")", "]", '"', "'", "`", "<", ">", "&", "\\")
                            and not _is_header_boundary_ahead(text, k)
                        ):
                            cand_end = _consume_unquoted_auth_end(text, after_cq)
                            if cand_end > k:
                                end_pos = cand_end
                elif scheme_name in ("digest", "aws4-hmac-sha256"):
                    end_pos = _consume_unquoted_structured_auth_end(text, scheme_end)
                else:
                    end_pos = _consume_unquoted_auth_end(text, scheme_end)
                if end_pos <= scheme_end:
                    continue
                out.append(text[i:scheme_end])
                out.append(_REDACT_TAG)
                i = end_pos
            else:
                end_pos = _consume_unquoted_auth_end(text, val_start)
                if end_pos <= val_start:
                    continue
                out.append(text[i:val_start])
                out.append(_REDACT_TAG)
                i = end_pos
            continue

        end_pos = _consume_unquoted_kv_end(text, val_start)
        if end_pos <= val_start:
            continue
        out.append(text[i:val_start])
        out.append(_REDACT_TAG)
        i = end_pos
    out.append(text[i:])
    return "".join(out)


def _redact_bare_auth(text: str) -> str:
    if "b" not in text and "B" not in text:
        return text

    def _sub_bearer(m: re.Match[str]) -> str:
        full = m.group(0)
        fm = _BARE_FIRST_TOKEN_RE.match(full)
        first = fm.group(1) if fm is not None else ""
        if first.lower() in _PLAIN_BEARER_WORDS:
            return full
        tail = full[len(m.group(1)):]
        stripped = tail.lstrip(" ")
        if stripped == _REDACT_TAG:
            return m.group(1) + " " + _REDACT_TAG
        if stripped.startswith(_REDACT_TAG):
            rest = stripped[len(_REDACT_TAG):].strip(" ")
            if not rest or rest.lower() in _PLAIN_BEARER_WORDS:
                return full
        return m.group(1) + " " + _REDACT_TAG

    def _sub_basic(m: re.Match[str]) -> str:
        full = m.group(0)
        fm = _BARE_FIRST_TOKEN_RE.match(full)
        first = fm.group(1) if fm is not None else ""
        if first.lower() in _PLAIN_BASIC_WORDS:
            return full
        return m.group(1) + " " + _REDACT_TAG

    text = _BARE_BEARER_RE.sub(_sub_bearer, text)
    text = _BARE_BASIC_RE.sub(_sub_basic, text)
    return text


def sanitize_diagnostic(value: object, *, max_len: int | None = None) -> str:
    """Scrub terminal escapes, control/BiDi/surrogate chars, and secrets in O(N) idempotent form."""
    if type(value) is str:
        text = value
    elif type(value) is bytes:
        text = value.decode("utf-8", errors="replace")
    else:
        try:
            text = str(value)
        except Exception:  # noqa: BLE001 - diagnostic formatting must never raise
            text = type(value).__name__
    text = _strip_ansi(text)
    text = _strip_controls(text)
    text = _redact_pem_blocks(text)
    text = _redact_uri_credentials(text)
    text = _redact_bare_at_slash(text)
    text = _redact_bare_redacted_at(text)
    text = _redact_headers_and_kv(text)
    for hints, pattern, repl in _TOKEN_PATTERNS:
        if any(h in text for h in hints):
            text = pattern.sub(repl, text)
    text = _redact_bare_auth(text)
    if max_len is not None and type(max_len) is int and max_len >= 0 and len(text) > max_len:
        cut = max_len
        for idx in range(max(0, cut - len(_REDACT_TAG) + 1), cut):
            if text.startswith(_REDACT_TAG[:cut - idx], idx):
                cut = idx
                break
        text = text[:cut]
    return text


def _warn(message: str) -> None:
    print(sanitize_diagnostic(message, max_len=_MAX_DIAG_LEN), file=sys.stderr)


def _validate_abs_dir(raw: object) -> Path:
    if not _is_exact_clean_str(raw, max_len=_MAX_PATH_LEN):
        raise ValueError("invalid directory path")
    path_str = raw
    if not path_str or path_str.strip() != path_str or not os.path.isabs(path_str):
        raise ValueError("directory path must be absolute")
    p = Path(path_str)
    if ".." in p.parts:
        raise ValueError("directory path must not contain traversal")
    return p


def valid_label(label: object) -> bool:
    return type(label) is str and 1 <= len(label) <= 48 and LABEL_RE.fullmatch(label) is not None


def _state_dir(env: Mapping[str, str]) -> Path:
    raw_state = env.get("ADE_STATE_DIR")
    if raw_state is not None and raw_state != "":
        return _validate_abs_dir(raw_state) / _CACHE_DIR_NAME
    raw_home = env.get("HOME")
    if raw_home is not None and raw_home != "":
        return _validate_abs_dir(raw_home) / ".local" / "state" / "djbclark-ade" / _CACHE_DIR_NAME
    pw_dir = pwd.getpwuid(os.getuid()).pw_dir
    return _validate_abs_dir(pw_dir) / ".local" / "state" / "djbclark-ade" / _CACHE_DIR_NAME


def _validated_state_dir(env: Mapping[str, str]) -> Path | None:
    try:
        return _state_dir(env)
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _daemon_key(paseo: str, host_args: Sequence[str], env: Mapping[str, str]) -> str:
    home = env.get("PASEO_HOME", "")
    host = env.get("PASEO_HOST", "")
    return json.dumps([paseo, list(host_args), home, host], separators=(",", ":"), allow_nan=False, ensure_ascii=True)


_JSON_MAX_INT_DIGITS = 4300
_JSON_ST_OBJ = 1
_JSON_ST_ARR = 2
_JSON_EXPECT_VALUE = 0
_JSON_EXPECT_OBJ_KEY_OR_END = 1
_JSON_EXPECT_OBJ_KEY = 2
_JSON_EXPECT_COLON = 3
_JSON_EXPECT_COMMA_OR_END = 4
_JSON_EXPECT_ARR_VAL_OR_END = 5


def _scan_json_string(text: str, start: int, n: int) -> int:
    i = start + 1
    while i < n:
        m = _JSON_STR_SPECIAL_RE.search(text, i)
        if m is None:
            raise ValueError("unterminated JSON string")
        pos = m.start()
        ch = m.group(0)
        if ch == '"':
            return pos + 1
        if ch == "\\":
            esc_pos = pos + 1
            if esc_pos >= n:
                raise ValueError("unterminated JSON escape")
            esc = text[esc_pos]
            if esc in ('"', "\\", "/", "b", "f", "n", "r", "t"):
                i = esc_pos + 1
                continue
            if esc == "u":
                hex4 = text[esc_pos + 1:esc_pos + 5]
                if len(hex4) != 4 or _ASCII_HEX4_RE.fullmatch(hex4) is None:
                    raise ValueError("invalid JSON unicode escape")
                cp = int(hex4, 16)
                if 0xD800 <= cp <= 0xDFFF:
                    raise ValueError("surrogate escape in JSON string")
                i = esc_pos + 5
                continue
            raise ValueError("invalid JSON escape")
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("surrogate character in JSON string")
        raise ValueError("unescaped control character in JSON string")
    raise ValueError("unterminated JSON string")


def _scan_json_number(text: str, start: int, n: int, max_int_digits: int) -> int:
    i = start
    if i < n and text[i] == "-":
        i += 1
    if i >= n:
        raise ValueError("invalid JSON number")
    ch = text[i]
    if ch == "0":
        i += 1
        if i < n and "0" <= text[i] <= "9":
            raise ValueError("leading zero in JSON number")
    elif "1" <= ch <= "9":
        int_start = i
        while i < n and "0" <= text[i] <= "9":
            i += 1
        if i - int_start > max_int_digits:
            raise ValueError("JSON integer exceeds digit limit")
    else:
        raise ValueError("invalid JSON number")
    is_float = False
    if i < n and text[i] == ".":
        is_float = True
        i += 1
        frac_start = i
        while i < n and "0" <= text[i] <= "9":
            i += 1
        if i == frac_start:
            raise ValueError("invalid JSON fraction")
    if i < n and text[i] in ("e", "E"):
        is_float = True
        i += 1
        if i < n and text[i] in ("+", "-"):
            i += 1
        exp_start = i
        while i < n and "0" <= text[i] <= "9":
            i += 1
        if i == exp_start:
            raise ValueError("invalid JSON exponent")
    if is_float:
        val = float(text[start:i])
        if not math.isfinite(val):
            raise ValueError("non-finite JSON float")
    return i


def _validate_json_preparse(
    text: str,
    max_depth: int = _MAX_JSON_DEPTH,
    max_int_digits: int = _JSON_MAX_INT_DIGITS,
) -> None:
    n = len(text)
    i = 0
    stack: list[int] = []
    mode = _JSON_EXPECT_VALUE
    while True:
        while i < n and text[i] in (" ", "\t", "\r", "\n"):
            i += 1
        if mode == _JSON_EXPECT_COMMA_OR_END:
            if not stack:
                if i < n:
                    raise ValueError("trailing data after JSON value")
                return
            if i >= n:
                raise ValueError("unterminated JSON")
            ch = text[i]
            top = stack[-1]
            if ch == ",":
                i += 1
                mode = _JSON_EXPECT_OBJ_KEY if top == _JSON_ST_OBJ else _JSON_EXPECT_VALUE
                continue
            if (ch == "}" and top == _JSON_ST_OBJ) or (ch == "]" and top == _JSON_ST_ARR):
                stack.pop()
                i += 1
                continue
            raise ValueError("invalid JSON delimiter")
        if i >= n:
            raise ValueError("unterminated JSON")
        ch = text[i]
        if mode == _JSON_EXPECT_OBJ_KEY_OR_END:
            if ch == "}":
                stack.pop()
                i += 1
                mode = _JSON_EXPECT_COMMA_OR_END
                continue
            if ch == '"':
                i = _scan_json_string(text, i, n)
                mode = _JSON_EXPECT_COLON
                continue
            raise ValueError("invalid JSON object key")
        if mode == _JSON_EXPECT_OBJ_KEY:
            if ch == '"':
                i = _scan_json_string(text, i, n)
                mode = _JSON_EXPECT_COLON
                continue
            raise ValueError("invalid JSON object key")
        if mode == _JSON_EXPECT_COLON:
            if ch == ":":
                i += 1
                mode = _JSON_EXPECT_VALUE
                continue
            raise ValueError("expected colon in JSON object")
        if mode == _JSON_EXPECT_ARR_VAL_OR_END:
            if ch == "]":
                stack.pop()
                i += 1
                mode = _JSON_EXPECT_COMMA_OR_END
                continue
        if ch == "{":
            stack.append(_JSON_ST_OBJ)
            if len(stack) > max_depth:
                raise ValueError("JSON exceeds depth limit")
            i += 1
            mode = _JSON_EXPECT_OBJ_KEY_OR_END
        elif ch == "[":
            stack.append(_JSON_ST_ARR)
            if len(stack) > max_depth:
                raise ValueError("JSON exceeds depth limit")
            i += 1
            mode = _JSON_EXPECT_ARR_VAL_OR_END
        elif ch == '"':
            i = _scan_json_string(text, i, n)
            mode = _JSON_EXPECT_COMMA_OR_END
        elif ch == "-" or "0" <= ch <= "9":
            i = _scan_json_number(text, i, n, max_int_digits)
            mode = _JSON_EXPECT_COMMA_OR_END
        elif ch == "t" and text.startswith("true", i):
            i += 4
            mode = _JSON_EXPECT_COMMA_OR_END
        elif ch == "f" and text.startswith("false", i):
            i += 5
            mode = _JSON_EXPECT_COMMA_OR_END
        elif ch == "n" and text.startswith("null", i):
            i += 4
            mode = _JSON_EXPECT_COMMA_OR_END
        else:
            raise ValueError("invalid JSON value")


def _reject_nonfinite(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {token}")


def _parse_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON float")
    return val


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if type(k) is not str:
            raise ValueError("non-string JSON key")
        if k in out:
            raise ValueError("duplicate JSON key")
        out[k] = v
    return out


def _loads_strict_json(raw: bytes | str, *, max_bytes: int) -> Any:
    if type(raw) is bytes:
        if len(raw) > max_bytes:
            raise ValueError("JSON exceeds size limit")
        text = raw.decode("utf-8")
    elif type(raw) is str:
        if len(raw) > max_bytes or len(raw.encode("utf-8", errors="surrogatepass")) > max_bytes:
            raise ValueError("JSON exceeds size limit")
        text = raw
    else:
        raise ValueError("JSON input must be bytes or str")
    _validate_json_preparse(text)
    return json.loads(
        text,
        object_pairs_hook=_no_duplicate_keys,
        parse_constant=_reject_nonfinite,
        parse_float=_parse_finite_float,
    )


def _finite_timestamp(value: object) -> float | None:
    if type(value) is int:
        try:
            fval = float(value)
        except OverflowError:
            return None
        return fval if math.isfinite(fval) else None
    if type(value) is float:
        return value if math.isfinite(value) else None
    return None


def _valid_cache_entry(value: object) -> tuple[bool, float] | None:
    if type(value) is not dict or set(value.keys()) != {"ok", "at"}:
        return None
    ok = value.get("ok")
    at = _finite_timestamp(value.get("at"))
    if type(ok) is not bool or at is None:
        return None
    return ok, at


def _bounded_read_fd(fd: int, max_bytes: int) -> bytes | None:
    chunks: list[bytes] = []
    total = 0
    while True:
        want = min(65536, max_bytes + 1 - total)
        if want <= 0:
            return None
        chunk = os.read(fd, want)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > max_bytes:
            return None
    return b"".join(chunks)


def _open_dir_nofollow(path: Path, *, require_owner_private: bool) -> int:
    dir_str = str(path)
    if not _is_exact_clean_str(dir_str, max_len=_MAX_PATH_LEN) or not path.is_absolute() or ".." in path.parts:
        raise OSError("invalid directory path")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    dfd = os.open(dir_str, flags)
    try:
        st = os.fstat(dfd)
        if not stat.S_ISDIR(st.st_mode):
            raise OSError("not a directory")
        if require_owner_private and (st.st_uid != os.geteuid() or (st.st_mode & 0o022) != 0):
            raise OSError("directory ownership or permissions rejected")
        return dfd
    except BaseException:
        os.close(dfd)
        raise


def _read_regular_file_bounded(
    path: Path,
    *,
    max_bytes: int,
    require_owner_private: bool,
    reject_world_writable: bool = False,
) -> bytes:
    name = path.name
    if not name or name in (".", "..") or not _is_exact_clean_str(name, max_len=255):
        raise OSError("invalid file name")
    dfd = _open_dir_nofollow(path.parent, require_owner_private=require_owner_private)
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(name, flags, dir_fd=dfd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
                raise OSError("file type or size rejected")
            if require_owner_private and (
                st.st_uid != os.geteuid() or st.st_nlink != 1 or (st.st_mode & 0o022) != 0
            ):
                raise OSError("file ownership, link count, or permissions rejected")
            if reject_world_writable and (st.st_mode & 0o002) != 0:
                raise OSError("file must not be world-writable")
            raw = _bounded_read_fd(fd, max_bytes)
            if raw is None:
                raise OSError("file exceeded size bound while reading")
            return raw
        finally:
            os.close(fd)
    finally:
        os.close(dfd)


def _read_cache(path: Path) -> dict[str, Any]:
    if not isinstance(path, Path):
        return {}
    try:
        raw = _read_regular_file_bounded(path, max_bytes=_MAX_CACHE_BYTES, require_owner_private=True)
        data = _loads_strict_json(raw, max_bytes=_MAX_CACHE_BYTES)
    except (OSError, ValueError, RecursionError, TypeError, OverflowError):
        return {}
    if type(data) is not dict:
        return {}
    cleaned: dict[str, Any] = {}
    for k, v in data.items():
        if type(k) is not str:
            continue
        parsed = _valid_cache_entry(v)
        if parsed is not None:
            ok, at = parsed
            cleaned[k] = {"ok": ok, "at": at}
    return cleaned


def _write_cache(path: Path, data: dict[str, Any]) -> None:
    if not isinstance(path, Path) or type(data) is not dict:
        return
    name = path.name
    if not name or name in (".", "..") or not _is_exact_clean_str(name, max_len=255):
        return
    try:
        parent_str = str(path.parent)
        if not _is_exact_clean_str(parent_str, max_len=_MAX_PATH_LEN) or not path.parent.is_absolute() or ".." in path.parent.parts:
            return
        safe_data: dict[str, dict[str, bool | float]] = {}
        for k, v in data.items():
            if type(k) is not str:
                continue
            parsed = _valid_cache_entry(v)
            if parsed is not None:
                ok, at = parsed
                safe_data[k] = {"ok": ok, "at": at}
        if len(safe_data) > _MAX_CACHE_ENTRIES:
            newest = sorted(safe_data.items(), key=lambda item: float(item[1]["at"]), reverse=True)[:_MAX_CACHE_ENTRIES]
            safe_data = dict(newest)
        payload = (json.dumps(safe_data, sort_keys=True, allow_nan=False, ensure_ascii=True, separators=(",", ":")) + "\n").encode("utf-8")
        if len(payload) > _MAX_CACHE_BYTES:
            return
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        dfd = _open_dir_nofollow(path.parent, require_owner_private=True)
        try:
            tmp_name = f".cap-{secrets.token_hex(12)}.tmp"
            oflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
            fd = os.open(tmp_name, oflags, 0o600, dir_fd=dfd)
            try:
                os.fchmod(fd, 0o600)
                view = memoryview(payload)
                written = 0
                while written < len(payload):
                    nwritten = os.write(fd, view[written:])
                    if nwritten <= 0:
                        raise OSError("short write")
                    written += nwritten
                os.fsync(fd)
            except BaseException:
                os.close(fd)
                try:
                    os.unlink(tmp_name, dir_fd=dfd)
                except OSError:
                    pass
                raise
            os.close(fd)
            try:
                os.replace(tmp_name, name, src_dir_fd=dfd, dst_dir_fd=dfd)
                os.fsync(dfd)
            except BaseException:
                try:
                    os.unlink(tmp_name, dir_fd=dfd)
                except OSError:
                    pass
                raise
        finally:
            os.close(dfd)
    except (OSError, ValueError, TypeError):
        pass  # a cache that cannot be written only costs the next probe


def _valid_host_args(host_args: object) -> list[str] | None:
    if not isinstance(host_args, (list, tuple)):
        return None
    if len(host_args) == 0:
        return []
    if len(host_args) != 2:
        return None
    flag, val = host_args[0], host_args[1]
    if type(flag) is not str or flag != "--host":
        return None
    if not _is_exact_clean_str(val, max_len=_MAX_HOST_SELECTOR_LEN) or not val.strip():
        return None
    if val.startswith("-"):
        return None
    return ["--host", val]


def _clean_subprocess_env(env: Mapping[str, str]) -> dict[str, str] | None:
    if not isinstance(env, Mapping):
        return None
    out: dict[str, str] = {}
    for k, v in env.items():
        if type(k) is not str or type(v) is not str:
            return None
        if not k or "=" in k or "\x00" in k or "\x00" in v:
            return None
        out[k] = v
    return out


def _terminate_process(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, 9)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=1.0)
    except subprocess.SubprocessError:
        pass


def _probe(paseo: str, host_args: Sequence[str], env: Mapping[str, str]) -> bool:
    """True only when `paseo daemon status --json` is readable JSON with features.systemMessageOrigin true."""
    if not _is_exact_clean_str(paseo, max_len=_MAX_PATH_LEN) or not paseo or paseo.startswith("-"):
        return False
    clean_hargs = _valid_host_args(host_args)
    clean_env = _clean_subprocess_env(env)
    if clean_hargs is None or clean_env is None:
        return False
    argv = [paseo, *clean_hargs, "daemon", "status", "--json"]
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=clean_env,
            close_fds=True,
            start_new_session=True,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    stdout = proc.stdout
    if stdout is None:
        _terminate_process(proc)
        return False
    deadline = time.monotonic() + PROBE_TIMEOUT_S
    chunks: list[bytes] = []
    total = 0
    fd = stdout.fileno()
    sel = selectors.DefaultSelector()
    try:
        os.set_blocking(fd, False)
        sel.register(fd, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _terminate_process(proc)
                return False
            events = sel.select(timeout=remaining)
            if not events:
                _terminate_process(proc)
                return False
            try:
                chunk = os.read(fd, min(65536, _MAX_PROBE_STDOUT_BYTES + 1 - total))
            except BlockingIOError:
                continue
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > _MAX_PROBE_STDOUT_BYTES:
                _terminate_process(proc)
                return False
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _terminate_process(proc)
            return False
        rc = proc.wait(timeout=remaining)
    except (OSError, subprocess.SubprocessError):
        _terminate_process(proc)
        return False
    finally:
        sel.close()
        stdout.close()
    if rc != 0:
        return False
    try:
        data = _loads_strict_json(b"".join(chunks), max_bytes=_MAX_PROBE_STDOUT_BYTES)
    except (ValueError, RecursionError, TypeError, OverflowError):
        return False
    if type(data) is not dict:
        return False
    feats = data.get("features")
    return type(feats) is dict and feats.get(FEATURE) is True


def _unique_host_selector(selector: object) -> bool:
    if not _is_exact_clean_str(selector, max_len=_MAX_HOST_SELECTOR_LEN) or not selector:
        return False
    if any(c.isspace() or c in "*?{}@\\" for c in selector):
        return False
    try:
        # Accept both bare host selectors and URLs. Bracketed IPv6 is valid.
        candidate = f"//{selector}" if "://" not in selector else selector
        parsed = urlsplit(candidate)
        if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
            return False
        if "://" in selector and not parsed.scheme:
            return False
        _ = parsed.port
        name = parsed.hostname
    except ValueError:
        return False
    if type(name) is not str or not name or "%" in name or len(name) > 253:
        return False
    trimmed = name.rstrip(".")
    if not trimmed or trimmed in _LOOPBACK_NAMES or trimmed.endswith(".localhost"):
        return False
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        # Reject ambiguous numeric forms such as 127.1 and 0x7f000001.
        try:
            socket.inet_aton(name)
        except OSError:
            pass
        else:
            return False
        if ".." in trimmed:
            return False
        return _HOST_NAME_RE.fullmatch(name) is not None and not trimmed.split(".")[-1].isdigit()
    mapped = getattr(address, "ipv4_mapped", None)
    return not any(ip.is_loopback or ip.is_unspecified for ip in (address, mapped) if ip is not None)


def _read_config(path: Path) -> dict[str, Any] | None:
    if not isinstance(path, Path):
        return None
    try:
        raw = _read_regular_file_bounded(
            path,
            max_bytes=_MAX_CONFIG_BYTES,
            require_owner_private=False,
            reject_world_writable=True,
        )
        text = raw.decode("utf-8")
        if "\x00" in text:
            return None
        config = tomllib.loads(text)
    except (OSError, ValueError, RecursionError):
        return None
    return config if type(config) is dict else None


def _resolve_target_host(host_args: Sequence[str], env: Mapping[str, str]) -> str | None:
    clean_hargs = _valid_host_args(host_args)
    if clean_hargs is None:
        return None
    if clean_hargs:
        return clean_hargs[1]
    if "PASEO_HOST" in env:
        raw_host = env["PASEO_HOST"]
        if not _is_exact_clean_str(raw_host, max_len=_MAX_HOST_SELECTOR_LEN):
            return None
        stripped = raw_host.strip()
        if stripped:
            return stripped if stripped == raw_host else None
    try:
        raw_hostname = socket.gethostname()
    except OSError:
        return None
    if not _is_exact_clean_str(raw_hostname, max_len=_MAX_HOST_SELECTOR_LEN):
        return None
    local = raw_hostname.split(".", 1)[0].lower()
    return local or None


def clients_compatible(host_args: Sequence[str], env: Mapping[str, str]) -> bool:
    try:
        # The host selector must match exactly. An allow for the local machine
        # must never carry over to an explicit remote URL or alias.
        if not isinstance(env, Mapping):
            return False
        host = _resolve_target_host(host_args, env)
        if host is None:
            return False
        config = _read_config(CONFIG_PATH)
        if config is None:
            return False
    except (OSError, ValueError, RecursionError, TypeError):
        return False
    if "messaging" not in config:
        return False
    messaging = config.get("messaging")
    if type(messaging) is not dict:
        return False
    hosts = messaging.get("system_origin_hosts", [])
    if type(hosts) is not list or len(hosts) > _MAX_HOSTS or not all(_unique_host_selector(item) for item in hosts):
        global _warned_invalid_hosts
        if not _warned_invalid_hosts:
            _warned_invalid_hosts = True
            _warn("ade-send-origin: invalid system_origin_hosts entry; system origins disabled.")
        return False
    return host in hosts


def origin_supported(
    paseo: str = "paseo",
    host_args: Sequence[str] = (),
    env: Mapping[str, str] | None = None,
    *,
    probe: Callable[[str, Sequence[str], Mapping[str, str]], bool] | None = None,
    now: Callable[[], float] = time.time,
    cache: bool = True,
) -> bool:
    """Whether the target host allows system origins and its daemon reports support."""
    if not _is_exact_clean_str(paseo, max_len=_MAX_PATH_LEN) or not paseo or paseo.startswith("-"):
        return False
    clean_hargs = _valid_host_args(host_args)
    if clean_hargs is None:
        return False
    if env is not None and not isinstance(env, Mapping):
        return False
    e = dict(os.environ if env is None else env)
    if e.get(ADE_SEND_ORIGIN_OFF) or not clients_compatible(clean_hargs, e):
        return False
    if "PASEO_HOME" in e and not _is_exact_clean_str(e["PASEO_HOME"], max_len=_MAX_PATH_LEN):
        return False
    if "PASEO_HOST" in e and not _is_exact_clean_str(e["PASEO_HOST"], max_len=_MAX_HOST_SELECTOR_LEN):
        return False
    has_explicit_state = ("ADE_STATE_DIR" in e and e["ADE_STATE_DIR"] != "") or ("HOME" in e and e["HOME"] != "")
    state_dir = _validated_state_dir(e)
    if has_explicit_state and state_dir is None:
        return False
    try:
        stamp_raw = now()
    except Exception:  # noqa: BLE001 - detection must never break a send
        return False
    stamp = _finite_timestamp(stamp_raw)
    if stamp is None:
        return False
    key = _daemon_key(paseo, clean_hargs, e)
    use_cache = cache is True
    if use_cache and key in _MEMO:
        ok_m, at_m = _MEMO[key]
        if 0 <= stamp - at_m < (POSITIVE_TTL_S if ok_m else NEGATIVE_TTL_S):
            return ok_m
    path = state_dir / _CACHE_FILE_NAME if state_dir is not None else None
    if use_cache and path is not None:
        parsed = _valid_cache_entry(_read_cache(path).get(key))
        if parsed is not None:
            ok_c, at_c = parsed
            ttl = POSITIVE_TTL_S if ok_c else NEGATIVE_TTL_S
            if 0 <= stamp - at_c < ttl:
                _MEMO[key] = (ok_c, at_c)
                return ok_c
    try:
        ok = bool((probe or _probe)(paseo, clean_hargs, e))
    except Exception:  # noqa: BLE001 - detection must never break a send
        ok = False
    if use_cache:
        if path is not None:
            data = _read_cache(path)
            # keep the file small: drop entries older than a day, then record this one
            pruned: dict[str, dict[str, bool | float]] = {}
            for k, v in data.items():
                parsed = _valid_cache_entry(v)
                if parsed is not None and stamp - parsed[1] < _CACHE_TTL_PRUNE_S:
                    pruned[k] = {"ok": parsed[0], "at": parsed[1]}
            pruned[key] = {"ok": ok, "at": stamp}
            _write_cache(path, pruned)
        _MEMO[key] = (ok, stamp)
    return ok


def clear_cache(env: Mapping[str, str] | None = None) -> None:
    """Forget every cached verdict (memory and disk): after a daemon rollback, or when a marked send was refused. Never raises."""
    _MEMO.clear()
    try:
        src = os.environ if env is None else env
        if not isinstance(src, Mapping):
            return
        state_dir = _validated_state_dir(dict(src))
        if state_dir is None:
            return
        dfd = _open_dir_nofollow(state_dir, require_owner_private=True)
        try:
            os.unlink(_CACHE_FILE_NAME, dir_fd=dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def origin_env(
    label: str,
    env: Mapping[str, str] | None = None,
    *,
    paseo: str = "paseo",
    host_args: Sequence[str] = (),
    probe: Callable[[str, Sequence[str], Mapping[str, str]], bool] | None = None,
    cache: bool = True,
) -> dict[str, str]:
    """A copy of `env` (default: os.environ) that carries PASEO_SEND_ORIGIN=label when both the host allowlist and daemon support it.

    Unchanged when the label is invalid, `PASEO_AGENT_ID` is set (a peer send; no probe), the host is unapproved, the daemon is old or unreadable, `ADE_SEND_ORIGIN_OFF` is set, or the caller already
    chose an origin (a pre-set PASEO_SEND_ORIGIN wins). Never raises."""
    if env is not None and not isinstance(env, Mapping):
        return {}
    out = dict(os.environ if env is None else env)
    try:
        if not valid_label(label) or out.get(ENV_VAR) or out.get("PASEO_AGENT_ID"):
            return out  # an agent id makes the send a peer message already (the fork CLI ignores the variable then): no probe
        if origin_supported(paseo, host_args, out, probe=probe, cache=cache):
            out[ENV_VAR] = label
    except Exception:  # noqa: BLE001
        pass
    return out


def send_argv_parts(argv: Sequence[str]) -> tuple[str, list[str]] | None:
    """For a `paseo [--host H] [--server S] send ... [--host H]` argv (up to `--`), `(paseo, host_args)`; None when
    it is not a send. `--host` counts before or after the word `send`, as `--host H` or `--host=H`; the last one wins, as in the CLI."""
    if isinstance(argv, (str, bytes, bytearray)) or not isinstance(argv, Sequence):
        return None
    words: list[str] = []
    for tok in argv:
        if type(tok) is not str:
            return None
        if tok == "--":
            break
        words.append(tok)
    if not words or not _is_exact_clean_str(words[0], max_len=_MAX_PATH_LEN) or not words[0]:
        return None
    found_send = False
    skip_next = False
    for tok in words[1:9]:
        if skip_next:
            skip_next = False
            continue
        if tok == "--host":
            skip_next = True
            continue
        if tok == "send":
            found_send = True
            break
    if not found_send:
        return None
    host: str | None = None
    j = 1
    while j < len(words):
        tok = words[j]
        if tok == "--host":
            if j + 1 >= len(words):
                return None
            val = words[j + 1]
            if not _is_exact_clean_str(val, max_len=_MAX_HOST_SELECTOR_LEN) or not val.strip():
                return None
            host = val
            j += 2
            continue
        if tok.startswith("--host="):
            val = tok[len("--host="):]
            if not _is_exact_clean_str(val, max_len=_MAX_HOST_SELECTOR_LEN) or not val.strip():
                return None
            host = val
        j += 1
    return words[0], (["--host", host] if host is not None else [])


def uses_server_selector(argv: Sequence[str]) -> bool:
    """A registry selector can route to a different daemon than --host or the local default."""
    if isinstance(argv, (str, bytes, bytearray)) or not isinstance(argv, Sequence):
        return True
    for arg in argv:
        if type(arg) is not str:
            return True
        if arg == "--":
            break
        if arg == "--server" or arg.startswith("--server="):
            return True
    return False


def origin_env_for_argv(
    label: str,
    argv: Sequence[str],
    env: Mapping[str, str] | None = None,
    **kw: Any,
) -> dict[str, str] | None:
    """`origin_env` for a ready-made argv: when it is a `paseo ... send`, the env (default os.environ) with the origin added where
    the daemon supports it. Not a send, or any doubt: `env` exactly as given (None stays None, so a caller's inherit-env default holds).
    Never raises."""
    try:
        if env is not None and not isinstance(env, Mapping):
            return dict()
        parts = send_argv_parts(argv)
        if parts is None or uses_server_selector(argv[1:]):
            return None if env is None else dict(env)
        paseo, host_args = parts
        paseo_override = kw.pop("paseo", None)
        paseo = paseo_override if paseo_override else paseo  # a guard shim is argv[0] for the send, but the probe wants the real paseo
        base = dict(os.environ if env is None else env)
        out = origin_env(label, base, paseo=paseo, host_args=host_args, **kw)
        if env is None and out == base:
            return None
        return out
    except Exception:  # noqa: BLE001
        return None if env is None else dict(env)


def origin_args(label: str, *, env: Mapping[str, str] | None = None, **kw: Any) -> list[str]:
    """Return origin flags only for a newly injected origin."""
    base = os.environ if env is None else env
    if not isinstance(base, Mapping) or base.get(ENV_VAR):
        return []
    e = origin_env(label, env=base, **kw)
    return ["--origin", label] if e.get(ENV_VAR) == label else []


def main(argv: Sequence[str] | None = None) -> int:
    raw_args = sys.argv[1:] if argv is None else argv
    if isinstance(raw_args, (str, bytes, bytearray)) or not isinstance(raw_args, Sequence):
        _warn("usage: ade_send_origin.py value LABEL [--host H] | status [--host H] | clear")
        return 2
    args: list[str] = []
    for tok in raw_args:
        if not _is_exact_clean_str(tok, max_len=_MAX_PATH_LEN):
            _warn("ade_send_origin.py: invalid argument")
            return 2
        args.append(tok)
    if args[:1] == ["clear"]:
        if len(args) != 1:
            _warn("usage: ade_send_origin.py value LABEL [--host H] | status [--host H] | clear")
            return 2
        clear_cache()
        return 0
    if not args or args[0] not in ("value", "status"):
        _warn("usage: ade_send_origin.py value LABEL [--host H] | status [--host H] | clear")
        return 2
    host_args: list[str] = []
    rest: list[str] = []
    i = 1
    while i < len(args):
        tok = args[i]
        if tok == "--host":
            if host_args:
                _warn("ade_send_origin.py: duplicate --host")
                return 2
            if i + 1 >= len(args) or not args[i + 1].strip():
                _warn("ade_send_origin.py: --host needs a value")
                return 2
            host_val = args[i + 1]
            if not _is_exact_clean_str(host_val, max_len=_MAX_HOST_SELECTOR_LEN) or host_val.startswith("-"):
                _warn("ade_send_origin.py: invalid --host value")
                return 2
            host_args = ["--host", host_val]
            i += 2
            continue
        rest.append(tok)
        i += 1
    if args[0] == "status":
        if rest:
            _warn("usage: ade_send_origin.py value LABEL [--host H] | status [--host H] | clear")
            return 2
        print(json.dumps({"supported": origin_supported(host_args=host_args), "feature": FEATURE}))
        return 0
    if len(rest) != 1 or not valid_label(rest[0]):
        _warn("ade_send_origin.py: value needs one label like ade:tool-name")
        return 2
    if origin_supported(host_args=host_args):
        print(rest[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
