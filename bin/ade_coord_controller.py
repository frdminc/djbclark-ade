#!/usr/bin/env python3
"""One bounded machine inbox pass. Scheduling belongs to optional plugin/controller."""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
from types import ModuleType
from typing import Any

MAX_HOME_LEN = 4096
MAX_PATH_ENV_LEN = 4096
MAX_ROLE_LEN = 128
MAX_MODULE_BYTES = 1_048_576
MAX_OUTPUT_BYTES = 1_048_576
MAX_ERROR_BYTES = 512
_READ_CHUNK_BYTES = 65_536
_REDACTED = "[REDACTED]"
_MAX_PPK_SKIP_LINES = 4096

_ROLE_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}\Z")
_ENV_PATH_VARS = (
    "ADE_COORD_CONFIG",
    "ADE_COORD_ENROLLMENT_MARKER",
    "ADE_COORD_BUNDLE_ROOT",
)

# Reject NUL, C0/C1 controls, bidi formatting overrides, and lone UTF-16 surrogates.
_BAD_INPUT_CHAR_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]"
)

# Linear-time ANSI/C1 escape scrubbers (disjoint character classes; no nested quantifiers).
_OSC_RE = re.compile(r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c\r\n]*(?:\x07|\x1b\\|\x9c)?")
_DCS_RE = re.compile(
    r"(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c\r\n]*(?:\x1b\\|\x9c)?"
)
_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?")
_ESC_SEQ_RE = re.compile(r"\x1b(?:[ -/]+[@-~]|[@-Z\\-_])?")
_UNICODE_LINE_SEP_RE = re.compile(r"[\u2028\u2029]")
_CTRL_BIDI_SURROGATE_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f"
    r"\u202a-\u202e\u2060-\u206f\ufeff\ud800-\udfff]"
)

# Userinfo scanner boundary characters and colon markers.
_UI_STOP_RE = re.compile(r"[\s\"'<>(),;{}|`]")
_UI_COLON_RE = re.compile(r"(?:%253a|%3a|:)", re.IGNORECASE)
_UI_SCHEME_MAILTO_RE = re.compile(r"^mailto:", re.IGNORECASE)
_AT_RUN_RE = re.compile(r"@+")
_PCT40_RUN_RE = re.compile(r"(?:%40)+")
_PCT2540_RUN_RE = re.compile(r"(?:%2540)+")

# PuTTY PPK sensitive fields (raw \r\n, \n, \r and literal escaped \\r\\n, \\n, \\r).
_PPK_SENSITIVE_FIELD_RE = re.compile(
    r"(?P<field>Private-Lines|Private-MAC|Private-Hash|Argon2-Salt)"
    r"(?P<sep>[ \t]*:[ \t]*)",
    re.IGNORECASE,
)
_PPK_KNOWN_HEADER_RE = re.compile(
    r"(?:PuTTY-User-Key-File-[23]|Encryption|Comment|Public-Lines|Key-Derivation|"
    r"Argon2-Memory|Argon2-Passes|Argon2-Parallelism|Argon2-Salt|"
    r"Private-Lines|Private-MAC|Private-Hash)[ \t]*:",
    re.IGNORECASE,
)
_ESC_LINE_END_RE = re.compile(r'\\r\\n|\\n|\\r|\r|\n|"')
_PPK_B64_LIKE_RE = re.compile(r"[A-Za-z0-9+/=_-]{16,}")
_PPK_B64_FULL_RE = re.compile(r"[A-Za-z0-9+/=_-]{16,}\Z")
_PPK_HEADERLESS_MAC_BODY_RE = re.compile(r"(?:^|[\s\"'=(:])(?P<body>AAAA[A-Za-z0-9+/=_-]{4,})\Z")

# Header names (constructed so no full header literal sits beside a colon/value).
_SENSITIVE_HEADERS = (
    "proxy-" + "authorization",
    "authorization",
    "set-" + "cookie",
    "cookie",
    "x-auth-" + "token",
    "x-api-" + "key",
    "x-access-" + "token",
    "x-session-" + "token",
    "x-csrf-" + "token",
    "x-vault-" + "token",
    "private-" + "token",
    "x-ovh-" + "application",
    "x-ovh-" + "consumer",
    "x-ovh-" + "signature",
    "x-ovh-" + "token",
)
_NOCOLON_HEADERS = frozenset({
    "x-auth-" + "token",
    "x-api-" + "key",
    "x-access-" + "token",
    "x-session-" + "token",
    "x-vault-" + "token",
    "private-" + "token",
    "x-ovh-" + "application",
    "x-ovh-" + "consumer",
    "x-ovh-" + "signature",
    "x-ovh-" + "token",
})
_HDR_NAME_ALT = "|".join(re.escape(h) for h in _SENSITIVE_HEADERS)
_HDR_RE = re.compile(
    rf"(?P<name>{_HDR_NAME_ALT})(?P<sep>[ \t]*[:=][ \t]*|[ \t]+)",
    re.IGNORECASE,
)
_HDR_COLON_END_RE = re.compile(r"\r|\n|\"|'|\\r|\\n|%0[da]", re.IGNORECASE)
_HDR_NOCOLON_END_RE = re.compile(r"[\s\"'<>(),;{}|`]|\\r|\\n|%0[da]", re.IGNORECASE)
_HDR_BOUNDARY_RE = re.compile(r"\\r|\\n|%0[da]", re.IGNORECASE)
_HDR_FAST_HINTS = (
    "auth",
    "cookie",
    "x-api-",
    "x-access-",
    "x-session-",
    "x-csrf-",
    "x-vault-",
    "private-",
    "ovh",
)

# CLI credential flags.
_CLI_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<flag>--proxy-user|--user|--oauth2-bearer|-U|-u)"
    r"(?P<gap>=[ \t]*|[ \t]*)",
)

# URL query parameter secret keys.
_QUERY_SECRET_KEYS = frozenset({
    "token",
    "access_token",
    "auth_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "pass" + "word",
    "pass" + "wd",
    "pwd",
    "sig",
    "signature",
    "x-amz-signature",
    "x-amz-security-token",
    "x-amz-credential",
    "auth",
    "session",
    "session_token",
    "session_id",
    "sas",
    "code",
})
_QUERY_PARAM_RE = re.compile(
    r"(?P<prefix>[?&]|%3f|%26)(?P<key>[A-Za-z0-9_.-]{1,64})=",
    re.IGNORECASE,
)

# Key-value scanner for env, export, YAML, JSON, and escaped JSON.
_KV_RE = re.compile(
    r"(?P<key>[A-Za-z_][A-Za-z0-9_.-]{2,63})"
    r"(?P<kq_end>(?:\\+[\"']|[\"'])?)"
    r"(?P<sep>[ \t]*[:=][ \t]*)",
)
_KV_FAST_HINTS = (
    "tok",
    "pass",
    "pwd",
    "secret",
    "cred",
    "key",
    "auth",
    "cookie",
    "bearer",
    "session",
    "signature",
    "ovh",
)
_NON_SECRET_LITERALS = frozenset({"", _REDACTED, "null", "true", "false", "none"})
_SENSITIVE_KEY_EXACT = frozenset({
    "tok",
    "token",
    "pass" + "word",
    "pass" + "wd",
    "pass" + "phrase",
    "pass",
    "pwd",
    "secret",
    "credential",
    "credentials",
    "apikey",
    "accesskey",
    "authkey",
    "privatekey",
    "signingkey",
    "masterkey",
    "encryptionkey",
    "clientsecret",
    "webhooksecret",
    "sessionid",
    "sessiontoken",
    "bearer",
    "cookie",
    "authorization",
    "authtoken",
    "accesstoken",
    "refreshtoken",
    "idtoken",
    "csrftoken",
    "vaulttoken",
    "ovhapplication",
    "ovhconsumer",
    "ovhsignature",
    "ovhtoken",
})
_SENSITIVE_KEY_SUFFIX_WORDS = frozenset({
    "token",
    "tok",
    "pass" + "word",
    "pass" + "wd",
    "pass" + "phrase",
    "pwd",
    "secret",
    "credential",
    "credentials",
    "cookie",
    "authorization",
    "bearer",
    "signature",
})
_SAFE_KEY_TAILS = frozenset({
    "required",
    "enabled",
    "disabled",
    "set",
    "exists",
    "len",
    "length",
    "count",
    "type",
    "mode",
    "name",
    "hint",
    "alg",
    "algorithm",
    "policy",
    "format",
    "version",
    "id",
    "url",
    "uri",
    "host",
    "port",
    "scheme",
    "ttl",
    "timeout",
    "expiry",
    "expires",
    "header",
})

# High-confidence standalone signatures.
_DER_B64_PKCS8_80_RE = re.compile(
    r"(?<![A-Za-z0-9+/])MII[A-Za-z0-9+/]{77,}={0,2}"
)
_SLACK_WH_RE = re.compile(
    r"(?:https?(?::|%3a)(?:/|%2f){2})?hooks\.slack(?:-gov)?\.com"
    r"(?:/|%2f)(?:services|workflows|triggers)(?:/|%2f)[^\s\"'<>\)\\;,]+",
    re.IGNORECASE,
)
_SLACK_WH_SHORT_RE = re.compile(
    r"(?<![A-Za-z0-9])T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{6,}(?![A-Za-z0-9])"
)
_DISCORD_WH_RE = re.compile(
    r"(?:https?(?::|%3a)(?:/|%2f){2})?(?:(?:ptb|canary|media)\.)?discord(?:app)?\.com"
    r"(?:/|%2f)api(?:/|%2f)(?:v[0-9]+(?:/|%2f))?webhooks(?:/|%2f)"
    r"[A-Za-z0-9_-]+(?:/|%2f)[^\s\"'<>\)\\;,]+",
    re.IGNORECASE,
)
_DISCORD_WH_REL_RE = re.compile(
    r"(?:/|%2f)(?:v[0-9]+(?:/|%2f))?webhooks(?:/|%2f)"
    r"[0-9]{6,}(?:/|%2f)[A-Za-z0-9_.-]+",
    re.IGNORECASE,
)
_GH_PAT_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,})"
)
_AWS_AKIA_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}(?![0-9A-Z])"
)
_SLACK_TOK_RE = re.compile(r"(?<![A-Za-z0-9-])xox[abprs]-[A-Za-z0-9-]{10,}")
_SK_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_-])sk-(?:ant-|proj-|live_|test_)?[A-Za-z0-9_-]{20,}"
)
_GOOGLE_API_KEY_RE = re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{30,}")
_NKEY_SEED_RE = re.compile(r"(?<![A-Za-z0-9])S[A-Z][A-Z2-7]{54}(?![A-Za-z0-9])")
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}"
    r"(?![A-Za-z0-9_-])"
)

# Prose bearer / token forms.
_PROSE_STOPWORDS = frozenset({
    "a", "an", "and", "are", "auth", "authentication", "authorization",
    "be", "bearer", "credentials", "empty", "expired", "failed", "false", "for",
    "format", "from", "header", "headers", "in", "invalid", "is", "missing",
    "none", "not", "null", "of", "or", "present", "absent", "redacted",
    "required", "scheme", "string", "the", "to", "token", "tokens", "true",
    "unset", "value", "values", "was", "with",
})
_PROSE_BEARER_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<label>bearer)(?P<sep>[ \t]*[:=][ \t]*|[ \t]+)"
    r"(?P<val>\"[^\r\n\"]*\"|'[^\r\n']*'|\[+REDACTED\]+|[^\s,;}\])<>\"']+)",
    re.IGNORECASE,
)
_PROSE_TOK_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?P<label>(?:api|auth|access|bearer|session|refresh|id|private|client)[ \t_-]+"
    r"(?:token|secret|key)|token|secret|pass" + r"word|pass" + r"wd|pass" + r"phrase)"
    r"(?P<sep>[ \t]+(?:is|was|equals)[ \t]+|[ \t]*[:=][ \t]*|[ \t]+)"
    r"(?P<val>\"[^\r\n\"]*\"|'[^\r\n']*'|\[+REDACTED\]+|[^\s,;}\])<>\"']+)",
    re.IGNORECASE,
)
_CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")
_KEY_PART_RE = re.compile(r"[_.-]+")
_PEM_BEGIN_MARK = "-----BEGIN "
_PEM_END_MARK = "-----END "
_PEM_KEY_SUFFIX = "PRIVATE KEY-----"
_AGE_SECRET_PREFIX = "AGE-" + "SECRET-" + "KEY-1"
_AGE_SECRET_RE = re.compile(
    rf"(?<![A-Za-z0-9_-]){_AGE_SECRET_PREFIX}[0-9A-Za-z]{{20,}}(?![0-9A-Za-z])",
    re.IGNORECASE,
)
_DIGEST_KEYS = (
    "username", "realm", "nonce", "uri", "response", "algorithm",
    "cnonce", "opaque", "qop", "nc", "userhash", "domain",
    "stale", "nextnonce", "rspauth", "charset",
)
_DIGEST_START_RE = re.compile(
    rf"(?<![A-Za-z0-9_-])Digest(?P<sep>[ \t]*(?::[ \t]*|[ \t]+))"
    rf"(?=(?:\[\[|\[)?(?:\\?\"|\\?')?(?:{'|'.join(_DIGEST_KEYS)})[ \t]*=)",
    re.IGNORECASE,
)
_DIGEST_PARAM_KEY_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}[ \t]*=[ \t]*")
_DIGEST_UNQUOTED_END_RE = re.compile(r"[\s,;\r\n\]\)\}>]|\\r|\\n")
_KV_UNQUOTED_END_RE = re.compile(r"[\s;,}\]>)&]|\\r|\\n")
_KV_YAML_END_RE = re.compile(r"[\r\n;,}\]>]|\\r|\\n|\s#")
_DOUBLE_BRACKET_DIGEST_RE = re.compile(
    r"\[\[(?:(?:(?:sha-?(?:1|256|384|512)|md5|hmac-sha256):)?[0-9a-fA-F]{32,128}"
    r"|(?:sha-?(?:1|256|384|512)|md5|hmac-sha256):[A-Za-z0-9+/=_-]{16,256})\]\]",
    re.IGNORECASE,
)

_COORD_CACHE: ModuleType | None = None


class _ControllerArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that sanitizes stderr diagnostics before exiting."""

    def error(self, message: str) -> None:
        safe = sanitize_diagnostic(message, max_bytes=MAX_ERROR_BYTES, single_line=True)
        _write_stderr(f"{self.prog}: error: {safe}\n")
        self.exit(2)


def _truncate_utf8(text: str, max_bytes: int) -> str:
    """Truncate text to at most max_bytes UTF-8 bytes without splitting code points."""
    if max_bytes <= 0 or not text:
        return ""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return encoded.decode("utf-8", errors="replace")
    cut = encoded[:max_bytes].decode("utf-8", errors="ignore")
    # Avoid leaving a truncated "[REDA..." prefix if truncation landed inside [REDACTED].
    last_open = cut.rfind("[")
    if last_open != -1 and _REDACTED.startswith(cut[last_open:]) and cut[last_open:] != _REDACTED:
        cut = cut[:last_open]
    return cut


def _consume_line_sep(text: str, pos: int, *, escaped: bool = False) -> int:
    """Consume one raw or backslash-escaped line separator (including bare \\r)."""
    if escaped:
        if text.startswith("\\r\\n", pos):
            return pos + 4
        if text.startswith("\\n", pos) or text.startswith("\\r", pos):
            return pos + 2
        return pos
    if text.startswith("\r\n", pos):
        return pos + 2
    if pos < len(text) and text[pos] in ("\n", "\r"):
        return pos + 1
    return pos


def _line_sep_at(text: str, pos: int, *, escaped: bool) -> int:
    """Return length of the line separator starting at pos, else 0."""
    return _consume_line_sep(text, pos, escaped=escaped) - pos


def _find_line_end(text: str, pos: int, *, escaped: bool) -> int:
    """Find the end of the current line (exclusive of line separator or quote in escaped mode)."""
    n = len(text)
    if not escaped:
        nl = text.find("\n", pos)
        cr = text.find("\r", pos)
        if nl == -1:
            return n if cr == -1 else cr
        if cr == -1:
            return nl
        return nl if nl < cr else cr
    match = _ESC_LINE_END_RE.search(text, pos)
    return match.start() if match is not None else n


def _is_balanced_redacted(value: str) -> bool:
    """Return True if value is [REDACTED] or bracket-wrapped [REDACTED]."""
    if len(value) < 10 or value[0] != "[" or value[-1] != "]":
        return False
    if value == _REDACTED:
        return True
    return value.lstrip("[").rstrip("]") == "REDACTED"


def _strip_trail_q_dot_space(text: str, start: int, end: int) -> int:
    """Trim trailing sentence punctuation ('.', '?.') when followed by whitespace or EOL."""
    trimmed = end
    nxt = text[end] if end < len(text) else ""
    if not nxt or nxt.isspace():
        while trimmed > start and text[trimmed - 1] in (".", "?"):
            if text[trimmed - 1] == "?" and trimmed - 1 > start and text[trimmed - 2] != ".":
                trimmed -= 1
                break
            trimmed -= 1
    return trimmed


_C1_ESC_CHARS = ("\x1b", "\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f")


def _scrub_ansi_and_controls(text: str) -> str:
    """Strip ANSI/C1 escape sequences, controls (keeping \\t\\n\\r), bidi, and surrogates."""
    cleaned = text
    if any(ch in cleaned for ch in _C1_ESC_CHARS):
        cleaned = _OSC_RE.sub("", cleaned)
        cleaned = _DCS_RE.sub("", cleaned)
        cleaned = _CSI_RE.sub("", cleaned)
        cleaned = _ESC_SEQ_RE.sub("", cleaned)
    if "\u2028" in cleaned or "\u2029" in cleaned:
        cleaned = _UNICODE_LINE_SEP_RE.sub("\n", cleaned)
    return _CTRL_BIDI_SURROGATE_RE.sub("", cleaned)


def _redact_pem_blocks(text: str) -> str:
    """Redact PEM private key blocks (raw, escaped, or truncated) in O(N)."""
    if _PEM_BEGIN_MARK not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        start = text.find(_PEM_BEGIN_MARK, pos)
        if start == -1:
            out.append(text[pos:])
            break
        header_end = text.find("-----", start + len(_PEM_BEGIN_MARK))
        if header_end == -1:
            out.append(text[pos:])
            break
        label = text[start + len(_PEM_BEGIN_MARK) : header_end + 5]
        if not label.endswith(_PEM_KEY_SUFFIX) or len(label) > 64:
            out.append(text[pos : header_end + 5])
            pos = header_end + 5
            continue
        out.append(text[pos:start])
        out.append(_REDACTED)
        body_start = header_end + 5
        end_mark = text.find(_PEM_END_MARK, body_start)
        if end_mark == -1:
            pos = n
            break
        end_close = text.find("-----", end_mark + len(_PEM_END_MARK))
        if end_close == -1:
            pos = n
            break
        pos = end_close + 5
    return "".join(out)


def _is_ppk_boundary(text: str, pos: int) -> bool:
    """Return True if pos is start-of-string or immediately after a raw/escaped line sep."""
    if pos == 0:
        return True
    if text[pos - 1] in ("\n", "\r"):
        return True
    if pos >= 2 and text[pos - 2 : pos] in ("\\n", "\\r"):
        return True
    return False


def _prev_ppk_body_span(text: str, field_start: int, floor: int) -> tuple[int, int] | None:
    """Return (start, end) of a headerless PPK key body line directly before field_start."""
    if field_start <= floor:
        return None
    sep_start = field_start
    escaped = False
    if field_start >= floor + 4 and text[field_start - 4 : field_start] == "\\r\\n":
        sep_start = field_start - 4
        escaped = True
    elif field_start >= floor + 2 and text[field_start - 2 : field_start] in ("\\n", "\\r"):
        sep_start = field_start - 2
        escaped = True
    elif field_start >= floor + 2 and text[field_start - 2 : field_start] == "\r\n":
        sep_start = field_start - 2
    elif text[field_start - 1] in ("\n", "\r"):
        sep_start = field_start - 1
    else:
        return None
    scan_floor = max(floor, sep_start - 2048)
    prev_start = scan_floor
    if escaped:
        for tok in ("\\r\\n", "\\n", "\\r"):
            idx = text.rfind(tok, scan_floor, sep_start)
            if idx != -1 and idx + len(tok) > prev_start:
                prev_start = idx + len(tok)
    nl = text.rfind("\n", prev_start, sep_start)
    cr = text.rfind("\r", prev_start, sep_start)
    raw_sep = nl if nl > cr else cr
    if raw_sep != -1 and raw_sep + 1 > prev_start:
        prev_start = raw_sep + 1
    while prev_start < sep_start and text[prev_start] in (" ", "\t"):
        prev_start += 1
    prev_end = sep_start
    while prev_end > prev_start and text[prev_end - 1] in (" ", "\t"):
        prev_end -= 1
    if prev_end <= prev_start:
        return None
    prev_line = text[prev_start:prev_end]
    if _is_balanced_redacted(prev_line):
        return None
    if _PPK_KNOWN_HEADER_RE.match(prev_line):
        return None
    if _PPK_B64_FULL_RE.match(prev_line):
        return (prev_start, prev_end)
    mac_match = _PPK_HEADERLESS_MAC_BODY_RE.search(prev_line)
    if mac_match is not None:
        return (prev_start + mac_match.start("body"), prev_start + mac_match.end("body"))
    return None


def _redact_ppk_blocks(text: str) -> str:
    """Redact PuTTY PPK v2/v3 sensitive fields and private payloads in O(N)."""
    low = text.lower()
    if "private-" not in low and "argon2-salt" not in low:
        return text
    out: list[str] = []
    emitted = 0
    skip_until = 0
    n = len(text)
    for match in _PPK_SENSITIVE_FIELD_RE.finditer(text):
        m_start = match.start()
        if m_start < skip_until:
            continue
        if not _is_ppk_boundary(text, m_start):
            continue
        field = match.group("field")
        field_low = field.lower()
        sep = match.group("sep")
        val_start = match.end()
        line_end_raw = _find_line_end(text, val_start, escaped=False)
        esc_idx = text.find("\\", val_start, line_end_raw)
        escaped = esc_idx != -1 and (
            text.startswith("\\r\\n", esc_idx)
            or text.startswith("\\n", esc_idx)
            or text.startswith("\\r", esc_idx)
        )
        line_end = _find_line_end(text, val_start, escaped=True) if escaped else line_end_raw
        val = text[val_start:line_end].strip()
        prev_span = (
            _prev_ppk_body_span(text, m_start, emitted)
            if field_low in ("private-mac", "private-hash")
            else None
        )
        val_needs_redact = bool(val) and not _is_balanced_redacted(val)
        if not val_needs_redact and prev_span is None:
            nxt = _consume_line_sep(text, line_end, escaped=escaped)
            skip_until = nxt if nxt > line_end else line_end
            continue

        if prev_span is not None:
            out.append(text[emitted : prev_span[0]])
            out.append(_REDACTED)
            emitted = prev_span[1]
        if not val_needs_redact:
            skip_until = _consume_line_sep(text, line_end, escaped=escaped)
            continue
        out.append(text[emitted:m_start])
        out.append(f"{field}{sep}{_REDACTED}")
        emitted = line_end
        cur = line_end
        if field_low == "private-lines":
            expected_lines = int(val) if val.isdigit() else 0
            sep_len = _line_sep_at(text, cur, escaped=escaped)
            if sep_len > 0:
                out.append(text[cur : cur + sep_len])
                cur += sep_len
                emitted = cur
                max_lines = min(expected_lines, _MAX_PPK_SKIP_LINES) if expected_lines > 0 else 0
                skipped = 0
                saw_payload = False
                while cur < n:
                    if _PPK_KNOWN_HEADER_RE.match(text, cur, cur + 64):
                        break
                    if escaped and text[cur] == '"':
                        break
                    next_end = _find_line_end(text, cur, escaped=escaped)
                    line = text[cur:next_end]
                    if not line.strip():
                        break
                    if max_lines > 0:
                        if skipped >= max_lines:
                            break
                    elif not _PPK_B64_LIKE_RE.match(text, cur, next_end):
                        break
                    saw_payload = True
                    skipped += 1
                    cur = next_end
                    next_sep_len = _line_sep_at(text, cur, escaped=escaped)
                    if next_sep_len > 0 and (max_lines == 0 or skipped < max_lines):
                        cur += next_sep_len
                    else:
                        break
                if saw_payload:
                    out.append(_REDACTED)
                    emitted = cur
        skip_until = cur
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


_UI_WS_CHARS = (" ", "\t", "\u00a0")


def _next_at_marker(text: str, pos: int, cache: list[int | None]) -> tuple[int, int] | None:
    """Return earliest ('@', '%40', or '%2540') match at or after pos using cached finds."""
    p0, p1, p2 = cache
    if p0 is None or (p0 != -1 and p0 < pos):
        p0 = text.find("@", pos)
        cache[0] = p0
    if p1 is None or (p1 != -1 and p1 < pos):
        p1 = text.find("%40", pos)
        cache[1] = p1
    if p2 is None or (p2 != -1 and p2 < pos):
        p2 = text.find("%2540", pos)
        cache[2] = p2
    best_idx = p0
    best_end = p0 + 1 if p0 != -1 else -1
    if p1 != -1 and (best_idx == -1 or p1 < best_idx):
        best_idx = p1
        best_end = p1 + 3
    if p2 != -1 and (best_idx == -1 or p2 < best_idx):
        best_idx = p2
        best_end = p2 + 5
    if best_idx == -1:
        return None
    return (best_idx, best_end)


def _last_stop_end(text: str, floor: int, limit: int) -> int:
    """Return index just after the last _UI_STOP_RE match in text[floor:limit], else floor."""
    if floor >= limit:
        return floor
    if limit - floor == 1:
        return limit if _UI_STOP_RE.match(text, floor) else floor
    last = floor
    for match in _UI_STOP_RE.finditer(text, floor, limit):
        last = match.end()
    return last


def _skip_leading_brackets(text: str, pos: int, limit: int) -> int:
    """Skip a contiguous run of '[' characters without rescanning."""
    while pos < limit and text[pos] == "[":
        pos += 1
    return pos


def _ends_with_balanced_redacted(text: str, end: int, floor: int) -> bool:
    """Return True if text[floor:end] ends with [REDACTED] or bracket-wrapped [REDACTED]."""
    if end <= floor or text[end - 1] != "]":
        return False
    m_len = len(_REDACTED)
    if end >= floor + m_len and text[end - m_len : end] == _REDACTED:
        return True
    r = end
    while r > floor and text[r - 1] == "]":
        r -= 1
    return r >= floor + 9 and text[r - 8 : r] == "REDACTED" and text[r - 9] == "["


def _at_slash_len(text: str, pos: int, has_pct: bool) -> int:
    """Return length of raw or percent-encoded slash at pos, else 0."""
    if pos >= len(text):
        return 0
    ch = text[pos]
    if ch == "/":
        return 1
    if has_pct and ch == "%":
        if text.startswith("%2f", pos) or text.startswith("%2F", pos):
            return 3
        if text.startswith("%252f", pos) or text.startswith("%252F", pos):
            return 5
    return 0


def _find_at_slash_tok_end(
    text: str,
    tok_start: int,
    has_stop: bool,
    has_pct: bool,
    cache: list[int | None],
) -> int:
    """Return end index of token after '@/', stopping before stop chars or next '@' marker."""
    n = len(text)
    limit = n
    if has_stop:
        stop_match = _UI_STOP_RE.search(text, tok_start, n)
        if stop_match is not None:
            limit = stop_match.start()
    p0, p1, p2 = cache
    if p0 != -1:
        if p0 is None or p0 < tok_start:
            p0 = text.find("@", tok_start, limit)
            if p0 == -1 and text.find("@", tok_start) == -1:
                cache[0] = -1
        if p0 != -1 and p0 < limit:
            limit = p0
    if has_pct:
        if p1 != -1:
            if p1 is None or p1 < tok_start:
                p1 = text.find("%40", tok_start, limit)
            if p1 != -1 and p1 < limit:
                limit = p1
        if p2 != -1:
            if p2 is None or p2 < tok_start:
                p2 = text.find("%2540", tok_start, limit)
            if p2 != -1 and p2 < limit:
                limit = p2
    return _strip_trail_q_dot_space(text, tok_start, limit)


def _find_ui_colon(text: str, seg_start: int, scan_end: int, has_pct: bool) -> tuple[int, int]:
    """Return earliest (colon_pos, colon_end) for ':', '%3a', or '%253a' in segment."""
    colon_pos = text.find(":", seg_start, scan_end)
    colon_end = colon_pos + 1 if colon_pos != -1 else -1
    if has_pct:
        pct_pos = text.find("%", seg_start, scan_end)
        if pct_pos != -1 and (colon_pos == -1 or pct_pos < colon_pos):
            cm = _UI_COLON_RE.search(text, pct_pos, scan_end)
            if cm is not None and (colon_pos == -1 or cm.start() < colon_pos):
                return cm.start(), cm.end()
    return colon_pos, colon_end


def _skip_ws_back(text: str, pos: int, floor: int) -> int:
    """Walk backwards over horizontal whitespace (including NBSP) without crossing floor."""
    while pos > floor and text[pos - 1] in _UI_WS_CHARS:
        pos -= 1
    return pos


def _has_scheme_colon_ws(text: str, colon_end: int, floor: int) -> bool:
    """Return True if ':' at colon_end - 1 belongs to a 'scheme://tok:' prefix."""
    if colon_end <= floor or text[colon_end - 1] != ":":
        return False
    cur = colon_end - 1
    while cur > floor and text[cur - 1] not in _UI_WS_CHARS and not _UI_STOP_RE.match(text, cur - 1):
        cur -= 1
    return "://" in text[cur : colon_end - 1]


def _has_scheme_tok_ws(text: str, prefix_ws: int, floor: int) -> bool:
    """Return True if a single non-host token between '://' and whitespace precedes '@'."""
    if prefix_ws <= floor:
        return False
    tok_end = prefix_ws
    tok_start = tok_end
    while tok_start > floor and text[tok_start - 1] not in _UI_WS_CHARS and not _UI_STOP_RE.match(text, tok_start - 1):
        tok_start -= 1
    tok = text[tok_start:tok_end]
    if not tok or "." in tok or "/" in tok or tok.lower() == "localhost":
        return False
    if tok_start >= floor + 3 and text[tok_start - 3 : tok_start] == "://":
        return True
    before_tok = _skip_ws_back(text, tok_start, floor)
    if before_tok < tok_start:
        while before_tok > floor and text[before_tok - 1] == "/":
            if before_tok >= floor + 3 and text[before_tok - 3 : before_tok] == "://":
                return True
            before_tok -= 1
    return False


def _is_bare_red_at_secret(tok: str) -> bool:
    """Return True if a single-'@' token after '[REDACTED]@' looks like a bare secret token."""
    if not tok or _is_balanced_redacted(tok) or "." in tok:
        return False
    if tok.split(":", 1)[0].lower() == "localhost":
        return False
    return len(tok) >= 16 or any(ch.isdigit() or ch == "_" for ch in tok)


def _skip_encoded_slash_prefix(text: str, pos: int, limit: int) -> int:
    """Skip contiguous percent-encoded slash prefixes (%2f / %252f)."""
    while pos < limit:
        if text.startswith("%2f", pos) or text.startswith("%2F", pos):
            pos += 3
        elif text.startswith("%252f", pos) or text.startswith("%252F", pos):
            pos += 5
        else:
            break
    return pos


def _redact_userinfo(text: str) -> str:
    """Redact URL/bare userinfo before '@', '%40', '%2540' in strict O(N) with monotonic floor."""
    p0 = text.find("@")
    p1 = text.find("%40")
    p2 = text.find("%2540")
    if p0 == -1 and p1 == -1 and p2 == -1:
        return text
    only_raw_at = p1 == -1 and p2 == -1
    has_pct = not only_raw_at or "%" in text
    last_slash = text.rfind("/")
    has_slash = last_slash != -1
    last_eq = text.rfind("=")
    has_eq = last_eq != -1
    last_colon = text.rfind(":")
    has_colon = last_colon != -1
    has_stop = _UI_STOP_RE.search(text) is not None
    cache: list[int | None] = [p0, p1, p2]
    out: list[str] = []
    out_append = out.append
    emitted = 0
    floor = 0
    cursor = 0
    n = len(text)
    while cursor < n:
        if only_raw_at:
            at = text.find("@", cursor) if cursor > p0 else p0
            if at == -1:
                break
            at_end = at + 1
        else:
            marker = _next_at_marker(text, cursor, cache)
            if marker is None:
                break
            at, at_end = marker
        cursor = at_end
        if at < floor:
            continue

        # Fast-skip contiguous '@', '%40', or '%2540' runs with empty segment before them.
        marker_len = at_end - at
        if at == floor:
            slash_after = _at_slash_len(text, at_end, has_pct) if (has_slash or has_pct) else 0
            if slash_after == 0:
                if marker_len == 1:
                    run_m = _AT_RUN_RE.match(text, at_end)
                elif marker_len == 3:
                    run_m = _PCT40_RUN_RE.match(text, at_end)
                else:
                    run_m = _PCT2540_RUN_RE.match(text, at_end)
                if run_m is not None:
                    at_end = run_m.end()
                if at_end >= n or _at_slash_len(text, at_end, has_pct) == 0:
                    floor = at_end
                    cursor = at_end
                    continue

        scan_end = at
        trimmed_ws = False
        if has_stop and scan_end > floor and text[scan_end - 1] in _UI_WS_CHARS:
            trimmed_ws = True
            scan_end = _skip_ws_back(text, scan_end, floor)

        seg_start = _last_stop_end(text, floor, scan_end) if has_stop else floor
        ctx_start = seg_start
        # Skip contiguous '[' runs so repeated '[' never degrades scanning.
        if seg_start < scan_end and text[seg_start] == "[":
            after_lb = _skip_leading_brackets(text, seg_start, scan_end)
            if not text.startswith("REDACTED", after_lb):
                seg_start = after_lb

        cur_has_slash = has_slash and last_slash >= floor - 3
        cur_has_eq = has_eq and last_eq >= floor
        cur_has_colon = (has_colon and last_colon >= floor) or has_pct
        slash_len = _at_slash_len(text, at_end, has_pct) if ((has_slash and last_slash >= at_end) or has_pct) else 0
        at_slash = slash_len > 0

        # Empty segment before '@': redact bare/URI '@/' forms, otherwise advance floor fast.
        if seg_start == scan_end:
            if at_slash:
                tok_start = at_end + slash_len
                tok_end = _find_at_slash_tok_end(text, tok_start, has_stop, has_pct, cache)
                if tok_end > tok_start and not _is_balanced_redacted(text[tok_start:tok_end]):
                    out_append(text[emitted:tok_start])
                    out_append(_REDACTED)
                    emitted = tok_end
                    floor = tok_end
                    cursor = tok_end
                    continue
            floor = at_end
            continue

        # Inspect context directly before ctx_start (walking back over ws and extra scheme slashes).
        prefix_ws = _skip_ws_back(text, ctx_start, floor) if has_stop else ctx_start
        had_ws_before = prefix_ws < ctx_start
        after_scheme = False
        after_dbl_slash = False
        after_dbl_slash_eq = False
        after_eq_dbl_slash = False
        after_scheme_colon_ws = False
        after_scheme_tok_ws = False
        preceded_by_at = False
        preceded_by_red_ws = False
        preceded_by_red_slash = False

        if prefix_ws > 0 and text[prefix_ws - 1] == "@":
            preceded_by_at = True
        elif has_pct and prefix_ws >= 3 and text[prefix_ws - 3 : prefix_ws] == "%40":
            preceded_by_at = True
        elif has_pct and prefix_ws >= 5 and text[prefix_ws - 5 : prefix_ws] == "%2540":
            preceded_by_at = True

        if had_ws_before and _ends_with_balanced_redacted(text, prefix_ws, floor):
            preceded_by_red_ws = True

        if cur_has_slash and prefix_ws > floor:
            pw_slash = prefix_ws
            while pw_slash > floor and text[pw_slash - 1] == "/":
                pw_slash -= 1
            if pw_slash >= floor + 1 and pw_slash >= 3 and text[pw_slash - 1 : pw_slash + 2] == "://":
                after_scheme = True
            elif prefix_ws >= 3 and text[prefix_ws - 3 : prefix_ws] == "://":
                after_scheme = True
            elif prefix_ws >= 4 and text[prefix_ws - 4 : prefix_ws] == "://=":
                after_dbl_slash_eq = True
            elif prefix_ws >= 3 and text[prefix_ws - 3 : prefix_ws] == "//=":
                after_dbl_slash_eq = True
            elif pw_slash < prefix_ws - 1 and (
                pw_slash == floor
                or text[pw_slash - 1] in ("=", ":", " ", "\t")
                or _UI_STOP_RE.match(text, pw_slash - 1) is not None
            ):
                if pw_slash > floor and text[pw_slash - 1] == "=":
                    after_eq_dbl_slash = True
                after_dbl_slash = True
            elif pw_slash < prefix_ws and pw_slash > floor and text[pw_slash - 1] == ":" and pw_slash >= 2 and text[pw_slash - 1 : pw_slash + 2] == "://":
                after_scheme = True
            elif had_ws_before and _has_scheme_colon_ws(text, prefix_ws, floor):
                after_scheme_colon_ws = True
            elif had_ws_before and _has_scheme_tok_ws(text, prefix_ws, floor):
                after_scheme_tok_ws = True
            elif text[prefix_ws - 1] in ('"', "'", "(", "["):
                pw_q = prefix_ws
                while pw_q > floor and text[pw_q - 1] in ('"', "'", "(", "["):
                    pw_q -= 1
                pw_q = _skip_ws_back(text, pw_q, floor)
                while pw_q > floor and text[pw_q - 1] == "/":
                    if pw_q >= 3 and text[pw_q - 3 : pw_q] == "://":
                        after_scheme = True
                        break
                    pw_q -= 1

        if cur_has_slash:
            scheme_idx = text.rfind("://", seg_start, scan_end)
            if scheme_idx != -1:
                seg_start = scheme_idx + 3
                while seg_start < scan_end and text[seg_start] == "/":
                    seg_start += 1
                after_scheme = True
                if seg_start < scan_end and text[seg_start] == "=":
                    seg_start += 1
                    after_dbl_slash_eq = True
            elif seg_start < scan_end and text[seg_start] == "/":
                slash_run_end = seg_start
                while slash_run_end < scan_end and text[slash_run_end] == "/":
                    slash_run_end += 1
                is_multi = slash_run_end > seg_start + 1
                seg_start = slash_run_end
                after_dbl_slash = True
                if is_multi and seg_start < scan_end and text[seg_start] == "=":
                    seg_start += 1
                    after_dbl_slash_eq = True
            elif has_pct and seg_start < scan_end and text[seg_start] == "%":
                after_ep = _skip_encoded_slash_prefix(text, seg_start, scan_end)
                if after_ep > seg_start:
                    seg_start = after_ep
                    after_dbl_slash = True
        elif has_pct and seg_start < scan_end and text[seg_start] == "%":
            after_ep = _skip_encoded_slash_prefix(text, seg_start, scan_end)
            if after_ep > seg_start:
                seg_start = after_ep
                after_dbl_slash = True

        # Preserve "key=" before credentialed userinfo or bare token when "=" precedes ":".
        colon_pos, colon_end = _find_ui_colon(text, seg_start, scan_end, has_pct) if cur_has_colon else (-1, -1)
        if cur_has_eq and not after_dbl_slash_eq:
            eq_limit = colon_pos if colon_pos != -1 else scan_end
            eq_idx = text.find("=", seg_start, eq_limit)
            if eq_idx != -1:
                seg_start = eq_idx + 1
                if cur_has_slash and seg_start < scan_end and text[seg_start] == "/":
                    slash_run_end = seg_start
                    while slash_run_end < scan_end and text[slash_run_end] == "/":
                        slash_run_end += 1
                    if slash_run_end > seg_start + 1:
                        after_eq_dbl_slash = True
                    after_dbl_slash = True
                    seg_start = slash_run_end
                    if seg_start < scan_end and text[seg_start] == "=":
                        seg_start += 1
                        after_dbl_slash_eq = True
                elif has_pct and seg_start < scan_end and text[seg_start] == "%":
                    after_ep = _skip_encoded_slash_prefix(text, seg_start, scan_end)
                    if after_ep > seg_start:
                        seg_start = after_ep
                        after_dbl_slash = True
                colon_pos, colon_end = _find_ui_colon(text, seg_start, scan_end, has_pct) if cur_has_colon else (-1, -1)

        # If a "/" appears without a preceding ":", handle trailing '/', [REDACTED]/, ///, or path.
        if cur_has_slash and last_slash >= seg_start:
            slash_pos = text.find("/", seg_start, scan_end)
            if slash_pos != -1 and (colon_pos == -1 or slash_pos < colon_pos):
                before_slash = text[seg_start:slash_pos]
                trail_slashes_only = True
                k = slash_pos
                while k < scan_end:
                    if text[k] != "/":
                        trail_slashes_only = False
                        break
                    k += 1
                is_ui_ctx = after_scheme or after_dbl_slash or after_eq_dbl_slash or after_dbl_slash_eq
                if is_ui_ctx and trail_slashes_only and before_slash:
                    scan_end = slash_pos
                elif before_slash and _is_balanced_redacted(before_slash):
                    preceded_by_red_slash = True
                    seg_start = text.rfind("/", seg_start, scan_end) + 1
                    colon_pos, colon_end = _find_ui_colon(text, seg_start, scan_end, has_pct) if cur_has_colon else (-1, -1)
                elif slash_pos + 2 < scan_end and text[slash_pos : slash_pos + 3] == "///":
                    after_dbl_slash = True
                    seg_start = text.rfind("/", seg_start, scan_end) + 1
                    colon_pos, colon_end = _find_ui_colon(text, seg_start, scan_end, has_pct) if cur_has_colon else (-1, -1)
                else:
                    seg_start = text.rfind("/", seg_start, scan_end) + 1
                    after_scheme = False
                    after_dbl_slash = False
                    after_eq_dbl_slash = False
                    after_dbl_slash_eq = False
                    colon_pos, colon_end = _find_ui_colon(text, seg_start, scan_end, has_pct) if cur_has_colon else (-1, -1)

        seg = text[seg_start:scan_end]
        if not seg:
            if (after_scheme or after_dbl_slash or after_eq_dbl_slash or after_dbl_slash_eq) and at_slash:
                tok_start = at_end + slash_len
                tok_end = _find_at_slash_tok_end(text, tok_start, has_stop, has_pct, cache)
                if tok_end > tok_start and not _is_balanced_redacted(text[tok_start:tok_end]):
                    out_append(text[emitted:tok_start])
                    out_append(_REDACTED)
                    emitted = tok_end
                    floor = tok_end
                    cursor = tok_end
                    continue
            floor = at_end
            continue

        # Never treat mailto URIs as colon-separated userinfo.
        if not after_scheme and not after_dbl_slash and seg[0] in ("m", "M") and _UI_SCHEME_MAILTO_RE.match(seg):
            floor = at_end
            continue

        is_ui_ctx = (
            after_dbl_slash_eq
            or after_eq_dbl_slash
            or after_dbl_slash
            or colon_pos != -1
            or after_scheme
            or after_scheme_colon_ws
            or after_scheme_tok_ws
            or preceded_by_at
            or preceded_by_red_ws
            or preceded_by_red_slash
        )
        # Trim trailing whitespace before "@" only when userinfo context is unmistakable.
        if trimmed_ws and not is_ui_ctx:
            if at_slash:
                tok_start = at_end + slash_len
                tok_end = _find_at_slash_tok_end(text, tok_start, has_stop, has_pct, cache)
                if tok_end > tok_start and not _is_balanced_redacted(text[tok_start:tok_end]):
                    out_append(text[emitted:tok_start])
                    out_append(_REDACTED)
                    emitted = tok_end
                    floor = tok_end
                    cursor = tok_end
                    continue
            floor = at_end
            continue

        # Skip already-redacted values while still catching red_smug_at_slash and red_at_bare_tok.
        if seg[0] == "[" and _is_balanced_redacted(seg):
            if at_slash:
                tok_start = at_end + slash_len
                tok_end = _find_at_slash_tok_end(text, tok_start, has_stop, has_pct, cache)
                has_following_at = tok_end < n and (
                    text[tok_end] == "@"
                    or (has_pct and (text.startswith("%40", tok_end) or text.startswith("%2540", tok_end)))
                )
                if (
                    (after_scheme or after_dbl_slash or after_eq_dbl_slash or after_dbl_slash_eq or has_following_at)
                    and tok_end > tok_start
                    and not _is_balanced_redacted(text[tok_start:tok_end])
                ):
                    out_append(text[emitted:tok_start])
                    out_append(_REDACTED)
                    emitted = tok_end
                    floor = tok_end
                    cursor = tok_end
                    continue
            else:
                tok_start = at_end
                tok_end = _find_at_slash_tok_end(text, tok_start, has_stop, has_pct, cache)
                slash_in_tok = text.find("/", tok_start, tok_end) if cur_has_slash else -1
                if slash_in_tok != -1:
                    tok_end = slash_in_tok
                has_following_at = tok_end < n and (
                    text[tok_end] == "@"
                    or (has_pct and (text.startswith("%40", tok_end) or text.startswith("%2540", tok_end)))
                )
                if not has_following_at and _is_bare_red_at_secret(text[tok_start:tok_end]):
                    out_append(text[emitted:tok_start])
                    out_append(_REDACTED)
                    emitted = tok_end
                    floor = tok_end
                    cursor = tok_end
                    continue
            floor = at_end
            continue
        if colon_pos != -1 and colon_end < scan_end and text[colon_end] == "[" and _is_balanced_redacted(text[colon_end:scan_end]):
            floor = at_end
            continue

        if is_ui_ctx or at_slash:
            out_append(text[emitted:seg_start])
            out_append(_REDACTED)
            emitted = scan_end
            if at_slash and (after_scheme or after_dbl_slash or after_eq_dbl_slash or after_dbl_slash_eq):
                tok_start = at_end + slash_len
                tok_end = _find_at_slash_tok_end(text, tok_start, has_stop, has_pct, cache)
                if tok_end > tok_start and not _is_balanced_redacted(text[tok_start:tok_end]):
                    out_append(text[emitted:tok_start])
                    out_append(_REDACTED)
                    emitted = tok_end
                    floor = tok_end
                    cursor = tok_end
                    continue
        floor = at_end

    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _consume_digest_value(text: str, pos: int) -> int:
    """Consume one RFC 7616 Digest parameter value (quoted, escaped-quoted, bracketed, or bare)."""
    n = len(text)
    if pos >= n:
        return pos
    if text.startswith('\\"', pos) or text.startswith("\\'", pos):
        q = text[pos + 1]
        cur = pos + 2
        bs_run = 0
        while cur < n:
            ch = text[cur]
            if ch in ("\r", "\n"):
                break
            if ch == "\\":
                if cur + 1 < n and text[cur + 1] == q and bs_run % 2 == 0:
                    return cur + 2
                bs_run += 1
                cur += 1
                continue
            bs_run = 0
            cur += 1
        return cur
    ch = text[pos]
    if ch in ('"', "'"):
        cur = pos + 1
        while cur < n:
            c = text[cur]
            if c == "\\" and cur + 1 < n:
                cur += 2
                continue
            if c == ch:
                return cur + 1
            if c in ("\r", "\n"):
                break
            cur += 1
        return cur
    if text.startswith("[[", pos):
        close = text.find("]]", pos + 2)
        if close != -1:
            return close + 2
        return n
    end_match = _DIGEST_UNQUOTED_END_RE.search(text, pos)
    return end_match.start() if end_match is not None else n


def _redact_digest_auth(text: str) -> str:
    """Redact RFC 7616 Digest auth parameter chains (header, standalone, and bracketed) in O(N)."""
    if "digest" not in text.lower():
        return text
    out: list[str] = []
    emitted = 0
    pos = 0
    n = len(text)
    while pos < n:
        match = _DIGEST_START_RE.search(text, pos)
        if match is None:
            break
        val_start = match.end()
        cur = val_start
        wrapped_dbl = False
        wrapped_sgl = False
        if text.startswith("[[", cur):
            wrapped_dbl = True
            cur += 2
        elif cur < n and text[cur] == "[":
            wrapped_sgl = True
            cur += 1
        key_start = cur
        if text.startswith('\\"', cur) or text.startswith("\\'", cur):
            cur += 2
        elif cur < n and text[cur] in ('"', "'"):
            cur += 1
        count = 0
        chain_end = cur
        while cur < n:
            km = _DIGEST_PARAM_KEY_RE.match(text, cur)
            if km is None:
                break
            cur = _consume_digest_value(text, km.end())
            chain_end = cur
            count += 1
            while cur < n and text[cur] in (" ", "\t"):
                cur += 1
            if cur < n and text[cur] == ",":
                nxt = cur + 1
                while nxt < n and text[nxt] in (" ", "\t"):
                    nxt += 1
                if _DIGEST_PARAM_KEY_RE.match(text, nxt) is not None:
                    cur = nxt
                    continue
            break
        if count == 0:
            pos = val_start if val_start > match.start() else match.start() + 1
            continue
        rep_start = key_start
        rep_end = chain_end
        if wrapped_dbl and text.startswith("]]", rep_end):
            rep_start = val_start
            rep_end += 2
        elif wrapped_sgl and rep_end < n and text[rep_end] == "]":
            rep_start = val_start
            rep_end += 1
        out.append(text[emitted:rep_start])
        out.append(_REDACTED)
        emitted = rep_end
        pos = rep_end
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _header_boundary_ok(text: str, pos: int) -> bool:
    """Allow headers at SOL, after non-token char, or immediately after \\r/\\n/%0d/%0a."""
    if pos == 0:
        return True
    prev = text[pos - 1]
    if not (prev.isalnum() or prev == "-"):
        return True
    if pos >= 2 and _HDR_BOUNDARY_RE.fullmatch(text[pos - 2 : pos]):
        return True
    if pos >= 3 and _HDR_BOUNDARY_RE.fullmatch(text[pos - 3 : pos]):
        return True
    return False


def _redact_headers(text: str) -> str:
    """Redact sensitive HTTP/OVH headers including CRLF-injected and no-colon forms."""
    low = text.lower()
    if not any(hint in low for hint in _HDR_FAST_HINTS):
        return text
    out: list[str] = []
    emitted = 0
    skip_until = 0
    n = len(text)
    for match in _HDR_RE.finditer(text):
        start = match.start()
        if start < skip_until:
            continue
        if not _header_boundary_ok(text, start):
            continue
        name = match.group("name")
        sep = match.group("sep")
        has_colon_or_eq = ":" in sep or "=" in sep
        if not has_colon_or_eq and name.lower() not in _NOCOLON_HEADERS:
            continue
        val_start = match.end()
        if val_start >= n:
            break
        end_re = _HDR_COLON_END_RE if has_colon_or_eq else _HDR_NOCOLON_END_RE
        end_match = end_re.search(text, val_start)
        val_end = end_match.start() if end_match is not None else n
        val_end = _strip_trail_q_dot_space(text, val_start, val_end)
        val = text[val_start:val_end].strip()
        if not val or _is_balanced_redacted(val):
            skip_until = val_end if val_end > match.end() else match.end()
            continue
        out.append(text[emitted:val_start])
        out.append(_REDACTED)
        emitted = val_end
        skip_until = val_end
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _consume_token_or_quoted(text: str, pos: int) -> tuple[int, int, str]:
    """Read an optionally quoted value starting at pos; return (inner_start, outer_end, quote)."""
    n = len(text)
    if pos >= n:
        return pos, pos, ""
    ch = text[pos]
    if ch in ('"', "'"):
        cur = pos + 1
        while cur < n:
            c = text[cur]
            if c == "\\" and cur + 1 < n:
                cur += 2
                continue
            if c == ch:
                return pos + 1, cur + 1, ch
            if c in ("\n", "\r"):
                break
            cur += 1
        return pos + 1, cur, ch
    stop = pos
    while stop < n and not text[stop].isspace() and text[stop] not in (";", ",", ")", "}", ">"):
        stop += 1
    stop = _strip_trail_q_dot_space(text, pos, stop)
    return pos, stop, ""


def _redact_cli_flags(text: str) -> str:
    """Redact CLI credential flags (-u, --user, -U, --proxy-user, --oauth2-bearer)."""
    if "-" not in text:
        return text
    out: list[str] = []
    emitted = 0
    pos = 0
    n = len(text)
    while pos < n:
        match = _CLI_FLAG_RE.search(text, pos)
        if match is None:
            break
        flag = match.group("flag")
        gap = match.group("gap")
        val_start = match.end()
        if val_start >= n:
            break
        if flag == "-u" and not gap and text[val_start] in ("\r", "\n"):
            pos = val_start
            continue
        inner_start, outer_end, quote = _consume_token_or_quoted(text, val_start)
        inner_end = outer_end - 1 if quote and outer_end > inner_start and text[outer_end - 1] == quote else outer_end
        raw_val = text[inner_start:inner_end]
        if not raw_val or _is_balanced_redacted(raw_val):
            pos = outer_end if outer_end > match.end() else match.end()
            continue
        # Avoid matching ordinary prose flags like "-u" before another flag.
        if not quote and raw_val.startswith("-"):
            pos = outer_end if outer_end > match.end() else match.end()
            continue
        final_end = outer_end
        if flag == "-u":
            if ":" in raw_val:
                if raw_val.endswith(":"):
                    nxt = outer_end
                    while nxt < n and text[nxt] in (" ", "\t"):
                        nxt += 1
                    if nxt > outer_end and nxt < n and text[nxt] not in ("\r", "\n"):
                        s2, e2, q2 = _consume_token_or_quoted(text, nxt)
                        i2_end = e2 - 1 if q2 and e2 > s2 and text[e2 - 1] == q2 else e2
                        tok2 = text[s2:i2_end]
                        if tok2 and (q2 or (not tok2.startswith("-") and "://" not in tok2)):
                            final_end = e2
            else:
                # Handle "-u user : secret" and "-u user :secret" without touching python3 -u / git push -u.
                nxt = outer_end
                while nxt < n and text[nxt] in (" ", "\t"):
                    nxt += 1
                if nxt < n and text[nxt] == ":":
                    after_col = nxt + 1
                    if after_col < n and text[after_col] in (" ", "\t"):
                        final_end = after_col
                        pw_start = after_col
                        while pw_start < n and text[pw_start] in (" ", "\t"):
                            pw_start += 1
                        if pw_start < n and text[pw_start] not in ("\r", "\n"):
                            s2, e2, q2 = _consume_token_or_quoted(text, pw_start)
                            i2_end = e2 - 1 if q2 and e2 > s2 and text[e2 - 1] == q2 else e2
                            tok2 = text[s2:i2_end]
                            if tok2 and (q2 or (not tok2.startswith("-") and "://" not in tok2)):
                                final_end = e2
                    else:
                        _, e2, _ = _consume_token_or_quoted(text, after_col)
                        final_end = e2 if e2 > after_col else after_col
                else:
                    pos = outer_end if outer_end > match.end() else match.end()
                    continue
        out.append(text[emitted : match.start()])
        out.append(flag)
        out.append(" " if flag == "-u" else (gap if gap else " "))
        out.append(_REDACTED)
        emitted = final_end
        pos = final_end
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _redact_query_params(text: str) -> str:
    """Redact secret URL query parameter values in O(N)."""
    if "=" not in text:
        return text
    out: list[str] = []
    emitted = 0
    pos = 0
    n = len(text)
    while pos < n:
        match = _QUERY_PARAM_RE.search(text, pos)
        if match is None:
            break
        key = match.group("key").lower()
        if key not in _QUERY_SECRET_KEYS:
            pos = match.end()
            continue
        val_start = match.end()
        val_end = val_start
        while val_end < n and text[val_end] not in ("&", "#", " ", "\t", "\r", "\n", '"', "'", ">", ")", ";"):
            if text.startswith("%26", val_end) or text.startswith("%0d", val_end) or text.startswith("%0a", val_end):
                break
            if text.startswith("%0D", val_end) or text.startswith("%0A", val_end):
                break
            val_end += 1
        val_end = _strip_trail_q_dot_space(text, val_start, val_end)
        val = text[val_start:val_end]
        if not val or _is_balanced_redacted(val):
            pos = val_end if val_end > match.end() else match.end()
            continue
        out.append(text[emitted:val_start])
        out.append(_REDACTED)
        emitted = val_end
        pos = val_end
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _is_sensitive_key(key: str) -> bool:
    """Classify an env/YAML/JSON key name without complex backtracking regexes."""
    split = _CAMEL_SPLIT_RE.sub(r"\1_\2", key).lower()
    parts = [p for p in _KEY_PART_RE.split(split) if p]
    if not parts:
        return False
    compact = "".join(parts)
    if compact in _SENSITIVE_KEY_EXACT or compact.removeprefix("x") in _SENSITIVE_KEY_EXACT:
        return True
    last = parts[-1]
    if last in _SAFE_KEY_TAILS:
        return False
    if last in _SENSITIVE_KEY_SUFFIX_WORDS:
        return True
    if len(parts) >= 2:
        last_two = parts[-2] + parts[-1]
        if last_two in _SENSITIVE_KEY_EXACT:
            return True
    return any(p in ("secret", "credential", "credentials", "pass" + "word", "pass" + "wd") for p in parts)


def _consume_kv_value(text: str, pos: int, key_quote: str, sep: str) -> tuple[int, int, str, str]:
    """Return (val_start, val_end, open_quote, close_quote) for a KV value starting at pos."""
    n = len(text)
    if pos >= n:
        return pos, pos, "", ""
    if key_quote and text.startswith(key_quote, pos):
        q_len = len(key_quote)
        q_char = key_quote[-1]
        bs_count = q_len - 1
        cur = pos + q_len
        trailing_bs = 0
        while cur < n:
            c = text[cur]
            if c in ("\r", "\n"):
                break
            if c == "\\":
                if bs_count > 0 and text.startswith(key_quote, cur):
                    if trailing_bs % (2 * (bs_count + 1)) == 0:
                        return pos + q_len, cur, key_quote, key_quote
                    cur += q_len
                    trailing_bs = 0
                    continue
                trailing_bs += 1
                cur += 1
                continue
            if bs_count == 0 and c == q_char and trailing_bs % 2 == 0:
                return pos + q_len, cur, key_quote, key_quote
            trailing_bs = 0
            cur += 1
        return pos + q_len, cur, key_quote, ""

    if text[pos] in ('"', "'"):
        q_char = text[pos]
        cur = pos + 1
        while cur < n:
            if text[cur] == "\\" and cur + 1 < n:
                cur += 2
                continue
            if text[cur] == q_char:
                return pos + 1, cur, q_char, q_char
            if text[cur] in ("\r", "\n"):
                break
            cur += 1
        return pos + 1, cur, q_char, ""

    # Unquoted env/YAML value.
    if text[pos] == "[" and text.startswith(_REDACTED, pos):
        return pos, pos + len(_REDACTED), "", ""
    is_yaml = ":" in sep and "=" not in sep
    end_re = _KV_YAML_END_RE if is_yaml else _KV_UNQUOTED_END_RE
    end_match = end_re.search(text, pos)
    cur = end_match.start() if end_match is not None else n
    while cur > pos and text[cur - 1] in (" ", "\t"):
        cur -= 1
    cur = _strip_trail_q_dot_space(text, pos, cur)
    return pos, cur, "", ""


def _redact_kv_secrets(text: str) -> str:
    """Redact env, export, YAML, JSON, and escaped-JSON sensitive key-value pairs in O(N)."""
    if "=" not in text and ":" not in text:
        return text
    low = text.lower()
    if not any(hint in low for hint in _KV_FAST_HINTS):
        return text
    out: list[str] = []
    emitted = 0
    skip_until = 0
    for match in _KV_RE.finditer(text):
        key_start = match.start("key")
        if key_start < skip_until:
            continue
        key = match.group("key")
        kq_end = match.group("kq_end")
        sep = match.group("sep")
        if kq_end:
            kq_len = len(kq_end)
            if key_start < kq_len or text[key_start - kq_len : key_start] != kq_end:
                continue
            kq = kq_end
            full_start = key_start - kq_len
        else:
            kq = ""
            full_start = key_start
        if not _is_sensitive_key(key):
            continue
        # Ensure YAML/unquoted ":" keys sit at token boundary; "=" keys are unambiguous.
        if full_start > 0:
            prev = text[full_start - 1]
            if prev.isalnum() or prev in ("_", "-"):
                continue
        val_start, val_end, open_q, close_q = _consume_kv_value(text, match.end(), kq, sep)
        raw_val = text[val_start:val_end]
        if raw_val.lower() in _NON_SECRET_LITERALS or _is_balanced_redacted(raw_val):
            skip_until = val_end + len(close_q) if val_end > match.end() else match.end()
            continue
        # Skip YAML section headers like "auth:" followed immediately by newline.
        if not open_q and not raw_val:
            continue
        out.append(text[emitted : match.end()])
        out.append(f"{open_q}{_REDACTED}{close_q}")
        emitted = val_end + len(close_q)
        skip_until = emitted
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _redact_prose_match(match: re.Match[str], *, require_token_shape: bool) -> str:
    """Replace prose bearer/token match value while preserving label, separator, and quotes."""
    label = match.group("label")
    sep = match.group("sep")
    val = match.group("val")
    quote = ""
    inner = val
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
        quote = val[0]
        inner = val[1:-1]
    trimmed_inner = inner
    suffix = ""
    if not quote:
        cut = _strip_trail_q_dot_space(inner, 0, len(inner))
        trimmed_inner = inner[:cut]
        suffix = inner[cut:]
    if not trimmed_inner or _is_balanced_redacted(trimmed_inner):
        return match.group(0)
    if trimmed_inner.lower() in _PROSE_STOPWORDS:
        return match.group(0)
    if require_token_shape and not sep.strip().endswith((":", "=", "is", "was", "equals")):
        has_shape = (
            len(trimmed_inner) >= 8
            or any(c.isdigit() or c in "_-+=/:." for c in trimmed_inner)
        )
        if not has_shape:
            return match.group(0)
    return f"{label}{sep}{quote}{_REDACTED}{quote}{suffix}"


def _collapse_redacted_brackets(text: str) -> str:
    """Collapse balanced nested brackets around [REDACTED] in one linear pass."""
    if "[[" not in text or "]]" not in text or _REDACTED not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    marker = _REDACTED
    m_len = len(marker)
    while pos < n:
        idx = text.find(marker, pos)
        if idx == -1:
            out.append(text[pos:])
            break
        left_start = idx
        while left_start > pos and text[left_start - 1] == "[":
            left_start -= 1
        right_end = idx + m_len
        while right_end < n and text[right_end] == "]":
            right_end += 1
        left = idx - left_start
        right = right_end - (idx + m_len)
        collapse = left if left < right else right
        out.append(text[pos:left_start])
        out.append("[" * (left - collapse))
        out.append(marker)
        out.append("]" * (right - collapse))
        pos = right_end
    return "".join(out)


_AWS_PREFIXES = ("AKIA", "ASIA", "AGPA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA")
_PROSE_TOK_HINTS = ("token", "secret", "key", "pass" + "word", "pass" + "wd", "pass" + "phrase")


def sanitize_diagnostic(
    text: str,
    *,
    max_bytes: int = MAX_ERROR_BYTES,
    single_line: bool = False,
) -> str:
    """Return an O(N), idempotent, control/secret-scrubbed diagnostic string."""
    if not text:
        return ""
    cleaned = _scrub_ansi_and_controls(text)
    cleaned = _redact_pem_blocks(cleaned)
    cleaned = _redact_ppk_blocks(cleaned)
    cleaned = _redact_userinfo(cleaned)
    cleaned = _redact_digest_auth(cleaned)
    cleaned = _redact_headers(cleaned)
    cleaned = _redact_cli_flags(cleaned)
    cleaned = _redact_query_params(cleaned)
    cleaned = _redact_kv_secrets(cleaned)
    low = cleaned.lower()
    if "slack" in low:
        cleaned = _SLACK_WH_RE.sub(_REDACTED, cleaned)
    if "/B" in cleaned and "T" in cleaned:
        cleaned = _SLACK_WH_SHORT_RE.sub(_REDACTED, cleaned)
    if "discord" in low:
        cleaned = _DISCORD_WH_RE.sub(_REDACTED, cleaned)
    if "webhooks" in low:
        cleaned = _DISCORD_WH_REL_RE.sub(_REDACTED, cleaned)
    if "age-" in low and "key-1" in low:
        cleaned = _AGE_SECRET_RE.sub(_REDACTED, cleaned)
    if "gh" in cleaned or "github_pat_" in cleaned:
        cleaned = _GH_PAT_RE.sub(_REDACTED, cleaned)
    if any(p in cleaned for p in _AWS_PREFIXES):
        cleaned = _AWS_AKIA_RE.sub(_REDACTED, cleaned)
    if "xox" in cleaned:
        cleaned = _SLACK_TOK_RE.sub(_REDACTED, cleaned)
    if "sk-" in cleaned:
        cleaned = _SK_KEY_RE.sub(_REDACTED, cleaned)
    if "AIza" in cleaned:
        cleaned = _GOOGLE_API_KEY_RE.sub(_REDACTED, cleaned)
    if "S" in cleaned:
        cleaned = _NKEY_SEED_RE.sub(_REDACTED, cleaned)
    if "eyJ" in cleaned:
        cleaned = _JWT_RE.sub(_REDACTED, cleaned)
    if "MII" in cleaned:
        cleaned = _DER_B64_PKCS8_80_RE.sub(_REDACTED, cleaned)
    if "[[" in cleaned and "]]" in cleaned:
        cleaned = _DOUBLE_BRACKET_DIGEST_RE.sub(_REDACTED, cleaned)
    if "bearer" in low:
        cleaned = _PROSE_BEARER_RE.sub(
            lambda m: _redact_prose_match(m, require_token_shape=False), cleaned
        )
    if any(h in low for h in _PROSE_TOK_HINTS):
        cleaned = _PROSE_TOK_RE.sub(
            lambda m: _redact_prose_match(m, require_token_shape=True), cleaned
        )
    # Normalize remaining raw CR/CRLF after line-aware secret rules have executed.
    if "\r" in cleaned:
        cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    if single_line:
        cleaned = " ".join(cleaned.replace("\t", " ").split())
    # Deferred single-pass bracket collapse keeps indices stable and prevents O(N^2) rescans.
    cleaned = _collapse_redacted_brackets(cleaned)
    return _truncate_utf8(cleaned, max_bytes)


def _validate_clean_str(value: str, *, max_len: int) -> bool:
    """Reject empty, oversized (chars or UTF-8 bytes), control, bidi, or surrogate strings."""
    if not value or len(value) > max_len:
        return False
    if _BAD_INPUT_CHAR_RE.search(value) is not None:
        return False
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return len(encoded) <= max_len


def validate_environment(env: dict[str, str] | None = None) -> None:
    """Validate HOME and ADE_COORD_* path env vars before importing or running controller logic."""
    source = os.environ if env is None else env
    if "HOME" in source:
        home = source["HOME"]
        if not _validate_clean_str(home, max_len=MAX_HOME_LEN):
            raise ValueError("INVALID_HOME")
    for name in _ENV_PATH_VARS:
        val = source.get(name)
        if val is None or val == "":
            continue
        if not _validate_clean_str(val, max_len=MAX_PATH_ENV_LEN):
            raise ValueError("INVALID_ENV")


def validate_role(role: str) -> str:
    """Validate a role identifier against length, control/bidi/surrogate, and token rules."""
    if not _validate_clean_str(role, max_len=MAX_ROLE_LEN) or not _ROLE_RE.fullmatch(role):
        raise ValueError("INVALID_ROLE")
    return role


def _safe_read_bytes(path: Path, *, max_bytes: int) -> bytes:
    """Read a regular, owned, non-world-writable, non-symlink file with bounded O_NONBLOCK I/O."""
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
            raise OSError("sibling module is not a regular file")
        if st.st_uid not in (0, os.geteuid()) or (st.st_mode & 0o002) != 0:
            raise OSError("sibling module permissions untrusted")
        if st.st_size > max_bytes:
            raise OSError("sibling module exceeds size bound")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, _READ_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise OSError("sibling module exceeds size bound")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _coord() -> ModuleType:
    """Load only our trusted absolute sibling; valid after temporary -I paths restore."""
    global _COORD_CACHE
    path = Path(__file__).resolve().with_name("ade_coord.py")
    name = "ade_coord"
    found = sys.modules.get(name)
    if found is not None and getattr(found, "__file__", None):
        if Path(found.__file__).resolve() == path:
            _COORD_CACHE = found
            return found
    key = name if found is None else "_ade_coord_" + str(path)
    if key in sys.modules:
        _COORD_CACHE = sys.modules[key]
        return sys.modules[key]
    raw = _safe_read_bytes(path, max_bytes=MAX_MODULE_BYTES)
    spec = importlib.util.spec_from_file_location(key, path)
    if spec is None:
        raise ImportError("cannot construct spec for sibling ade_coord.py")
    module = importlib.util.module_from_spec(spec)
    module.__file__ = str(path)
    module.__package__ = ""
    module.__spec__ = spec
    sys.modules[key] = module
    try:
        code = compile(raw, str(path), "exec")
        exec(code, module.__dict__)
    except Exception:
        sys.modules.pop(key, None)
        raise
    _COORD_CACHE = module
    return module


def __getattr__(name: str) -> Any:
    if name in ("pump", "remember_enrollment", "CoordinationError"):
        return getattr(_coord(), name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _write_json(payload: dict[str, Any]) -> bool:
    """Serialize payload strictly (no NaN, bounded bytes) and write one JSON line to stdout."""
    try:
        encoded = json.dumps(payload, allow_nan=False)
    except (TypeError, ValueError, RecursionError):
        encoded = json.dumps({"ok": False, "error": {"code": "INVALID_RESULT"}})
    if len(encoded.encode("utf-8")) > MAX_OUTPUT_BYTES:
        encoded = json.dumps({"ok": False, "error": {"code": "OUTPUT_TOO_LARGE"}})
    try:
        sys.stdout.write(encoded + "\n")
        sys.stdout.flush()
    except BrokenPipeError:
        return False
    return True


def _write_stderr(text: str) -> None:
    try:
        sys.stderr.write(text)
        sys.stderr.flush()
    except OSError:
        return


def _error_code_for(error: Exception, coord_error_cls: type[BaseException] | None) -> str:
    if coord_error_cls is not None and isinstance(error, coord_error_cls):
        cleaned = sanitize_diagnostic(str(error), max_bytes=MAX_ERROR_BYTES, single_line=True)
        return cleaned if cleaned else "UNKNOWN"
    return "UNKNOWN"


def main(argv: list[str] | None = None) -> int:
    parser = _ControllerArgumentParser(allow_abbrev=False)
    parser.add_argument("--role")
    parser.add_argument("--enroll", action="store_true")
    try:
        args = parser.parse_args(argv)
    except KeyboardInterrupt:
        return 130
    except SystemExit as exc:
        code = exc.code
        return code if isinstance(code, int) else 1

    coord_error_cls: type[BaseException] | None = None
    try:
        validate_environment()
        if args.enroll and args.role is not None:
            _write_json({"ok": False, "error": {"code": "CONFLICTING_ARGS"}})
            return 1
        role: str | None = None
        if not args.enroll:
            if args.role is None:
                _write_json({"ok": False, "error": {"code": "ROLE_REQUIRED"}})
                return 1
            role = validate_role(args.role)
        coord = _coord()
        coord_error_cls = coord.CoordinationError
        if args.enroll:
            result = coord.remember_enrollment()
        else:
            result = coord.pump(role)
        if not _write_json({"ok": True, "result": result}):
            return 0
        return 0
    except KeyboardInterrupt:
        return 130
    except ValueError as error:
        if coord_error_cls is not None and isinstance(error, coord_error_cls):
            code = _error_code_for(error, coord_error_cls)
        elif str(error) in ("INVALID_HOME", "INVALID_ENV", "INVALID_ROLE"):
            code = str(error)
        else:
            code = "UNKNOWN"
        _write_json({"ok": False, "error": {"code": code}})
        return 1
    except Exception as error:
        code = _error_code_for(error, coord_error_cls)
        _write_json({"ok": False, "error": {"code": code}})
        raise SystemExit(1) from error


if __name__ == "__main__":
    raise SystemExit(main())
