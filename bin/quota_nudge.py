#!/usr/bin/env python3
"""Batch-boundary quota advice. Print-only; never changes routing or gates.

Seed: claude/hooks/quota_nudge.py (level/profile reminders). Unlike the old
hook this is explicit, per-pool, and reads the router's current merged sources.
"""
from __future__ import annotations

import argparse
import errno
import json
import math
import os
import re
import stat
import tempfile
import tomllib
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CONFIG = Path(__file__).resolve().parent.parent / "config/quota-advisory.toml"

MAX_PROFILES_BYTES = 1024 * 1024
MAX_CONFIG_BYTES = 256 * 1024
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 10_000
MAX_TOML_DEPTH = 32
MAX_TOML_NODES = 10_000
MAX_NUMBER_TOKEN_LEN = 128
MAX_DIAG_CHARS = 512

REDACTED = "[REDACTED]"

_FSYNC_IGNORED_ERRNOS = frozenset({
    errno.EINVAL,
    errno.EROFS,
    errno.EBADF,
    errno.ENOTSUP,
    errno.EOPNOTSUPP,
})
_DISALLOWED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_POOL_ID_RE = re.compile(r"[a-zA-Z0-9_.-]{1,80}\Z")

# --- Diagnostic sanitizer regexes (strictly linear, no nested quantifiers) ---
_ANSI_SEQ_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|\Z)"
    r"|\x9d[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|\Z)"
    r"|\x1b[PX^_][^\x1b\x9c]*(?:\x1b\\|\x9c|\Z)"
    r"|[\x90\x98\x9e\x9f][^\x1b\x9c]*(?:\x1b\\|\x9c|\Z)"
    r"|\x1b[@-Z\\-_]"
)
_OBS_FOLD_RE = re.compile(r"\r?\n[ \t]+")
_WS_RUN_RE = re.compile(r"[ \t\r\n]+")

# Prebuilt ASCII translation table deleting all control chars except \t, \n, \r.
_ASCII_CTRL_DROP = {
    code: None for code in range(128) if code not in (9, 10, 13) and (code < 32 or code == 127)
}

_HEADER_NAME_SET = frozenset({
    "proxy-authorization",
    "x-amz-security-token",
    "x-amz-credential",
    "x-amz-signature",
    "x-goog-credential",
    "x-goog-signature",
    "x-goog-access-token",
    "x-goog-auth-token",
    "x-goog-api-key",
    "x-goog-key",
    "x-access-token",
    "x-secret-token",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "private-token",
    "x-api-token",
    "authorization",
    "x-api-key",
    "set-cookie",
    "api-key",
    "api key",
    "x api key",
    "x-api key",
    "cookie",
})
_KEY_CAND_RE = re.compile(
    r'(?<![A-Za-z0-9_-])([A-Za-z][A-Za-z0-9_-]{1,28})(\\"|["\'])?[ \t]*([:=])[ \t]*'
)
_SPACE_KEY_CAND_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])("
    r"(?:x[ \t-]{1,2})?api[ \t]{1,2}key"
    r"|(?:secret|private|access|auth|session|refresh|bearer|client|api)[ \t]{1,2}(?:key|token|secret)"
    r')(\\"|["\'])?[ \t]*([:=])[ \t]*'
)
_YAML_BLOCK_HDR_RE = re.compile(
    r"(?m)^([ \t]*(?:-[ \t]+)?)(['\"]?)([A-Za-z][A-Za-z0-9_-]{1,28})\2[ \t]*:[ \t]*[|>](?:[+-][1-9]?|[1-9][+-]?)?[ \t]*(?:#[^\r\n]*)?(?:\r?\n|\Z)"
)
_SPACE_YAML_BLOCK_HDR_RE = re.compile(
    r"(?im)^([ \t]*(?:-[ \t]+)?)(['\"]?)("
    r"(?:x[ \t-]{1,2})?api[ \t]{1,2}key"
    r"|(?:secret|private|access|auth|session|refresh|bearer|client|api)[ \t]{1,2}(?:key|token|secret)"
    r")\2[ \t]*:[ \t]*[|>](?:[+-][1-9]?|[1-9][+-]?)?[ \t]*(?:#[^\r\n]*)?(?:\r?\n|\Z)"
)
_URI_START_RAW_RE = re.compile(r"://|//")

_SCHEME_START_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])(AWS4-HMAC-SHA256|Bearer|Basic|Digest|Hawk)(?=[ \t\r\n])"
)
_HAWK_KEYS = frozenset({"id", "ts", "nonce", "ext", "mac", "hash", "app", "dlg"})
_DIGEST_KEYS = frozenset({
    "username", "realm", "nonce", "uri", "response", "opaque",
    "qop", "nc", "cnonce", "algorithm", "userhash",
})
_BASIC_PROSE_WORDS = frozenset({
    "usage", "info", "help", "error", "warning", "note", "mode", "plan",
    "setup", "check", "status", "config", "auth", "authentication", "access",
})

_CLI_FLAGS = (
    "authorization-token",
    "client-secret",
    "refresh-token",
    "session-token",
    "private-token",
    "access-token",
    "bearer-token",
    "secret-token",
    "github-token",
    "gitlab-token",
    "oauth2-bearer",
    "oauth-token",
    "proxy-user",
    "auth-token",
    "csrf-token",
    "xsrf-token",
    "api-token",
    "hf-token",
    "npm-token",
    "id-token",
    "passphrase",
    "password",
    "api-key",
    "apikey",
    "bearer",
    "passwd",
    "secret",
    "token",
    "user",
)
_CLI_FLAG_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(--(?:"
    + "|".join(re.escape(f) for f in _CLI_FLAGS)
    + r")|-u)([= \t]+)"
)

_KV_SECRET_KEYS = (
    "aws_secret_access_key",
    "aws_session_token",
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
    "x-goog-access-token",
    "x_goog_access_token",
    "x-goog-auth-token",
    "x_goog_auth_token",
    "x-goog-api-key",
    "x_goog_api_key",
    "x-goog-key",
    "x_goog_key",
    "x-auth-token",
    "x_auth_token",
    "x-api-key",
    "x_api_key",
    "x-api-token",
    "x_api_token",
    "x-access-token",
    "x_access_token",
    "x-secret-token",
    "x_secret_token",
    "x-csrf-token",
    "x_csrf_token",
    "x-xsrf-token",
    "x_xsrf_token",
    "private-token",
    "private_token",
    "client-secret",
    "client_secret",
    "webhook-secret",
    "webhook_secret",
    "signing-secret",
    "signing_secret",
    "access-secret",
    "access_secret",
    "user-password",
    "user_password",
    "db-password",
    "db_password",
    "secret-access-key",
    "secret_access_key",
    "access-token",
    "access_token",
    "refresh-token",
    "refresh_token",
    "session-token",
    "session_token",
    "bearer-token",
    "bearer_token",
    "github-token",
    "github_token",
    "gitlab-token",
    "gitlab_token",
    "secret-token",
    "secret_token",
    "auth-token",
    "auth_token",
    "api-token",
    "api_token",
    "csrf-token",
    "csrf_token",
    "xsrf-token",
    "xsrf_token",
    "id-token",
    "id_token",
    "api-secret",
    "api_secret",
    "secret-key",
    "secret_key",
    "private-key",
    "private_key",
    "access-key",
    "access_key",
    "api-key",
    "api_key",
    "apikey",
    "passphrase",
    "password",
    "passwd",
    "pwd",
    "credentials",
    "credential",
    "secret",
    "token",
    "set-cookie",
    "cookie",
    "authorization",
    "proxy-authorization",
    "jsessionid",
    "phpsessid",
    "sessionid",
    "session_id",
    "hmac_signature",
    "hmac-signature",
    "hmac_sig",
    "hmac-sig",
    "hmac",
    "totp",
    "hotp",
    "otp",
)
_KV_SPACE_KEYS = frozenset({
    "api key",
    "x api key",
    "x-api key",
    "secret key",
    "access key",
    "access token",
    "auth token",
    "api token",
    "private key",
    "client secret",
    "session token",
    "refresh token",
    "bearer token",
})
_KV_SECRET_SET = frozenset(_KV_SECRET_KEYS) | _KV_SPACE_KEYS
_KV_NULLISH = frozenset({"null", "none", "true", "false", "nil", REDACTED})

_QUERY_KEYS = _KV_SECRET_KEYS + (
    "awsaccesskeyid",
    "authorization_code",
    "auth_code",
    "key",
    "code",
    "signature",
    "sig",
    "pass",
    "jwt",
    "session",
    "sid",
    "auth",
)
_QUERY_KEY_SET = frozenset(_QUERY_KEYS)
_QUERY_SEP_RE = re.compile(
    r"(?i)(%253F|%2526|%253B|%2523|%3F|%26|%3B|%23|[?&#;])"
)
_QUERY_PAIR_START_RE = re.compile(
    r"(?i)([A-Za-z][A-Za-z0-9_-]{1,28})(%253D|%3D|=)"
)

_URI_START_RE = re.compile(
    r"(?i)(?:%253A%252F%252F|%3A%2F%2F|://|%252F%252F|%2F%2F|//)"
)
_URI_STOP_RAW_RE = re.compile(r'[\s"\'<>(),;?\[\]#]')
_URI_STOP_PCT_RE = re.compile(
    r'(?i)(?:[\s"\'<>(),;?\[\]#]|%25(?:20|09|0A|0D|22|27|3F|23|26|3B)|%(?:20|09|0A|0D|22|27|3F|23|26|3B))'
)
_AT_ANY_RE = re.compile(r"(?i)(%2540|%40|@)")
_COLON_ANY_RE = re.compile(r"(?i)(?:%253A|%3A|:)")
_SLASH_ANY_RE = re.compile(r"(?i)(?:%252F|%2F|/)")
_SKIP_BARE_PREFIXES = frozenset({"mailto", "tel", "urn", "data", "blob", "javascript"})

_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"github_pat_[A-Za-z0-9_]{16,}"
    r"|gh[pousr]_[A-Za-z0-9_]{16,}"
    r"|sk-proj-[A-Za-z0-9_-]{16,}"
    r"|sk-svcacct-[A-Za-z0-9_-]{16,}"
    r"|sk-admin-[A-Za-z0-9_-]{16,}"
    r"|sk-ant-[A-Za-z0-9_-]{16,}"
    r"|sk-[A-Za-z0-9_-]{20,}"
    r"|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|xai-[A-Za-z0-9_-]{16,}"
    r"|glpat-[A-Za-z0-9_-]{16,}"
    r"|ya29\.[A-Za-z0-9._-]{16,}"
    r"|hf_[A-Za-z0-9]{16,}"
    r"|npm_[A-Za-z0-9]{16,}"
    r"|xox[baprs]-[A-Za-z0-9-]{12,}"
    r"|xapp-[A-Za-z0-9-]{16,}"
    r"|pypi-[A-Za-z0-9_-]{20,}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|dop_v1_[a-f0-9]{40,}"
    r"|sntrys_[A-Za-z0-9_-]{20,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9_])"
    r"|eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*"
    r"|[MNO][A-Za-z0-9_-]{18,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}"
    r"|(?:https?(?:://|%3A%2F%2F|%253A%252F%252F))?hooks\.slack\.com(?:%252F|%2F|/)(?:services|workflows|triggers)(?:%252F|%2F|/)[A-Za-z0-9%/_-]+"
    r"|(?:https?(?:://|%3[Aa]%2[Ff]%2[Ff]|%253[Aa]%252[Ff]%252[Ff]))?(?:(?:ptb|canary)\.)?discord(?:app)?\.com(?:%252[Ff]|%2[Ff]|/)api(?:%252[Ff]|%2[Ff]|/)(?:v[0-9]+(?:%252[Ff]|%2[Ff]|/))?webhooks(?:%252[Ff]|%2[Ff]|/)[0-9]+(?:%252[Ff]|%2[Ff]|/)[A-Za-z0-9_-]{20,}"
    r")"
)
_DBL_BRACK_RED_RE = re.compile(r"\[\[REDACTED\][^\]]*\]")
_RED_SMUG_RE = re.compile(r"\[REDACTED\](?!%|\s|$|[\]\"',;:)}>@#?/\\])[A-Za-z0-9_.:+=/-]+")
_RED_DELIMS = frozenset(" \t\r\n,;}\"'&?#%)]")
_AWS4_TAIL_RE = re.compile(r"[A-Za-z0-9+/=_-]{8,}/[0-9]{8}/[a-z0-9-]+/[a-z0-9-]+\Z")


def _has_disallowed_control(text: str) -> bool:
    """True if text contains NUL, ESC/ANSI, or Unicode Cc/Cf/Cs/Zl/Zp characters."""
    if "\x00" in text or "\x1b" in text:
        return True
    if _ANSI_SEQ_RE.search(text):
        return True
    for ch in text:
        if unicodedata.category(ch) in _DISALLOWED_CATEGORIES:
            return True
    return False


def _is_clean_str(value: object, *, min_len: int = 0, max_len: int | None = None) -> bool:
    if type(value) is not str:
        return False
    if len(value) < min_len:
        return False
    if max_len is not None and len(value) > max_len:
        return False
    return not _has_disallowed_control(value)


def _is_valid_pool(pool: object) -> bool:
    return (
        type(pool) is str
        and pool not in (".", "..")
        and not _has_disallowed_control(pool)
        and _POOL_ID_RE.fullmatch(pool) is not None
    )


def _validate_path_str(
    raw: object,
    label: str,
    *,
    require_abs: bool = False,
    reject_dotdot: bool = False,
) -> str:
    if not _is_clean_str(raw, min_len=1):
        raise ValueError(f"{label} must be a non-empty control-free string")
    text = raw
    if not text.strip():
        raise ValueError(f"{label} must not be blank")
    if require_abs and not os.path.isabs(text):
        raise ValueError(f"{label} must be an absolute path")
    if reject_dotdot:
        if (
            ".." in text.split("/")
            or ".." in text.split("\\")
            or ".." in Path(text).parts
        ):
            raise ValueError(f"{label} must not contain '..' segments")
    return text


def _coerce_path(path: object, label: str = "path", *, reject_dotdot: bool = False) -> Path:
    if type(path) is str:
        return Path(_validate_path_str(path, label, reject_dotdot=reject_dotdot))
    if isinstance(path, os.PathLike):
        raw = os.fspath(path)
        return Path(_validate_path_str(raw, label, reject_dotdot=reject_dotdot))
    raise ValueError(f"{label} must be a path string or PathLike")


def _strip_controls_keep_ws(text: str) -> str:
    cleaned = _ANSI_SEQ_RE.sub("", text)
    if cleaned.isascii():
        return cleaned.translate(_ASCII_CTRL_DROP)
    out = []
    for ch in cleaned:
        if ch in ("\t", "\n", "\r"):
            out.append(ch)
        elif unicodedata.category(ch) not in _DISALLOWED_CATEGORIES:
            out.append(ch)
    return "".join(out)


def _redact_pem_blocks(text: str) -> str:
    if "-----BEGIN " not in text:
        return text
    parts: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        start = text.find("-----BEGIN ", pos)
        if start < 0:
            parts.append(text[pos:])
            break
        parts.append(text[pos:start])
        header_end = text.find("-----", start + 11)
        if header_end < 0:
            parts.append(REDACTED)
            break
        end_marker = text.find("-----END ", header_end + 5)
        if end_marker < 0:
            parts.append(REDACTED)
            break
        end_close = text.find("-----", end_marker + 9)
        parts.append(REDACTED)
        pos = n if end_close < 0 else end_close + 5
    return "".join(parts)


def _redact_putty_ppk(text: str) -> str:
    if "PuTTY-User-Key-File-" not in text:
        return text
    parts: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        start = text.find("PuTTY-User-Key-File-", pos)
        if start < 0:
            parts.append(text[pos:])
            break
        parts.append(text[pos:start])
        mac_idx = text.find("Private-MAC:", start)
        if mac_idx < 0:
            parts.append(REDACTED)
            break
        mac_nl = text.find("\n", mac_idx)
        if mac_nl < 0:
            parts.append(REDACTED)
            break
        parts.append(REDACTED)
        pos = mac_nl - 1 if (mac_nl > mac_idx and text[mac_nl - 1] == "\r") else mac_nl
    return "".join(parts)


def _scan_quoted_end(text: str, start: int, quote: str, escaped: bool) -> int:
    """Return index immediately after matching closing quote, or len(text) if unclosed."""
    n = len(text)
    i = start + (2 if escaped else 1)
    while i < n:
        ch = text[i]
        if ch in ("\r", "\n"):
            return i
        if escaped:
            if ch == "\\" and i + 2 < n and text[i + 1] == "\\" and text[i + 2] == "\\":
                if i + 3 < n and text[i + 3] == '"':
                    i += 4
                    continue
            if ch == "\\" and i + 1 < n and text[i + 1] == '"':
                return i + 2
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
        else:
            if quote == '"' and ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                return i + 1
        i += 1
    return n


def _is_already_redacted_value(value: str) -> bool:
    if value == REDACTED:
        return True
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        return value[1:-1] == REDACTED
    if value.startswith('\\"') and value.endswith('\\"') and len(value) >= 4:
        return value[2:-2] == REDACTED
    return False


def _replace_preserving_quotes(value: str) -> str:
    if value.startswith('\\"') and value.endswith('\\"') and len(value) >= 4:
        return '\\"' + REDACTED + '\\"'
    if value.startswith('\\"'):
        return '\\"' + REDACTED
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        return value[0] + REDACTED + value[0]
    if value.startswith(('"', "'")):
        return value[0] + REDACTED
    return REDACTED


_SPACE_KEY_PREFIX_HINTS = (
    "api ", "secret ", "private ", "access ", "auth ", "session ", "refresh ", "bearer ", "client ",
    "api\t", "secret\t", "private\t", "access\t", "auth\t", "session\t", "refresh\t", "bearer\t", "client\t",
)


def _has_space_key_hint(text: str) -> bool:
    if " " not in text and "\t" not in text:
        return False
    low = text.lower()
    if "key" not in low and "token" not in low and "secret" not in low:
        return False
    return any(p in low for p in _SPACE_KEY_PREFIX_HINTS)


def _redact_headers_with_re(
    text: str,
    pattern: re.Pattern[str],
    header_set: frozenset[str],
    normalize_ws: bool,
) -> str:
    parts: list[str] = []
    pos = 0
    n = len(text)
    for match in pattern.finditer(text):
        if match.start() < pos:
            continue
        key_low = match.group(1).lower()
        if normalize_ws:
            key_low = " ".join(key_low.split())
        if key_low not in header_set:
            continue
        close_quote = match.group(2) or ""
        open_quote = (
            text[match.start() - len(close_quote):match.start()]
            if close_quote and match.start() >= len(close_quote)
            else ""
        )
        key_escaped = close_quote == '\\"' and open_quote == '\\"'
        key_quote = close_quote if (close_quote in ('"', "'") and open_quote == close_quote) else ""
        val_start = match.end()
        parts.append(text[pos:val_start])
        if key_escaped and text.startswith('\\"', val_start):
            end = _scan_quoted_end(text, val_start, '"', True)
            raw_val = text[val_start:end]
            parts.append(raw_val if _is_already_redacted_value(raw_val) else _replace_preserving_quotes(raw_val))
            pos = end
        elif val_start < n and text[val_start] in ('"', "'") and (key_quote or not text.startswith(REDACTED, val_start)):
            q = text[val_start]
            end = _scan_quoted_end(text, val_start, q, False)
            raw_val = text[val_start:end]
            parts.append(raw_val if _is_already_redacted_value(raw_val) else _replace_preserving_quotes(raw_val))
            pos = end
        elif val_start < n and text.startswith("[[", val_start):
            close = text.find("]]", val_start + 2)
            nl = text.find("\n", val_start)
            if close >= 0 and (nl < 0 or close < nl):
                end = close + 2
            else:
                end = nl if nl >= 0 else n
            parts.append(REDACTED)
            pos = end
        elif text.startswith(REDACTED, val_start):
            after_red = val_start + len(REDACTED)
            if after_red >= n or text[after_red] in (" ", "\t", "\r", "\n", ",", ";"):
                parts.append(REDACTED)
                pos = after_red
            else:
                end = after_red
                while end < n and text[end] not in ("\r", "\n"):
                    end += 1
                parts.append(REDACTED)
                pos = end
        else:
            # Plain header line; allow a single folded line when the value itself is blank before newline.
            end = val_start
            if end < n and text[end] in ("\r", "\n"):
                if text[end] == "\r" and end + 1 < n and text[end + 1] == "\n":
                    end += 2
                elif text[end] == "\n":
                    end += 1
                while end < n and text[end] in (" ", "\t"):
                    end += 1
            while end < n and text[end] not in ("\r", "\n"):
                end += 1
            raw_val = text[val_start:end]
            if raw_val.strip() == "":
                parts.append(raw_val)
            elif _is_already_redacted_value(raw_val.strip()):
                parts.append(raw_val.strip())
            else:
                parts.append(REDACTED)
            pos = end
    if not parts:
        return text
    if pos < n:
        parts.append(text[pos:])
    return "".join(parts)


def _redact_headers(text: str) -> str:
    if ":" not in text and "=" not in text:
        return text
    text = _redact_headers_with_re(text, _KEY_CAND_RE, _HEADER_NAME_SET, False)
    if _has_space_key_hint(text):
        text = _redact_headers_with_re(text, _SPACE_KEY_CAND_RE, _HEADER_NAME_SET, True)
    return text


def _scan_kv_scheme_end(text: str, start: int, allowed_keys: frozenset[str]) -> int:
    n = len(text)
    i = start
    last_end = start
    while i < n:
        while i < n and text[i] in (" ", "\t", ","):
            i += 1
        k_start = i
        while i < n and (text[i].isalnum() or text[i] in ("_", "-")):
            i += 1
        key = text[k_start:i].lower()
        if key not in allowed_keys:
            break
        while i < n and text[i] in (" ", "\t"):
            i += 1
        if i >= n or text[i] != "=":
            break
        i += 1
        while i < n and text[i] in (" ", "\t"):
            i += 1
        if text.startswith('\\"', i):
            i = _scan_quoted_end(text, i, '"', True)
        elif i < n and text[i] in ('"', "'"):
            i = _scan_quoted_end(text, i, text[i], False)
        else:
            while i < n and text[i] not in (" ", "\t", "\r", "\n", ",", ";", "}", ")", "]"):
                i += 1
        last_end = i
        while i < n and text[i] in (" ", "\t"):
            i += 1
        if i < n and text[i] == ",":
            i += 1
            continue
        break
    return last_end


def _redact_schemes(text: str) -> str:
    parts: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        match = _SCHEME_START_RE.search(text, pos)
        if match is None:
            parts.append(text[pos:])
            break
        scheme = match.group(1)
        scheme_low = scheme.lower()
        sep_start = match.end()
        i = sep_start
        while i < n and text[i] in (" ", "\t"):
            i += 1
        had_newline = False
        if i < n and text[i] in ("\r", "\n"):
            had_newline = True
            if text[i] == "\r" and i + 1 < n and text[i + 1] == "\n":
                i += 2
            else:
                i += 1
            while i < n and text[i] in (" ", "\t"):
                i += 1
        if i >= n:
            parts.append(text[pos:])
            break

        if scheme_low == "aws4-hmac-sha256":
            end = i
            while end < n and text[end] not in ("\r", "\n", '"', "'"):
                end += 1
            parts.append(text[pos:match.end()])
            parts.append(" " + REDACTED)
            pos = end
            continue

        if scheme_low in ("hawk", "digest"):
            allowed = _HAWK_KEYS if scheme_low == "hawk" else _DIGEST_KEYS
            if text.startswith(REDACTED, i) and (i + len(REDACTED) >= n or text[i + len(REDACTED)] in (" ", "\t", "\r", "\n", ",", ";", "}", ")", '"', "'")):
                end = i + len(REDACTED)
                parts.append(text[pos:end])
                pos = end
                continue
            kv_end = _scan_kv_scheme_end(text, i, allowed)
            if kv_end > i:
                parts.append(text[pos:match.end()])
                parts.append(" " + REDACTED)
                pos = kv_end
                continue
            parts.append(text[pos:match.end()])
            pos = match.end()
            continue

        # Bearer / Basic
        if text.startswith('\\"', i):
            end = _scan_quoted_end(text, i, '"', True)
            raw_val = text[i:end]
            parts.append(text[pos:match.end()])
            parts.append(" " + (raw_val if _is_already_redacted_value(raw_val) else _replace_preserving_quotes(raw_val)))
            pos = end
            continue
        if text[i] in ('"', "'"):
            end = _scan_quoted_end(text, i, text[i], False)
            raw_val = text[i:end]
            parts.append(text[pos:match.end()])
            parts.append(" " + (raw_val if _is_already_redacted_value(raw_val) else _replace_preserving_quotes(raw_val)))
            pos = end
            continue
        if text.startswith("[[", i):
            close = text.find("]]", i + 2)
            nl = text.find("\n", i)
            end = (close + 2) if (close >= 0 and (nl < 0 or close < nl)) else (nl if nl >= 0 else n)
            parts.append(text[pos:match.end()])
            parts.append(" " + REDACTED)
            pos = end
            continue

        end = i
        while end < n and text[end] not in (" ", "\t", "\r", "\n", ",", ";", '"', "'", "}", ")"):
            end += 1
        token = text[i:end]
        if not token:
            parts.append(text[pos:end])
            pos = end
            continue
        if scheme_low == "basic" and (
            token.endswith(":") or token.lower() in _BASIC_PROSE_WORDS
        ):
            parts.append(text[pos:end])
            pos = end
            continue
        if token == REDACTED:
            parts.append(text[pos:match.end()])
            parts.append((" " if had_newline else text[match.end():i]) + REDACTED)
            pos = end
            continue
        parts.append(text[pos:match.end()])
        parts.append(" " + REDACTED)
        pos = end
    return "".join(parts)


def _redact_cli_flags(text: str) -> str:
    parts: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        match = _CLI_FLAG_RE.search(text, pos)
        if match is None:
            parts.append(text[pos:])
            break
        flag = match.group(1)
        sep = match.group(2)
        val_start = match.end()
        if val_start >= n:
            parts.append(text[pos:])
            break
        is_eq = "=" in sep
        is_user = flag.lower() in ("-u", "--user", "--proxy-user")
        if text.startswith('\\"', val_start):
            end = _scan_quoted_end(text, val_start, '"', True)
            raw_val = text[val_start:end]
            if is_user and ":" not in raw_val:
                parts.append(text[pos:end])
            elif _is_already_redacted_value(raw_val):
                parts.append(text[pos:end])
            else:
                parts.append(text[pos:val_start])
                parts.append(_replace_preserving_quotes(raw_val))
            pos = end
            continue
        if text[val_start] in ('"', "'"):
            end = _scan_quoted_end(text, val_start, text[val_start], False)
            raw_val = text[val_start:end]
            if is_user and ":" not in raw_val:
                parts.append(text[pos:end])
            elif _is_already_redacted_value(raw_val):
                parts.append(text[pos:end])
            else:
                parts.append(text[pos:val_start])
                parts.append(_replace_preserving_quotes(raw_val))
            pos = end
            continue
        if text.startswith("[[", val_start):
            close = text.find("]]", val_start + 2)
            nl = text.find("\n", val_start)
            end = (close + 2) if (close >= 0 and (nl < 0 or close < nl)) else (nl if nl >= 0 else n)
            parts.append(text[pos:val_start])
            parts.append(REDACTED)
            pos = end
            continue
        end = val_start
        while end < n and text[end] not in (" ", "\t", "\r", "\n", ",", ";", '"', "'", "}", ")"):
            end += 1
        token = text[val_start:end]
        if not token or (not is_eq and token.startswith("--")):
            parts.append(text[pos:val_start])
            pos = val_start
            continue
        if is_user and ":" not in token:
            parts.append(text[pos:end])
            pos = end
            continue
        parts.append(text[pos:val_start])
        parts.append(REDACTED)
        pos = end
    return "".join(parts)


def _redact_kv_with_re(
    text: str,
    pattern: re.Pattern[str],
    kv_set: frozenset[str],
    normalize_ws: bool,
) -> str:
    parts: list[str] = []
    pos = 0
    n = len(text)
    for match in pattern.finditer(text):
        if match.start() < pos:
            continue
        key_low = match.group(1).lower()
        if normalize_ws:
            key_low = " ".join(key_low.split())
        if key_low not in kv_set:
            continue
        close_quote = match.group(2) or ""
        open_quote = (
            text[match.start() - len(close_quote):match.start()]
            if close_quote and match.start() >= len(close_quote)
            else ""
        )
        key_escaped = close_quote == '\\"' and open_quote == '\\"'
        val_start = match.end()
        parts.append(text[pos:val_start])
        if val_start >= n or text[val_start] in ("\r", "\n"):
            pos = val_start
            continue
        if key_escaped and text.startswith('\\"', val_start):
            end = _scan_quoted_end(text, val_start, '"', True)
            raw_val = text[val_start:end]
            inner = raw_val[2:-2] if raw_val.endswith('\\"') and len(raw_val) >= 4 else raw_val[2:]
            if inner == "" or inner == REDACTED:
                parts.append(raw_val)
            else:
                parts.append(_replace_preserving_quotes(raw_val))
            pos = end
            continue
        if text[val_start] in ('"', "'"):
            end = _scan_quoted_end(text, val_start, text[val_start], False)
            raw_val = text[val_start:end]
            inner = raw_val[1:-1] if len(raw_val) >= 2 and raw_val[-1] == raw_val[0] else raw_val[1:]
            if inner == "" or inner == REDACTED:
                parts.append(raw_val)
            else:
                parts.append(_replace_preserving_quotes(raw_val))
            pos = end
            continue
        if text.startswith("[[", val_start):
            close = text.find("]]", val_start + 2)
            nl = text.find("\n", val_start)
            end = (close + 2) if (close >= 0 and (nl < 0 or close < nl)) else (nl if nl >= 0 else n)
            parts.append(REDACTED)
            pos = end
            continue
        if text.startswith(REDACTED, val_start):
            after_red = val_start + len(REDACTED)
            if after_red >= n or text[after_red] in _RED_DELIMS:
                parts.append(REDACTED)
                pos = after_red
            else:
                end = after_red
                while end < n and text[end] not in (" ", "\t", "\r", "\n", ",", ";", "}", ")", '"', "'", "?", "&", "#"):
                    end += 1
                parts.append(REDACTED)
                pos = end
            continue
        end = val_start
        while end < n and text[end] not in (" ", "\t", "\r", "\n", ",", ";", "}", "]", ")", '"', "'", "?", "&", "#"):
            end += 1
        token = text[val_start:end]
        if not token or token.lower() in _KV_NULLISH:
            parts.append(token)
        else:
            parts.append(REDACTED)
        pos = end
    if not parts:
        return text
    if pos < n:
        parts.append(text[pos:])
    return "".join(parts)


def _redact_kv_secrets(text: str) -> str:
    if ":" not in text and "=" not in text:
        return text
    text = _redact_kv_with_re(text, _KEY_CAND_RE, _KV_SECRET_SET, False)
    if _has_space_key_hint(text):
        text = _redact_kv_with_re(text, _SPACE_KEY_CAND_RE, _KV_SPACE_KEYS, True)
    return text


class _NeedleFinder:
    """Monotonic cached regex searcher guaranteeing O(N) amortized scans."""

    __slots__ = ("_pattern", "_pos", "_match_start", "_match_end")

    def __init__(self, pattern: re.Pattern[str]) -> None:
        self._pattern = pattern
        self._pos = 0
        self._match_start = -2  # -2 = uninitialized, -1 = exhausted
        self._match_end = -1

    def find(self, text: str, start: int) -> tuple[int, int]:
        if self._match_start != -2 and start >= self._pos:
            if self._match_start == -1 or self._match_start >= start:
                return self._match_start, self._match_end
        self._pos = start
        match = self._pattern.search(text, start)
        if match is None:
            self._match_start = -1
            self._match_end = -1
            return -1, -1
        self._match_start = match.start()
        self._match_end = match.end()
        return self._match_start, self._match_end


def _redact_yaml_block_with_re(
    text: str,
    pattern: re.Pattern[str],
    kv_set: frozenset[str],
    hdr_set: frozenset[str],
    normalize_ws: bool,
) -> str:
    parts: list[str] = []
    pos = 0
    n = len(text)
    for match in pattern.finditer(text):
        if match.start() < pos:
            continue
        key_low = match.group(3).lower()
        if normalize_ws:
            key_low = " ".join(key_low.split())
        if key_low not in kv_set and key_low not in hdr_set:
            continue
        key_indent = len(match.group(1))
        colon_idx = text.find(":", match.start(3) + len(match.group(3)))
        val_start = colon_idx + 1
        while val_start < n and text[val_start] in (" ", "\t"):
            val_start += 1
        parts.append(text[pos:val_start])
        parts.append(REDACTED)
        block_start = match.end()
        scan = block_start
        last_content_end = block_start
        while scan < n:
            nl = text.find("\n", scan)
            line_end = n if nl < 0 else nl
            line_next = n if nl < 0 else nl + 1
            c_idx = scan
            while c_idx < line_end and text[c_idx] in (" ", "\t"):
                c_idx += 1
            if c_idx == line_end or (c_idx == line_end - 1 and text[c_idx] == "\r"):
                # Blank/whitespace-only line; keep scanning in case indented lines follow.
                scan = line_next
                continue
            if (c_idx - scan) > key_indent:
                last_content_end = line_end - 1 if (line_end > c_idx and text[line_end - 1] == "\r") else line_end
                scan = line_next
                continue
            break
        if last_content_end == block_start:
            if block_start > val_start and text[block_start - 1] == "\n":
                parts.append("\r\n" if (block_start >= 2 and text[block_start - 2] == "\r") else "\n")
            if scan > block_start:
                parts.append(text[block_start:scan])
        elif scan > last_content_end:
            parts.append(text[last_content_end:scan])
        pos = scan
    if not parts:
        return text
    if pos < n:
        parts.append(text[pos:])
    return "".join(parts)


def _redact_yaml_block_secrets(text: str) -> str:
    """Redact YAML literal/folded block scalars (| or >) for sensitive keys before obs-folding."""
    if "|" not in text and ">" not in text:
        return text
    text = _redact_yaml_block_with_re(text, _YAML_BLOCK_HDR_RE, _KV_SECRET_SET, _HEADER_NAME_SET, False)
    if _has_space_key_hint(text):
        text = _redact_yaml_block_with_re(text, _SPACE_YAML_BLOCK_HDR_RE, _KV_SPACE_KEYS, _HEADER_NAME_SET, True)
    return text


def _skip_leading_slashes(text: str, start: int, end: int, has_pct_slash: bool) -> int:
    i = start
    while i < end:
        ch = text[i]
        if ch == "/":
            i += 1
        elif has_pct_slash and ch == "%":
            tail = text[i:i + 5].lower()
            if tail.startswith("%2f"):
                i += 3
            elif tail.startswith("%252f"):
                i += 5
            else:
                break
        else:
            break
    return i


def _find_authority_at(
    text: str,
    start: int,
    tok_end: int,
    at_finder: _NeedleFinder,
    slash_finder: _NeedleFinder,
    has_pct_slash: bool,
) -> tuple[int, int]:
    """Return (start, end) of credential-terminating '@', '%40', or '%2540' in [start:tok_end], or (-1, -1)."""
    at_pos, at_end = at_finder.find(text, start)
    if at_pos < 0 or at_pos >= tok_end:
        return -1, -1
    # Allow '@' inside passwords (user:p@ss@host) when no slash separates '@' tokens,
    # and skip leading slash(es) immediately after '@' (e.g. 'https://[REDACTED]@/secret@host').
    while at_end < tok_end:
        scan_nxt = at_end
        if text[at_end] == "/" or (has_pct_slash and text[at_end] == "%"):
            after_sl = _skip_leading_slashes(text, at_end, tok_end, has_pct_slash)
            if after_sl > at_end:
                scan_nxt = after_sl
        nxt_pos, nxt_end = at_finder.find(text, scan_nxt)
        if nxt_pos < 0 or nxt_pos >= tok_end:
            break
        sl_pos, _ = slash_finder.find(text, scan_nxt)
        if 0 <= sl_pos < nxt_pos:
            break
        at_pos, at_end = nxt_pos, nxt_end
    return at_pos, at_end


def _extract_uri_scheme(text: str, m_start: int) -> str:
    """Return lowercased URI scheme token immediately before m_start (bounded O(1))."""
    limit = max(0, m_start - 16)
    i = m_start
    while i > limit and (text[i - 1].isalnum() or text[i - 1] in ("+", "-", ".")):
        i -= 1
    return text[i:m_start].lower()


def _advance_redacted_prefix(text: str, start: int, n: int, is_pct: bool) -> int:
    """Skip leading [REDACTED] tokens and immediate authority separators/whitespace."""
    pos = start
    rlen = len(REDACTED)
    while pos < n and text[pos] == "[" and text.startswith(REDACTED, pos):
        pos += rlen
        if pos < n:
            ch = text[pos]
            if ch == ":":
                pos += 1
            elif is_pct and ch == "%":
                tail = text[pos:pos + 5].lower()
                if tail.startswith("%3a"):
                    pos += 3
                elif tail.startswith("%253a"):
                    pos += 5
        while pos < n:
            ch = text[pos]
            if ch in (" ", "\t"):
                pos += 1
            elif is_pct and ch == "%":
                tail = text[pos:pos + 5].lower()
                if tail.startswith("%20"):
                    pos += 3
                elif tail.startswith("%2520"):
                    pos += 5
                else:
                    break
            else:
                break
    return pos


def _authority_has_secret(
    authority: str,
    after_at_is_slash: bool,
    text: str,
    m_start: int,
    delim_low: str,
) -> bool:
    if not authority or authority == REDACTED:
        return False
    if REDACTED in authority:
        if authority.startswith(REDACTED):
            tail = authority[len(REDACTED):]
            # Pure '[REDACTED]/' before '@handle' has no credential; any non-slash suffix is smuggling.
            if tail and not after_at_is_slash and all(ch == "/" for ch in tail):
                return False
        return True
    idx = 0
    alen = len(authority)
    while idx < alen:
        if authority[idx] == "/":
            idx += 1
        elif authority[idx] == "%" and authority[idx:idx + 3].lower() == "%2f":
            idx += 3
        elif authority[idx] == "%" and authority[idx:idx + 5].lower() == "%252f":
            idx += 5
        else:
            break
    trimmed = authority[idx:]
    if not trimmed or trimmed == REDACTED:
        return False
    has_pct = "%" in trimmed
    colon_pos = trimmed.find(":")
    if colon_pos >= 0:
        before_colon = trimmed[:colon_pos]
        if "/" not in before_colon and (not has_pct or _SLASH_ANY_RE.search(before_colon) is None):
            return True
    elif has_pct:
        colon = _COLON_ANY_RE.search(trimmed)
        if colon is not None:
            before_colon = trimmed[:colon.start()]
            if "/" not in before_colon and _SLASH_ANY_RE.search(before_colon) is None:
                return True
    if "/" not in trimmed and (not has_pct or _SLASH_ANY_RE.search(trimmed) is None):
        if (
            not after_at_is_slash
            and trimmed == "git"
            and not delim_low.startswith(("//", "%2f", "%252f"))
            and _extract_uri_scheme(text, m_start) in ("ssh", "git+ssh")
        ):
            return False
        return True
    return False


class _RedactedStopIndex:
    """Amortized O(N) monotonic stop index skipping [REDACTED] brackets and slash-free ws."""

    __slots__ = ("_pattern", "_n", "_rlen", "_scan_pos", "_last_hard", "_red_ws", "_ws_cursor")

    def __init__(self, pattern: re.Pattern[str], text_len: int) -> None:
        self._pattern = pattern
        self._n = text_len
        self._rlen = len(REDACTED)
        self._scan_pos = 0
        self._last_hard = -1
        self._red_ws: list[int] = []
        self._ws_cursor = 0

    def find_end(
        self,
        text: str,
        m_end: int,
        scan_start: int,
        slash_finder: _NeedleFinder,
    ) -> int:
        if self._last_hard < scan_start:
            self._red_ws.clear()
            self._ws_cursor = 0
            if self._scan_pos < scan_start:
                self._scan_pos = scan_start
            n = self._n
            rlen = self._rlen
            search = self._pattern.search
            while True:
                match = search(text, self._scan_pos)
                if match is None:
                    self._last_hard = n
                    self._scan_pos = n
                    break
                stop_start = match.start()
                stop_end = match.end()
                stop_ch = text[stop_start]
                if stop_ch == "[" and text.startswith(REDACTED, stop_start):
                    self._scan_pos = stop_start + rlen
                    continue
                if stop_ch == "]" and stop_start >= rlen - 1 and text[stop_start - rlen + 1:stop_start + 1] == REDACTED:
                    self._scan_pos = stop_start + 1
                    continue
                if stop_ch in (" ", "\t") and stop_start >= rlen and text[stop_start - rlen:stop_start] == REDACTED:
                    self._red_ws.append(stop_start)
                    self._scan_pos = stop_end
                    continue
                self._last_hard = stop_start
                self._scan_pos = stop_end
                break
        if self._red_ws:
            slash_pos, _ = slash_finder.find(text, m_end)
            if 0 <= slash_pos < self._last_hard:
                threshold = scan_start if slash_pos < scan_start else slash_pos + 1
                red_ws = self._red_ws
                cur = self._ws_cursor
                rws_len = len(red_ws)
                while cur < rws_len and red_ws[cur] < threshold:
                    cur += 1
                self._ws_cursor = cur
                if cur < rws_len and red_ws[cur] < self._last_hard:
                    return red_ws[cur]
        return self._last_hard


def _redact_uri_userinfo(text: str) -> str:
    # Pre-check: without '@', '%40', or '%2540', there can be no URI userinfo.
    has_pct = "%" in text
    has_pct_at = has_pct and ("%40" in text or "%2540" in text)
    if "@" not in text and not has_pct_at:
        return text
    has_pct_slash = False
    if has_pct:
        low_text = text.lower()
        has_pct_slash = "%2f" in low_text or "%252f" in low_text
    raw_at_slash = not has_pct_at and not has_pct_slash
    uri_start_re = _URI_START_RE if has_pct else _URI_START_RAW_RE
    parts: list[str] = []
    pos = 0
    n = len(text)
    has_red = REDACTED in text
    if has_red:
        stop_raw_index: _RedactedStopIndex | None = _RedactedStopIndex(_URI_STOP_RAW_RE, n)
        stop_pct_index: _RedactedStopIndex | None = (
            _RedactedStopIndex(_URI_STOP_PCT_RE, n) if has_pct else stop_raw_index
        )
        stop_slash_finder: _NeedleFinder | None = _NeedleFinder(_SLASH_ANY_RE)
        stop_raw_finder: _NeedleFinder | None = None
        stop_pct_finder: _NeedleFinder | None = None
    else:
        stop_raw_index = None
        stop_pct_index = None
        stop_slash_finder = None
        stop_raw_finder = _NeedleFinder(_URI_STOP_RAW_RE)
        stop_pct_finder = _NeedleFinder(_URI_STOP_PCT_RE) if has_pct else stop_raw_finder
    at_finder = _NeedleFinder(_AT_ANY_RE) if not raw_at_slash else None
    slash_finder = _NeedleFinder(_SLASH_ANY_RE) if not raw_at_slash else None
    for match in uri_start_re.finditer(text):
        m_start = match.start()
        if m_start < pos:
            continue
        m_end = match.end()
        delim = match.group(0)
        delim_low = delim if delim in ("://", "//") else delim.lower()
        # Protocol-relative '//' must start at a boundary (not inside 'http://' or '///').
        if delim_low == "//":
            if m_start > 0 and text[m_start - 1] in (":", "/"):
                if text[m_start - 1] != "/" or (m_start >= 2 and text[m_start - 2] not in ("=", " ", "\t", "\r", "\n")):
                    while m_end < n and text[m_end] == "/":
                        m_end += 1
                    pos = m_end
                    continue
        is_pct = delim_low[0] == "%"
        if has_red and stop_raw_index is not None and stop_pct_index is not None and stop_slash_finder is not None:
            # Skip literal [REDACTED] (and immediate sep/ws) so brackets inside [REDACTED] never truncate authority scans.
            scan_start = _advance_redacted_prefix(text, m_end, n, is_pct)
            stop_index = stop_pct_index if is_pct else stop_raw_index
            tok_end = stop_index.find_end(text, m_end, scan_start, stop_slash_finder)
        else:
            scan_start = m_end
            stop_finder = stop_pct_finder if is_pct else stop_raw_finder
            if stop_finder is None:
                tok_end = n
            else:
                stop_start, _ = stop_finder.find(text, scan_start)
                tok_end = n if stop_start < 0 else stop_start
        if raw_at_slash:
            first_at = text.find("@", scan_start, tok_end)
            if first_at < 0:
                pos = tok_end
                continue
            at_pos = first_at
            at_end = first_at + 1
            while at_end < tok_end:
                scan_nxt = at_end
                if text[at_end] == "/":
                    while scan_nxt < tok_end and text[scan_nxt] == "/":
                        scan_nxt += 1
                nxt_pos = text.find("@", scan_nxt, tok_end)
                if nxt_pos < 0:
                    break
                if text.find("/", scan_nxt, nxt_pos) >= 0:
                    break
                at_pos = nxt_pos
                at_end = nxt_pos + 1
            at_tok = "@"
        else:
            at_pos, at_end = _find_authority_at(text, scan_start, tok_end, at_finder, slash_finder, has_pct_slash)
            if at_pos < 0:
                pos = tok_end
                continue
            at_tok = text[at_pos:at_end]
        after_slash = False
        if at_end < n:
            after_ch = text[at_end]
            if after_ch == "/":
                after_slash = True
            elif has_pct_slash and after_ch == "%":
                after_low = text[at_end:at_end + 5].lower()
                after_slash = after_low.startswith("%2f") or after_low.startswith("%252f")
        authority = text[m_end:at_pos]
        if _authority_has_secret(authority, after_slash, text, m_start, delim_low):
            parts.append(text[pos:m_end])
            parts.append(REDACTED + at_tok)
        else:
            parts.append(text[pos:at_end])
        pos = at_end
    if not parts:
        return text
    if pos < n:
        parts.append(text[pos:])
    return "".join(parts)


def _skip_redacted_left(text: str, tok_start: int, last_bound: int, allow_bare_ws: bool) -> int:
    """When scanning left hits '[REDACTED]' (with optional ':'/'%3a'/'%253a' + ws or ','/';'), jump over it."""
    rlen = len(REDACTED)
    cur = tok_start
    while cur > last_bound and text[cur - 1] in (" ", "\t"):
        cur -= 1
    if cur < tok_start:
        has_colon = False
        colon_cur = cur
        if colon_cur > last_bound and text[colon_cur - 1] == ":":
            colon_cur -= 1
            has_colon = True
        elif colon_cur >= last_bound + 3 and text[colon_cur - 3:colon_cur].lower() == "%3a":
            colon_cur -= 3
            has_colon = True
        elif colon_cur >= last_bound + 5 and text[colon_cur - 5:colon_cur].lower() == "%253a":
            colon_cur -= 5
            has_colon = True
        if (has_colon or allow_bare_ws) and colon_cur >= last_bound + rlen and text[colon_cur - rlen:colon_cur] == REDACTED:
            return colon_cur - rlen
        return tok_start
    if allow_bare_ws and tok_start > last_bound and text[tok_start - 1] in (",", ";"):
        prev = tok_start - 1
        if prev >= last_bound + rlen and text[prev - rlen:prev] == REDACTED:
            return prev - rlen
    return tok_start


def _redact_bare_userinfo(text: str) -> str:
    has_pct = "%" in text
    has_raw_at = "@" in text
    has_pct_at = has_pct and ("%40" in text or "%2540" in text)
    has_red = REDACTED in text
    if (not has_raw_at and not has_pct_at) or (_COLON_ANY_RE.search(text) is None and not has_red):
        return text
    low = text.lower() if has_pct else ""
    has_pct_sep = has_pct and (
        "%3f" in low or "%26" in low or "%3b" in low or "%23" in low or "%3d" in low
    )
    has_pct2_sep = has_pct and "%25" in low and (
        "%253f" in low or "%2526" in low or "%253b" in low or "%2523" in low or "%253d" in low
    )
    has_pct_opener = has_pct and "%2f%2f" in low
    has_pct2_opener = has_pct and "%252f%252f" in low
    parts: list[str] = []
    pos = 0
    n = len(text)
    rlen = len(REDACTED)
    last_bound = 0
    while pos < n:
        if has_pct_at:
            at_match = _AT_ANY_RE.search(text, pos)
            if at_match is None:
                parts.append(text[pos:])
                break
            at_start = at_match.start()
            at_tok = at_match.group(0)
            at_end = at_match.end()
        else:
            at_start = text.find("@", pos)
            if at_start < 0:
                parts.append(text[pos:])
                break
            at_tok = "@"
            at_end = at_start + 1
            # Collapse runs of raw '@' in O(N) when no credential precedes them.
            if at_start == last_bound:
                while at_end < n and text[at_end] == "@":
                    at_end += 1
                parts.append(text[pos:at_end])
                pos = at_end
                last_bound = at_end
                continue
        after_slash = False
        allow_bare_ws = False
        if has_red:
            if at_end < n:
                after_ch = text[at_end]
                if after_ch == "/":
                    after_slash = True
                elif after_ch == "%":
                    after_low = text[at_end:at_end + 5].lower()
                    after_slash = after_low.startswith("%2f") or after_low.startswith("%252f")
            allow_bare_ws = at_tok != "@" or after_slash
        # Scan left monotonically (never past last_bound) for token start.
        tok_start = at_start
        while tok_start > last_bound:
            ch = text[tok_start - 1]
            if has_red and ch == "]" and tok_start >= last_bound + rlen and text[tok_start - rlen:tok_start] == REDACTED:
                tok_start -= rlen
                continue
            if has_red and ch in (" ", "\t", ",", ";"):
                jumped = _skip_redacted_left(text, tok_start, last_bound, allow_bare_ws)
                if jumped < tok_start:
                    tok_start = jumped
                    continue
                break
            if ch in (" ", "\t", "\r", "\n", '"', "'", "<", "(", "[", "=", ",", ";", "?", "#"):
                break
            if ch == "/":
                if tok_start >= 3 and text[tok_start - 3:tok_start] == "://":
                    break
                if tok_start >= 2 and text[tok_start - 2:tok_start] == "//":
                    break
            if has_pct_opener and tok_start >= 6 and (ch == "f" or ch == "F") and low[tok_start - 6:tok_start] == "%2f%2f":
                break
            if has_pct2_opener and tok_start >= 10 and (ch == "f" or ch == "F") and low[tok_start - 10:tok_start] == "%252f%252f":
                break
            if has_pct_sep and tok_start >= 3 and text[tok_start - 3] == "%":
                if low[tok_start - 3:tok_start] in ("%3f", "%26", "%3b", "%23", "%3d"):
                    break
            if has_pct2_sep and tok_start >= 5 and text[tok_start - 5] == "%":
                if low[tok_start - 5:tok_start] in ("%253f", "%2526", "%253b", "%2523", "%253d"):
                    break
            tok_start -= 1
        candidate = text[tok_start:at_start]
        should_redact = False
        if candidate and candidate != REDACTED:
            if has_red and REDACTED in candidate:
                if candidate.startswith(REDACTED):
                    tail = candidate[rlen:]
                    if not (tail and not after_slash and all(ch == "/" for ch in tail)):
                        should_redact = True
                else:
                    should_redact = True
            elif (
                (
                    (tok_start >= 1 and text[tok_start - 1] == "@")
                    or (has_pct_at and tok_start >= 3 and low[tok_start - 3:tok_start] == "%40")
                    or (has_pct_at and tok_start >= 5 and low[tok_start - 5:tok_start] == "%2540")
                )
                and _skip_leading_slashes(candidate, 0, len(candidate), has_pct) not in (0, len(candidate))
            ):
                should_redact = True
            else:
                colon = _COLON_ANY_RE.search(candidate)
                if colon is not None:
                    before_colon = candidate[:colon.start()]
                    if before_colon.lower() not in _SKIP_BARE_PREFIXES and _SLASH_ANY_RE.search(before_colon) is None:
                        should_redact = True
        if should_redact:
            parts.append(text[pos:tok_start])
            parts.append(REDACTED + at_tok)
        else:
            parts.append(text[pos:at_end])
        pos = at_end
        last_bound = at_end
    return "".join(parts)


def _redact_query_params(text: str) -> str:
    """Redact sensitive raw and 1x/2x percent-encoded query, matrix, and fragment params."""
    if "=" not in text and "%3d" not in text.lower() and "%253d" not in text.lower():
        return text
    parts: list[str] = []
    pos = 0
    n = len(text)
    first = True
    while pos < n:
        if first:
            first = False
            key_start = 0
            while key_start < n and text[key_start] in (" ", "\t", "\r", "\n"):
                key_start += 1
            if key_start > pos:
                parts.append(text[pos:key_start])
                pos = key_start
        else:
            sep_match = _QUERY_SEP_RE.search(text, pos)
            if sep_match is None:
                parts.append(text[pos:])
                break
            key_start = sep_match.end()
            parts.append(text[pos:key_start])
            pos = key_start
        pair_match = _QUERY_PAIR_START_RE.match(text, key_start)
        if pair_match is None:
            continue
        if pair_match.group(1).lower() not in _QUERY_KEY_SET:
            continue
        val_start = pair_match.end()
        parts.append(text[pos:val_start])
        if text.startswith(REDACTED, val_start):
            after_red = val_start + len(REDACTED)
            if after_red >= n or text[after_red] in _RED_DELIMS:
                parts.append(REDACTED)
                pos = after_red
                continue
        val_end = (val_start + len(REDACTED)) if text.startswith(REDACTED, val_start) else val_start
        while val_end < n:
            ch = text[val_end]
            if ch in (" ", "\t", "\r", "\n", '"', "'", ">", ")", "]", ",", "&", ";", "#", "?"):
                break
            if ch == "%":
                tail3 = text[val_end:val_end + 3].lower()
                if tail3 in ("%26", "%3b", "%23", "%3f", "%20", "%09", "%0a", "%0d", "%22", "%27"):
                    break
                tail5 = text[val_end:val_end + 5].lower()
                if tail5 in ("%2526", "%253b", "%2523", "%253f", "%2520", "%2509", "%250a", "%250d", "%2522", "%2527"):
                    break
            val_end += 1
        raw_val = text[val_start:val_end]
        if raw_val == "":
            parts.append(raw_val)
        else:
            parts.append(REDACTED)
        pos = val_end
    return "".join(parts)


def _redact_aws4_request(text: str) -> str:
    marker = "/aws4_request"
    if marker not in text:
        return text
    parts: list[str] = []
    pos = 0
    n = len(text)
    mlen = len(marker)
    while pos < n:
        idx = text.find(marker, pos)
        if idx < 0:
            parts.append(text[pos:])
            break
        start = idx
        while start > pos and text[start - 1] in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-":
            start -= 1
        cand = text[start:idx]
        if _AWS4_TAIL_RE.fullmatch(cand):
            parts.append(text[pos:start])
            parts.append(REDACTED)
            pos = idx + mlen
        else:
            parts.append(text[pos:idx + mlen])
            pos = idx + mlen
    return "".join(parts)


def sanitize_diagnostic(raw: object, *, limit: int | None = None) -> str:
    """Strictly O(N) diagnostic sanitizer preserving clean URLs, git SSH remotes, and [REDACTED]."""
    if type(raw) is not str:
        return ""
    text = _strip_controls_keep_ws(raw)
    text = _redact_pem_blocks(text)
    text = _redact_putty_ppk(text)
    text = _redact_yaml_block_secrets(text)
    text = _OBS_FOLD_RE.sub(" ", text)
    text = _redact_headers(text)
    text = _redact_schemes(text)
    text = _redact_cli_flags(text)
    text = _redact_kv_secrets(text)
    text = _redact_uri_userinfo(text)
    text = _redact_bare_userinfo(text)
    text = _redact_query_params(text)
    text = _redact_aws4_request(text)
    text = _TOKEN_PREFIX_RE.sub(REDACTED, text)
    text = _DBL_BRACK_RED_RE.sub(REDACTED, text)
    text = _RED_SMUG_RE.sub(REDACTED, text)
    text = _WS_RUN_RE.sub(" ", text).strip()
    if limit is not None and limit >= 0 and len(text) > limit:
        if limit <= 3:
            return text[:limit]
        cut = limit - 3
        if REDACTED in text[max(0, cut - len(REDACTED)):min(len(text), cut + len(REDACTED))]:
            idx = text.rfind(REDACTED, 0, cut)
            if idx >= 0 and idx + len(REDACTED) > cut:
                cut = idx
        return text[:cut].rstrip() + "..."
    return text


def _sanitize_diag(raw: object, limit: int = MAX_DIAG_CHARS) -> str:
    return sanitize_diagnostic(raw, limit=limit)


# --- Safe I/O ---
def _read_regular_file_bytes(path: Path, max_bytes: int) -> bytes:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file", str(path))
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds maximum allowed size ({max_bytes} bytes)")
        chunks: list[bytes] = []
        total = 0
        with os.fdopen(fd, "rb", closefd=False) as handle:
            while True:
                remaining = (max_bytes + 1) - total
                chunk = handle.read(min(65536, remaining))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"file exceeds maximum allowed size ({max_bytes} bytes)")
                chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _assert_not_symlink_or_special(path: Path) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError("target path must be a regular file or absent")


def _atomic_write_text(path: Path, payload: str) -> None:
    _assert_not_symlink_or_special(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        _assert_not_symlink_or_special(path)
        fd, tmp = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
        closed = False
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                closed = True
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, path)
        except BaseException:
            if not closed:
                os.close(fd)
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        try:
            os.fsync(dir_fd)
        except OSError as exc:
            if exc.errno not in _FSYNC_IGNORED_ERRNOS:
                raise
    finally:
        os.close(dir_fd)


# --- Iterative O(N) JSON & TOML pre-parse guards ---
def _parse_hex_exact(text: str, start: int, count: int) -> int:
    end = start + count
    if end > len(text):
        raise ValueError("truncated unicode escape")
    chunk = text[start:end]
    for ch in chunk:
        if ch not in _HEX_DIGITS:
            raise ValueError("invalid unicode escape")
    return int(chunk, 16)


def _precheck_json(text: str, *, max_bytes: int, max_depth: int, max_nodes: int) -> None:
    encoded = text.encode("utf-8", "strict")
    if len(encoded) > max_bytes:
        raise ValueError("JSON exceeds maximum byte size")
    n = len(text)
    i = 0
    stack: list[str] = []
    nodes = 0
    while i < n:
        ch = text[i]
        if ch in (" ", "\t", "\r", "\n", ",", ":"):
            i += 1
            continue
        if ch in ("{", "["):
            if len(stack) + 1 > max_depth:
                raise ValueError("JSON nesting exceeds maximum depth")
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON exceeds maximum node count")
            stack.append("}" if ch == "{" else "]")
            i += 1
            continue
        if ch in ("}", "]"):
            if not stack or stack.pop() != ch:
                raise ValueError("malformed JSON nesting")
            i += 1
            continue
        if ch == '"':
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON exceeds maximum node count")
            i += 1
            closed = False
            while i < n:
                c = text[i]
                if c == '"':
                    i += 1
                    closed = True
                    break
                if ord(c) < 0x20:
                    raise ValueError("unescaped control character in JSON string")
                if c == "\\":
                    i += 1
                    if i >= n:
                        raise ValueError("truncated JSON escape")
                    esc = text[i]
                    if esc == "u":
                        code = _parse_hex_exact(text, i + 1, 4)
                        if 0xD800 <= code <= 0xDBFF:
                            if i + 6 >= n or text[i + 5:i + 7] != "\\u":
                                raise ValueError("lone high surrogate in JSON string")
                            low = _parse_hex_exact(text, i + 7, 4)
                            if not (0xDC00 <= low <= 0xDFFF):
                                raise ValueError("lone high surrogate in JSON string")
                            i += 11
                        elif 0xDC00 <= code <= 0xDFFF:
                            raise ValueError("lone low surrogate in JSON string")
                        else:
                            i += 5
                    elif esc in '"\\/bfnrt':
                        i += 1
                    else:
                        raise ValueError("invalid JSON escape")
                else:
                    i += 1
            if not closed:
                raise ValueError("unterminated JSON string")
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON exceeds maximum node count")
            start = i
            i += 1
            while i < n and text[i] in "0123456789+-.eE":
                i += 1
                if i - start > MAX_NUMBER_TOKEN_LEN:
                    raise ValueError("JSON numeric token exceeds maximum length")
            continue
        if ch.isalpha() or ch == "_":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON exceeds maximum node count")
            start = i
            while i < n and (text[i].isalnum() or text[i] == "_"):
                i += 1
            word = text[start:i]
            if word not in ("true", "false", "null"):
                raise ValueError(f"disallowed JSON literal: {word!r}")
            continue
        raise ValueError("unexpected character in JSON")
    if stack:
        raise ValueError("unclosed JSON container")


def _no_dup_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate JSON key")
        out[key] = value
    return out


def _parse_finite_float(raw: str) -> float:
    val = float(raw)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON number")
    return val


def _reject_constant(raw: str) -> Any:
    raise ValueError(f"disallowed JSON constant: {raw!r}")


def _load_json_strict(
    raw: bytes,
    *,
    max_bytes: int = MAX_PROFILES_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> Any:
    if len(raw) > max_bytes:
        raise ValueError("JSON exceeds maximum byte size")
    text = raw.decode("utf-8", "strict")
    _precheck_json(text, max_bytes=max_bytes, max_depth=max_depth, max_nodes=max_nodes)
    return json.loads(
        text,
        object_pairs_hook=_no_dup_object_pairs,
        parse_float=_parse_finite_float,
        parse_constant=_reject_constant,
    )


def _scan_toml_basic_string(text: str, start: int, multiline: bool) -> int:
    n = len(text)
    i = start + (3 if multiline else 1)
    while i < n:
        ch = text[i]
        if multiline and text.startswith('"""', i):
            # TOML allows up to 2 extra quotes right before closing delimiter.
            end = i + 3
            extra = 0
            while end < n and text[end] == '"' and extra < 2:
                end += 1
                extra += 1
            return end
        if not multiline and ch == '"':
            return i + 1
        if ch == "\\":
            i += 1
            if i >= n:
                raise ValueError("truncated TOML escape")
            esc = text[i]
            if esc == "u":
                code = _parse_hex_exact(text, i + 1, 4)
                if 0xD800 <= code <= 0xDFFF:
                    raise ValueError("lone surrogate in TOML string")
                i += 5
            elif esc == "U":
                code = _parse_hex_exact(text, i + 1, 8)
                if 0xD800 <= code <= 0xDFFF or code > 0x10FFFF:
                    raise ValueError("invalid unicode scalar in TOML string")
                i += 9
            elif multiline and esc in (" ", "\t", "\r", "\n"):
                while i < n and text[i] in (" ", "\t", "\r", "\n"):
                    i += 1
            else:
                i += 1
            continue
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("lone surrogate in TOML string")
        if not multiline and ch in ("\r", "\n"):
            raise ValueError("unterminated TOML basic string")
        i += 1
    raise ValueError("unterminated TOML basic string")


def _scan_toml_literal_string(text: str, start: int, multiline: bool) -> int:
    n = len(text)
    i = start + (3 if multiline else 1)
    while i < n:
        ch = text[i]
        if multiline and text.startswith("'''", i):
            end = i + 3
            extra = 0
            while end < n and text[end] == "'" and extra < 2:
                end += 1
                extra += 1
            return end
        if not multiline and ch == "'":
            return i + 1
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("lone surrogate in TOML string")
        if not multiline and ch in ("\r", "\n"):
            raise ValueError("unterminated TOML literal string")
        i += 1
    raise ValueError("unterminated TOML literal string")


def _precheck_toml(text: str, *, max_bytes: int, max_depth: int, max_nodes: int) -> None:
    encoded = text.encode("utf-8", "strict")
    if len(encoded) > max_bytes:
        raise ValueError("TOML exceeds maximum byte size")
    n = len(text)
    i = 0
    stack: list[str] = []
    nodes = 0
    at_line_start = True
    dots_on_key = 0
    in_value = False
    while i < n:
        ch = text[i]
        if ch in (" ", "\t"):
            i += 1
            continue
        if ch in ("\r", "\n"):
            i += 1
            if not stack:
                at_line_start = True
                in_value = False
                dots_on_key = 0
            continue
        if ch == "#":
            while i < n and text[i] not in ("\r", "\n"):
                i += 1
            continue
        if at_line_start and not stack and ch == "[":
            # Table header [a.b] or array-of-tables [[a.b]].
            double = text.startswith("[[", i)
            i += 2 if double else 1
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML exceeds maximum node count")
            header_dots = 0
            closed = False
            while i < n:
                hc = text[i]
                if hc == '"':
                    i = _scan_toml_basic_string(text, i, False)
                    continue
                if hc == "'":
                    i = _scan_toml_literal_string(text, i, False)
                    continue
                if hc == ".":
                    header_dots += 1
                    if header_dots > max_depth:
                        raise ValueError("TOML table depth exceeds maximum")
                    i += 1
                    continue
                if double and text.startswith("]]", i):
                    i += 2
                    closed = True
                    break
                if not double and hc == "]":
                    i += 1
                    closed = True
                    break
                if hc in ("\r", "\n"):
                    raise ValueError("unterminated TOML table header")
                i += 1
            if not closed:
                raise ValueError("unterminated TOML table header")
            at_line_start = False
            continue
        at_line_start = False
        if text.startswith('"""', i):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML exceeds maximum node count")
            i = _scan_toml_basic_string(text, i, True)
            continue
        if text.startswith("'''", i):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML exceeds maximum node count")
            i = _scan_toml_literal_string(text, i, True)
            continue
        if ch == '"':
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML exceeds maximum node count")
            i = _scan_toml_basic_string(text, i, False)
            continue
        if ch == "'":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML exceeds maximum node count")
            i = _scan_toml_literal_string(text, i, False)
            continue
        if ch == "=":
            in_value = True
            dots_on_key = 0
            i += 1
            continue
        if ch == "." and not in_value:
            dots_on_key += 1
            if dots_on_key > max_depth:
                raise ValueError("TOML dotted key depth exceeds maximum")
            i += 1
            continue
        if ch in ("[", "{"):
            if len(stack) + 1 > max_depth:
                raise ValueError("TOML nesting exceeds maximum depth")
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML exceeds maximum node count")
            stack.append("]" if ch == "[" else "}")
            i += 1
            continue
        if ch in ("]", "}"):
            if not stack or stack.pop() != ch:
                raise ValueError("malformed TOML nesting")
            i += 1
            continue
        if ch == ",":
            if stack and stack[-1] == "}":
                in_value = False
                dots_on_key = 0
            i += 1
            continue
        if ch in ("+", "-") or ("0" <= ch <= "9"):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML exceeds maximum node count")
            start = i
            i += 1
            while i < n and text[i] not in (" ", "\t", "\r", "\n", ",", "]", "}", "#"):
                i += 1
                if i - start > MAX_NUMBER_TOKEN_LEN:
                    raise ValueError("TOML numeric/date token exceeds maximum length")
            continue
        nodes += 1
        if nodes > max_nodes:
            raise ValueError("TOML exceeds maximum node count")
        while i < n and text[i] not in (" ", "\t", "\r", "\n", ",", "]", "}", "=", ".", "#"):
            i += 1
    if stack:
        raise ValueError("unclosed TOML container")


def _validate_toml_tree(data: Any, *, max_depth: int, max_nodes: int) -> None:
    stack: list[tuple[Any, int]] = [(data, 0)]
    nodes = 0
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise ValueError("TOML nesting exceeds maximum depth")
        nodes += 1
        if nodes > max_nodes:
            raise ValueError("TOML exceeds maximum node count")
        t = type(node)
        if t is dict:
            for key, value in node.items():
                if type(key) is not str:
                    raise ValueError("TOML key must be a string")
                for ch in key:
                    if 0xD800 <= ord(ch) <= 0xDFFF:
                        raise ValueError("lone surrogate in TOML key")
                stack.append((value, depth + 1))
        elif t is list:
            for item in node:
                stack.append((item, depth + 1))
        elif t is float:
            if not math.isfinite(node):
                raise ValueError("non-finite TOML float")
        elif t is str:
            for ch in node:
                if 0xD800 <= ord(ch) <= 0xDFFF:
                    raise ValueError("lone surrogate in TOML value")


def _load_toml_strict(
    raw: bytes,
    *,
    max_bytes: int = MAX_CONFIG_BYTES,
    max_depth: int = MAX_TOML_DEPTH,
    max_nodes: int = MAX_TOML_NODES,
) -> dict[str, Any]:
    if len(raw) > max_bytes:
        raise ValueError("TOML exceeds maximum byte size")
    text = raw.decode("utf-8", "strict")
    _precheck_toml(text, max_bytes=max_bytes, max_depth=max_depth, max_nodes=max_nodes)
    data = tomllib.loads(text)
    if type(data) is not dict:
        raise ValueError("TOML root must be a table")
    _validate_toml_tree(data, max_depth=max_depth, max_nodes=max_nodes)
    return data


def state_path() -> Path:
    override = os.environ.get("ADE_SPENDING_PROFILES")
    if override is not None and override != "":
        return Path(_validate_path_str(override, "ADE_SPENDING_PROFILES", reject_dotdot=True))
    home = _validate_path_str(
        os.environ.get("HOME"),
        "HOME",
        require_abs=True,
        reject_dotdot=True,
    )
    return Path(home) / ".local/state/ade/spending-profiles.json"


def parse_until(value: Any) -> datetime:
    if not _is_clean_str(value, min_len=1, max_len=64):
        raise ValueError("until must be an ISO-8601 timestamp")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    stamp = datetime.fromisoformat(normalized)
    if stamp.tzinfo is None or stamp.utcoffset() is None:
        raise ValueError("until requires a timezone")
    return stamp


def _filter_active_profiles(raw: dict[Any, Any], now: datetime) -> dict[str, dict[str, str]]:
    active: dict[str, dict[str, str]] = {}
    for pool, row in raw.items():
        try:
            if (
                _is_valid_pool(pool)
                and type(row) is dict
                and _is_clean_str(row.get("name"), min_len=1, max_len=160)
                and row["name"].isprintable()
                and parse_until(row.get("until")) > now
            ):
                active[pool] = {"name": row["name"], "until": row["until"]}
        except (ValueError, TypeError, KeyError):
            continue
    return active


def _load_existing_profiles_strict(target: Path, now: datetime) -> dict[str, dict[str, str]]:
    try:
        raw_bytes = _read_regular_file_bytes(target, MAX_PROFILES_BYTES)
    except FileNotFoundError:
        return {}
    raw = _load_json_strict(raw_bytes, max_bytes=MAX_PROFILES_BYTES)
    if type(raw) is not dict:
        raise ValueError("profiles file must be a JSON object")
    return _filter_active_profiles(raw, now)


def load_profiles(path: str | os.PathLike[str] | None = None, now: datetime | None = None) -> dict[str, dict[str, str]]:
    """Expiry is evaluated on every read, with no daemon or state rewrite."""
    now = now or datetime.now(timezone.utc)
    try:
        target = _coerce_path(path, "profiles path") if path is not None else state_path()
        raw_bytes = _read_regular_file_bytes(target, MAX_PROFILES_BYTES)
        raw = _load_json_strict(raw_bytes, max_bytes=MAX_PROFILES_BYTES)
        if type(raw) is not dict:
            return {}
    except (OSError, ValueError):
        return {}
    return _filter_active_profiles(raw, now)


def save_profile(
    pool: str,
    name: str | None = None,
    until: str | None = None,
    path: str | os.PathLike[str] | None = None,
) -> None:
    """Explicit operator command; atomic replace. Expired rows are pruned."""
    if not _is_valid_pool(pool):
        raise ValueError("pool must be a router pool id")
    now = datetime.now(timezone.utc)
    if name is not None:
        if not _is_clean_str(name, min_len=1, max_len=160) or not name.isprintable():
            raise ValueError("profile name must be 1-160 printable characters")
        if parse_until(until) <= now:
            raise ValueError("until must be in the future")
    target = _coerce_path(path, "profiles path") if path is not None else state_path()
    _assert_not_symlink_or_special(target)
    rows = _load_existing_profiles_strict(target, now)
    if name is None:
        rows.pop(pool, None)
    else:
        rows[pool] = {"name": name, "until": str(until)}
    payload = json.dumps(rows, allow_nan=False) + "\n"
    if len(payload.encode("utf-8", "strict")) > MAX_PROFILES_BYTES:
        raise ValueError("profiles payload exceeds maximum allowed size")
    _atomic_write_text(target, payload)


def _num(x: object) -> bool:
    return (type(x) is int or type(x) is float) and math.isfinite(x)


def derived_limits(info: dict[str, Any], defaults: dict[str, Any]) -> tuple[float, float] | None:
    """Per-account (critical_left, conserve_left) from the account's price-scaled aiuse floor, or None.

    A wrap-up/handoff costs roughly fixed ABSOLUTE tokens, so the percent remaining that must trigger it scales with
    the plan: aiuse's `floor_percent` is clamp(reserve_usd / monthly_price * 100, 2, 20) (the $10 reserve is 5% of a
    $200 Max 20x and 20% of a $20 Pro). critical = floor * `critical_floor_multiple`, conserve = floor *
    `conserve_floor_multiple` (both set in `[thresholds]`; absent or invalid means no derivation). None when the pool
    reports no usable `floor_percent`, so the global `critical_left`/`conserve_left` stay the fallback."""
    if type(info) is not dict or type(defaults) is not dict:
        return None
    floor = info.get("floor_percent")
    cmul, smul = defaults.get("critical_floor_multiple"), defaults.get("conserve_floor_multiple")
    if not (_num(floor) and 0 < floor <= 100 and _num(cmul) and _num(smul) and 0 < cmul < smul):
        return None
    critical, conserve = min(floor * cmul, 100.0), min(floor * smul, 100.0)
    return (critical, conserve) if 0 <= critical < conserve <= 100 else None


def _level(left: int | float, critical: int | float, conserve: int | float) -> str:
    return "critical" if left <= critical else "conserve" if left <= conserve else "ok"


def report(
    quota: dict[str, Any],
    *,
    profiles: dict[str, dict[str, str]] | None = None,
    config: str | os.PathLike[str] = CONFIG,
) -> list[dict[str, Any]]:
    if type(quota) is not dict:
        raise ValueError("quota snapshot must be a mapping")
    cfg_bytes = _read_regular_file_bytes(_coerce_path(config, "config path"), MAX_CONFIG_BYTES)
    cfg = _load_toml_strict(cfg_bytes, max_bytes=MAX_CONFIG_BYTES)
    defaults = cfg["thresholds"]
    pools_table = cfg.get("pools", {})
    if type(defaults) is not dict or type(pools_table) is not dict:
        raise ValueError("advisory thresholds/pools must be tables")
    profiles = load_profiles() if profiles is None else profiles
    if type(profiles) is not dict:
        raise ValueError("profiles must be a mapping")
    all_pools = set(quota) | set(profiles)
    for pool in all_pools:
        if type(pool) is not str:
            raise ValueError("pool id must be a string")
    result: list[dict[str, Any]] = []
    for pool in sorted(all_pools):
        info = quota.get(pool)
        if type(info) is not dict:
            info = {}
        # precedence: global values < the account's price-scaled floor < an explicit [pools.ID] override
        derived = derived_limits(info, defaults)
        base = dict(defaults)
        if derived:
            base["critical_left"], base["conserve_left"] = derived
        override = pools_table.get(pool, {})
        if type(override) is not dict:
            raise ValueError("advisory thresholds/pools must be tables")
        limits = {**base, **override}
        # name the source of the lines actually used: an explicit `[pools.ID]` value replaces the derived/global one
        basis = "floor_percent" if derived else "global"
        overridden = {"critical_left", "conserve_left"} & set(override)
        if overridden:
            basis = "pool override" if len(overridden) == 2 else f"{basis} + pool override"
        critical, conserve, max_age = (
            limits[k] for k in ("critical_left", "conserve_left", "max_age_seconds")
        )
        if not (
            all(_num(x) for x in (critical, conserve, max_age))
            and 0 <= critical < conserve <= 100
            and max_age >= 0
        ):
            raise ValueError("invalid advisory thresholds")
        left, age = info.get("remaining"), info.get("age_s")
        known = (
            _num(left) and 0 <= left <= 100
            and _num(age) and 0 <= age <= max_age
        )
        level, window = "unknown", None
        if known:
            level = _level(left, critical, conserve)
            # `remaining` is already the tightest window (aiuse's headroom is the least over every window, the weekly
            # one included, which is the real depletion risk on a small plan); name the window that binds
            windows_raw = info.get("windows")
            measured = [
                (pct, label)
                for label, pct in sorted(
                    (k, v)
                    for k, v in (windows_raw.items() if type(windows_raw) is dict else ())
                    if type(k) is str
                )
                if _num(pct) and 0 <= pct <= 100
            ]
            if level != "ok" and measured:
                window = min(measured)[1]
            elif level != "ok":
                raw_win = info.get("binding_window")
                window = raw_win if type(raw_win) is str else None
        raw_account = info.get("account")
        account = raw_account if _is_clean_str(raw_account) else None
        result.append({
            "pool": pool,
            "level": level,
            "remaining_percent": left if known else None,
            "profile": profiles.get(pool),
            "account": account,
            "window": window,
            "critical_left": critical,
            "conserve_left": conserve,
            "basis": basis,
        })
    return result


def print_reminder(quota: Any) -> None:
    """Always advisory: even unavailable config/state cannot block a batch."""
    try:
        rows = report(quota)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        print("[quota advisory] unavailable; check quota sources/config")
        return
    print("[quota advisory] batch reminder (print-only)")
    if not rows:
        print("  quota unknown; refresh aiuse/Paseo before planning")
    for row in rows:
        left = row["remaining_percent"]
        text = "unmeasured/stale" if left is None else f"{left:g}% left"
        pool_txt = _sanitize_diag(row["pool"])
        acct_txt = _sanitize_diag(row.get("account")) if row.get("account") is not None else None
        win_txt = _sanitize_diag(row["window"]) if row.get("window") else None
        detail = [
            x
            for x in (
                acct_txt,
                f"binding {win_txt}" if win_txt else None,
                f"lines {row['critical_left']:g}/{row['conserve_left']:g} ({row['basis']})",
            )
            if x
        ]
        print(f"  {pool_txt}: {row['level']} ({text}) [{'; '.join(detail)}]")
        info = quota.get(row["pool"]) if type(quota) is dict else None
        others = info.get("other_accounts") if type(info) is dict else None
        for other in others if type(others) is list else []:
            if type(other) is not dict:
                continue
            other_acct = _sanitize_diag(str(other.get("account"))) if other.get("account") is not None else "None"
            other_rem = _sanitize_diag(str(other.get("remaining"))) if other.get("remaining") is not None else "None"
            other_win = _sanitize_diag(str(other.get("binding_window"))) if other.get("binding_window") is not None else "None"
            print(f"    not launchable by default: {other_acct} ({other_rem}% left, {other_win})")
        if type(row["profile"]) is dict:
            p = row["profile"]
            p_name = _sanitize_diag(p.get("name"))
            p_until = _sanitize_diag(p.get("until"))
            print(f"    operator profile: {p_name} until {p_until} (advisory only)")


def print_reset_reminder(quota: Any, *, now: datetime | None = None) -> None:
    """Name every pool whose binding window has already refilled since its reading.

    A 0% (or tight) reading that predates the window's reset is stale, not exhausted: this is the
    zero-token nudge that tells a lead to re-probe before treating the pool as out of quota (2026-11-20).
    """
    import route_agent
    refilled: list[tuple[str, str]] = []
    for pool, info in (quota.items() if type(quota) is dict else ()):
        if type(pool) is not str or type(info) is not dict:
            continue
        resets = info.get("resets_at") or info.get("available_at")
        try:
            if type(resets) is str and route_agent.hours_to_reset(resets, now=now) == 0.0:
                refilled.append((pool, resets))
        except (ValueError, TypeError):
            continue
    if not refilled:
        print("[quota reset] no pool's window has refilled since its reading")
        return
    print("[quota reset] re-probe these pools (their window already refilled):")
    for pool, resets in sorted(refilled):
        print(f"  {_sanitize_diag(pool)}: window reset {_sanitize_diag(resets)}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--set-profile", metavar="POOL")
    group.add_argument("--clear-profile", metavar="POOL")
    group.add_argument("--reset", action="store_true", help="name pools whose window already refilled (re-probe)")
    parser.add_argument("--name")
    parser.add_argument("--until", help="ISO-8601 timestamp with timezone")
    args = parser.parse_args(argv)
    if args.clear_profile and (args.name is not None or args.until is not None):
        parser.error("--name/--until require --set-profile")
    if args.set_profile or args.clear_profile:
        if args.set_profile and (not args.name or not args.until):
            parser.error("--set-profile requires --name and --until")
        try:
            save_profile(
                args.set_profile or args.clear_profile,
                args.name if args.set_profile else None,
                args.until,
            )
        except (ValueError, OSError) as exc:
            parser.error(_sanitize_diag(str(exc)))
    else:
        if args.name or args.until:
            parser.error("--name/--until require --set-profile")
        import route_agent
        quota, _age = route_agent.load_snapshot()
        print_reset_reminder(quota) if args.reset else print_reminder(quota)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
