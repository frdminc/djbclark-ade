"""Checks for the user environment and read-only Paseo config invariants on a destination host.

Audits shared instructions, PATH tools, Claude/Codex/Pi hook & extension parity, and (when
present) non-secret invariants of ``~/.paseo/config.json`` strictly read-only without ever
mutating Paseo configuration or emitting auth tokens, pairing keys, or credentials.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import pwd
import re
import secrets
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import time
from typing import Any
import unicodedata
import urllib.parse

import ade_parity_install as installer

ade_fleet_config: Any = None
try:
    import ade_fleet_config as _ade_fleet_config
except ImportError:  # pragma: no cover - optional when TOML parser unavailable on Python < 3.11
    pass
else:
    ade_fleet_config = _ade_fleet_config

PROVIDERS = ("claude", "codex", "pi")
# GNU sed is not a which-only name: gsed, or sed when it is GNU sed. See _gnu_sed_gap.
TOOLS = ("git-commit-own", "bgrun", "ade-self-session", "python3", "rg")
PI_EXTENSIONS = ("dynamic-defaults", "service-context", "context-handoff", "wait-guard")
SCHEMA = 1
MAX_REPORT_AGE = 15 * 60
MAX_PASEO_CONFIG_BYTES = 2 * 1024 * 1024
MAX_JSON_BYTES = MAX_PASEO_CONFIG_BYTES
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 10_000
MAX_JSON_INT_DIGITS = 4300
MAX_PROC_ENVIRON_BYTES = 1024 * 1024
MAX_SUBPROCESS_OUTPUT_BYTES = 1024 * 1024
MAX_SUBPROCESS_TIMEOUT_S = 60.0
MAX_HTTP_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_HTTP_REDIRECTS = 5
MAX_SYMLINK_HOPS = 16
MAX_PCT_UNQUOTE_ROUNDS = 4
_SUBPROCESS_KILL_GRACE_S = 1.0
_FSYNC_IGNORED_ERRNOS = frozenset({
    errno.EINVAL,
    errno.EROFS,
    errno.ENOTSUP,
    errno.EOPNOTSUPP,
})


def _join(*parts: str) -> str:
    return "".join(parts)


_PEM_BEGIN = _join("-----", "BEGIN ")
_PEM_END = _join("-----", "END ")
_HDR_AUTH = _join("Author", "ization")
_HDR_PROXY_AUTH = _join("Proxy-", "Author", "ization")
_HDR_COOKIE = _join("Cook", "ie")
_HDR_SET_COOKIE = _join("Set-", "Cook", "ie")
_HDR_X_API_KEY = _join("X-", "API-", "Key")
_HDR_X_AUTH_TOKEN = _join("X-", "Auth-", "Token")
_SLACK_HOOK_MARKER = _join("hooks.", "slack.", "com", "/", "serv", "ices", "/")
_MULTI_PART_AUTH_SCHEMES = frozenset({
    _join("dig", "est"),
    _join("ha", "wk"),
    _join("aws4", "-hmac", "-sha256"),
    _join("oa", "uth"),
    _join("nego", "tiate"),
    _join("nt", "lm"),
    _join("sign", "ature"),
})
_TOKEN_AUTH_SCHEMES = frozenset({
    _join("bear", "er"),
    _join("bas", "ic"),
    _join("tok", "en"),
    "bot",
    _join("api", "key"),
    "mac",
    "vapid",
    "dpop",
})
_REDACTED = "[REDACTED]"
_REDACTED_PEM = "[REDACTED-PEM]"

_TAILSCALE_V4 = ipaddress.ip_network("100.64.0.0/10")
_TAILSCALE_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")
_LAN_V4 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
)
_LAN_V6 = (
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
_SAFE_PLUGIN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}\Z")
_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}\Z")
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,127}\Z")
_SAFE_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}\Z")
_HEX_DIGEST_RE = re.compile(r"^[0-9a-fA-F]{16,128}\Z")
_JSON_STR_SPECIAL_RE = re.compile(r'["\\\x00-\x1f\ud800-\udfff]')
_JSON_WS_SKIP_RE = re.compile(r"[ \t\r\n]+")
_JSON_DIGITS_RE = re.compile(r"[0-9]+")
_AUTH_HDR_RE = re.compile(
    r'(?<![A-Za-z0-9_-])(?:\\{0,3}["\'])?(?:'
    + "|".join((_HDR_PROXY_AUTH, _HDR_AUTH, _HDR_SET_COOKIE, _HDR_COOKIE, _HDR_X_API_KEY, _HDR_X_AUTH_TOKEN))
    + r')(?:\\{0,3}["\'])?[ \t]*:[ \t]*',
    re.IGNORECASE,
)
_BARE_AUTH_SCHEME_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    + "|".join(sorted(_TOKEN_AUTH_SCHEMES))
    + r")[ \t]*",
    re.IGNORECASE,
)
_SLACK_HOOK_RE = re.compile(
    r"(?<![A-Za-z0-9.-])" + re.escape(_SLACK_HOOK_MARKER),
    re.IGNORECASE,
)
_SLACK_HOOK_TAIL_RE = re.compile(r"[^ \t\n\r\"'<>(),;\\]+")
_COOKIE_SKIP_RE = re.compile(r'[^\[\]}\)\r\\,"\']+')
_RUN_SPLIT_RE = re.compile(r"([ \t\n\r\"'<>()]+)")
_SCHEME_RE = re.compile(r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,31}://")
_CTRL_OR_ESC_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")
_AUTH_SEG_RE = re.compile(r'[^ \t\n,;"\'}\])\\]+')
_AUTH_SEG_SEMI_RE = re.compile(r'[^ \t\n,"\'\}\])\\]+')
_AUTH_IDENT_RE = re.compile(r"[A-Za-z0-9_-]+")
_AUTH_WS_RE = re.compile(r"[ \t]+")
_DQUOTE_SKIP_RE = re.compile(r'[^"\\\n]+')
_SQUOTE_SKIP_RE = re.compile(r"[^'\\\n]+")

_ALLOWED_SCHEMES = frozenset({"http", "https", "ws", "wss", "unix"})
_HTTP_SCHEMES = frozenset({"http", "https"})
_KNOWN_URL_SCHEMES = frozenset({
    "http", "https", "ws", "wss", "ftp", "ftps", "ssh", "git", "file", "unix",
    "postgres", "postgresql", "mysql", "mariadb", "redis", "rediss", "mongodb",
    "amqp", "amqps", "grpc", "grpcs", "s3", "nats", "tls", "ldap", "ldaps",
})
_SENSITIVE_PARAM_KEYS = frozenset({
    _join("tok", "en"),
    _join("access", "token"),
    _join("refresh", "token"),
    _join("id", "token"),
    _join("auth", "token"),
    _join("session", "token"),
    _join("csrf", "token"),
    _join("xsrf", "token"),
    _join("bear", "er", "token"),
    _join("api", "token"),
    _join("client", "token"),
    _join("pairing", "token"),
    _join("invite", "token"),
    _join("reset", "token"),
    _join("private", "token"),
    _join("personalaccess", "token"),
    _join("oauth", "token"),
    "jwt",
    "key",
    _join("api", "key"),
    _join("xapi", "key"),
    _join("client", "key"),
    _join("secret", "key"),
    _join("private", "key"),
    _join("access", "key"),
    _join("access", "keyid"),
    _join("awsaccess", "keyid"),
    _join("pairing", "key"),
    _join("auth", "key"),
    _join("signing", "key"),
    _join("encryption", "key"),
    _join("master", "key"),
    _join("session", "key"),
    _join("app", "key"),
    _join("subscription", "key"),
    _join("sec", "ret"),
    _join("client", "secret"),
    _join("api", "secret"),
    _join("app", "secret"),
    _join("pairing", "secret"),
    _join("signing", "secret"),
    _join("webhook", "secret"),
    _join("awssecret", "accesskey"),
    _join("shared", "secret"),
    _join("otp", "secret"),
    _join("totp", "secret"),
    _join("consumer", "secret"),
    _join("pa", "ss"),
    _join("pas", "swd"),
    _join("pass", "word"),
    "pwd",
    _join("pass", "phrase"),
    "pin",
    "auth",
    _join("author", "ization"),
    _join("proxyauthor", "ization"),
    _join("cred", "ential"),
    _join("cred", "entials"),
    "cred",
    "creds",
    "sig",
    _join("sign", "ature"),
    "xsig",
    _join("xamz", "signature"),
    _join("xamz", "credential"),
    _join("xamz", "securitytoken"),
    _join("xgoog", "signature"),
    _join("xgoog", "credential"),
    "hmac",
    "sas",
    "cookie",
    "setcookie",
    "session",
    "sessionid",
    "sessid",
    "sid",
    "jsessionid",
    "phpsessid",
    "aspsessionid",
    "aspnetsessionid",
    "connectsid",
    "cfduid",
    "code",
    "authcode",
    "oauthcode",
    "otp",
    "totp",
    "verifier",
    "codeverifier",
    "assertion",
    "samlresponse",
})
_REDIRECT_PARAM_KEYS = frozenset({
    "next",
    "redirect",
    "redirecturi",
    "redirecturl",
    "return",
    "returnto",
    "callback",
    "continue",
})
_POSTURE_RANK = {
    "default": 0,
    "unix": 1,
    "loopback": 2,
    "tailscale": 3,
    "non_loopback": 4,
    "public": 5,
    "wildcard": 6,
    "invalid": 7,
}


def _is_int(value: Any) -> bool:
    return type(value) is int


def _is_bool(value: Any) -> bool:
    return type(value) is bool


def _is_str(value: Any) -> bool:
    return type(value) is str


def _is_float(value: Any) -> bool:
    return type(value) is float


_CTRL_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


def _has_ctrl_chars(text: str) -> bool:
    return any(unicodedata.category(ch) in _CTRL_UNICODE_CATEGORIES for ch in text)


def _valid_port(value: Any) -> bool:
    return _is_int(value) and 1 <= value <= 65535


def _validate_timeout(value: Any, *, max_seconds: float = MAX_SUBPROCESS_TIMEOUT_S) -> float:
    """Validate a positive finite timeout using exact ``int`` or ``float`` types."""
    if _is_int(value):
        try:
            timeout = float(value)
        except OverflowError as exc:
            raise ValueError("timeout overflows float") from exc
    elif _is_float(value):
        timeout = value
    else:
        raise ValueError("timeout must be an exact int or float")
    if not math.isfinite(timeout) or timeout <= 0.0 or timeout > max_seconds:
        raise ValueError("timeout must be positive, finite, and within bounds")
    return timeout


def _validate_path_str(raw: Any, label: str = "path", *, require_absolute: bool = False) -> str:
    """Validate an exact ``str`` path free of control chars and ``..`` traversal segments."""
    if not _is_str(raw):
        raise ValueError(f"{label} must be an exact str")
    if not raw or not raw.strip():
        raise ValueError(f"{label} must not be empty")
    if _has_ctrl_chars(raw):
        raise ValueError(f"{label} contains control characters")
    parts = raw.split("/")
    if ".." in parts:
        raise ValueError(f"{label} must not contain parent traversal")
    if require_absolute and not raw.startswith("/"):
        raise ValueError(f"{label} must be absolute")
    return raw


def _safe_home(env: dict[str, str] | None = None) -> Path:
    """Return a validated HOME directory; absent falls back to passwd, invalid fails closed."""
    env_map = os.environ if env is None else env
    if "HOME" in env_map:
        if env is not None:
            for key in env_map:
                if key == "HOME" and not _is_str(key):
                    raise ValueError("HOME key must be an exact str")
        return Path(_validate_path_str(env_map["HOME"], "HOME", require_absolute=True))
    fallback = pwd.getpwuid(os.getuid()).pw_dir
    return Path(_validate_path_str(fallback, "passwd home", require_absolute=True))


def _safe_env_dir(name: str, fallback: Path, env: dict[str, str] | None = None, *, home: Path | None = None) -> Path:
    """Return a validated directory from ``name``; absent uses ``fallback``, invalid fails closed."""
    env_map = os.environ if env is None else env
    if name not in env_map:
        return fallback
    raw = env_map[name]
    if not _is_str(raw):
        raise ValueError(f"{name} must be an exact str")
    if not raw or not raw.strip() or _has_ctrl_chars(raw):
        raise ValueError(f"{name} is empty or contains control characters")
    if raw.startswith("~/"):
        base = home if home is not None else _safe_home(env_map)
        rel = _validate_path_str(raw[2:], name, require_absolute=False)
        return base / rel
    return Path(_validate_path_str(raw, name, require_absolute=True))


def _resolve_pi_home(home: Path, env: dict[str, str] | None = None) -> Path:
    return _safe_env_dir("PI_CODING_AGENT_DIR", home / ".pi" / "agent", env=env, home=home)


def instructions_path(home: Path) -> Path:
    return home / "ops/site-public-djbclark/home-agents.md"


def default_paseo_config_path(home: Path | None = None) -> Path:
    return (home if home is not None else _safe_home()) / ".paseo" / "config.json"


def _skip_csi(text: str, start: int) -> int:
    """Advance past a 7-bit or C1 CSI sequence starting at ``start`` (after introducer)."""
    n = len(text)
    j = start
    while j < n and 0x30 <= ord(text[j]) <= 0x3F:
        j += 1
    while j < n and 0x20 <= ord(text[j]) <= 0x2F:
        j += 1
    if j < n and 0x40 <= ord(text[j]) <= 0x7E:
        return j + 1
    return j


def _skip_string_seq(text: str, start: int, *, allow_bel: bool) -> int:
    """Advance past a multiline OSC/DCS/SOS/PM/APC sequence until ST (or BEL for OSC) or EOF."""
    n = len(text)
    j = start
    while j < n:
        ch = text[j]
        if ch == "\x9c":
            return j + 1
        if allow_bel and ch == "\x07":
            return j + 1
        if ch == "\x1b" and j + 1 < n and text[j + 1] == "\\":
            return j + 2
        j += 1
    return n


def _strip_ansi_and_controls(text: str) -> str:
    """Manual O(N) ECMA-48 ANSI/control stripper (7-bit/C1 CSI, OSC/DCS/SOS/PM/APC, C0/DEL/C1)."""
    n = len(text)
    if n == 0:
        return text
    match = _CTRL_OR_ESC_RE.search(text, 0)
    if match is None:
        return text
    out: list[str] = []
    last = 0
    while match is not None:
        i = match.start()
        if i > last:
            out.append(text[last:i])
        ch = text[i]
        code = ord(ch)
        if ch == "\x1b":
            if i + 1 >= n:
                i = n
            else:
                nxt = text[i + 1]
                nxt_code = ord(nxt)
                if nxt == "[":
                    i = _skip_csi(text, i + 2)
                elif nxt == "]":
                    i = _skip_string_seq(text, i + 2, allow_bel=True)
                elif nxt in ("P", "X", "^", "_"):
                    i = _skip_string_seq(text, i + 2, allow_bel=False)
                elif nxt in ("(", ")", "*", "+", "#") and i + 2 < n and 0x30 <= ord(text[i + 2]) <= 0x7E:
                    i += 3
                elif nxt == "%" and i + 2 < n and 0x40 <= ord(text[i + 2]) <= 0x7E:
                    i += 3
                elif 0x30 <= nxt_code <= 0x7E:
                    i += 2
                else:
                    # Leave non-introducer intermediate bytes intact (e.g. ESC / d e f -> /def).
                    i += 1
        elif code == 0x9B:
            i = _skip_csi(text, i + 1)
        elif code == 0x9D:
            i = _skip_string_seq(text, i + 1, allow_bel=True)
        elif code in (0x90, 0x98, 0x9E, 0x9F):
            i = _skip_string_seq(text, i + 1, allow_bel=False)
        else:
            i += 1
        last = i
        match = _CTRL_OR_ESC_RE.search(text, i) if i < n else None
    if last < n:
        out.append(text[last:])
    return "".join(out)


def _unquote_bounded(text: str, rounds: int = MAX_PCT_UNQUOTE_ROUNDS) -> str:
    """Iteratively percent-decode at most ``rounds`` times in O(N)."""
    cur = text
    for _ in range(rounds):
        if "%" not in cur:
            break
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _norm_param_key(raw_key: str) -> str:
    decoded = _unquote_bounded(raw_key) if "%" in raw_key else raw_key
    return decoded.replace("-", "").replace("_", "").lower()


def _is_sensitive_param(raw_key: str) -> bool:
    return _norm_param_key(raw_key) in _SENSITIVE_PARAM_KEYS


def _is_redirect_param(raw_key: str) -> bool:
    return _norm_param_key(raw_key) in _REDIRECT_PARAM_KEYS


def _value_has_nested_secret(raw_val: str) -> bool:
    if "%" not in raw_val and "://" not in raw_val and "@" not in raw_val and "?" not in raw_val and "#" not in raw_val and "=" not in raw_val and ";" not in raw_val:
        return False
    decoded = _unquote_bounded(raw_val)
    return any(tok in decoded for tok in ("://", "@", "?", "#", "=", ";"))


def _scrub_pem_blocks(text: str) -> str:
    """O(N) monotonic scrubber for PEM blocks and bare PEM BEGIN headers."""
    if _PEM_BEGIN not in text:
        return text
    n = len(text)
    begin_len = len(_PEM_BEGIN)
    end_len = len(_PEM_END)
    out: list[str] = []
    pos = 0
    no_more_end = False
    while pos < n:
        start = text.find(_PEM_BEGIN, pos)
        if start == -1:
            out.append(text[pos:])
            break
        out.append(text[pos:start])
        nl = text.find("\n", start)
        hdr_limit = min(n, start + begin_len + 80) if nl == -1 else min(nl, start + begin_len + 80)
        hdr_close = text.find("-----", start + begin_len, hdr_limit)
        if hdr_close == -1:
            out.append(_REDACTED_PEM)
            pos = n if nl == -1 else nl
            continue
        if no_more_end:
            out.append(_REDACTED_PEM)
            pos = n
            break
        end_idx = text.find(_PEM_END, hdr_close + 5)
        if end_idx == -1:
            no_more_end = True
            out.append(_REDACTED_PEM)
            pos = n
            break
        end_nl = text.find("\n", end_idx)
        end_limit = min(n, end_idx + end_len + 80) if end_nl == -1 else min(end_nl, end_idx + end_len + 80)
        end_close = text.find("-----", end_idx + end_len, end_limit)
        out.append(_REDACTED_PEM)
        if end_close != -1:
            pos = end_close + 5
        else:
            pos = n if end_nl == -1 else end_nl
    return "".join(out)


def _match_quote_delim(text: str, pos: int, line_end: int) -> tuple[int, int] | None:
    """Match 0..3 leading backslashes followed by a quote; return (esc_bs, delim_len) or None."""
    if pos >= line_end:
        return None
    ch = text[pos]
    if ch in ('"', "'"):
        return 0, 1
    if ch != "\\":
        return None
    bs = 1
    limit = min(line_end, pos + 4)
    while pos + bs < limit and text[pos + bs] == "\\":
        bs += 1
    if bs <= 3 and pos + bs < line_end and text[pos + bs] in ('"', "'"):
        return bs, bs + 1
    return None


def _is_followed_by_colon(text: str, pos: int, line_end: int) -> bool:
    wm = _AUTH_WS_RE.match(text, pos, line_end)
    after = wm.end() if wm is not None else pos
    return after < line_end and text[after] == ":"


def _update_open_brackets(text: str, start: int, end: int, open_brack: int) -> int:
    if text.find("[", start, end) == -1 and text.find("]", start, end) == -1:
        return open_brack
    for i in range(start, end):
        ch = text[i]
        if ch == "[":
            open_brack += 1
        elif ch == "]" and open_brack > 0:
            open_brack -= 1
    return open_brack


def _consume_extra_rbrackets(text: str, j: int, line_end: int, prefix_open_brack: int) -> tuple[int, bool]:
    """Consume unmatched closing ']' characters; return (new_j, should_stop)."""
    if j >= line_end or text[j] != "]":
        return j, False
    if prefix_open_brack <= 0:
        while j < line_end and text[j] == "]":
            j += 1
        return j, False
    r = j
    while r < line_end and text[r] == "]":
        r += 1
    extra = (r - j) - prefix_open_brack
    if extra > 0:
        return j + extra, True
    return j, True


def _consume_quoted(text: str, start: int, line_end: int, *, esc_bs: int = 0) -> int:
    quote = text[start + esc_bs]
    skip_re = _DQUOTE_SKIP_RE if quote == '"' else _SQUOTE_SKIP_RE
    j = start + esc_bs + 1
    if esc_bs == 0:
        while j < line_end:
            m = skip_re.match(text, j, line_end)
            if m is not None:
                j = m.end()
                if j >= line_end:
                    return line_end
            ch = text[j]
            if ch == "\\" and j + 1 < line_end:
                j += 2
                continue
            if ch == quote:
                return j + 1
            j += 1
        return line_end
    step = 2 * (esc_bs + 1) if esc_bs in (1, 3) else 2
    while j < line_end:
        m = skip_re.match(text, j, line_end)
        if m is not None:
            j = m.end()
            if j >= line_end:
                return line_end
        ch = text[j]
        if ch == "\\":
            bs_start = j
            while j < line_end and text[j] == "\\":
                j += 1
            bs_len = j - bs_start
            if j < line_end and text[j] == quote and bs_len >= esc_bs and (bs_len - esc_bs) % step == 0:
                return j + 1
            continue
        j += 1
    return line_end


def _skip_auth_seg(
    text: str,
    j: int,
    line_end: int,
    *,
    allow_semi: bool = False,
    bracket_depth: int = 0,
) -> tuple[int, int]:
    seg_re = _AUTH_SEG_SEMI_RE if allow_semi else _AUTH_SEG_RE
    seg_start = j
    red_len = len(_REDACTED)
    while j < line_end:
        if text[j] == "[" and text.startswith(_REDACTED, j, line_end):
            j += red_len
            continue
        m = seg_re.match(text, j, line_end)
        if m is not None:
            m_end = m.end()
            bracket_depth += text.count("[", j, m_end)
            j = m_end
            if j >= line_end:
                return line_end, bracket_depth
        if text[j] == "]":
            if bracket_depth > 0:
                bracket_depth -= 1
                j += 1
                continue
            if j - seg_start >= red_len - 1 and text[j - red_len + 1 : j + 1] == _REDACTED:
                j += 1
                continue
        if text[j] == "\\" and j + 1 < line_end:
            j += 2
            continue
        break
    return j, bracket_depth


def _consume_tail_with_rbrackets(
    text: str,
    j: int,
    line_end: int,
    *,
    prefix_open_brack: int,
    seg_brack: int,
) -> tuple[int, int, bool]:
    """Consume contiguous auth segment chars and unmatched closing brackets in O(N)."""
    while True:
        if j + 1 < line_end and text[j] == "\\" and text[j + 1] in ("n", "r"):
            return j, seg_brack, False
        j, seg_brack = _skip_auth_seg(text, j, line_end, bracket_depth=seg_brack)
        if seg_brack == 0 and j < line_end and text[j] == "]":
            new_j, stop = _consume_extra_rbrackets(text, j, line_end, prefix_open_brack)
            if stop:
                return new_j, seg_brack, True
            if new_j > j:
                j = new_j
                continue
        return j, seg_brack, False


def _consume_multi_part_tail(text: str, j: int, line_end: int, *, prefix_quoted: bool) -> int:
    in_signed_headers = False
    while j < line_end:
        ws = j
        wm = _AUTH_WS_RE.match(text, j, line_end)
        if wm is not None:
            j = wm.end()
        if j >= line_end or text[j] in ("}", "]", ")"):
            return ws
        ch = text[j]
        if ch == ";":
            if in_signed_headers:
                j += 1
                continue
            return ws
        if ch == ",":
            k = j + 1
            km = _AUTH_WS_RE.match(text, k, line_end)
            if km is not None:
                k = km.end()
            im = _AUTH_IDENT_RE.match(text, k, line_end)
            if im is not None and im.end() < line_end and text[im.end()] == "=":
                j = k
                in_signed_headers = im.group(0).lower() == "signedheaders"
                continue
            return ws
        qd = _match_quote_delim(text, j, line_end)
        if qd is not None:
            esc_bs, _ = qd
            if prefix_quoted and ws == j:
                return ws
            j = _consume_quoted(text, j, line_end, esc_bs=esc_bs)
            continue
        im = _AUTH_IDENT_RE.match(text, j, line_end)
        if im is not None and im.end() < line_end and text[im.end()] == "=":
            in_signed_headers = im.group(0).lower() == "signedheaders"
            j = im.end() + 1
            qd_val = _match_quote_delim(text, j, line_end)
            if qd_val is not None:
                j = _consume_quoted(text, j, line_end, esc_bs=qd_val[0])
            else:
                j, _ = _skip_auth_seg(text, j, line_end, allow_semi=in_signed_headers)
            continue
        j, _ = _skip_auth_seg(text, j, line_end)
    return j


def _consume_after_redacted(
    text: str,
    j: int,
    line_end: int,
    *,
    prefix_quoted: bool,
    prefix_open_brack: int = 0,
    seg_brack: int = 0,
    stop_before_closing_quote: bool = False,
) -> int:
    """Consume trailing tokens smuggled after a [REDACTED] token on an auth header line."""
    j, seg_brack, stop = _consume_tail_with_rbrackets(
        text, j, line_end, prefix_open_brack=prefix_open_brack, seg_brack=seg_brack
    )
    last_end = j
    if stop:
        return last_end
    while j < line_end:
        ws = j
        wm = _AUTH_WS_RE.match(text, j, line_end)
        if wm is not None:
            j = wm.end()
        if j >= line_end or text[j] in ("}", "]", ")"):
            return last_end
        if j + 1 < line_end and text[j] == "\\" and text[j + 1] in ("n", "r"):
            return last_end
        ch = text[j]
        if ch in (",", ";"):
            k = j + 1
            km = _AUTH_WS_RE.match(text, k, line_end)
            if km is not None:
                k = km.end()
            im = _AUTH_IDENT_RE.match(text, k, line_end)
            if im is not None:
                ident_low = im.group(0).lower()
                if ident_low in _MULTI_PART_AUTH_SCHEMES:
                    return _consume_multi_part_tail(text, im.end(), line_end, prefix_quoted=prefix_quoted)
                if ident_low in _TOKEN_AUTH_SCHEMES:
                    tm = _AUTH_WS_RE.match(text, im.end(), line_end)
                    if tm is not None and tm.end() < line_end and text[tm.end()] not in (",", ";", "}", "]", ")"):
                        j = k
                        continue
            return last_end
        if (
            ch in ("A", "a", "P", "p", "C", "c", "S", "s", "X", "x", '"', "'", "\\")
            and _AUTH_HDR_RE.match(text, j, line_end) is not None
        ):
            return last_end
        if stop_before_closing_quote and j == ws:
            qd_close = _match_quote_delim(text, j, line_end)
            if qd_close is not None:
                after_q = j + qd_close[1]
                if after_q >= line_end or text[after_q] in (",", ";", "}", "]", ")"):
                    return last_end
        qd = _match_quote_delim(text, j, line_end)
        if qd is not None:
            q_end = _consume_quoted(text, j, line_end, esc_bs=qd[0])
            if prefix_quoted and _is_followed_by_colon(text, q_end, line_end):
                return last_end
            j, seg_brack, stop = _consume_tail_with_rbrackets(
                text, q_end, line_end, prefix_open_brack=prefix_open_brack, seg_brack=seg_brack
            )
            last_end = j
            if stop:
                return last_end
            continue
        im = _AUTH_IDENT_RE.match(text, j, line_end)
        if im is not None and im.end() < line_end and text[im.end()] == "=":
            return _consume_multi_part_tail(text, j, line_end, prefix_quoted=prefix_quoted)
        p, next_brack = _skip_auth_seg(text, j, line_end, bracket_depth=seg_brack)
        tok = text[j:p]
        if not tok:
            return last_end
        if tok.lower() in _MULTI_PART_AUTH_SCHEMES:
            return _consume_multi_part_tail(text, p, line_end, prefix_quoted=prefix_quoted)
        if tok.endswith(":"):
            return last_end
        j, seg_brack, stop = _consume_tail_with_rbrackets(
            text, p, line_end, prefix_open_brack=prefix_open_brack, seg_brack=next_brack
        )
        last_end = j
        if stop:
            return last_end
    return last_end


def _consume_quoted_auth_value(
    text: str,
    start: int,
    line_end: int,
    *,
    prefix_quoted: bool,
    esc_bs: int = 0,
    prefix_open_brack: int = 0,
) -> int:
    q_end = _consume_quoted(text, start, line_end, esc_bs=esc_bs)
    if q_end < line_end:
        return _consume_after_redacted(
            text,
            q_end,
            line_end,
            prefix_quoted=prefix_quoted,
            prefix_open_brack=prefix_open_brack,
        )
    return q_end


def _tail_starts_redacted(text: str, pos: int, line_end: int) -> tuple[int, int] | None:
    """If whitespace + optional '['s + [REDACTED] follows pos, return (end, extra_open_brack)."""
    wm = _AUTH_WS_RE.match(text, pos, line_end)
    k = wm.end() if wm is not None else pos
    if k >= line_end or text[k] != "[":
        return None
    lbr = k
    while lbr < line_end and text[lbr] == "[":
        lbr += 1
    red_len = len(_REDACTED)
    if text.startswith(_REDACTED, lbr - 1, line_end):
        return lbr - 1 + red_len, lbr - 1 - k
    return None


def _consume_bracketed_auth_value(
    text: str,
    j: int,
    line_end: int,
    *,
    seg_brack: int,
    prefix_quoted: bool,
    prefix_open_brack: int,
) -> int:
    red_len = len(_REDACTED)
    while j < line_end and seg_brack > 0:
        if text[j] == "[" and text.startswith(_REDACTED, j, line_end):
            j += red_len
            continue
        qd = _match_quote_delim(text, j, line_end)
        if qd is not None:
            j = _consume_quoted(text, j, line_end, esc_bs=qd[0])
            continue
        ch = text[j]
        if ch == "[":
            seg_brack += 1
            j += 1
            continue
        if ch == "]":
            seg_brack -= 1
            j += 1
            continue
        if ch == "\\" and j + 1 < line_end:
            j += 2
            continue
        j += 1
    if j < line_end:
        return _consume_after_redacted(
            text,
            j,
            line_end,
            prefix_quoted=prefix_quoted,
            prefix_open_brack=prefix_open_brack,
            seg_brack=seg_brack,
        )
    return j


def _consume_auth_value(
    text: str,
    start: int,
    line_end: int,
    *,
    prefix_quoted: bool,
    prefix_open_brack: int = 0,
) -> int:
    """Manually advance past an Authorization / Proxy-Authorization header value in O(N)."""
    if text.startswith(_REDACTED, start, line_end):
        return _consume_after_redacted(
            text,
            start + len(_REDACTED),
            line_end,
            prefix_quoted=prefix_quoted,
            prefix_open_brack=prefix_open_brack,
        )
    j = start
    if j >= line_end:
        return j
    qd = _match_quote_delim(text, j, line_end)
    if qd is not None:
        return _consume_quoted_auth_value(
            text,
            j,
            line_end,
            prefix_quoted=prefix_quoted,
            esc_bs=qd[0],
            prefix_open_brack=prefix_open_brack,
        )

    tok_start = j
    j, seg_brack = _skip_auth_seg(text, j, line_end)
    first = text[tok_start:j]
    first_low = first.lower()
    if not first:
        return j
    if _REDACTED in first:
        return _consume_after_redacted(
            text,
            j,
            line_end,
            prefix_quoted=prefix_quoted,
            prefix_open_brack=prefix_open_brack,
            seg_brack=seg_brack,
        )
    if seg_brack > 0:
        return _consume_bracketed_auth_value(
            text,
            j,
            line_end,
            seg_brack=seg_brack,
            prefix_quoted=prefix_quoted,
            prefix_open_brack=prefix_open_brack,
        )
    if first_low in _MULTI_PART_AUTH_SCHEMES:
        return _consume_multi_part_tail(text, j, line_end, prefix_quoted=prefix_quoted)

    ws = j
    wm = _AUTH_WS_RE.match(text, j, line_end)
    if wm is not None:
        j = wm.end()
    if j == ws or j >= line_end or text[j] in (",", ";", "}", "]", ")"):
        return ws
    qd2 = _match_quote_delim(text, j, line_end)
    if qd2 is not None:
        if prefix_quoted:
            q_end2 = _consume_quoted(text, j, line_end, esc_bs=qd2[0])
            if _is_followed_by_colon(text, q_end2, line_end):
                return ws
            return (
                _consume_after_redacted(
                    text,
                    q_end2,
                    line_end,
                    prefix_quoted=True,
                    prefix_open_brack=prefix_open_brack,
                )
                if q_end2 < line_end
                else q_end2
            )
        return _consume_quoted_auth_value(
            text,
            j,
            line_end,
            prefix_quoted=prefix_quoted,
            esc_bs=qd2[0],
            prefix_open_brack=prefix_open_brack,
        )
    if first_low in _TOKEN_AUTH_SCHEMES:
        p, seg_brack2 = _skip_auth_seg(text, j, line_end)
        if _REDACTED in text[j:p]:
            return _consume_after_redacted(
                text,
                p,
                line_end,
                prefix_quoted=prefix_quoted,
                prefix_open_brack=prefix_open_brack,
                seg_brack=seg_brack2,
            )
        tail_red = _tail_starts_redacted(text, p, line_end)
        if tail_red is not None:
            return _consume_after_redacted(
                text,
                tail_red[0],
                line_end,
                prefix_quoted=prefix_quoted,
                prefix_open_brack=prefix_open_brack,
                seg_brack=tail_red[1],
            )
        return p
    p, seg_brack2 = _skip_auth_seg(text, j, line_end)
    second = text[j:p]
    if second and ":" not in second:
        if _REDACTED in second:
            return _consume_after_redacted(
                text,
                p,
                line_end,
                prefix_quoted=prefix_quoted,
                prefix_open_brack=prefix_open_brack,
                seg_brack=seg_brack2,
            )
        tail_red = _tail_starts_redacted(text, p, line_end)
        if tail_red is not None:
            return _consume_after_redacted(
                text,
                tail_red[0],
                line_end,
                prefix_quoted=prefix_quoted,
                prefix_open_brack=prefix_open_brack,
                seg_brack=tail_red[1],
            )
        return p
    return ws


def _consume_cookie_value(
    text: str,
    start: int,
    line_end: int,
    *,
    prefix_quoted: bool,
    prefix_open_brack: int = 0,
) -> int:
    """Consume a Cookie / Set-Cookie header value (incl. ';' and Expires ',' parts) in O(N)."""
    j = start
    seg_brack = 0
    red_len = len(_REDACTED)
    while j < line_end:
        m = _COOKIE_SKIP_RE.match(text, j, line_end)
        if m is not None:
            j = m.end()
            if j >= line_end:
                return line_end
        ch = text[j]
        if ch == "[" and text.startswith(_REDACTED, j, line_end):
            j += red_len
            continue
        if ch == "[":
            seg_brack += 1
            j += 1
            continue
        if ch == "]":
            if seg_brack > 0:
                seg_brack -= 1
                j += 1
                continue
            new_j, stop = _consume_extra_rbrackets(text, j, line_end, prefix_open_brack)
            if stop:
                return new_j
            if new_j > j:
                j = new_j
                continue
            return j
        if ch in ("}", ")", "\r"):
            return j
        if ch == "\\" and j + 1 < line_end and text[j + 1] in ("n", "r"):
            return j
        if prefix_quoted:
            if ch == ",":
                k = j + 1
                km = _AUTH_WS_RE.match(text, k, line_end)
                if km is not None:
                    k = km.end()
                qd_next = _match_quote_delim(text, k, line_end)
                if qd_next is not None:
                    q_end = _consume_quoted(text, k, line_end, esc_bs=qd_next[0])
                    if _is_followed_by_colon(text, q_end, line_end):
                        return j
                    j = q_end
                    continue
                j += 1
                continue
            qd = _match_quote_delim(text, j, line_end)
            if qd is not None:
                q_end = _consume_quoted(text, j, line_end, esc_bs=qd[0])
                if _is_followed_by_colon(text, q_end, line_end):
                    ret = j
                    while ret > start and text[ret - 1] in (" ", "\t"):
                        ret -= 1
                    return ret
                j = q_end
                continue
        if ch == "\\" and j + 1 < line_end:
            j += 2
            continue
        j += 1
    return j


def _scrub_auth_headers(text: str) -> str:
    """O(N) monotonic scrubber for Authorization, Proxy-Authorization, Cookie, Set-Cookie, and API-key headers."""
    text_low = text.lower()
    if (
        _HDR_AUTH.lower() not in text_low
        and _HDR_COOKIE.lower() not in text_low
        and _HDR_X_API_KEY.lower() not in text_low
        and _HDR_X_AUTH_TOKEN.lower() not in text_low
    ):
        return text
    cookie_low = _HDR_COOKIE.lower()
    n = len(text)
    out: list[str] = []
    pos = 0
    changed = False
    cached_line_end = -1
    bracket_scan = 0
    open_brack = 0
    red_len = len(_REDACTED)
    for match in _AUTH_HDR_RE.finditer(text):
        m_start = match.start()
        if m_start < pos:
            continue
        if m_start > bracket_scan:
            last_nl = text.rfind("\n", bracket_scan, m_start)
            if last_nl != -1:
                bracket_scan = last_nl + 1
                open_brack = 0
            open_brack = _update_open_brackets(text, bracket_scan, m_start, open_brack)
            bracket_scan = m_start
        prefix = match.group(0)
        val_start = match.end()
        if val_start > cached_line_end:
            nl = text.find("\n", val_start)
            cached_line_end = n if nl == -1 else nl
        prefix_quoted = '"' in prefix or "'" in prefix
        qd = _match_quote_delim(text, val_start, cached_line_end) if (val_start < cached_line_end and prefix_quoted) else None
        if qd is not None:
            esc_bs, delim_len = qd
            q_delim = text[val_start : val_start + delim_len]
            q_end = _consume_quoted(text, val_start, cached_line_end, esc_bs=esc_bs)
            repl = q_delim + _REDACTED + q_delim
            is_exact_red = text[val_start:q_end] == repl
            val_end = (
                _consume_after_redacted(
                    text,
                    q_end,
                    cached_line_end,
                    prefix_quoted=True,
                    prefix_open_brack=open_brack,
                )
                if q_end < cached_line_end
                else q_end
            )
            if is_exact_red and val_end == q_end:
                bracket_scan = val_end
                continue
            out.append(text[pos:val_start])
            out.append(repl)
            pos = val_end
            bracket_scan = val_end
            changed = True
            continue
        if cookie_low in prefix.lower():
            val_end = _consume_cookie_value(
                text,
                val_start,
                cached_line_end,
                prefix_quoted=prefix_quoted,
                prefix_open_brack=open_brack,
            )
        else:
            val_end = _consume_auth_value(
                text,
                val_start,
                cached_line_end,
                prefix_quoted=prefix_quoted,
                prefix_open_brack=open_brack,
            )
        if val_end - val_start == red_len and text.startswith(_REDACTED, val_start, cached_line_end):
            bracket_scan = val_end
            continue
        out.append(text[pos:val_start])
        out.append(_REDACTED)
        pos = val_end
        bracket_scan = val_end
        changed = True
    if not changed:
        return text
    out.append(text[pos:])
    return "".join(out)


def _scrub_bare_auth_redacted(text: str) -> str:
    """O(N) monotonic scrubber for bare ``Bearer/Basic/... [REDACTED] <tok>`` smuggling."""
    if _REDACTED not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    changed = False
    cached_line_end = -1
    bracket_scan = 0
    open_brack = 0
    red_len = len(_REDACTED)
    for match in _BARE_AUTH_SCHEME_RE.finditer(text):
        m_start = match.start()
        if m_start < pos:
            continue
        val_start = match.end()
        if val_start >= n:
            break
        if m_start > bracket_scan:
            last_nl = text.rfind("\n", bracket_scan, m_start)
            if last_nl != -1:
                bracket_scan = last_nl + 1
                open_brack = 0
            open_brack = _update_open_brackets(text, bracket_scan, m_start, open_brack)
            bracket_scan = m_start
        if val_start > cached_line_end:
            nl = text.find("\n", val_start)
            cached_line_end = n if nl == -1 else nl
        qd = _match_quote_delim(text, val_start, cached_line_end)
        if qd is not None:
            esc_bs, delim_len = qd
            q_delim = text[val_start : val_start + delim_len]
            q_end = _consume_quoted(text, val_start, cached_line_end, esc_bs=esc_bs)
            expected_red = q_delim + _REDACTED + q_delim
            if text[val_start:q_end] != expected_red:
                continue
            repl = expected_red if esc_bs > 0 else _REDACTED
            val_end = (
                _consume_after_redacted(
                    text,
                    q_end,
                    cached_line_end,
                    prefix_quoted=(esc_bs > 0),
                    prefix_open_brack=open_brack,
                    stop_before_closing_quote=True,
                )
                if q_end < cached_line_end
                else q_end
            )
            if esc_bs > 0 and val_end == q_end:
                bracket_scan = val_end
                continue
            out.append(text[pos:val_start])
            out.append(repl)
            pos = val_end
            bracket_scan = val_end
            changed = True
            continue
        tail_red = _tail_starts_redacted(text, val_start, cached_line_end)
        if tail_red is None:
            continue
        red_end, extra_brack = tail_red
        val_end = _consume_after_redacted(
            text,
            red_end,
            cached_line_end,
            prefix_quoted=False,
            prefix_open_brack=open_brack,
            seg_brack=extra_brack,
            stop_before_closing_quote=True,
        )
        if extra_brack == 0 and val_end - val_start == red_len and text.startswith(_REDACTED, val_start, cached_line_end):
            bracket_scan = val_end
            continue
        out.append(text[pos:val_start])
        out.append(_REDACTED)
        pos = val_end
        bracket_scan = val_end
        changed = True
    if not changed:
        return text
    out.append(text[pos:])
    return "".join(out)


def _scrub_slack_hooks(text: str) -> str:
    """O(N) idempotent scrubber for Slack incoming webhook URLs."""
    if _SLACK_HOOK_MARKER not in text.lower():
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    changed = False
    for match in _SLACK_HOOK_RE.finditer(text):
        val_start = match.end()
        if match.start() < pos or val_start >= n:
            continue
        tm = _SLACK_HOOK_TAIL_RE.match(text, val_start, n)
        if tm is None:
            continue
        raw_val = text[val_start : tm.end()]
        core_val, trailing = _strip_trailing_punct(raw_val)
        if not core_val or core_val == _REDACTED:
            continue
        out.append(text[pos:val_start])
        out.append(_REDACTED)
        out.append(trailing)
        pos = tm.end()
        changed = True
    if not changed:
        return text
    out.append(text[pos:])
    return "".join(out)


def _strip_trailing_punct(val: str) -> tuple[str, str]:
    end = len(val)
    while end > 0 and val[end - 1] in (",", ";", "]", "}"):
        # Keep trailing "]" only if it does not close an existing [REDACTED] marker.
        if val[end - 1] == "]" and val[:end].endswith(_REDACTED):
            break
        end -= 1
    core = val[:end]
    trailing = val[end:]
    if (
        core.startswith("[[")
        and core.endswith(_REDACTED)
        and trailing.startswith("]")
        and core.lstrip("[") == _REDACTED[1:]
    ):
        extra_l = len(core) - len(_REDACTED)
        r = 0
        while r < extra_l and r < len(trailing) and trailing[r] == "]":
            r += 1
        if r > 0:
            return core, trailing[r:]
    return core, trailing


def _is_bare_key_char(ch: str) -> bool:
    return ch.isascii() and (ch.isalnum() or ch in "._%-")


def _scrub_bare_sensitive_eq(seg: str) -> str:
    """Scrub bare ``<sensitive_key>=<val>`` segments (incl. ``=//``, ``%5f``, ``[[REDACTED]]``) in O(N)."""
    if "=" not in seg:
        return seg
    n = len(seg)
    out: list[str] = []
    pos = 0
    search = 0
    min_key_start = 0
    next_amp = -2 if "&" in seg else -1
    next_semi = -2 if ";" in seg else -1
    while search < n:
        eq = seg.find("=", search)
        if eq == -1:
            break
        k = eq
        while k > min_key_start and _is_bare_key_char(seg[k - 1]):
            k -= 1
        key = seg[k:eq]
        if not key or not _is_sensitive_param(key):
            search = eq + 1
            min_key_start = search
            continue
        val_start = eq + 1
        if next_amp != -1 and next_amp < val_start:
            next_amp = seg.find("&", val_start)
        if next_semi != -1 and next_semi < val_start:
            next_semi = seg.find(";", val_start)
        if next_amp == -1:
            val_end = n if next_semi == -1 else next_semi
        elif next_semi != -1 and next_semi < next_amp:
            val_end = next_semi
        else:
            val_end = next_amp
        raw_val = seg[val_start:val_end]
        if not raw_val:
            search = val_end
            min_key_start = val_end
            continue
        core_val, trailing = _strip_trailing_punct(raw_val)
        if core_val != _REDACTED:
            out.append(seg[pos:val_start])
            out.append(_REDACTED)
            out.append(trailing)
            pos = val_end
        search = val_end
        min_key_start = val_end
    if pos == 0:
        return seg
    out.append(seg[pos:])
    return "".join(out)


def _scrub_scheme_rel_value(val: str) -> str:
    """Scrub scheme-relative ``//...`` query or matrix values without recursion."""
    if not val.startswith("//"):
        return val
    body = val[2:]
    q_idx = body.find("?")
    h_idx = body.find("#")
    if q_idx == -1 and h_idx == -1:
        if "@" not in body and ";" not in body:
            return val
        return "//" + _scrub_before_qf(body, has_known_scheme=False, has_scheme=True)
    if q_idx == -1:
        qf_idx = h_idx
    elif h_idx == -1:
        qf_idx = q_idx
    else:
        qf_idx = q_idx if q_idx < h_idx else h_idx
    head = body[:qf_idx]
    tail = body[qf_idx:]
    if "@" in tail and "//" in tail:
        return _REDACTED
    new_head = _scrub_before_qf(head, has_known_scheme=False, has_scheme=True) if ("@" in head or ";" in head) else head
    if tail.startswith("?"):
        hash_idx = tail.find("#", 1)
        if hash_idx == -1:
            new_tail = "?" + _scrub_query_section(tail[1:], _allow_scheme_rel=False)
        else:
            new_tail = (
                "?"
                + _scrub_query_section(tail[1:hash_idx], _allow_scheme_rel=False)
                + "#"
                + _scrub_fragment_section(tail[hash_idx + 1 :])
            )
    else:
        new_tail = "#" + _scrub_fragment_section(tail[1:])
    if new_head == head and new_tail == tail:
        return val
    return "//" + new_head + new_tail


def _scrub_matrix_params(path_part: str) -> str:
    if "=" not in path_part:
        return path_part
    if ";" not in path_part:
        return _scrub_bare_sensitive_eq(path_part)
    segs = path_part.split(";")
    first = _scrub_bare_sensitive_eq(segs[0]) if "=" in segs[0] else segs[0]
    out = [first]
    changed = first != segs[0]
    for seg in segs[1:]:
        eq = seg.find("=")
        if eq > 0:
            key = seg[:eq]
            raw_val = seg[eq + 1 :]
            core_val, trailing = _strip_trailing_punct(raw_val)
            if _is_sensitive_param(key) and core_val != _REDACTED:
                out.append(f"{key}={_REDACTED}{trailing}")
                changed = True
                continue
            if core_val.startswith("//") and "@" in core_val:
                sr = _scrub_scheme_rel_value(core_val)
                if sr != core_val:
                    out.append(f"{key}={sr}{trailing}")
                    changed = True
                    continue
        out.append(seg)
    return ";".join(out) if changed else path_part


def _scrub_query_pair_val(key: str, core_val: str, trailing: str, *, allow_scheme_rel: bool) -> str | None:
    if core_val == _REDACTED:
        return None
    if (
        _is_sensitive_param(key)
        or (_is_redirect_param(key) and _value_has_nested_secret(core_val))
        or ("%" in core_val and _value_has_nested_secret(core_val) and _scrub_pct_value(core_val))
    ):
        return f"{key}={_REDACTED}{trailing}"
    if allow_scheme_rel and core_val.startswith("//"):
        sr = _scrub_scheme_rel_value(core_val)
        if sr != core_val:
            return f"{key}={sr}{trailing}"
    return None


def _scrub_query_section(query: str, *, _allow_scheme_rel: bool = True) -> str:
    if not query:
        return query
    pairs = query.split("&")
    out: list[str] = []
    changed = False
    for pair in pairs:
        if ";" in pair:
            if _allow_scheme_rel:
                eq0 = pair.find("=")
                if eq0 > 0:
                    raw_v0 = pair[eq0 + 1 :]
                    core_v0, trail_v0 = _strip_trailing_punct(raw_v0)
                    if core_v0.startswith("//") and "@" in core_v0:
                        repl0 = _scrub_query_pair_val(pair[:eq0], core_v0, trail_v0, allow_scheme_rel=True)
                        if repl0 is not None:
                            out.append(repl0)
                            changed = True
                            continue
            sub_parts = pair.split(";")
            sub_out: list[str] = []
            sub_changed = False
            for sub in sub_parts:
                eq = sub.find("=")
                if eq > 0:
                    key = sub[:eq]
                    raw_val = sub[eq + 1 :]
                    core_val, trailing = _strip_trailing_punct(raw_val)
                    repl = _scrub_query_pair_val(key, core_val, trailing, allow_scheme_rel=_allow_scheme_rel)
                    if repl is not None:
                        sub_out.append(repl)
                        sub_changed = True
                        continue
                sub_out.append(sub)
            if sub_changed:
                out.append(";".join(sub_out))
                changed = True
            else:
                out.append(pair)
            continue
        eq = pair.find("=")
        if eq > 0:
            key = pair[:eq]
            raw_val = pair[eq + 1 :]
            core_val, trailing = _strip_trailing_punct(raw_val)
            repl = _scrub_query_pair_val(key, core_val, trailing, allow_scheme_rel=_allow_scheme_rel)
            if repl is not None:
                out.append(repl)
                changed = True
                continue
        out.append(pair)
    return "&".join(out) if changed else query


def _scrub_pct_value(val: str) -> bool:
    decoded = _unquote_bounded(val)
    if decoded == val:
        return False
    return _scrub_run_plain(decoded) != decoded


def _scrub_fragment_section(frag: str) -> str:
    if not frag:
        return frag
    q_idx = frag.find("?")
    if q_idx != -1:
        head = _scrub_fragment_section(frag[:q_idx])
        tail = _scrub_query_section(frag[q_idx + 1 :])
        return f"{head}?{tail}"
    if "=" not in frag:
        return frag
    pairs = frag.split("&")
    out: list[str] = []
    changed = False
    for pair in pairs:
        eq = pair.find("=")
        if eq > 0:
            key = pair[:eq]
            raw_val = pair[eq + 1 :]
            core_val, trailing = _strip_trailing_punct(raw_val)
            if core_val != _REDACTED:
                out.append(f"{key}={_REDACTED}{trailing}")
                changed = True
                continue
        out.append(pair)
    return "&".join(out) if changed else frag


def _scrub_query_fragment(qf_part: str) -> str:
    if not qf_part:
        return qf_part
    first = qf_part[0]
    rest = qf_part[1:]
    if first == "?":
        hash_idx = rest.find("#")
        if hash_idx == -1:
            return "?" + _scrub_query_section(rest)
        return "?" + _scrub_query_section(rest[:hash_idx]) + "#" + _scrub_fragment_section(rest[hash_idx + 1 :])
    return "#" + _scrub_fragment_section(rest)


def _is_valid_port_str(port: str) -> bool:
    return 1 <= len(port) <= 5 and port[0] != "0" and port.isascii() and port.isdigit() and int(port) <= 65535


def _is_host_port_label(part: str) -> bool:
    if not part:
        return False
    if part.startswith("["):
        close = part.find("]")
        if close <= 1:
            return False
        inside = part[1:close]
        if ":" not in inside:
            return False
        ip_part, pct, zone = inside.partition("%")
        if not ip_part or not all(ch in "0123456789abcdefABCDEF:." for ch in ip_part):
            return False
        if pct and (not zone or not all(ch.isascii() and (ch.isalnum() or ch in "._-") for ch in zone)):
            return False
        if close == len(part) - 1:
            return True
        return part[close + 1] == ":" and _is_valid_port_str(part[close + 2 :])
    if ":" in part:
        host, sep, port = part.partition(":")
        if not host or not sep or ":" in port or len(host) > 253 or not _is_valid_port_str(port):
            return False
        return host[0] != "." and ".." not in host and _SAFE_HOST_RE.fullmatch(host) is not None
    return False


def _is_slash_host_segment(seg: str, *, allow_bare: bool) -> bool:
    if not seg or seg == _REDACTED:
        return False
    if _is_host_port_label(seg):
        return True
    if ":" in seg or "[" in seg or "{" in seg:
        return False
    if "." in seg:
        return seg != ".."
    return allow_bare


def _scrub_slash_at_prefix(seg: str, *, has_known_scheme: bool, after_at: bool) -> str:
    core = seg.rstrip("/")
    trail_len = len(seg) - len(core)
    if not core:
        return seg
    if core.startswith("/") and trail_len == 1 and ":" not in core:
        return seg
    if "/" not in core:
        if trail_len == 1 and _is_slash_host_segment(core, allow_bare=(has_known_scheme or after_at)):
            return _scrub_matrix_params(core) + "/"
        return _REDACTED
    first_slash = core.find("/")
    first_seg = core[:first_slash]
    if not _is_slash_host_segment(first_seg, allow_bare=after_at):
        return _REDACTED
    if trail_len != 1:
        if _is_host_port_label(first_seg) or "." in first_seg or first_seg.endswith("]"):
            return _scrub_matrix_params(first_seg) + "/" + _REDACTED
        return _REDACTED
    last_slash = core.rfind("/")
    host_part = core[:last_slash]
    if ":" in core[first_slash:]:
        keep = host_part if ":" not in host_part[first_slash:] else first_seg
        if _is_host_port_label(keep) or "." in keep or keep.endswith("]"):
            return _scrub_matrix_params(keep) + "/" + _REDACTED
        return _REDACTED
    return _scrub_matrix_params(core) + "/"


def _scrub_before_qf(body: str, *, has_known_scheme: bool, has_scheme: bool) -> str:
    if "@" not in body:
        return _scrub_matrix_params(body)
    out: list[str] = []
    seg_start = 0
    search_pos = 0
    n = len(body)
    while search_pos < n:
        at = body.find("@", search_pos)
        if at == -1:
            break
        if at == seg_start:
            if has_scheme and seg_start == 0 and has_known_scheme:
                out.append(_REDACTED)
            out.append("@")
            seg_start = at + 1
            search_pos = seg_start
            continue
        if body[at - 1] == "/":
            out.append(
                _scrub_slash_at_prefix(
                    body[seg_start:at],
                    has_known_scheme=has_known_scheme,
                    after_at=(seg_start > 0),
                )
            )
            out.append("@")
            seg_start = at + 1
            search_pos = seg_start
            continue
        cred = body[seg_start:at]
        if cred == _REDACTED:
            out.append(cred)
        elif cred.startswith("[") and "]" not in cred:
            out.append("[")
            out.append(_REDACTED if cred[1:] == _REDACTED else _REDACTED)
        elif cred.startswith("{") and "}" not in cred:
            out.append("{")
            out.append(_REDACTED)
        elif "/" in cred and (seg_start > 0 or has_scheme):
            last_slash = cred.rfind("/")
            host_part = cred[:last_slash]
            if _is_host_port_label(host_part) or "." in host_part or host_part.endswith("]") or (
                host_part.startswith(":") and host_part[1:].isascii() and host_part[1:].isdigit()
            ):
                out.append(_scrub_matrix_params(host_part))
                out.append("/")
                out.append(_REDACTED)
            else:
                out.append(_REDACTED)
        else:
            out.append(_REDACTED)
        out.append("@")
        seg_start = at + 1
        search_pos = seg_start
    out.append(_scrub_matrix_params(body[seg_start:]))
    return "".join(out)


def _scrub_url_chunk(chunk: str) -> str:
    scheme_sep = chunk.find("://")
    prefix = ""
    body = chunk
    has_scheme = False
    has_known_scheme = False
    if scheme_sep > 0:
        cand = chunk[:scheme_sep]
        if _SCHEME_RE.fullmatch(chunk[: scheme_sep + 3]):
            has_scheme = True
            has_known_scheme = cand.lower() in _KNOWN_URL_SCHEMES
            rest = chunk[scheme_sep + 3 :]
            if not has_known_scheme and rest[:1] in ("@", "/"):
                stripped = rest.lstrip("/")
                if stripped.startswith("@"):
                    prefix = _REDACTED
                    body = stripped
                else:
                    prefix = chunk[: scheme_sep + 3]
                    body = rest
            else:
                prefix = chunk[: scheme_sep + 3]
                body = rest
    q_idx = body.find("?")
    h_idx = body.find("#")
    if q_idx == -1 and h_idx == -1:
        return prefix + _scrub_before_qf(body, has_known_scheme=has_known_scheme, has_scheme=has_scheme)
    if q_idx == -1:
        qf_idx = h_idx
    elif h_idx == -1:
        qf_idx = q_idx
    else:
        qf_idx = q_idx if q_idx < h_idx else h_idx
    before = _scrub_before_qf(body[:qf_idx], has_known_scheme=has_known_scheme, has_scheme=has_scheme)
    qf = _scrub_query_fragment(body[qf_idx:])
    return prefix + before + qf


def _scrub_run_plain(run: str) -> str:
    if _SLACK_HOOK_MARKER in run.lower():
        run = _scrub_slack_hooks(run)
    if "://" not in run:
        if "=//" not in run and "@" not in run and ";" not in run and "?" not in run and "#" not in run:
            return _scrub_bare_sensitive_eq(run) if "=" in run else run
        return _scrub_url_chunk(run)
    parts: list[str] = []
    prev = 0
    for match in _SCHEME_RE.finditer(run):
        s = match.start()
        if s > 0 and run[s - 1] in (":", "/"):
            cand = run[s : match.end() - 3].lower()
            if cand not in _KNOWN_URL_SCHEMES:
                continue
        if s > prev:
            parts.append(_scrub_url_chunk(run[prev:s]))
        prev = s
    if prev == 0:
        return _scrub_url_chunk(run)
    # Process final URL chunk.
    tail = run[prev:]
    parts.append(_scrub_url_chunk(tail))
    # Re-evaluate any intermediate chunks that started with a scheme.
    if len(parts) <= 1:
        return parts[0]
    return "".join(parts)


def _scrub_urls_and_params(text: str) -> str:
    if (
        "://" not in text
        and "=" not in text
        and "@" not in text
        and ";" not in text
        and "?" not in text
        and "#" not in text
        and "%" not in text
    ):
        return text
    tokens = _RUN_SPLIT_RE.split(text)
    changed = False
    for idx in range(0, len(tokens), 2):
        run = tokens[idx]
        if not run:
            continue
        if (
            "://" not in run
            and "=" not in run
            and "@" not in run
            and ";" not in run
            and "?" not in run
            and "#" not in run
            and "%" not in run
        ):
            continue
        scrubbed = _scrub_run_plain(run)
        if "%" in scrubbed and scrubbed == run:
            decoded = _unquote_bounded(run)
            if decoded != run and any(tok in decoded for tok in ("://", "@", "?", "#", ";", "=")):
                dec_scrubbed = _scrub_run_plain(decoded)
                if dec_scrubbed != decoded:
                    scrubbed = dec_scrubbed
        if scrubbed != run:
            tokens[idx] = scrubbed
            changed = True
    return "".join(tokens) if changed else text


def _scrub_secrets(text: str) -> str:
    """O(N) idempotent secret scrubber for PEM, auth/cookie/key headers, bare auth, hooks, URLs, and params."""
    if not text:
        return text
    cur = _scrub_pem_blocks(text)
    cur = _scrub_auth_headers(cur)
    cur = _scrub_bare_auth_redacted(cur)
    cur = _scrub_slack_hooks(cur)
    cur = _scrub_urls_and_params(cur)
    return cur


def _sanitize_diagnostic(value: Any) -> str:
    """Strip ANSI/control sequences and redact embedded secrets in O(N)."""
    text = value if _is_str(value) else str(value)
    return _scrub_secrets(_strip_ansi_and_controls(text))


def _add_finding(findings: list[dict[str, str]], code: str, severity: str, section: str, message: str) -> None:
    findings.append({
        "code": code,
        "severity": severity,
        "section": section,
        "message": _sanitize_diagnostic(message),
    })


def _reject_json_constant(token: str) -> None:
    raise ValueError(f"unsupported JSON constant: {token}")


def _parse_json_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON float")
    return val


def _parse_json_int(token: str) -> int:
    digits = token[1:] if token.startswith("-") else token
    if len(digits) > MAX_JSON_INT_DIGITS:
        raise ValueError("JSON integer exceeds digit limit")
    return int(token)


def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON object key")
        obj[key] = value
    return obj


def _scan_json_string(raw: str, idx: int, n: int) -> int:
    """Scan a JSON string starting at ``raw[idx] == '\"'`` and reject lone surrogates/bad escapes."""
    pos = idx + 1
    while pos < n:
        match = _JSON_STR_SPECIAL_RE.search(raw, pos)
        if match is None:
            raise ValueError("unterminated JSON string")
        mpos = match.start()
        ch = raw[mpos]
        if ch == '"':
            return mpos + 1
        if ch == "\\":
            if mpos + 1 >= n:
                raise ValueError("truncated JSON escape")
            esc = raw[mpos + 1]
            if esc in ('"', "\\", "/", "b", "f", "n", "r", "t"):
                pos = mpos + 2
                continue
            if esc == "u":
                hex_part = raw[mpos + 2 : mpos + 6]
                if len(hex_part) != 4 or not all(c in "0123456789abcdefABCDEF" for c in hex_part):
                    raise ValueError("invalid JSON unicode escape")
                code = int(hex_part, 16)
                if 0xDC00 <= code <= 0xDFFF:
                    raise ValueError("lone low surrogate in JSON string")
                if 0xD800 <= code <= 0xDBFF:
                    if raw[mpos + 6 : mpos + 8] != "\\u":
                        raise ValueError("lone high surrogate in JSON string")
                    low_hex = raw[mpos + 8 : mpos + 12]
                    if len(low_hex) != 4 or not all(c in "0123456789abcdefABCDEF" for c in low_hex):
                        raise ValueError("invalid JSON surrogate pair")
                    low_code = int(low_hex, 16)
                    if not (0xDC00 <= low_code <= 0xDFFF):
                        raise ValueError("invalid JSON low surrogate")
                    pos = mpos + 12
                    continue
                pos = mpos + 6
                continue
            raise ValueError("invalid JSON escape")
        code = ord(ch)
        if code < 0x20:
            raise ValueError("unescaped control character in JSON string")
        raise ValueError("raw lone surrogate in JSON string")
    raise ValueError("unterminated JSON string")


def _scan_json_number(raw: str, idx: int, n: int, max_digits: int) -> int:
    pos = idx
    if raw[pos] == "-":
        pos += 1
        if pos >= n:
            raise ValueError("invalid JSON number")
    if raw[pos] == "0":
        pos += 1
        total_digits = 1
    elif "1" <= raw[pos] <= "9":
        m = _JSON_DIGITS_RE.match(raw, pos)
        if m is None:
            raise ValueError("invalid JSON number")
        total_digits = m.end() - pos
        if total_digits > max_digits:
            raise ValueError("JSON number exceeds digit limit")
        pos = m.end()
    else:
        raise ValueError("invalid JSON number")
    if pos < n and raw[pos] == ".":
        pos += 1
        m = _JSON_DIGITS_RE.match(raw, pos)
        if m is None:
            raise ValueError("invalid JSON fraction")
        frac_digits = m.end() - pos
        total_digits += frac_digits
        if total_digits > max_digits:
            raise ValueError("JSON number exceeds digit limit")
        pos = m.end()
    if pos < n and raw[pos] in ("e", "E"):
        pos += 1
        if pos < n and raw[pos] in ("+", "-"):
            pos += 1
        m = _JSON_DIGITS_RE.match(raw, pos)
        if m is None:
            raise ValueError("invalid JSON exponent")
        exp_str = m.group(0).lstrip("0")
        if len(exp_str) > 6:
            raise ValueError("JSON exponent exceeds limit")
        pos = m.end()
    return pos


def _validate_json_text(
    raw: str,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
    max_digits: int = MAX_JSON_INT_DIGITS,
) -> None:
    """O(N) non-recursive JSON pre-parse gate enforcing size, depth, node, digit, and escape bounds."""
    if not _is_str(raw):
        raise TypeError("JSON text must be exact str")
    n = len(raw)
    if n > max_bytes:
        raise ValueError("JSON input exceeds byte limit")
    if n == 0:
        raise ValueError("empty JSON input")
    encoded = raw.encode("utf-8", "strict")
    if len(encoded) > max_bytes:
        raise ValueError("JSON input exceeds UTF-8 byte limit")

    # Frame states:
    # 0 = arr_start, 1 = arr_comma (expect value), 2 = arr_after (expect , or ])
    # 3 = obj_start, 4 = obj_key (expect string), 5 = obj_colon, 6 = obj_val, 7 = obj_after
    stack: list[int] = []
    nodes = 0
    root_done = False
    pos = 0
    while pos < n:
        ws = _JSON_WS_SKIP_RE.match(raw, pos)
        if ws is not None:
            pos = ws.end()
            if pos >= n:
                break
        ch = raw[pos]
        if not stack:
            if root_done:
                raise ValueError("trailing data after JSON root")
            expect_value = True
            expect_key = False
        else:
            state = stack[-1]
            if state == 0:
                if ch == "]":
                    stack.pop()
                    pos += 1
                    continue
                expect_value = True
                expect_key = False
                stack[-1] = 2
            elif state == 1:
                expect_value = True
                expect_key = False
                stack[-1] = 2
            elif state == 2:
                if ch == ",":
                    stack[-1] = 1
                    pos += 1
                    continue
                if ch == "]":
                    stack.pop()
                    pos += 1
                    continue
                raise ValueError("expected ',' or ']' in JSON array")
            elif state == 3:
                if ch == "}":
                    stack.pop()
                    pos += 1
                    continue
                expect_value = False
                expect_key = True
                stack[-1] = 5
            elif state == 4:
                expect_value = False
                expect_key = True
                stack[-1] = 5
            elif state == 5:
                if ch != ":":
                    raise ValueError("expected ':' in JSON object")
                stack[-1] = 6
                pos += 1
                continue
            elif state == 6:
                expect_value = True
                expect_key = False
                stack[-1] = 7
            else:
                if ch == ",":
                    stack[-1] = 4
                    pos += 1
                    continue
                if ch == "}":
                    stack.pop()
                    pos += 1
                    continue
                raise ValueError("expected ',' or '}' in JSON object")

        if expect_key:
            if ch != '"':
                raise ValueError("expected JSON object key string")
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node limit exceeded")
            pos = _scan_json_string(raw, pos, n)
            continue

        if expect_value:
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node limit exceeded")
            if not stack:
                root_done = True
            if ch == "{":
                if len(stack) >= max_depth:
                    raise ValueError("JSON depth limit exceeded")
                stack.append(3)
                pos += 1
            elif ch == "[":
                if len(stack) >= max_depth:
                    raise ValueError("JSON depth limit exceeded")
                stack.append(0)
                pos += 1
            elif ch == '"':
                pos = _scan_json_string(raw, pos, n)
            elif ch == "-" or ("0" <= ch <= "9"):
                pos = _scan_json_number(raw, pos, n, max_digits)
            elif raw.startswith("true", pos):
                pos += 4
            elif raw.startswith("false", pos):
                pos += 5
            elif raw.startswith("null", pos):
                pos += 4
            else:
                raise ValueError("invalid JSON value")

    if stack or not root_done:
        raise ValueError("truncated JSON document")


def _strict_json_loads(
    raw: str | bytes,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
    max_digits: int = MAX_JSON_INT_DIGITS,
) -> Any:
    """Parse JSON after the O(N) pre-parse gate with strict duplicate-key and numeric hooks."""
    if type(raw) is bytes:
        if len(raw) > max_bytes:
            raise ValueError("JSON input exceeds byte limit")
        text = raw.decode("utf-8", "strict")
    elif _is_str(raw):
        text = raw
    else:
        raise TypeError("JSON input must be exact str or bytes")
    _validate_json_text(
        text,
        max_bytes=max_bytes,
        max_depth=max_depth,
        max_nodes=max_nodes,
        max_digits=max_digits,
    )
    return json.loads(
        text,
        strict=True,
        object_pairs_hook=_strict_object_pairs_hook,
        parse_constant=_reject_json_constant,
        parse_float=_parse_json_float,
        parse_int=_parse_json_int,
    )


def _validate_http_url(
    url: Any,
    *,
    allowed_schemes: frozenset[str] = _HTTP_SCHEMES,
) -> tuple[str, str, int | None]:
    """Validate an HTTP(S) URL for scheme, host, port, control chars, and absence of credentials."""
    if not _is_str(url) or not url or _has_ctrl_chars(url) or "\\" in url:
        raise ValueError("URL must be a clean exact str")
    if any(ch.isspace() for ch in url):
        raise ValueError("URL must not contain whitespace")
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in allowed_schemes:
        raise ValueError("URL scheme is not allowed")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("URL must not embed credentials")
    host = parsed.hostname
    if not host:
        raise ValueError("URL must include a host")
    norm_host, posture = _classify_host(host)
    if posture == "invalid" or not norm_host:
        raise ValueError("URL host is invalid")
    port = parsed.port
    if port is not None and not _valid_port(port):
        raise ValueError("URL port is invalid")
    return scheme, norm_host, port


def _validate_redirect_url(
    current_url: str,
    location: Any,
    *,
    hops: int,
    max_hops: int = MAX_HTTP_REDIRECTS,
    allowed_schemes: frozenset[str] = _HTTP_SCHEMES,
) -> str:
    """Validate a redirect hop count, scheme downgrade rule, and target URL."""
    if not _is_int(hops) or hops < 0 or hops >= max_hops:
        raise ValueError("redirect limit exceeded")
    cur_scheme, _, _ = _validate_http_url(current_url, allowed_schemes=allowed_schemes)
    if not _is_str(location) or not location or _has_ctrl_chars(location) or "\\" in location:
        raise ValueError("redirect location must be a clean exact str")
    target = urllib.parse.urljoin(current_url, location)
    tgt_scheme, _, _ = _validate_http_url(target, allowed_schemes=allowed_schemes)
    if cur_scheme == "https" and tgt_scheme != "https":
        raise ValueError("refusing HTTPS downgrade redirect")
    return target


def _read_bounded_response(stream: Any, *, max_bytes: int = MAX_HTTP_RESPONSE_BYTES) -> bytes:
    """Read a response stream in chunks up to ``max_bytes``, raising if exceeded."""
    if not _is_int(max_bytes) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive exact int")
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = stream.read(min(65536, max_bytes + 1 - total))
        if not chunk:
            break
        if type(chunk) is not bytes:
            raise ValueError("response stream must yield bytes")
        total += len(chunk)
        if total > max_bytes:
            raise ValueError("response exceeds size limit")
        chunks.append(chunk)
    return b"".join(chunks)


def _fsync_tolerated(fd: int) -> None:
    try:
        os.fsync(fd)
    except OSError as exc:
        if exc.errno not in _FSYNC_IGNORED_ERRNOS:
            raise


def _dir_open_flags() -> int:
    return (
        os.O_RDONLY
        | os.O_DIRECTORY
        | os.O_NOFOLLOW
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )


def _file_open_flags(mode_flags: int) -> int:
    return mode_flags | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)


def _open_macos_root_alias(root_fd: int, part: str) -> int:
    """Safely traverse macOS root symlinks (``/var``, ``/tmp``, ``/etc``) without clearing O_NOFOLLOW."""
    if sys.platform != "darwin" or part not in ("var", "tmp", "etc"):
        raise OSError(errno.ELOOP, "symlink refused")
    lst = os.lstat(part, dir_fd=root_fd)
    if not stat.S_ISLNK(lst.st_mode) or lst.st_uid != 0:
        raise OSError(errno.ELOOP, "root alias symlink invalid")
    target = os.readlink(part, dir_fd=root_fd)
    if target not in (f"private/{part}", f"/private/{part}"):
        raise OSError(errno.ELOOP, "root alias target refused")
    dir_flags = _dir_open_flags()
    priv_fd = os.open("private", dir_flags, dir_fd=root_fd)
    try:
        st_priv = os.fstat(priv_fd)
        if not stat.S_ISDIR(st_priv.st_mode) or st_priv.st_uid != 0 or (st_priv.st_mode & 0o022) != 0:
            raise OSError(errno.EPERM, "unsafe macOS private directory")
        part_fd = os.open(part, dir_flags, dir_fd=priv_fd)
    finally:
        os.close(priv_fd)
    try:
        st_part = os.fstat(part_fd)
        if not stat.S_ISDIR(st_part.st_mode) or st_part.st_uid != 0:
            raise OSError(errno.EPERM, "unsafe macOS private subdirectory")
        if part == "tmp":
            if stat.S_IMODE(st_part.st_mode) != 0o1777:
                raise OSError(errno.EPERM, "unsafe macOS private/tmp permissions")
        elif (st_part.st_mode & 0o022) != 0:
            raise OSError(errno.EPERM, "unsafe macOS private subdirectory permissions")
    except OSError:
        os.close(part_fd)
        raise
    return part_fd


def _open_parent_dir_fd(
    path: Path | str,
    *,
    allow_root_alias: bool = True,
    sync_dirs: bool = False,
) -> tuple[int, str]:
    """Walk parent directories with ``dir_fd`` + ``O_NOFOLLOW`` and return ``(parent_fd, leaf_name)``."""
    raw = os.fspath(path)
    _validate_path_str(raw, "path", require_absolute=False)
    if raw.endswith("/"):
        raise OSError(errno.EISDIR, "path has no file name")
    abs_raw = raw if raw.startswith("/") else os.path.join(os.getcwd(), raw)
    _validate_path_str(abs_raw, "path", require_absolute=True)
    parts = [p for p in abs_raw.split("/") if p and p != "."]
    if not parts:
        raise OSError(errno.EISDIR, "path has no file name")
    parent_parts = parts[:-1]
    leaf = parts[-1]
    dir_flags = _dir_open_flags()
    cur_fd = os.open("/", dir_flags)
    try:
        for idx, part in enumerate(parent_parts):
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    is_sym = exc.errno == errno.ELOOP
                    if not is_sym:
                        try:
                            bad_st = os.lstat(part, dir_fd=cur_fd)
                        except OSError:
                            raise exc from None
                        is_sym = stat.S_ISLNK(bad_st.st_mode)
                    if is_sym and allow_root_alias and idx == 0 and part in ("var", "tmp", "etc"):
                        next_fd = _open_macos_root_alias(cur_fd, part)
                    elif is_sym:
                        raise OSError(errno.ELOOP, "symlink refused") from exc
                    else:
                        raise
                else:
                    raise
            os.close(cur_fd)
            cur_fd = next_fd
            if sync_dirs:
                _fsync_tolerated(cur_fd)
    except OSError:
        os.close(cur_fd)
        raise
    return cur_fd, leaf


def _read_fd_bounded(fd: int, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, min(65536, max_bytes + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > max_bytes:
            raise ValueError("file exceeds size limit")
    return b"".join(chunks)


def _read_safe_json_file(path: Path) -> tuple[dict[str, Any] | None, str | None, str | None]:
    """Read a regular non-symlink JSON object file via dir_fd walk + O_NOFOLLOW and strict parsing.

    Returns ``(data, error_code, error_message)``. When the file is genuinely absent
    (``FileNotFoundError``), returns ``(None, None, None)``.
    """
    try:
        dir_fd, leaf = _open_parent_dir_fd(path, allow_root_alias=True)
    except FileNotFoundError:
        return None, None, None
    except ValueError:
        return None, "paseo-config:unreadable", "Invalid Paseo config file path"
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return None, "paseo-config:symlink-refused", "Refusing symlink for Paseo config file"
        if exc.errno == errno.ENOTDIR:
            return None, "paseo-config:not-regular-file", "Paseo config path is not a regular file"
        return None, "paseo-config:unreadable", "Cannot stat Paseo config file"

    fd = -1
    try:
        try:
            lst = os.lstat(leaf, dir_fd=dir_fd)
        except FileNotFoundError:
            return None, None, None
        except OSError:
            return None, "paseo-config:unreadable", "Cannot stat Paseo config file"

        if stat.S_ISLNK(lst.st_mode):
            return None, "paseo-config:symlink-refused", "Refusing symlink for Paseo config file"
        if not stat.S_ISREG(lst.st_mode):
            return None, "paseo-config:not-regular-file", "Paseo config path is not a regular file"

        try:
            fd = os.open(leaf, _file_open_flags(os.O_RDONLY), dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                return None, "paseo-config:symlink-refused", "Refusing symlink for Paseo config file"
            return None, "paseo-config:unreadable", "Cannot open Paseo config file"

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino):
                return None, "paseo-config:not-regular-file", "Paseo config path changed or is not a regular file"
            if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
                return None, "paseo-config:wrong-owner", "Paseo config file is owned by another user"
            if st.st_mode & 0o002:
                return None, "paseo-config:world-writable", "Paseo config file is world-writable"
            if st.st_size > MAX_PASEO_CONFIG_BYTES:
                return None, "paseo-config:too-large", "Paseo config file exceeds size limit"
            raw = _read_fd_bounded(fd, MAX_PASEO_CONFIG_BYTES)
        except ValueError:
            return None, "paseo-config:too-large", "Paseo config file exceeds size limit"
        except OSError:
            return None, "paseo-config:unreadable", "Cannot read Paseo config file"
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(dir_fd)

    try:
        parsed = _strict_json_loads(raw, max_bytes=MAX_PASEO_CONFIG_BYTES)
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError):
        return None, "paseo-config:malformed-json", "Paseo config file is not valid JSON"
    if not isinstance(parsed, dict):
        return None, "paseo-config:invalid-root", "Paseo config root must be a JSON object"
    return parsed, None, None


def _read_safe_json_following_leaf_symlinks(
    path: Path,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_hops: int = MAX_SYMLINK_HOPS,
) -> Any:
    """Read JSON via dir_fd + O_NOFOLLOW walk, following bounded leaf symlinks cleanly."""
    cur_path = Path(os.fspath(path))
    visited: set[tuple[int, int]] = set()
    for _ in range(max_hops + 1):
        dir_fd, leaf = _open_parent_dir_fd(cur_path, allow_root_alias=True)
        fd = -1
        try:
            lst = os.lstat(leaf, dir_fd=dir_fd)
            if stat.S_ISLNK(lst.st_mode):
                ident = (lst.st_dev, lst.st_ino)
                if ident in visited:
                    raise OSError(errno.ELOOP, "symlink loop detected")
                visited.add(ident)
                target = os.readlink(leaf, dir_fd=dir_fd)
                if not _is_str(target) or not target or _has_ctrl_chars(target):
                    raise OSError(errno.ELOOP, "invalid symlink target")
                raw_next = target if target.startswith("/") else os.path.join(os.path.dirname(os.fspath(cur_path)), target)
                cur_path = Path(os.path.normpath(raw_next))
                continue
            if not stat.S_ISREG(lst.st_mode):
                raise OSError(errno.EINVAL, "not a regular file")
            fd = os.open(leaf, _file_open_flags(os.O_RDONLY), dir_fd=dir_fd)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino):
                raise OSError(errno.EINVAL, "file changed during open")
            if st.st_size > max_bytes:
                raise ValueError("JSON file exceeds size limit")
            raw = _read_fd_bounded(fd, max_bytes)
        finally:
            if fd >= 0:
                os.close(fd)
            os.close(dir_fd)
        return _strict_json_loads(raw, max_bytes=max_bytes)
    raise OSError(errno.ELOOP, "too many symlinks")


def _read_proc_environ(pid: int, *, expected_uid: int, max_bytes: int = MAX_PROC_ENVIRON_BYTES) -> bytes:
    """Safely read ``/proc/<pid>/environ`` pinned via ``dir_fd`` with owner and byte caps."""
    dir_fd, leaf = _open_parent_dir_fd(Path("/proc") / str(pid) / "environ", allow_root_alias=False)
    fd = -1
    try:
        proc_st = os.fstat(dir_fd)
        if not stat.S_ISDIR(proc_st.st_mode) or proc_st.st_uid != expected_uid:
            raise ValueError("local Paseo daemon runs as a different user")
        fd = os.open(leaf, _file_open_flags(os.O_RDONLY), dir_fd=dir_fd)
        env_st = os.fstat(fd)
        if not stat.S_ISREG(env_st.st_mode) or env_st.st_uid != expected_uid:
            raise ValueError("local Paseo daemon environ is unsafe")
        return _read_fd_bounded(fd, max_bytes)
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(dir_fd)


def _atomic_write_bytes(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    """Write ``data`` atomically via dir_fd-pinned O_CREAT|O_EXCL|O_NOFOLLOW temp + fchmod + fsync + replace."""
    if type(data) is not bytes:
        raise TypeError("data must be exact bytes")
    if not _is_int(mode) or not (0 <= mode <= 0o777):
        raise ValueError("mode must be an exact int in 0..0o777")
    dir_fd, leaf = _open_parent_dir_fd(path, allow_root_alias=True, sync_dirs=True)
    tmp_name = f".{leaf}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    fd = -1
    created = False
    replaced = False
    try:
        fd = os.open(tmp_name, _file_open_flags(os.O_WRONLY | os.O_CREAT | os.O_EXCL), mode=0o600, dir_fd=dir_fd)
        created = True
        lst = os.lstat(tmp_name, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino):
            raise OSError(errno.EINVAL, "temp file identity mismatch")
        os.fchmod(fd, mode)
        view = memoryview(data)
        written = 0
        while written < len(view):
            step = os.write(fd, view[written:])
            if step <= 0:
                raise OSError(errno.EIO, "short write")
            written += step
        _fsync_tolerated(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, leaf, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        _fsync_tolerated(dir_fd)
    finally:
        if fd >= 0:
            os.close(fd)
        if created and not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)


def _terminate_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Best-effort process-group terminate, kill, and reap."""
    pgid: int | None = None
    try:
        cand = os.getpgid(proc.pid)
        if cand == proc.pid:
            pgid = cand
    except OSError:
        pgid = None
    if pgid is not None:
        try:
            os.killpg(pgid, signal.SIGTERM)
        except OSError:
            pass
    else:
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=0.25)
    except subprocess.TimeoutExpired:
        pass
    if pgid is not None:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except OSError:
            pass
    elif proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=_SUBPROCESS_KILL_GRACE_S)
    except subprocess.TimeoutExpired:
        pass


def _run_bounded_subprocess(
    argv: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: float = 8.0,
    max_bytes: int = MAX_SUBPROCESS_OUTPUT_BYTES,
) -> tuple[int, str, str]:
    """Run ``argv`` with combined output byte cap, deadline, process-group kill, and reaping."""
    valid_timeout = _validate_timeout(timeout, max_seconds=MAX_SUBPROCESS_TIMEOUT_S)
    if not _is_int(max_bytes) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive exact int")
    if not isinstance(argv, (list, tuple)) or not argv:
        raise ValueError("argv must be a non-empty sequence")
    for item in argv:
        if not _is_str(item) or "\x00" in item:
            raise ValueError("argv entries must be exact str without NUL")
    proc = subprocess.Popen(
        list(argv),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        close_fds=True,
    )
    if proc.stdout is None or proc.stderr is None:
        _terminate_process_group(proc)
        raise RuntimeError("subprocess pipes were not created")

    sel = selectors.DefaultSelector()
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    total_bytes = 0
    timed_out = False
    overflow = False
    deadline = time.monotonic() + valid_timeout
    try:
        for stream, tag in ((proc.stdout, "stdout"), (proc.stderr, "stderr")):
            sfd = stream.fileno()
            if hasattr(os, "set_blocking"):
                os.set_blocking(sfd, False)
            sel.register(stream, selectors.EVENT_READ, data=tag)
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = sel.select(timeout=min(remaining, 0.2))
            for key, _ in events:
                try:
                    chunk = os.read(key.fd, min(65536, max_bytes + 1 - total_bytes))
                except BlockingIOError:
                    continue
                except InterruptedError:
                    continue
                except OSError:
                    sel.unregister(key.fileobj)
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    overflow = True
                    break
                if key.data == "stdout":
                    stdout_chunks.append(chunk)
                else:
                    stderr_chunks.append(chunk)
            if overflow:
                break
        if timed_out:
            _terminate_process_group(proc)
            raise subprocess.TimeoutExpired(list(argv), valid_timeout)
        if overflow:
            _terminate_process_group(proc)
            raise ValueError("subprocess output exceeded byte limit")
        remaining = max(0.05, deadline - time.monotonic())
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            _terminate_process_group(proc)
            raise
    finally:
        sel.close()
        for stream in (proc.stdout, proc.stderr):
            try:
                stream.close()
            except OSError:
                pass
        if proc.poll() is None:
            _terminate_process_group(proc)
    return (
        rc,
        b"".join(stdout_chunks).decode("utf-8", "replace"),
        b"".join(stderr_chunks).decode("utf-8", "replace"),
    )


def _classify_host(host: str) -> tuple[str, str]:
    """Return ``(normalized_host, posture)`` for a listener host string."""
    if not _is_str(host) or _has_ctrl_chars(host):
        return "", "invalid"
    cleaned = host.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    lowered = cleaned.lower()
    if lowered in ("", "*", "0.0.0.0", "::", "0"):
        return lowered or "*", "wildcard"
    if lowered == "localhost":
        return "localhost", "loopback"
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        if _SAFE_HOST_RE.fullmatch(cleaned):
            if lowered.endswith(".ts.net"):
                return lowered, "tailscale"
            return lowered, "non_loopback"
        return "", "invalid"

    effective: Any = addr.ipv4_mapped if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None else addr
    if effective.is_unspecified:
        return str(addr), "wildcard"
    if effective.is_loopback:
        return str(addr), "loopback"
    if isinstance(effective, ipaddress.IPv4Address) and effective in _TAILSCALE_V4:
        return str(addr), "tailscale"
    if isinstance(effective, ipaddress.IPv6Address) and effective in _TAILSCALE_V6:
        return str(addr), "tailscale"
    if isinstance(effective, ipaddress.IPv4Address) and any(effective in net for net in _LAN_V4):
        return str(addr), "non_loopback"
    if isinstance(effective, ipaddress.IPv6Address) and any(effective in net for net in _LAN_V6):
        return str(addr), "non_loopback"
    return str(addr), "public"


def _parse_single_listener(raw: Any, findings: list[dict[str, str]]) -> dict[str, Any]:
    if not _is_str(raw) or not raw.strip() or _has_ctrl_chars(raw) or "\\" in raw:
        _add_finding(findings, "paseo-config:listen-invalid", "fail", "listener",
                     "Paseo daemon listener must be a non-empty string")
        return {"kind": "invalid", "posture": "invalid"}

    text = raw.strip()
    if text.startswith("unix://") or text.startswith("/"):
        sock = text[len("unix://"):] if text.startswith("unix://") else text
        sock = sock.strip()
        if not sock.startswith("/") or _has_ctrl_chars(sock) or ".." in Path(sock).parts:
            _add_finding(findings, "paseo-config:listen-invalid", "fail", "listener",
                         "Paseo daemon unix socket listener path is invalid")
            return {"kind": "unix", "posture": "invalid"}
        return {"kind": "unix", "posture": "unix"}

    if text.isascii() and text.isdigit():
        if len(text) > 5:
            _add_finding(findings, "paseo-config:listen-invalid-port", "fail", "listener",
                         "Paseo daemon listener port is out of range (expected 1-65535)")
            return {"kind": "tcp", "host": "127.0.0.1", "port": None, "posture": "invalid"}
        port = int(text)
        if not _valid_port(port):
            _add_finding(findings, "paseo-config:listen-invalid-port", "fail", "listener",
                         "Paseo daemon listener port is out of range (expected 1-65535)")
            return {"kind": "tcp", "host": "127.0.0.1", "port": None, "posture": "invalid"}
        return {"kind": "tcp", "host": "127.0.0.1", "port": port, "posture": "loopback"}

    if text.startswith(":") and not text.startswith("::"):
        port_part = text[1:]
        if not port_part.isascii() or not port_part.isdigit() or len(port_part) > 5 or not _valid_port(int(port_part)):
            _add_finding(findings, "paseo-config:listen-invalid-port", "fail", "listener",
                         "Paseo daemon listener port is invalid")
            return {"kind": "tcp", "host": "*", "port": None, "posture": "invalid"}
        port = int(port_part)
        _add_finding(findings, "paseo-config:listen-wildcard", "fail", "listener",
                     f"Paseo daemon listener binds wildcard address (:{port}); use loopback or Tailscale")
        return {"kind": "tcp", "host": "*", "port": port, "posture": "wildcard"}

    if any(ch.isspace() for ch in text):
        _add_finding(findings, "paseo-config:listen-invalid", "fail", "listener",
                     "Paseo daemon listener address is malformed")
        return {"kind": "tcp", "posture": "invalid"}

    has_scheme = "://" in text
    candidate = text if has_scheme else f"http://{text}"
    try:
        parsed = urllib.parse.urlsplit(candidate)
    except ValueError:
        _add_finding(findings, "paseo-config:listen-invalid", "fail", "listener",
                     "Paseo daemon listener address is malformed")
        return {"kind": "tcp", "posture": "invalid"}

    if has_scheme and parsed.scheme.lower() not in _ALLOWED_SCHEMES:
        _add_finding(findings, "paseo-config:listen-invalid", "fail", "listener",
                     "Paseo daemon listener scheme is not allowed")
        return {"kind": "tcp", "posture": "invalid"}

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        _add_finding(findings, "paseo-config:listen-embedded-credentials", "fail", "listener",
                     "Paseo daemon listener must not embed credentials")
        return {"kind": "tcp", "posture": "invalid"}

    if parsed.query or parsed.fragment:
        _add_finding(findings, "paseo-config:listen-invalid", "fail", "listener",
                     "Paseo daemon listener must not include query or fragment")
        return {"kind": "tcp", "posture": "invalid"}

    try:
        port = parsed.port
    except ValueError:
        _add_finding(findings, "paseo-config:listen-invalid-port", "fail", "listener",
                     "Paseo daemon listener port is invalid")
        return {"kind": "tcp", "posture": "invalid"}

    if port is None or not _valid_port(port):
        _add_finding(findings, "paseo-config:listen-invalid-port", "fail", "listener",
                     "Paseo daemon listener must specify a valid port (1-65535)")
        return {"kind": "tcp", "posture": "invalid"}

    host_raw = parsed.hostname or ""
    norm_host, posture = _classify_host(host_raw)
    if posture == "wildcard":
        _add_finding(findings, "paseo-config:listen-wildcard", "fail", "listener",
                     f"Paseo daemon listener binds wildcard address ({norm_host}:{port}); use loopback or Tailscale")
    elif posture == "public":
        _add_finding(findings, "paseo-config:listen-public", "fail", "listener",
                     f"Paseo daemon listener binds non-private address ({norm_host}:{port}); use loopback or Tailscale")
    elif posture == "non_loopback":
        _add_finding(findings, "paseo-config:listen-non-loopback", "warn", "listener",
                     f"Paseo daemon listener binds non-loopback/non-Tailscale host ({norm_host}:{port})")
    elif posture == "invalid":
        _add_finding(findings, "paseo-config:listen-invalid", "fail", "listener",
                     "Paseo daemon listener host is invalid")
    entry: dict[str, Any] = {"kind": "tcp", "port": port, "posture": posture}
    if norm_host:
        entry["host"] = norm_host
    return entry


def _audit_listeners(config: dict[str, Any], findings: list[dict[str, str]]) -> dict[str, Any]:
    daemon = config.get("daemon")
    if daemon is not None and not isinstance(daemon, dict):
        _add_finding(findings, "paseo-config:daemon-invalid", "fail", "listener",
                     "Paseo config 'daemon' section must be a JSON object")
        return {"configured": True, "posture": "invalid", "listeners": []}

    daemon_dict = daemon if isinstance(daemon, dict) else {}
    raw_items: list[Any] = []
    if "listen" in daemon_dict and daemon_dict["listen"] is not None:
        val = daemon_dict["listen"]
        raw_items = list(val) if isinstance(val, list) else [val]
    elif "listeners" in daemon_dict and daemon_dict["listeners"] is not None:
        val = daemon_dict["listeners"]
        raw_items = list(val) if isinstance(val, list) else [val]
    elif "host" in daemon_dict or "port" in daemon_dict:
        host = daemon_dict.get("host", "127.0.0.1")
        port = daemon_dict.get("port", 7263)
        if not _is_str(host) or _has_ctrl_chars(host) or not _valid_port(port):
            _add_finding(findings, "paseo-config:listen-invalid", "fail", "listener",
                         "Paseo daemon host/port configuration is invalid")
            return {"configured": True, "posture": "invalid", "listeners": []}
        host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
        raw_items = [f"{host_fmt}:{port}"]

    if not raw_items:
        return {"configured": False, "posture": "default", "listeners": []}

    parsed_listeners = [_parse_single_listener(item, findings) for item in raw_items]
    worst = max((row["posture"] for row in parsed_listeners), key=lambda p: _POSTURE_RANK.get(p, 99))
    return {"configured": True, "posture": worst, "listeners": parsed_listeners}


_PORT_RANGE_STR_RE = re.compile(r"^([0-9]+)-([0-9]+)\Z")


def _parse_port_range(raw: Any) -> tuple[int, int] | None:
    """Parse a port range from ``"start-end"``, ``[start, end]``, or ``{min/max | start/end | base/count}``."""
    if _is_str(raw):
        cleaned = raw.strip()
        if len(cleaned) > 32:
            return None
        match = _PORT_RANGE_STR_RE.fullmatch(cleaned)
        if not match:
            return None
        lo_s, hi_s = match.group(1), match.group(2)
        if len(lo_s.lstrip("0") or "0") > 5 or len(hi_s.lstrip("0") or "0") > 5:
            return None
        lo, hi = int(lo_s), int(hi_s)
        return (lo, hi) if _valid_port(lo) and _valid_port(hi) and lo <= hi else None
    if isinstance(raw, list) and len(raw) == 2:
        lo, hi = raw[0], raw[1]
        return (lo, hi) if _valid_port(lo) and _valid_port(hi) and lo <= hi else None
    if isinstance(raw, dict):
        keys = set(raw)
        if keys in ({"min", "max"}, {"start", "end"}):
            lo_k, hi_k = ("min", "max") if "min" in raw else ("start", "end")
            lo, hi = raw.get(lo_k), raw.get(hi_k)
            return (lo, hi) if _valid_port(lo) and _valid_port(hi) and lo <= hi else None
        if keys == {"base", "count"}:
            base, count = raw.get("base"), raw.get("count")
            if _valid_port(base) and _is_int(count) and count >= 1 and base + count - 1 <= 65535:
                return (base, base + count - 1)
    return None


def _valid_port_script(raw: Any) -> bool:
    """Return True for a non-empty script path/command string free of ASCII control chars/NUL."""
    if not _is_str(raw) or not raw.strip():
        return False
    return not _has_ctrl_chars(raw)


def _audit_worktrees(config: dict[str, Any], findings: list[dict[str, str]]) -> dict[str, Any]:
    worktrees = config.get("worktrees")
    if worktrees is None and isinstance(config.get("daemon"), dict):
        worktrees = config["daemon"].get("worktrees")
    if worktrees is None:
        return {"configured": False, "kind": "unset", "port_range": None, "count": 0, "services": []}
    if not isinstance(worktrees, dict):
        _add_finding(findings, "paseo-config:worktrees-invalid", "fail", "worktrees",
                     "Paseo config 'worktrees' section must be a JSON object")
        return {"configured": True, "kind": "invalid", "port_range": None, "count": 0, "services": []}
    if "servicePorts" not in worktrees or worktrees["servicePorts"] is None:
        return {"configured": False, "kind": "unset", "port_range": None, "count": 0, "services": []}

    sp = worktrees["servicePorts"]
    if isinstance(sp, dict):
        if not sp:
            _add_finding(findings, "paseo-config:service-ports-empty", "warn", "worktrees",
                         "worktrees.servicePorts is configured but empty")
            return {"configured": True, "kind": "map", "port_range": None, "count": 0, "services": []}

        # Paseo documented forms: {range: "START-END" | [start, end] | {start, end}} and/or {portScript}
        range_keys = set(sp) - {"enabled"}
        if range_keys and range_keys <= {"range", "portScript"}:
            if "enabled" in sp and not _is_bool(sp["enabled"]):
                _add_finding(findings, "paseo-config:service-ports-invalid", "fail", "worktrees",
                             "worktrees.servicePorts.enabled must be a boolean")
                return {"configured": True, "kind": "invalid", "port_range": None, "count": 0, "services": []}
            parsed_range: tuple[int, int] | None = None
            if "range" in sp:
                parsed_range = _parse_port_range(sp["range"])
                if parsed_range is None:
                    _add_finding(findings, "paseo-config:service-ports-invalid", "fail", "worktrees",
                                 "worktrees.servicePorts.range must be a valid port range (1-65535 with start <= end)")
                    return {"configured": True, "kind": "invalid", "port_range": None, "count": 0, "services": []}
            has_script = "portScript" in sp
            if has_script and not _valid_port_script(sp["portScript"]):
                _add_finding(findings, "paseo-config:service-ports-invalid", "fail", "worktrees",
                             "worktrees.servicePorts.portScript must be a non-empty string without control characters")
                return {"configured": True, "kind": "invalid", "port_range": None, "count": 0, "services": []}
            if parsed_range is not None and parsed_range[0] < 1024:
                _add_finding(findings, "paseo-config:service-ports-privileged", "warn", "worktrees",
                             f"worktrees.servicePorts range starts at privileged port {parsed_range[0]}")
            return {
                "configured": True,
                "kind": "port_script" if has_script else "range",
                "port_range": [parsed_range[0], parsed_range[1]] if parsed_range is not None else None,
                "count": (parsed_range[1] - parsed_range[0] + 1) if parsed_range is not None else 0,
                "services": [],
            }

        # Range object form: {min, max} or {start, end} or {base, count}
        if range_keys in ({"min", "max"}, {"start", "end"}):
            lo_key, hi_key = ("min", "max") if "min" in sp else ("start", "end")
            lo, hi = sp.get(lo_key), sp.get(hi_key)
            if "enabled" in sp and not _is_bool(sp["enabled"]):
                _add_finding(findings, "paseo-config:service-ports-invalid", "fail", "worktrees",
                             "worktrees.servicePorts.enabled must be a boolean")
                return {"configured": True, "kind": "invalid", "port_range": None, "count": 0, "services": []}
            if not _valid_port(lo) or not _valid_port(hi) or lo > hi:
                _add_finding(findings, "paseo-config:service-ports-invalid", "fail", "worktrees",
                             "worktrees.servicePorts range must have valid ports with min <= max")
                return {"configured": True, "kind": "invalid", "port_range": None, "count": 0, "services": []}
            if lo < 1024:
                _add_finding(findings, "paseo-config:service-ports-privileged", "warn", "worktrees",
                             f"worktrees.servicePorts range starts at privileged port {lo}")
            return {
                "configured": True, "kind": "range", "port_range": [lo, hi],
                "count": hi - lo + 1, "services": [],
            }
        if range_keys == {"base", "count"}:
            if "enabled" in sp and not _is_bool(sp["enabled"]):
                _add_finding(findings, "paseo-config:service-ports-invalid", "fail", "worktrees",
                             "worktrees.servicePorts.enabled must be a boolean")
                return {"configured": True, "kind": "invalid", "port_range": None, "count": 0, "services": []}
            base, count = sp.get("base"), sp.get("count")
            if not _valid_port(base) or not _is_int(count) or count < 1 or base + count - 1 > 65535:
                _add_finding(findings, "paseo-config:service-ports-invalid", "fail", "worktrees",
                             "worktrees.servicePorts base/count range is invalid")
                return {"configured": True, "kind": "invalid", "port_range": None, "count": 0, "services": []}
            hi = base + count - 1
            if base < 1024:
                _add_finding(findings, "paseo-config:service-ports-privileged", "warn", "worktrees",
                             f"worktrees.servicePorts base port {base} is privileged")
            return {
                "configured": True, "kind": "range", "port_range": [base, hi],
                "count": count, "services": [],
            }

        # Named service map form: {service_name: port | [ports] | {min, max}}
        ports: list[int] = []
        services: list[str] = []
        invalid = False
        for svc_name, val in sorted(sp.items()):
            if not _is_str(svc_name) or not _SAFE_NAME_RE.fullmatch(svc_name):
                invalid = True
                continue
            services.append(svc_name)
            if _valid_port(val):
                ports.append(val)
            elif isinstance(val, list) and val and all(_valid_port(p) for p in val):
                ports.extend(val)
            elif isinstance(val, dict) and set(val) in ({"min", "max"}, {"start", "end"}):
                lo_k, hi_k = ("min", "max") if "min" in val else ("start", "end")
                lo_v, hi_v = val[lo_k], val[hi_k]
                if _valid_port(lo_v) and _valid_port(hi_v) and lo_v <= hi_v:
                    ports.extend([lo_v, hi_v])
                else:
                    invalid = True
            else:
                invalid = True

        if invalid:
            _add_finding(findings, "paseo-config:service-ports-invalid", "fail", "worktrees",
                         "worktrees.servicePorts contains invalid service name or port value")
            return {"configured": True, "kind": "invalid", "port_range": None, "count": 0, "services": services}
        if len(set(ports)) != len(ports):
            _add_finding(findings, "paseo-config:service-ports-duplicate", "warn", "worktrees",
                         "worktrees.servicePorts maps multiple services to the same port")
        if any(p < 1024 for p in ports):
            _add_finding(findings, "paseo-config:service-ports-privileged", "warn", "worktrees",
                         "worktrees.servicePorts includes a privileged port (< 1024)")
        port_range = [min(ports), max(ports)] if ports else None
        return {
            "configured": True, "kind": "map", "port_range": port_range,
            "count": len(ports), "services": services,
        }

    if isinstance(sp, list):
        if not sp:
            _add_finding(findings, "paseo-config:service-ports-empty", "warn", "worktrees",
                         "worktrees.servicePorts list is empty")
            return {"configured": True, "kind": "list", "port_range": None, "count": 0, "services": []}
        ports = []
        services = []
        invalid = False
        for item in sp:
            if _valid_port(item):
                ports.append(item)
            elif isinstance(item, dict) and _valid_port(item.get("port")):
                ports.append(item["port"])
                svc = item.get("name")
                if _is_str(svc) and _SAFE_NAME_RE.fullmatch(svc):
                    services.append(svc)
            else:
                invalid = True
        if invalid:
            _add_finding(findings, "paseo-config:service-ports-invalid", "fail", "worktrees",
                         "worktrees.servicePorts list contains invalid port entry")
            return {"configured": True, "kind": "invalid", "port_range": None, "count": 0, "services": sorted(services)}
        if len(set(ports)) != len(ports):
            _add_finding(findings, "paseo-config:service-ports-duplicate", "warn", "worktrees",
                         "worktrees.servicePorts list contains duplicate ports")
        if any(p < 1024 for p in ports):
            _add_finding(findings, "paseo-config:service-ports-privileged", "warn", "worktrees",
                         "worktrees.servicePorts list includes a privileged port (< 1024)")
        return {
            "configured": True, "kind": "list", "port_range": [min(ports), max(ports)],
            "count": len(ports), "services": sorted(services),
        }

    _add_finding(findings, "paseo-config:service-ports-invalid", "fail", "worktrees",
                 "worktrees.servicePorts must be an object or list")
    return {"configured": True, "kind": "invalid", "port_range": None, "count": 0, "services": []}


def _load_fleet_hosts(
    fleet_overlay: Path | None,
    home: Path | None,
    findings: list[dict[str, str]],
) -> tuple[bool, dict[str, str], dict[str, str]]:
    """Read optional fleet.toml overlay safely and return ``(checked, by_server_id, by_name)``."""
    candidate = Path(fleet_overlay) if fleet_overlay is not None else None
    if candidate is None and home is not None:
        candidate = Path(home) / ".config" / "djbclark-ade" / "fleet.toml"
    if candidate is None:
        return False, {}, {}

    if ade_fleet_config is None:
        try:
            os.lstat(candidate)
        except FileNotFoundError:
            return False, {}, {}
        except OSError:
            pass
        _add_finding(findings, "paseo-config:fleet-overlay-toml-unavailable", "warn", "server_id",
                     "TOML parser unavailable; cannot cross-check fleet.toml overlay")
        return False, {}, {}

    try:
        raw = ade_fleet_config.read_safe_toml(candidate, check_uid_and_mode=True)
    except (ade_fleet_config.FleetConfigError, OSError, ValueError):
        _add_finding(findings, "paseo-config:fleet-overlay-invalid", "fail", "server_id",
                     "fleet.toml overlay is invalid, unreadable, or unsafe")
        return True, {}, {}

    if raw is None:
        return False, {}, {}

    fleet = raw.get("fleet")
    if fleet is None:
        return True, {}, {}
    if not isinstance(fleet, dict):
        _add_finding(findings, "paseo-config:fleet-overlay-invalid", "fail", "server_id",
                     "fleet.toml overlay [fleet] section must be a table")
        return True, {}, {}

    raw_hosts = fleet.get("host", [])
    if not isinstance(raw_hosts, list):
        _add_finding(findings, "paseo-config:fleet-overlay-invalid", "fail", "server_id",
                     "fleet.toml overlay [[fleet.host]] must be an array of tables")
        return True, {}, {}

    by_id: dict[str, str] = {}
    by_name: dict[str, str] = {}
    for row in raw_hosts:
        if not isinstance(row, dict):
            continue
        name = row.get("name")
        sid = row.get("server_id")
        if (_is_str(name) and _SAFE_NAME_RE.fullmatch(name)
                and _is_str(sid) and _SAFE_ID_RE.fullmatch(sid)):
            by_id[sid] = name
            by_name[name] = sid
    return True, by_id, by_name


def _audit_server_id(
    config: dict[str, Any],
    expect_server: str | None,
    fleet_overlay: Path | None,
    home: Path | None,
    local_host: str | None,
    findings: list[dict[str, str]],
) -> dict[str, Any]:
    top_raw = config.get("serverId")
    daemon = config.get("daemon")
    daemon_raw = daemon.get("serverId") if isinstance(daemon, dict) else None

    values: list[str] = []
    for raw in (top_raw, daemon_raw):
        if raw is None:
            continue
        if not _is_str(raw) or not _SAFE_ID_RE.fullmatch(raw.strip()):
            _add_finding(findings, "paseo-config:server-id-invalid", "fail", "server_id",
                         "Paseo config serverId must be a valid non-empty identifier")
            return {
                "configured": True, "value": None, "expected": expect_server,
                "matches_expected": False if expect_server else None,
                "fleet_checked": False, "fleet_host": None, "matches_fleet": None,
            }
        values.append(raw.strip())

    if len(values) == 2 and values[0] != values[1]:
        _add_finding(findings, "paseo-config:server-id-conflict", "fail", "server_id",
                     "Top-level serverId and daemon.serverId disagree in Paseo config")
        return {
            "configured": True, "value": None, "expected": expect_server,
            "matches_expected": False if expect_server else None,
            "fleet_checked": False, "fleet_host": None, "matches_fleet": None,
        }

    config_sid = values[0] if values else None
    matches_expected: bool | None = None
    if config_sid is not None and expect_server is not None:
        matches_expected = (config_sid == expect_server)
        if not matches_expected:
            _add_finding(findings, "paseo-config:server-id-mismatch", "fail", "server_id",
                         f"Paseo config serverId ({config_sid}) does not match expected server ({expect_server})")

    fleet_checked, by_id, by_name = _load_fleet_hosts(fleet_overlay, home, findings)
    fleet_host: str | None = None
    matches_fleet: bool | None = None
    if fleet_checked and by_id:
        if local_host and local_host in by_name:
            expected_fleet_sid = by_name[local_host]
            fleet_host = local_host
            target_sid = config_sid or expect_server
            if target_sid is not None:
                matches_fleet = (target_sid == expected_fleet_sid)
                if not matches_fleet:
                    _add_finding(
                        findings, "paseo-config:fleet-server-id-mismatch", "fail", "server_id",
                        f"Paseo serverId ({target_sid}) does not match fleet.toml host '{local_host}' ({expected_fleet_sid})",
                    )
        else:
            lookup_sid = config_sid or expect_server
            if lookup_sid is not None:
                if lookup_sid in by_id:
                    fleet_host = by_id[lookup_sid]
                    matches_fleet = True if matches_expected is not False else False
                else:
                    matches_fleet = False
                    _add_finding(findings, "paseo-config:server-id-not-in-fleet", "warn", "server_id",
                                 f"Paseo serverId ({lookup_sid}) is not registered in fleet.toml overlay")

    return {
        "configured": config_sid is not None,
        "value": config_sid,
        "expected": expect_server,
        "matches_expected": matches_expected,
        "fleet_checked": fleet_checked,
        "fleet_host": fleet_host,
        "matches_fleet": matches_fleet,
    }


def _scrub_url_metadata(raw_url: str, label: str, findings: list[dict[str, str]]) -> tuple[str | None, str | None, int | None]:
    """Extract only ``(scheme, host, port)`` from a URL; never return credentials or query params."""
    if not _is_str(raw_url) or _has_ctrl_chars(raw_url) or "\\" in raw_url:
        return None, None, None
    text = raw_url.strip()
    if not text or any(ch.isspace() for ch in text):
        return None, None, None
    if text.startswith("unix://") or text.startswith("/"):
        return "unix", None, None
    has_scheme = "://" in text
    candidate = text if has_scheme else f"https://{text}"
    try:
        parsed = urllib.parse.urlsplit(candidate)
    except ValueError:
        return None, None, None
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc or parsed.query or parsed.fragment:
        _add_finding(findings, "paseo-config:paired-host-url-has-credentials", "warn", "paired_hosts",
                     f"Paired host '{label}' URL embeds credentials or query parameters")
    scheme = parsed.scheme.lower() if has_scheme and parsed.scheme.lower() in _ALLOWED_SCHEMES else None
    host_raw = parsed.hostname or ""
    norm_host, posture = _classify_host(host_raw)
    safe_host = norm_host if posture != "invalid" and norm_host else None
    try:
        port = parsed.port if parsed.port is not None and _valid_port(parsed.port) else None
    except ValueError:
        port = None
    return scheme, safe_host, port


def _audit_paired_hosts(config: dict[str, Any], findings: list[dict[str, str]]) -> list[dict[str, Any]]:
    containers: list[Any] = []
    for key in ("pairedHosts", "hosts", "remoteHosts"):
        if key in config and config[key] is not None:
            containers.append(config[key])
    for parent_key in ("daemon", "app", "relay"):
        parent = config.get(parent_key)
        if isinstance(parent, dict):
            for key in ("pairedHosts", "hosts"):
                if key in parent and parent[key] is not None:
                    containers.append(parent[key])

    rows: list[tuple[str | None, Any]] = []
    for container in containers:
        if isinstance(container, list):
            for item in container:
                rows.append((None, item))
        elif isinstance(container, dict):
            for k, item in sorted(container.items()):
                rows.append((k if _is_str(k) else None, item))
        else:
            _add_finding(findings, "paseo-config:paired-hosts-invalid", "fail", "paired_hosts",
                         "Paseo paired hosts configuration must be a list or object")

    result: list[dict[str, Any]] = []
    seen_server_ids: set[str] = set()
    for idx, (key_name, item) in enumerate(rows):
        if not isinstance(item, dict):
            _add_finding(findings, "paseo-config:paired-host-invalid", "warn", "paired_hosts",
                         f"Paired host entry #{idx} is not a JSON object")
            continue

        raw_name = item.get("name") or item.get("label") or key_name
        safe_name = raw_name.strip() if _is_str(raw_name) and _SAFE_NAME_RE.fullmatch(raw_name.strip()) else None
        raw_sid = item.get("serverId") or item.get("server_id") or item.get("id")
        safe_sid = raw_sid.strip() if _is_str(raw_sid) and _SAFE_ID_RE.fullmatch(raw_sid.strip()) else None
        label = safe_name or safe_sid or f"entry-{idx}"

        scheme: str | None = None
        host: str | None = None
        port: int | None = None
        for url_key in ("url", "endpoint", "address", "host"):
            val = item.get(url_key)
            if _is_str(val) and val.strip():
                scheme, host, port = _scrub_url_metadata(val, label, findings)
                break
        if port is None and _valid_port(item.get("port")):
            port = item["port"]

        if safe_sid:
            if safe_sid in seen_server_ids:
                _add_finding(findings, "paseo-config:paired-host-duplicate-server-id", "warn", "paired_hosts",
                             f"Duplicate paired host serverId ({safe_sid})")
            seen_server_ids.add(safe_sid)

        # Strict allowlist: never copy auth/token/pairing/header/secret keys.
        summary: dict[str, Any] = {
            "name": safe_name,
            "server_id": safe_sid,
            "scheme": scheme,
            "host": host,
            "port": port,
        }
        if _is_bool(item.get("enabled")):
            summary["enabled"] = item["enabled"]
        result.append(summary)
    return result


def _audit_providers(config: dict[str, Any], findings: list[dict[str, str]]) -> dict[str, Any]:
    agents = config.get("agents")
    providers_raw: Any = None
    if isinstance(agents, dict) and "providers" in agents:
        providers_raw = agents.get("providers")
    elif "providers" in config:
        providers_raw = config.get("providers")

    daemon = config.get("daemon")
    profiles_raw = daemon.get("agentProfiles") if isinstance(daemon, dict) else None
    profile_ids: list[str] = []
    if isinstance(profiles_raw, list):
        for row in profiles_raw:
            if isinstance(row, dict):
                pid = row.get("id")
                if _is_str(pid) and _SAFE_ID_RE.fullmatch(pid.strip()):
                    profile_ids.append(pid.strip())
    profile_ids = sorted(set(profile_ids))

    if providers_raw is None:
        return {
            "configured": bool(profile_ids),
            "ids": [],
            "entries": [],
            "agent_profile_ids": profile_ids,
        }

    if not isinstance(providers_raw, dict):
        _add_finding(findings, "paseo-config:providers-invalid", "fail", "providers",
                     "Paseo agents.providers must be a JSON object")
        return {
            "configured": True,
            "ids": [],
            "entries": [],
            "agent_profile_ids": profile_ids,
        }

    entries: list[dict[str, Any]] = []
    ids: list[str] = []
    for pid, spec in sorted(providers_raw.items()):
        if not _is_str(pid) or not _SAFE_ID_RE.fullmatch(pid.strip()):
            _add_finding(findings, "paseo-config:provider-invalid", "warn", "providers",
                         "Paseo agents.providers contains an invalid provider identifier")
            continue
        clean_id = pid.strip()
        ids.append(clean_id)
        if not isinstance(spec, dict):
            _add_finding(findings, "paseo-config:provider-invalid", "warn", "providers",
                         f"Paseo provider '{clean_id}' configuration is not a JSON object")
            continue
        row: dict[str, Any] = {"id": clean_id}
        extends = spec.get("extends")
        if _is_str(extends) and _SAFE_ID_RE.fullmatch(extends.strip()):
            row["extends"] = extends.strip()
        if _is_bool(spec.get("enabled")):
            row["enabled"] = spec["enabled"]
        env = spec.get("env")
        if isinstance(env, dict):
            # Never read or emit env values (may hold API keys).
            row["has_claude_config_dir"] = "CLAUDE_CONFIG_DIR" in env
            row["env_key_count"] = len(env)
        else:
            row["has_claude_config_dir"] = False
            row["env_key_count"] = 0
        entries.append(row)

    return {
        "configured": True,
        "ids": ids,
        "entries": entries,
        "agent_profile_ids": profile_ids,
    }


def _scrub_plugin_source(raw: Any) -> str | None:
    if not _is_str(raw) or not raw.strip() or _has_ctrl_chars(raw) or "\\" in raw:
        return None
    text = raw.strip()
    if text in ("directory", "git", "registry", "local", "npm"):
        return text
    if "://" in text:
        if any(ch.isspace() for ch in text):
            return None
        try:
            parsed = urllib.parse.urlsplit(text)
        except ValueError:
            return None
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https", "ssh", "git") or not parsed.hostname:
            return None
        try:
            port = parsed.port
        except ValueError:
            return None
        if port is not None and not _valid_port(port):
            return None
        host = parsed.hostname.lower()
        if not _SAFE_HOST_RE.fullmatch(host):
            return None
        path = parsed.path or ""
        if _has_ctrl_chars(path) or len(path) > 160:
            return f"{scheme}://{host}"
        return f"{scheme}://{host}{path}"
    if text.startswith(("/", "~/", "./", "../")):
        return "directory"
    return None


def _audit_plugins(config: dict[str, Any], findings: list[dict[str, str]]) -> dict[str, Any]:
    plugins_enabled: bool | None = None
    for container in (config, config.get("features"), config.get("daemon")):
        if isinstance(container, dict) and _is_bool(container.get("pluginsEnabled")):
            plugins_enabled = container["pluginsEnabled"]
            break

    raw_plugins = config.get("plugins")
    if raw_plugins is None and isinstance(config.get("daemon"), dict):
        raw_plugins = config["daemon"].get("plugins")

    if raw_plugins is None:
        return {
            "configured": plugins_enabled is not None,
            "plugins_enabled": plugins_enabled,
            "count": 0,
            "ids": [],
            "ade_ids": [],
            "ade_fingerprint": None,
            "entries": [],
        }

    # Unwrap container object like {enabled: true, entries: [...]} if present.
    if isinstance(raw_plugins, dict) and any(k in raw_plugins for k in ("entries", "installed", "items")):
        if _is_bool(raw_plugins.get("enabled")) and plugins_enabled is None:
            plugins_enabled = raw_plugins["enabled"]
        raw_plugins = (
            raw_plugins.get("entries")
            if raw_plugins.get("entries") is not None
            else raw_plugins.get("installed")
            if raw_plugins.get("installed") is not None
            else raw_plugins.get("items")
        )

    pairs: list[tuple[str | None, Any]] = []
    if isinstance(raw_plugins, dict):
        for k, v in sorted(raw_plugins.items()):
            pairs.append((k if _is_str(k) else None, v))
    elif isinstance(raw_plugins, list):
        for item in raw_plugins:
            if _is_str(item):
                pairs.append((item, {"id": item}))
            else:
                pairs.append((None, item))
    else:
        _add_finding(findings, "paseo-config:plugins-invalid", "fail", "plugins",
                     "Paseo plugins configuration must be an object or list")
        return {
            "configured": True,
            "plugins_enabled": plugins_enabled,
            "count": 0,
            "ids": [],
            "ade_ids": [],
            "ade_fingerprint": None,
            "entries": [],
        }

    entries: list[dict[str, Any]] = []
    for idx, (key_id, item) in enumerate(pairs):
        if not isinstance(item, dict):
            _add_finding(findings, "paseo-config:plugin-invalid", "warn", "plugins",
                         f"Paseo plugin entry #{idx} is not a JSON object")
            continue
        raw_id = item.get("id") or item.get("name") or key_id
        if not _is_str(raw_id) or not _SAFE_ID_RE.fullmatch(raw_id.strip()):
            _add_finding(findings, "paseo-config:plugin-invalid", "warn", "plugins",
                         f"Paseo plugin entry #{idx} has an invalid identifier")
            continue
        pid = raw_id.strip()
        row: dict[str, Any] = {"id": pid}
        enabled = item.get("enabled")
        if _is_bool(enabled):
            row["enabled"] = enabled
        source = _scrub_plugin_source(item.get("source"))
        if source is not None:
            row["source"] = source
        version = item.get("version")
        if _is_str(version) and _SAFE_VERSION_RE.fullmatch(version.strip()):
            row["version"] = version.strip()
        fp = item.get("fingerprint") if "fingerprint" in item else item.get("digest")
        if fp is not None:
            if _is_str(fp) and _HEX_DIGEST_RE.fullmatch(fp.strip()):
                row["fingerprint"] = fp.strip().lower()
            else:
                _add_finding(findings, "paseo-config:plugin-fingerprint-invalid", "warn", "plugins",
                             f"Paseo plugin '{pid}' has a malformed fingerprint")
        if pid.startswith("ade-") and enabled is False:
            code = f"paseo-config:ade-plugin-disabled:{pid}" if _SAFE_PLUGIN_ID_RE.fullmatch(pid) else "paseo-config:ade-plugin-disabled"
            _add_finding(findings, code, "warn", "plugins",
                         f"ADE plugin '{pid}' is disabled in Paseo config")
        entries.append(row)

    entries.sort(key=lambda r: r["id"])
    ids = [r["id"] for r in entries]
    ade_entries = [r for r in entries if r["id"].startswith("ade-")]
    ade_ids = [r["id"] for r in ade_entries]
    ade_fingerprint: str | None = None
    if ade_entries:
        canonical = [
            [
                r["id"],
                r.get("enabled"),
                r.get("source"),
                r.get("version"),
                r.get("fingerprint"),
            ]
            for r in ade_entries
        ]
        ade_fingerprint = hashlib.sha256(
            json.dumps(canonical, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

    return {
        "configured": True,
        "plugins_enabled": plugins_enabled,
        "count": len(entries),
        "ids": ids,
        "ade_ids": ade_ids,
        "ade_fingerprint": ade_fingerprint,
        "entries": entries,
    }


def audit_paseo_config(
    config_path: Path | None = None,
    *,
    home: Path | None = None,
    expect_server: str | None = None,
    fleet_overlay: Path | None = None,
    local_host: str | None = None,
) -> dict[str, Any]:
    """Strictly read-only audit of non-secret invariants in ``~/.paseo/config.json``.

    Never writes to disk and never emits auth tokens, pairing keys, passwords, or raw
    credential-bearing URLs. Returns ``status: "skipped"`` when the config file is absent,
    and fails closed (``status: "fail"``) on symlinks, malformed JSON, or invariant breaches.
    """
    target = Path(config_path) if config_path is not None else default_paseo_config_path(home)
    data, err_code, err_msg = _read_safe_json_file(target)
    if err_code is not None:
        findings = [{"code": err_code, "severity": "fail", "section": "file", "message": err_msg or err_code}]
        return {
            "status": "fail",
            "present": True,
            "findings": findings,
            "listener": None,
            "worktrees": None,
            "server_id": None,
            "paired_hosts": [],
            "providers": None,
            "plugins": None,
        }
    if data is None:
        return {
            "status": "skipped",
            "present": False,
            "reason": "config_not_found",
            "findings": [],
            "listener": None,
            "worktrees": None,
            "server_id": None,
            "paired_hosts": [],
            "providers": None,
            "plugins": None,
        }

    findings: list[dict[str, str]] = []
    listener = _audit_listeners(data, findings)
    worktrees = _audit_worktrees(data, findings)
    server_id_info = _audit_server_id(data, expect_server, fleet_overlay, home, local_host, findings)
    paired_hosts = _audit_paired_hosts(data, findings)
    providers = _audit_providers(data, findings)
    plugins = _audit_plugins(data, findings)

    if any(f["severity"] == "fail" for f in findings):
        status = "fail"
    elif any(f["severity"] == "warn" for f in findings):
        status = "warn"
    else:
        status = "ok"

    return {
        "status": status,
        "present": True,
        "findings": findings,
        "listener": listener,
        "worktrees": worktrees,
        "server_id": server_id_info,
        "paired_hosts": paired_hosts,
        "providers": providers,
        "plugins": plugins,
    }


def _load(path: Path):
    try:
        return _read_safe_json_following_leaf_symlinks(path, max_bytes=MAX_JSON_BYTES)
    except (OSError, ValueError, TypeError, RecursionError):
        return {}


def _targets(path: Path, source: Path) -> bool:
    try:
        src_st = os.stat(source)
        dst_st = os.stat(path)
        return (
            stat.S_ISREG(src_st.st_mode)
            and stat.S_ISREG(dst_st.st_mode)
            and (src_st.st_dev, src_st.st_ino) == (dst_st.st_dev, dst_st.st_ino)
        )
    except OSError:
        return False


def _pi_extensions(home: Path, repo: Path, pi_home: Path) -> set[str]:
    settings = _load(pi_home / "settings.json")
    paths = settings.get("extensions", []) if isinstance(settings, dict) else []
    available = set()
    for name in PI_EXTENSIONS:
        source = repo / "pi-extensions" / name / "index.mjs"
        candidates = [pi_home / "extensions" / name, pi_home / "extensions" / f"{name}.mjs"]
        for value in paths if isinstance(paths, list) else ():
            if _is_str(value) and value:
                path = home / value[2:] if value.startswith("~/") else pi_home / value
                candidates.append(path)
        if any(_targets(path / "index.mjs" if path.is_dir() else path, source) for path in candidates):
            available.add(name)
    return available


def _is_gnu_sed(program: str) -> bool:
    """True when ``program --version`` exits 0 and its first line says GNU sed."""
    try:
        rc, stdout, _ = _run_bounded_subprocess(
            [program, "--version"],
            timeout=3.0,
            max_bytes=65536,
        )
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
        return False
    return rc == 0 and "GNU sed" in stdout.partition("\n")[0]


def _gnu_sed_gap(path: str | None) -> str | None:
    """Missing key when GNU sed is not reachable on ``path``, else None.

    ``gsed`` that is GNU sed passes. Otherwise ``sed`` that reports GNU sed passes.
    A ``gsed`` that exists but is not GNU sed is ``path:gsed-not-gnu``. No GNU sed
    at all keeps ``path:gsed``, the key transfer checks already match on.
    """
    gsed = shutil.which("gsed", path=path)
    if gsed and _is_gnu_sed(gsed):
        return None
    sed = shutil.which("sed", path=path)
    if sed and _is_gnu_sed(sed):
        return None
    if gsed:
        return "path:gsed-not-gnu"
    return "path:gsed"


def check(server_id: str, providers, *, home: Path | None = None,
          repo: Path | None = None, instructions: Path | None = None,
          claude_dirs=(), pi_home: Path | None = None, path: str | None = None,
          paseo_config: Path | None = None, fleet_overlay: Path | None = None,
          local_host: str | None = None, clock=time.time) -> dict:
    """Check the destination user, PATH, and read-only Paseo config invariants."""
    home = home if home is not None else _safe_home()
    repo = repo or Path(__file__).resolve().parents[1]
    instructions = instructions or instructions_path(home)
    providers = sorted(set(providers) & set(PROVIDERS))
    missing = {f"instructions:{name}" for name in ("AGENTS.md", "CLAUDE.md")
               if not _targets(home / name, instructions)}
    missing.update(f"path:{name}" for name in TOOLS if not shutil.which(name, path=path))
    gap = _gnu_sed_gap(path)
    if gap:
        missing.add(gap)
    if "claude" in providers:
        default_dir = home / ".claude"
        try:
            desired = installer._selected_claude_hooks(repo, home)
            files = installer._claude_hook_files(desired, home, repo)
        except (OSError, ValueError):
            desired = {}
            files = {}
        # Named profiles use the same shared hook files as the default profile.
        for dest, source in files.items():
            if not _targets(dest, source):
                missing.add(f"claude:hook-file:{dest.name}")
        # Named accounts can have their own settings and instruction discovery.
        for directory in dict.fromkeys([default_dir, *(p.expanduser() for p in claude_dirs)]):
            label = directory.name.lstrip(".") if directory != default_dir else "claude"
            if not _targets(directory / "CLAUDE.md", instructions):
                missing.add(f"{label}:instructions")
            settings = _load(directory / "settings.json")
            hooks = settings.get("hooks", {}) if isinstance(settings, dict) else {}
            disabled = isinstance(settings, dict) and settings.get("disableAllHooks") is True
            try:
                registered = (not disabled and bool(desired) and isinstance(hooks, dict)
                              and installer._hooks_present(hooks, desired, home))
            except ValueError:
                registered = False
            if not registered:
                missing.add(f"{label}:hook-registrations")
            if not _targets(directory / "agents/adversary.md", repo / "claude/agents/adversary.md"):
                missing.add(f"{label}:agent:adversary")
    if "codex" in providers:
        codex = home / ".codex"
        try:
            desired = installer._codex_groups(repo, home)
            for dest, source in installer._codex_hook_files(desired, home, repo).items():
                if not _targets(dest, source):
                    missing.add(f"codex:hook-file:{dest.name}")
            _, _, pending_hooks = installer._codex_update(repo, home, desired=desired)
            registered = pending_hooks is None
        except (OSError, ValueError):
            registered = False
        if not registered:
            missing.add("codex:hook-registrations")
        if not (codex / "AGENTS.md").is_file():
            missing.add("codex:instructions")
    if "pi" in providers:
        available = _pi_extensions(home, repo, pi_home if pi_home is not None else _resolve_pi_home(home))
        missing.update(f"pi:extension:{name}" for name in set(PI_EXTENSIONS) - available)

    paseo_audit = audit_paseo_config(
        paseo_config,
        home=home,
        expect_server=server_id,
        fleet_overlay=fleet_overlay,
        local_host=local_host,
    )
    warnings: list[str] = []
    for finding in paseo_audit["findings"]:
        if finding["severity"] == "fail":
            missing.add(finding["code"])
        elif finding["severity"] == "warn":
            warnings.append(finding["code"])

    observed = clock()
    if (not _is_int(observed) and not _is_float(observed)) or not math.isfinite(float(observed)):
        raise ValueError("invalid clock reading")

    return {
        "schema": SCHEMA,
        "server_id": server_id,
        "observed_at": int(observed),
        "providers": providers,
        "ok": not missing,
        "missing": sorted(missing),
        "warnings": sorted(set(warnings)),
        "paseo_config": paseo_audit,
    }


def format_human(report: dict[str, Any]) -> str:
    """Format a parity report for human operators using only scrubbed report fields."""
    status_word = "OK" if report.get("ok") else "FAIL"
    warnings = report.get("warnings") or []
    if report.get("ok") and warnings:
        status_word = "WARN"
    providers = ",".join(_sanitize_diagnostic(p) for p in (report.get("providers") or ()))
    server_text = _sanitize_diagnostic(report.get("server_id"))
    lines = [f"ade-host-parity: {status_word} (server={server_text}, providers={providers})"]

    missing = report.get("missing") or []
    if missing:
        lines.append(f"  missing ({len(missing)}):")
        for code in missing:
            lines.append(f"    - [FAIL] {_sanitize_diagnostic(code)}")
    else:
        lines.append("  host checks: ok (0 missing)")

    pc = report.get("paseo_config")
    if isinstance(pc, dict):
        pc_status = _sanitize_diagnostic(pc.get("status", "unknown"))
        reason = f" ({_sanitize_diagnostic(pc['reason'])})" if pc.get("reason") else ""
        lines.append(f"  paseo config: {pc_status}{reason}")
        listener = pc.get("listener")
        if isinstance(listener, dict):
            addrs = []
            for row in listener.get("listeners") or ():
                if row.get("kind") == "unix":
                    addrs.append("unix-socket")
                elif row.get("host") and row.get("port"):
                    addrs.append(f"{_sanitize_diagnostic(row['host'])}:{_sanitize_diagnostic(row['port'])}")
            addr_text = f" ({', '.join(addrs)})" if addrs else ""
            lines.append(f"    listener: {_sanitize_diagnostic(listener.get('posture', 'unknown'))}{addr_text}")
        sid = pc.get("server_id")
        if isinstance(sid, dict) and (sid.get("configured") or sid.get("fleet_host")):
            parts = []
            if sid.get("value"):
                parts.append(_sanitize_diagnostic(sid["value"]))
            if sid.get("matches_expected") is True:
                parts.append("matches expected")
            elif sid.get("matches_expected") is False:
                parts.append("MISMATCH")
            if sid.get("fleet_host"):
                parts.append(f"fleet host={_sanitize_diagnostic(sid['fleet_host'])}")
            lines.append(f"    server_id: {', '.join(parts)}")
        wt = pc.get("worktrees")
        if isinstance(wt, dict) and wt.get("configured"):
            pr = wt.get("port_range")
            pr_text = f" {_sanitize_diagnostic(pr[0])}-{_sanitize_diagnostic(pr[1])}" if isinstance(pr, list) and len(pr) == 2 else ""
            lines.append(
                f"    worktrees.servicePorts: {_sanitize_diagnostic(wt.get('kind'))}{pr_text} "
                f"(count={_sanitize_diagnostic(wt.get('count', 0))})"
            )
        paired = pc.get("paired_hosts") or []
        if paired:
            labels = [_sanitize_diagnostic(p.get("name") or p.get("server_id") or "unnamed") for p in paired]
            lines.append(f"    paired_hosts: {len(paired)} ({', '.join(labels)})")
        prov = pc.get("providers")
        if isinstance(prov, dict) and prov.get("configured"):
            prov_ids = [_sanitize_diagnostic(p) for p in (prov.get("ids") or ())]
            lines.append(f"    providers: {len(prov_ids)} ({', '.join(prov_ids)})")
        plugs = pc.get("plugins")
        if isinstance(plugs, dict) and plugs.get("configured"):
            fp = plugs.get("ade_fingerprint")
            fp_text = f", ade_fingerprint={_sanitize_diagnostic(fp[:12])}" if _is_str(fp) else ""
            lines.append(
                f"    plugins: {_sanitize_diagnostic(plugs.get('count', 0))} "
                f"(ade={len(plugs.get('ade_ids') or ())}{fp_text})"
            )
        for finding in pc.get("findings") or ():
            sev = _sanitize_diagnostic(finding.get("severity", "info")).upper()
            lines.append(
                f"    [{sev}] {_sanitize_diagnostic(finding.get('section', 'config'))} "
                f"({_sanitize_diagnostic(finding.get('code'))}): {_sanitize_diagnostic(finding.get('message'))}"
            )
    return "\n".join(lines)


def validate_report(report, destination, providers, *, clock=time.time) -> str | None:
    """Return a transfer blocker for absent, stale, mismatched, or failed parity evidence."""
    if (not isinstance(report, dict) or not _is_int(report.get("schema")) or report["schema"] != SCHEMA
            or report.get("server_id") != destination):
        return "missing_or_mismatched_destination_parity_report"
    observed = report.get("observed_at")
    now = clock()
    if (not _is_int(observed)
            or (not _is_int(now) and not _is_float(now))
            or not math.isfinite(float(now))
            or not -30 <= now - observed <= MAX_REPORT_AGE):
        return "stale_destination_parity_report"
    covered = report.get("providers")
    if (not isinstance(covered, list) or any(p not in PROVIDERS for p in covered)
            or not set(providers) <= set(covered)):
        return "destination_parity_report_missing_providers"
    if report.get("ok") is not True or report.get("missing") != []:
        return "destination_parity_failed"
    return None


def check_destination(expected: str, providers, **kwargs) -> dict:
    """Bind evidence to the local daemon and its execution PATH on Linux."""
    env = {k: v for k, v in os.environ.items() if k != "PASEO_HOST"}
    rc, stdout, _ = _run_bounded_subprocess(
        ["paseo", "status", "--json"],
        env=env,
        timeout=8.0,
        max_bytes=MAX_SUBPROCESS_OUTPUT_BYTES,
    )
    if rc:
        raise ValueError("local Paseo status failed")
    daemon = _strict_json_loads(stdout, max_bytes=MAX_SUBPROCESS_OUTPUT_BYTES)
    if not isinstance(daemon, dict) or daemon.get("serverId") != expected:
        raise ValueError("local Paseo daemon does not match the expected server")
    path = None
    if sys.platform.startswith("linux"):
        pid = daemon.get("workerPid") or daemon.get("pid")
        if not _is_int(pid) or pid < 2:
            raise ValueError("cannot verify the Linux Paseo daemon's process")
        raw_env = _read_proc_environ(pid, expected_uid=os.getuid(), max_bytes=MAX_PROC_ENVIRON_BYTES)
        entries = raw_env.split(b"\0")
        path = next((os.fsdecode(entry[5:]) for entry in entries if entry.startswith(b"PATH=")), "")
        if not path or _has_ctrl_chars(path):
            raise ValueError("local Paseo daemon PATH is unavailable")
    return check(expected, providers, path=path, **kwargs)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expect-server", required=True, help="Expected local Paseo daemon serverId.")
    parser.add_argument("--provider", action="append", choices=PROVIDERS, help="Provider(s) to check (repeatable).")
    parser.add_argument("--instructions", type=Path, help="Shared instructions file path.")
    parser.add_argument("--claude-config-dir", action="append", type=Path, default=[],
                        help="Additional named Claude account config dir (repeatable).")
    parser.add_argument("--paseo-config", type=Path, default=None,
                        help="Optional path to Paseo config.json for read-only invariant audit (default: ~/.paseo/config.json).")
    parser.add_argument("--fleet-overlay", type=Path, default=None,
                        help="Optional path to fleet.toml overlay for serverId cross-check.")
    fmt = parser.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true", help="Emit JSON report (default).")
    fmt.add_argument("--human", action="store_true", help="Emit human-readable report instead of JSON.")
    args = parser.parse_args(argv)
    try:
        report = check_destination(
            args.expect_server,
            args.provider or PROVIDERS,
            instructions=args.instructions,
            claude_dirs=args.claude_config_dir,
            paseo_config=args.paseo_config,
            fleet_overlay=args.fleet_overlay,
        )
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        err_name = _sanitize_diagnostic(type(exc).__name__)
        print(f"ade-host-parity: destination check failed ({err_name})", file=sys.stderr)
        return 2
    if args.human:
        print(format_human(report))
    else:
        print(json.dumps(report))
    return 0 if report["ok"] else 2
