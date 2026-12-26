"""ade_client_wiring: observe-only check that every current agent TUI is wired.

Two checks per TUI, both report-only (standing order 11: no client config is
ever edited, no fix command is ever run; the fix is printed):

* MCP: each server in ``config/mcp-registry.toml`` x each client in its
  ``expected`` map (``user``, ``user-lazy``, ``on-demand``, ``denied``,
  ``absent``, ``project:<path>``). The client's config FILE is read for key
  names, command/args, enabled flag and URL only (``~/.claude.json`` user/project
  ``mcpServers`` + ``~/.claude/settings.json`` ``deniedMcpServers``;
  ``~/.codex/config.toml`` ``[mcp_servers.<id>]``; ``~/.cursor/mcp.json``
  ``mcpServers``; ``~/.hermes/config.yaml`` ``mcp_servers``). Never prints
  ``env``, ``headers``, ``http_headers`` or raw secret values. A TUI with no
  file-readable MCP config is ``unknown`` with the reason, never a failure.
  Host-scoped ``local-http`` servers (``hosts = [...]``) resolve the current
  host from an explicit ``host`` argument, then ``ADE_LOCAL_HOST`` (same
  override as ``bin/ade_lead_of.py``), then the short ``socket.gethostname()``.
* Skills: ``bin/skill-everywhere --check --all`` is run (it is read-only) and
  its per-TUI states are mapped to ok / missing / dangling / elsewhere.

The TUI roster is not listed here: it is the ``targets`` table inside
``bin/skill-everywhere`` (docs/skill-everywhere.md), the one place that knows
which TUIs are current. The MCP registry's ``expected`` keys must be a subset
of it.

Statuses: ok | warn | unknown | error. ``error`` = an unreadable registry or
client config, or exactly one of the registry / ``bin/skill-everywhere`` present.
"""
from __future__ import annotations

import errno
import ipaddress
import json
import math
import os
import pwd
import re
import secrets
import selectors
import shlex
import signal
import socket
import stat
import subprocess
import sys
import time
import tomllib
import unicodedata
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

try:  # PyYAML is only needed for Hermes' config.yaml
    import yaml
except ImportError:  # pragma: no cover - exercised by the unknown-reason test
    yaml = None

SKILL_SCRIPT = ("bin", "skill-everywhere")
SKILL_CHECK_TIMEOUT_S = 90
SKILL_ENV_OVERRIDES = ("SKILL_EVERYWHERE_ONLY", "SKILL_EVERYWHERE_NO_COPY", "SKILL_EVERYWHERE_ADE",
                       "SKILL_EVERYWHERE_PRIVATE", "SKILL_EVERYWHERE_SITE", "SKILL_EVERYWHERE_GROKBOT_NOTE")
# Also dropped when the caller pins HOME (fixtures): each one relocates a root the check reads.
SKILL_ENV_HOME_RELATIVE = ("OPS_ROOT", "CODEX_HOME", "HERMES_HOME")
MAX_STDERR_ROWS = 200  # distinct stderr lines kept; the rest are counted, not dropped silently
MAX_DETAIL_LINES = 12

SCHEMA_VERSION = 1
DEFAULT_LAZY_WRAPPER = "~/.local/libexec/ade/mcp-lazy"
DEFAULT_LAZY_IDLE_SECONDS = 600

# Hardening limits
MAX_CONFIG_BYTES = 16 * 1024 * 1024
MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 32_768
MAX_JSON_DIGITS = 4300
MAX_JSON_ESCAPES = 32_768
MAX_JSON_STRING_LEN = 1024 * 1024
MAX_JSON_EXP_DIGITS = 6

MAX_YAML_BYTES = 4 * 1024 * 1024
MAX_YAML_DEPTH = 64
MAX_YAML_NODES = 32_768
MAX_YAML_INT_DIGITS = 4300

MAX_SUBPROCESS_BYTES = 4 * 1024 * 1024
MAX_SUBPROCESS_BYTES_LIMIT = 32 * 1024 * 1024
MAX_TIMEOUT_S = 600.0
MAX_PORT = 65535

MAX_ID_LEN = 128
MAX_HOST_LEN = 253
MAX_URL_LEN = 2048
MAX_CMD_LEN = 1024
MAX_ARG_LEN = 1024
MAX_NUMERIC_TOKEN_LEN = 64
MAX_SCHEME_LEN = 32
MAX_PCT_ROUNDS = 4

_DIR_FSYNC_TOLERATED_ERRNOS = frozenset({
    errno.EINVAL,
    errno.EROFS,
    errno.ENOTSUP,
    errno.EOPNOTSUPP,
})
_MACOS_ROOT_ALIASES = frozenset({"var", "tmp", "etc"})
_BAD_UNICODE_CATS = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_JSON_SIMPLE_ESCAPES = frozenset({'"', "\\", "/", "b", "f", "n", "r", "t"})
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_ALLOWED_YAML_TAGS = frozenset({
    "tag:yaml.org,2002:null",
    "tag:yaml.org,2002:bool",
    "tag:yaml.org,2002:int",
    "tag:yaml.org,2002:float",
    "tag:yaml.org,2002:str",
    "tag:yaml.org,2002:seq",
    "tag:yaml.org,2002:map",
})
_YAML_BOOL_LITERALS = frozenset({"true", "false"})
_YAML_INT_BOOL_WORDS = frozenset({"true", "false", "yes", "no", "on", "off", "y", "n"})
_REDACTED = "[REDACTED]"
_REDACTED_PEM = "[REDACTED-PEM]"

_SENSITIVE_PARAM_EXACT = frozenset({
    "key", "api_key", "apikey", "token", "access_token", "id_token", "refresh_token",
    "auth", "auth_token", "authorization", "proxy_authorization", "bearer", "jwt",
    "secret", "client_secret", "private_key", "pass", "passwd", "password", "pwd",
    "sig", "signature", "credential", "credentials", "cookie", "session", "sess",
    "session_id", "sessionid", "sid", "jsessionid", "phpsessid", "aspsessionid",
    "cfid", "cftoken", "csrf", "xsrf", "nonce", "code", "oauth_token", "oauth_signature",
    "oauth_verifier", "pat", "sas", "sp", "se", "sv", "sr", "next", "redirect",
    "redirect_uri", "redirect_url", "return", "return_to", "return_url", "callback",
    "callback_url", "dest", "destination", "goto", "continue", "url", "target",
    "x_amz_signature", "x_amz_credential", "x_amz_security_token", "x_goog_signature",
    "x_goog_credential", "x_api_key", "private_token", "personal_access_token",
})
_SENSITIVE_PARAM_SUFFIXES = (
    "_token", "_secret", "_key", "_apikey", "_password", "_passwd", "_pwd",
    "_pass", "_sig", "_signature", "_credential", "_session", "_sessionid", "_sid",
    "_auth", "_cookie", "_pat", "_jwt", "_redirect", "_redirect_uri", "_redirect_url",
    "_callback", "_url",
)
_AUTH_MULTIPART_SCHEMES = frozenset({"digest", "hawk", "aws4-hmac-sha256"})
_URL_HARD_DELIMS = frozenset(" \t\r\n\"'<>(){}|`\\")
_BARE_HARD_DELIMS = frozenset(" \t\r\n\"'<>(){}|`\\")
_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+._-")
_PARAM_KEY_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._~%-")
_AUTH_KEY_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_ENCODED_MARKER_TOKENS = ("%2523", "%23", "%253f", "%3f")
_STRICT_FLOAT_RE = re.compile(r"[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]{1,3})?\Z")
_HOSTNAME_LABEL_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_ASCII_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")

SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
SAFE_HOST = re.compile(r"[a-z0-9][a-z0-9-]{0,62}\Z")
SAFE_URL = re.compile(r"https?://[A-Za-z0-9.:/_-]+\Z")
SAFE_CMD = re.compile(r"[A-Za-z0-9/_~.-][A-Za-z0-9/_~.-]*\Z")
SAFE_ARG = re.compile(r"[-A-Za-z0-9@~/_][A-Za-z0-9@._=:/~-]*\Z")  # one stdio argv word; no shell metacharacters
SAFE_AUTH_KEY = re.compile(r"[A-Za-z0-9_.:-]{1,64}\Z")
UNRESOLVED_HOSTS = frozenset({"local", "localhost"})
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
FORBIDDEN_SERVER_KEYS = frozenset({"env", "headers", "http_headers", "env_http_headers", "token", "api_key"})
ALLOWED_SERVER_KEYS = frozenset({
    "id", "transport", "url", "command", "args", "lazy_wrapper", "lazy_idle_seconds",
    "hosts", "owner", "state", "auth", "remote_auth", "capabilities", "expected",
    "doc", "risk", "notes", "on_demand", "instead", "footprint_label", "measured",
})
ALLOWED_AUTH_KEYS = frozenset({"kind", "keys", "store"})
ALLOWED_MEASURED_KEYS = frozenset({"footprint_mb", "measured_at", "usage_30d"})
LAZY_VALUE_FLAGS = frozenset({"--id", "--idle", "--cache-dir", "--start-timeout"})
LAZY_ID_RE = re.compile(r"[a-z0-9-]+\Z")

VALID_TRANSPORTS = frozenset({"stdio", "local-http", "remote-http", "injected"})
VALID_STATES = frozenset({"per-session", "per-repo", "shared-safe", "external-app"})
VALID_AUTH_KINDS = frozenset({"none", "oauth", "bearer", "header", "env", "dialog"})
VALID_AUTH_STORES = frozenset({
    "none", "sudo-secretspec", "client-oauth", "client-literal-pending-2c", "app-env", "paseo",
})
VALID_EXPECTED_EXACT = frozenset({"user", "user-lazy", "on-demand", "denied", "absent"})

CLAUDE_HTTP_TYPES = ("http", "streamable-http")  # alias accepted by Claude Code
CLAUDE_STDIO_TYPES = (None, "stdio")  # an entry without type is read as stdio
FILE_TUIS = frozenset({"claude", "codex", "cursor-agent", "hermes"})

# (kind, id, status, detail)
Row = tuple[str, str, str, str]
Runner = Callable[[list[str], dict[str, str]], "subprocess.CompletedProcess[str]"]

# TUIs whose MCP config is not a file this machine can read, and why.
NO_MCP_FILE = {
    "pi": "Pi MCP config (~/.pi/agent/mcp.json user, .pi/mcp.json project) is not read by doctor yet (2026-12-08)",
    "gemini": "Gemini / Antigravity MCP config is not checked by doctor here",
    "grokbot": "Grok Bot runs on its own Linux box; its MCP config is not on this machine",
}


class _StrictYamlError(ValueError):
    """Raised when YAML input fails strict parsing or policy checks."""


# -------------------------------------------- exact types & primitive guards

def _has_bad_unicode(text: str) -> bool:
    """True when text contains any Unicode Cc, Cf, Cs, Zl, or Zp character."""
    for ch in text:
        if unicodedata.category(ch) in _BAD_UNICODE_CATS:
            return True
    return False


def _split_lines_strict(text: str) -> list[str]:
    """Split on LF (or CRLF) only; never splits on CR, VT, FF, NEL, LS, or PS."""
    if type(text) is not str:
        raise ValueError("expected exact str")
    if not text:
        return []
    normalized = text.replace("\r\n", "\n")
    if normalized.endswith("\n"):
        normalized = normalized[:-1]
    return normalized.split("\n")


def _validate_timeout(timeout: Any, *, max_s: float = MAX_TIMEOUT_S) -> float:
    """Validate an exact positive finite int/float timeout (rejects bool/subclasses/NaN/inf/10**400)."""
    if type(timeout) is int:
        if timeout <= 0:
            raise ValueError("timeout must be > 0")
        try:
            fval = float(timeout)
        except OverflowError as e:
            raise ValueError("timeout is too large") from e
    elif type(timeout) is float:
        fval = timeout
    else:
        raise ValueError("timeout must be an exact int or float")
    if not math.isfinite(fval) or fval <= 0.0 or fval > max_s:
        raise ValueError("timeout must be a finite positive number within bounds")
    return fval


def _validate_port(port: Any) -> int:
    """Validate an exact integer TCP port in 1..65535."""
    if type(port) is not int or port < 1 or port > MAX_PORT:
        raise ValueError("port must be an exact int in 1..65535")
    return port


def _is_valid_hostname_str(host: str) -> bool:
    """True when host is a valid ASCII hostname or IPv4 address (no port/brackets/controls)."""
    if not host or len(host) > MAX_HOST_LEN or _has_bad_unicode(host):
        return False
    labels = host.split(".")
    return all(bool(_HOSTNAME_LABEL_RE.match(lb)) for lb in labels)


def _is_safe_host_or_hostport(hp: str) -> bool:
    """True when hp is a clean hostname, IPv4, or [IPv6] with optional valid numeric port."""
    if not hp or len(hp) > MAX_HOST_LEN + 8 or _has_bad_unicode(hp):
        return False
    if hp.startswith("["):
        close = hp.find("]")
        if close <= 1:
            return False
        ip_text = hp[1:close]
        try:
            ipaddress.IPv6Address(ip_text)
        except ValueError:
            return False
        rest = hp[close + 1:]
        if not rest:
            return True
        if not rest.startswith(":"):
            return False
        port_s = rest[1:]
        if not port_s or len(port_s) > 5 or not (port_s.isascii() and port_s.isdigit()):
            return False
        port_v = int(port_s, 10)
        return 1 <= port_v <= MAX_PORT
    if ":" in hp:
        host, port_s = hp.split(":", 1)
        if ":" in port_s or not port_s or len(port_s) > 5 or not (port_s.isascii() and port_s.isdigit()):
            return False
        port_v = int(port_s, 10)
        if port_v < 1 or port_v > MAX_PORT:
            return False
        return _is_valid_hostname_str(host)
    return _is_valid_hostname_str(hp)


def _validate_http_url(
    url: Any,
    *,
    require_https: bool = False,
    allow_query: bool = False,
    allow_fragment: bool = False,
    allow_userinfo: bool = False,
) -> str:
    """Validate an exact http(s) URL string with host/port/scheme/control guards."""
    if type(url) is not str:
        raise ValueError("URL must be an exact str")
    if not url or len(url) > MAX_URL_LEN or _has_bad_unicode(url):
        raise ValueError("URL is empty, oversized, or contains control characters")
    if not url.startswith(("http://", "https://")):
        raise ValueError("URL scheme must be http or https")
    if require_https and not url.startswith("https://"):
        raise ValueError("URL scheme must be https")
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("URL scheme must be http or https")
    if not allow_userinfo and (parsed.username is not None or parsed.password is not None):
        raise ValueError("URL must not contain credentials")
    if not allow_query and parsed.query:
        raise ValueError("URL must not contain a query string")
    if not allow_fragment and parsed.fragment:
        raise ValueError("URL must not contain a fragment")
    host = parsed.hostname
    if type(host) is not str or not host:
        raise ValueError("URL must include a hostname")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not _is_valid_hostname_str(host):
            raise ValueError("URL hostname is invalid") from None
    port = parsed.port
    if port is not None:
        _validate_port(port)
    return url


def _parse_strict_float_token(raw: str, *, allow_zero: bool) -> float:
    """Parse an exact ASCII decimal/exponent numeric token into a bounded finite float."""
    if type(raw) is not str or not raw or len(raw) > MAX_NUMERIC_TOKEN_LEN:
        raise ValueError("invalid numeric token")
    if not _STRICT_FLOAT_RE.match(raw):
        raise ValueError("invalid numeric token")
    try:
        val = float(raw)
    except (ValueError, OverflowError) as e:
        raise ValueError("invalid numeric token") from e
    if not math.isfinite(val):
        raise ValueError("non-finite numeric token")
    if allow_zero:
        if val < 0.0:
            raise ValueError("numeric token must be >= 0")
    elif val <= 0.0:
        raise ValueError("numeric token must be > 0")
    return val


def _validate_match_str(pattern: re.Pattern[str], val: Any, max_len: int) -> bool:
    return type(val) is str and len(val) <= max_len and not _has_bad_unicode(val) and bool(pattern.match(val))


# ------------------------------------ O(N) ANSI stripper & secret scrubber

def _skip_csi_sequence(text: str, start: int) -> int:
    """Advance past a 7-bit or C1 CSI sequence (handles unterminated/aborted CSI in O(len))."""
    n = len(text)
    j = start
    in_intermediates = False
    while j < n:
        code = ord(text[j])
        if 0x30 <= code <= 0x3F:
            if in_intermediates:
                return j
            j += 1
            continue
        if 0x20 <= code <= 0x2F:
            in_intermediates = True
            j += 1
            continue
        if 0x40 <= code <= 0x7E:
            return j + 1
        # Control char, ESC, C1, or invalid byte aborts the CSI sequence.
        return j
    return n


def _skip_control_string(text: str, start: int) -> int:
    """Advance past multiline OSC/DCS/SOS/PM/APC until BEL, ST (ESC \\ or 0x9C), aborting ESC, or EOF."""
    n = len(text)
    j = start
    while j < n:
        code = ord(text[j])
        if code == 0x07 or code == 0x9C:
            return j + 1
        if code == 0x1B:
            if j + 1 < n and text[j + 1] == "\\":
                return j + 2
            return j
        j += 1
    return n


def _strip_ansi_and_controls(text: str, *, preserve_newlines: bool = True, preserve_tabs: bool = False) -> str:
    """Manual single-pass O(N) ECMA-48 ANSI and Unicode control/format stripper."""
    if type(text) is not str or not text:
        return ""
    if text.isascii() and _ASCII_CTRL_RE.search(text) is None:
        if (preserve_newlines or "\n" not in text) and (preserve_tabs or "\t" not in text):
            return text
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        code = ord(ch)
        if code == 0x1B:
            if i + 1 >= n:
                break
            nxt = text[i + 1]
            nc = ord(nxt)
            if nxt == "[":
                i = _skip_csi_sequence(text, i + 2)
                continue
            if nxt in ("]", "P", "X", "^", "_"):
                i = _skip_control_string(text, i + 2)
                continue
            if nxt == "/":
                # Preserve '/def' on ESC '/' 'def' instead of swallowing '/d'.
                i += 1
                continue
            if nxt in ("(", ")", "*", "+", "-", ".", "%", "#"):
                if i + 2 < n and 0x30 <= ord(text[i + 2]) <= 0x7E:
                    i += 3
                else:
                    i += 2
                continue
            if 0x30 <= nc <= 0x7E:
                i += 2
                continue
            i += 1
            continue
        if code == 0x9B:
            i = _skip_csi_sequence(text, i + 1)
            continue
        if code in (0x90, 0x98, 0x9D, 0x9E, 0x9F):
            i = _skip_control_string(text, i + 1)
            continue
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            if ch == "\n" and preserve_newlines:
                out.append(ch)
            elif ch == "\t" and preserve_tabs:
                out.append(ch)
            i += 1
            continue
        if code >= 0x80 and unicodedata.category(ch) in _BAD_UNICODE_CATS:
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _scrub_pem_blocks(text: str) -> str:
    """Single-pass O(N) scrubber for PEM blocks and bare '-----BEGIN ' headers."""
    marker = "-----BEGIN "
    end_marker = "-----END "
    pos = 0
    idx = text.find(marker, pos)
    if idx == -1:
        return text
    out: list[str] = []
    n = len(text)
    cached_end = -2  # -2 = uncomputed, -1 = none left
    while idx != -1:
        out.append(text[pos:idx])
        if cached_end != -1 and (cached_end == -2 or cached_end < idx):
            cached_end = text.find(end_marker, idx + len(marker))
        if cached_end == -1:
            out.append(_REDACTED_PEM)
            return "".join(out)
        end_dash = text.find("-----", cached_end + len(end_marker))
        out.append(_REDACTED_PEM)
        if end_dash == -1:
            return "".join(out)
        pos = end_dash + 5
        if pos >= n:
            return "".join(out)
        idx = text.find(marker, pos)
    out.append(text[pos:])
    return "".join(out)


def _consume_quoted_token(text: str, start: int) -> int:
    """Advance past a single- or double-quoted token respecting backslash escapes."""
    n = len(text)
    quote = text[start]
    j = start + 1
    while j < n:
        ch = text[j]
        if ch == "\\" and j + 1 < n:
            j += 2
            continue
        if ch == quote:
            return j + 1
        j += 1
    return n


def _consume_escaped_quoted_token(text: str, start: int) -> int:
    """Advance past a backslash-quoted token (\\\"...\\\" or \\'...\\') respecting escapes."""
    n = len(text)
    quote = text[start + 1]
    j = start + 2
    while j < n:
        if text[j] == "\\":
            bs_end = j
            while bs_end < n and text[bs_end] == "\\":
                bs_end += 1
            if bs_end < n and text[bs_end] == quote:
                bs_count = bs_end - j
                if bs_count % 4 == 1:
                    return bs_end + 1
                j = bs_end + 1
                continue
            j = bs_end
            continue
        j += 1
    return n


def _is_header_token(text: str, start: int, end: int) -> bool:
    """True when text[start:end] is an unquoted HTTP-style header label ending with ':'."""
    if end - start < 2 or text[start] in ('"', "'") or text[end - 1] != ":":
        return False
    return all(ch in _AUTH_KEY_CHARS for ch in text[start:end - 1])


def _consume_auth_atom(text: str, start: int, *, stop_on_space: bool = True) -> int:
    """Advance past one auth header value atom (quoted with escapes, marker, or unquoted)."""
    n = len(text)
    if start >= n:
        return n
    if text[start] in ('"', "'"):
        return _consume_quoted_token(text, start)
    if start + 1 < n and text[start] == "\\" and text[start + 1] in ('"', "'"):
        return _consume_escaped_quoted_token(text, start)
    j = start
    if text.startswith(_REDACTED, start):
        j = start + len(_REDACTED)
    elif text.startswith(_REDACTED_PEM, start):
        j = start + len(_REDACTED_PEM)
    while j < n:
        ch = text[j]
        if ch == "\\" and j + 1 < n and text[j + 1] in ('"', "'", "\\"):
            j += 2
            continue
        if ch in ("\n", "\r", ",", ";", "}", "]", ")"):
            break
        if stop_on_space and ch in (" ", "\t"):
            break
        j += 1
    return j


def _looks_like_kv_param(text: str, start: int) -> bool:
    """O(1)-bounded check for '<param>=' at start (used for multi-part Digest/Hawk/AWS4 headers)."""
    n = len(text)
    j = start
    limit = min(n, start + 33)
    while j < limit and text[j] in _AUTH_KEY_CHARS:
        j += 1
    return j > start and j < n and text[j] == "="


def _consume_auth_header_value(text: str, start: int) -> int:
    """Consume single, 3-char, Bearer/Basic/custom, quoted/escaped, or multi-part auth values."""
    n = len(text)
    j = start
    while j < n:
        tok1_start = j
        tok1_end = _consume_auth_atom(text, j)
        tok1 = text[j:tok1_end]
        tok1_low = tok1.lower()
        j = tok1_end
        k = j
        while k < n and text[k] in (" ", "\t"):
            k += 1
        if tok1 in (_REDACTED, _REDACTED_PEM):
            if k < n and text[k] not in ("\n", "\r", ",", ";", "}", "]", ")"):
                next_end = _consume_auth_atom(text, k)
                if not _is_header_token(text, k, next_end):
                    j = k
                    continue
            return j
        tok1_is_kv = _looks_like_kv_param(text, tok1_start)
        if tok1_low in _AUTH_MULTIPART_SCHEMES or tok1_is_kv or _looks_like_kv_param(text, k):
            # Consume space-separated first k=v and subsequent comma-separated k=v params.
            j = tok1_start if tok1_is_kv else k
            while j < n:
                if not _looks_like_kv_param(text, j):
                    if j == k:
                        j = _consume_auth_atom(text, j)
                    else:
                        break
                else:
                    eq = text.find("=", j)
                    j = eq + 1
                    if j < n and text[j] in ('"', "'"):
                        j = _consume_quoted_token(text, j)
                    else:
                        j = _consume_auth_atom(text, j, stop_on_space=True)
                m = j
                while m < n and text[m] in (" ", "\t"):
                    m += 1
                if m < n and text[m] == ",":
                    m2 = m + 1
                    while m2 < n and text[m2] in (" ", "\t"):
                        m2 += 1
                    if _looks_like_kv_param(text, m2):
                        j = m2
                        continue
                break
            return j
        if k > j and k < n and text[k] not in ("\n", "\r", ",", ";", "}", "]", ")"):
            # Check whether the next word is actually another 'Header:' rather than a credential token.
            next_end = _consume_auth_atom(text, k)
            if not _is_header_token(text, k, next_end):
                next_tok = text[k:next_end]
                j = next_end
                if next_tok in (_REDACTED, _REDACTED_PEM):
                    k2 = j
                    while k2 < n and text[k2] in (" ", "\t"):
                        k2 += 1
                    if k2 < n and text[k2] not in ("\n", "\r", ",", ";", "}", "]", ")"):
                        after_end = _consume_auth_atom(text, k2)
                        if not _is_header_token(text, k2, after_end):
                            j = k2
                            continue
        return j
    return j


def _scrub_auth_headers(text: str) -> str:
    """Single-pass O(N) scrubber for Authorization: and Proxy-Authorization: headers."""
    needle = "authorization"
    low = text.lower()
    pos = 0
    idx = low.find(needle, pos)
    if idx == -1:
        return text
    n = len(text)
    out: list[str] = []
    while idx != -1:
        hdr_start = idx - 6 if idx >= 6 and low[idx - 6:idx] == "proxy-" else idx
        if hdr_start > 0 and low[hdr_start - 1] in _AUTH_KEY_CHARS:
            # Reject suffixes like 'Unauthorized:'.
            pos_next = idx + len(needle)
            idx = low.find(needle, pos_next)
            continue
        c = idx + len(needle)
        if c < n and text[c] in ('"', "'"):
            c += 1
        elif c + 1 < n and text[c] == "\\" and text[c + 1] in ('"', "'"):
            c += 2
        while c < n and text[c] in (" ", "\t"):
            c += 1
        if c >= n or text[c] != ":":
            pos_next = c if c > idx + len(needle) else idx + len(needle)
            idx = low.find(needle, pos_next)
            continue
        val_start = c + 1
        out.append(text[pos:val_start])
        v = val_start
        while v < n and text[v] in (" ", "\t"):
            v += 1
        out.append(text[val_start:v])
        if text.startswith(_REDACTED, v):
            after = v + len(_REDACTED)
            ws_end = after
            while ws_end < n and text[ws_end] in (" ", "\t"):
                ws_end += 1
            if ws_end >= n or text[ws_end] in ("\n", "\r", ",", ";", "}", "]", ")"):
                out.append(_REDACTED)
                pos = after
                idx = low.find(needle, pos)
                continue
            if ws_end > after:
                next_end = _consume_auth_atom(text, ws_end)
                if _is_header_token(text, ws_end, next_end):
                    out.append(_REDACTED)
                    pos = after
                    idx = low.find(needle, pos)
                    continue
        val_end = _consume_auth_header_value(text, v)
        out.append(_REDACTED)
        pos = val_end
        idx = low.find(needle, pos)
    out.append(text[pos:])
    return "".join(out)


def _unquote_bounded(text: str, rounds: int = MAX_PCT_ROUNDS) -> str:
    """Bounded percent-unquoting (max 4 rounds); returns immediately when no '%' remains."""
    cur = text
    for _ in range(rounds):
        if "%" not in cur:
            break
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _is_sensitive_param_name(raw_key: str) -> bool:
    if not raw_key:
        return False
    decoded = _unquote_bounded(raw_key, MAX_PCT_ROUNDS) if "%" in raw_key else raw_key
    norm = decoded.strip().lower().replace("-", "_").replace(".", "_")
    if norm in _SENSITIVE_PARAM_EXACT:
        return True
    return norm.endswith(_SENSITIVE_PARAM_SUFFIXES)


def _find_scheme_starts(text: str) -> list[int]:
    """Single-pass O(N) discovery of '<scheme>://' start indices (including '_' in scheme)."""
    starts: list[int] = []
    pos = 0
    while True:
        idx = text.find("://", pos)
        if idx == -1:
            break
        s = idx
        min_s = max(0, idx - MAX_SCHEME_LEN)
        while s > min_s and text[s - 1] in _SCHEME_CHARS:
            s -= 1
        if s < idx and text[s].isascii() and text[s].isalpha():
            starts.append(s)
        pos = idx + 3
    return starts


def _find_last_at_info(segment: str) -> tuple[int, int]:
    """Return (last_at_index, last_non_slash_at_index) in segment in one O(len) pass."""
    last_at = -1
    last_ns = -1
    idx = segment.find("@", 0)
    while idx != -1:
        last_at = idx
        if idx > 0 and segment[idx - 1] != "/":
            last_ns = idx
        idx = segment.find("@", idx + 1)
    return last_at, last_ns


def _scrub_matrix_params(path: str) -> str:
    """Scrub ';name=val' matrix parameters in a URL or path segment in O(len)."""
    semi = path.find(";", 0)
    if semi == -1:
        return path
    n = len(path)
    out: list[str] = []
    pos = 0
    while semi != -1:
        out.append(path[pos:semi + 1])
        k_start = semi + 1
        k = k_start
        while k < n and path[k] in _PARAM_KEY_CHARS:
            k += 1
        if k > k_start and k < n and path[k] == "=":
            out.append(path[k_start:k + 1])
            v_start = k + 1
            v_end = v_start
            while v_end < n and path[v_end] not in (";", "/", "?", "#", "&", ","):
                v_end += 1
            out.append(_REDACTED)
            pos = v_end
            semi = path.find(";", pos)
        else:
            pos = semi + 1
            semi = path.find(";", pos)
    out.append(path[pos:])
    return "".join(out)


def _scrub_encoded_markers(seg: str, *, allow_unquote: bool) -> str:
    """Scrub percent-encoded markers such as %2523...%253D when present in a segment."""
    if not allow_unquote or "%" not in seg:
        return seg
    if seg == _REDACTED:
        return seg
    unq = _unquote_bounded(seg, MAX_PCT_ROUNDS)
    if unq == seg:
        return seg
    scrubbed_unq = _scrub_text_no_pem_auth(unq, allow_unquote=False)
    if scrubbed_unq == unq:
        return seg
    low = seg.lower()
    cut = -1
    for tok in _ENCODED_MARKER_TOKENS:
        found = low.find(tok)
        if found != -1 and (cut == -1 or found < cut):
            cut = found
    if cut != -1:
        prefix = seg[:cut]
        if prefix.endswith(_REDACTED):
            return prefix
        return prefix + _REDACTED
    return _REDACTED


def _scrub_qf_suffix(suffix: str, *, allow_unquote: bool) -> str:
    """Scrub sensitive query/fragment parameters in a '?...' or '#...' suffix in O(len)."""
    if not suffix:
        return suffix
    n = len(suffix)
    out: list[str] = []
    i = 0
    while i < n:
        ch = suffix[i]
        if ch in ("?", "#", "&", ";", ","):
            out.append(ch)
            i += 1
            continue
        # Scan up to next separator.
        j = i
        while j < n and suffix[j] not in ("?", "#", "&", ";", ","):
            j += 1
        pair = suffix[i:j]
        eq = pair.find("=")
        if eq > 0 and pair[eq + 1:].startswith("//"):
            # Keep ',' / ';' inside a scheme-relative authority (e.g. '//u:p,1@host/p'
            # or '//u:p,a=b@host/p') instead of splitting the credential across segments.
            saw_slash = "/" in pair[eq + 3:]
            while j < n and suffix[j] in (",", ";"):
                k = j + 1
                while k < n and suffix[k] not in ("?", "#", "&", ";", ","):
                    k += 1
                seg = suffix[j + 1:k]
                if "=" in seg:
                    at_pos = seg.find("@")
                    slash_pos = seg.find("/")
                    if saw_slash or at_pos == -1 or (slash_pos != -1 and slash_pos < at_pos):
                        break
                if not saw_slash and "/" in seg:
                    saw_slash = True
                j = k
            pair = suffix[i:j]
        if eq > 0:
            key = pair[:eq]
            val = pair[eq + 1:]
            if _is_sensitive_param_name(key):
                out.append(key + "=" + _REDACTED)
            elif val.startswith("//"):
                out.append(key + "=" + _scrub_single_url("http:" + val, allow_unquote=allow_unquote)[5:])
            else:
                out.append(key + "=" + _scrub_encoded_markers(val, allow_unquote=allow_unquote))
        else:
            out.append(_scrub_encoded_markers(pair, allow_unquote=allow_unquote))
        i = j
    return "".join(out)


def _scrub_bare_token_body(tok: str, *, allow_unquote: bool) -> str:
    """Scrub authority, matrix, query/fragment, and bare sensitive k=v in a non-scheme token."""
    if not tok:
        return tok
    q_idx = tok.find("?")
    h_idx = tok.find("#")
    if q_idx == -1:
        qf_idx = h_idx
    elif h_idx == -1:
        qf_idx = q_idx
    else:
        qf_idx = min(q_idx, h_idx)
    head = tok if qf_idx == -1 else tok[:qf_idx]
    tail = "" if qf_idx == -1 else tok[qf_idx:]

    # Authority / @ handling in head.
    if "@" in head:
        # Split comma-separated bare addresses only when left side already contains '@'.
        if "," in head:
            parts = head.split(",")
            merged: list[str] = []
            cur = parts[0]
            for part in parts[1:]:
                if "@" in cur:
                    merged.append(cur)
                    cur = part
                else:
                    cur = cur + "," + part
            merged.append(cur)
            if len(merged) > 1:
                head = ",".join(_scrub_bare_token_body(p, allow_unquote=allow_unquote) for p in merged)
                return head + _scrub_qf_suffix(tail, allow_unquote=allow_unquote)
        last_at, last_ns = _find_last_at_info(head)
        if last_ns != -1:
            head = _REDACTED + head[last_ns:]
            slash = head.find("/", len(_REDACTED) + 1)
            if slash != -1:
                head = head[:slash] + _scrub_matrix_params(head[slash:])
        elif last_at == 0:
            # Bare '@alice/repo' handle: preserve.
            pass
        elif last_at > 0:
            # Slash immediately before '@': preserve safe host[:port]/@user, redact creds/malformed.
            before_slash = head[:last_at - 1]
            host_part = before_slash.split("/", 1)[0]
            if not _is_safe_host_or_hostport(host_part):
                head = _REDACTED + _scrub_matrix_params(head[last_at:])
        if "@" not in head[:len(_REDACTED) + 1]:
            head = _scrub_matrix_params(head)
    else:
        head = _scrub_matrix_params(head)

    # Check bare k=v pairs in head (separated by ',', ';', '&').
    if "=" in head:
        head = _scrub_qf_suffix(head, allow_unquote=allow_unquote)
    elif allow_unquote and "%" in head:
        head = _scrub_encoded_markers(head, allow_unquote=True)

    if tail:
        tail = _scrub_qf_suffix(tail, allow_unquote=allow_unquote)
    return head + tail


def _scrub_bare_segment(seg: str, *, allow_unquote: bool) -> str:
    """Scrub a text segment containing no '<scheme>://' URLs in strictly O(len) time."""
    if not seg:
        return seg
    n = len(seg)
    out: list[str] = []
    i = 0
    while i < n:
        if seg[i] in _BARE_HARD_DELIMS:
            j = i + 1
            while j < n and seg[j] in _BARE_HARD_DELIMS:
                j += 1
            out.append(seg[i:j])
            i = j
            continue
        j = i + 1
        while j < n and seg[j] not in _BARE_HARD_DELIMS:
            j += 1
        tok = seg[i:j]
        # Strip leading/trailing '[' / ']' only when not an IPv6 bracketed host.
        lead = ""
        trail = ""
        if (
            tok.startswith("[")
            and not tok.startswith("[::")
            and not tok.startswith(_REDACTED)
            and not tok.startswith(_REDACTED_PEM)
            and ":" not in tok[:tok.find("]") if "]" in tok else 0]
        ):
            lead = "["
            tok = tok[1:]
        if tok.endswith("]") and tok != _REDACTED and not tok.endswith(_REDACTED):
            if "[" not in tok:
                trail = "]"
                tok = tok[:-1]
        out.append(lead + _scrub_bare_token_body(tok, allow_unquote=allow_unquote) + trail)
        i = j
    return "".join(out)


def _ends_with_sensitive_assign(seg: str) -> bool:
    """True when seg ends with a sensitive bare/query assignment like '?next=' or 'redirect='."""
    if not seg.endswith("="):
        return False
    k_end = len(seg) - 1
    k = k_end
    min_k = max(0, k_end - 64)
    while k > min_k and seg[k - 1] in _PARAM_KEY_CHARS:
        k -= 1
    if k == k_end:
        return False
    if k > 0 and seg[k - 1] not in ("?", "#", "&", ";", ",", " ", "\t", "\n", "\r", '"', "'", "("):
        return False
    return _is_sensitive_param_name(seg[k:k_end])


def _scrub_single_url(url: str, *, allow_unquote: bool) -> str:
    """Scrub authority, past-'/' '@', matrix params, query/fragment, and encoded markers in one URL."""
    colon = url.find("://")
    if colon == -1:
        return _scrub_bare_token_body(url, allow_unquote=allow_unquote)
    scheme = url[:colon + 3]
    rest = url[colon + 3:]
    q_idx = rest.find("?")
    h_idx = rest.find("#")
    if q_idx == -1:
        qf_idx = h_idx
    elif h_idx == -1:
        qf_idx = q_idx
    else:
        qf_idx = min(q_idx, h_idx)
    auth_path = rest if qf_idx == -1 else rest[:qf_idx]
    qf_suffix = "" if qf_idx == -1 else rest[qf_idx:]

    last_at, last_ns = _find_last_at_info(auth_path)
    if last_ns != -1:
        after_at = auth_path[last_ns:]
        slash = after_at.find("/", 1)
        if slash != -1:
            after_at = after_at[:slash] + _scrub_matrix_params(after_at[slash:])
        if allow_unquote and "%" in after_at:
            after_at = _scrub_encoded_markers(after_at, allow_unquote=True)
        auth_path = _REDACTED + after_at
    elif last_at == 0:
        auth_path = _REDACTED + _scrub_matrix_params(auth_path)
        if allow_unquote and "%" in auth_path:
            auth_path = auth_path[:len(_REDACTED)] + _scrub_encoded_markers(auth_path[len(_REDACTED):], allow_unquote=True)
    elif last_at > 0:
        before_slash = auth_path[:last_at - 1]
        host_part = before_slash.split("/", 1)[0]
        if _is_safe_host_or_hostport(host_part):
            after_at = auth_path[last_at:]
            if allow_unquote and "%" in after_at:
                after_at = _scrub_encoded_markers(after_at, allow_unquote=True)
            auth_path = _scrub_matrix_params(auth_path[:last_at]) + _scrub_matrix_params(after_at)
        else:
            after_at = auth_path[last_at:]
            if allow_unquote and "%" in after_at:
                after_at = _scrub_encoded_markers(after_at, allow_unquote=True)
            auth_path = _REDACTED + _scrub_matrix_params(after_at)
    else:
        auth_path = _scrub_matrix_params(auth_path)
        if allow_unquote and "%" in auth_path:
            auth_path = _scrub_encoded_markers(auth_path, allow_unquote=True)

    if qf_suffix:
        qf_suffix = _scrub_qf_suffix(qf_suffix, allow_unquote=allow_unquote)
    return scheme + auth_path + qf_suffix


def _scrub_text_no_pem_auth(text: str, *, allow_unquote: bool = True) -> str:
    """Single-pass O(N) URL/authority/matrix/query-fragment scrubber using precomputed scheme offsets."""
    scheme_starts = _find_scheme_starts(text)
    if not scheme_starts:
        return _scrub_bare_segment(text, allow_unquote=allow_unquote)
    n = len(text)
    out: list[str] = []
    pos = 0
    k = 0
    num_schemes = len(scheme_starts)
    prev_sensitive_assign = False
    while k < num_schemes:
        u = scheme_starts[k]
        if u < pos:
            k += 1
            continue
        gap = text[pos:u]
        suppress_url_val = prev_sensitive_assign or _ends_with_sensitive_assign(gap)
        prev_sensitive_assign = False
        if gap:
            out.append(_scrub_bare_segment(gap, allow_unquote=allow_unquote))
        if suppress_url_val:
            # Redact entire sensitive URL value (e.g. next=https://u:p@evil.test/x) up to '&'/delim.
            v_end = u
            while v_end < n and text[v_end] not in _URL_HARD_DELIMS and text[v_end] not in ("&", ",", ";"):
                v_end += 1
            if not out or not out[-1].endswith(_REDACTED):
                out.append(_REDACTED)
            pos = v_end
            k += 1
            while k < num_schemes and scheme_starts[k] < pos:
                k += 1
            continue
        next_u = scheme_starts[k + 1] if k + 1 < num_schemes else n
        seg_end = next_u
        trailing_sep = ""
        if seg_end > u and text[seg_end - 1] in (",", ";"):
            seg_end -= 1
            trailing_sep = text[seg_end:next_u]
        # Find end of URL within [u, seg_end).
        url_end = u
        while url_end < seg_end and text[url_end] not in _URL_HARD_DELIMS:
            url_end += 1
        # If there is whitespace right after a trailing ',' or ';', keep that punctuation outside.
        u_raw_end = url_end
        if url_end < seg_end and u_raw_end > u and text[u_raw_end - 1] in (",", ";"):
            u_raw_end -= 1
        if not trailing_sep and url_end == seg_end and seg_end == next_u and next_u < n:
            if _ends_with_sensitive_assign(text[u:u_raw_end]):
                prev_sensitive_assign = True
        out.append(_scrub_single_url(text[u:u_raw_end], allow_unquote=allow_unquote))
        if u_raw_end < url_end:
            out.append(text[u_raw_end:url_end])
        if url_end < seg_end:
            out.append(_scrub_bare_segment(text[url_end:seg_end], allow_unquote=allow_unquote))
        if trailing_sep:
            out.append(trailing_sep)
        pos = next_u
        k += 1
    if pos < n:
        out.append(_scrub_bare_segment(text[pos:], allow_unquote=allow_unquote))
    return "".join(out)


def _sanitize_text(text: Any, *, preserve_newlines: bool = True) -> str:
    """Complete O(N) idempotent ANSI/control + PEM + auth + URL/secret sanitizer."""
    if type(text) is not str:
        return "<non-string>"
    if not text:
        return ""
    cleaned = _strip_ansi_and_controls(text, preserve_newlines=True, preserve_tabs=False)
    cleaned = _scrub_pem_blocks(cleaned)
    cleaned = _scrub_auth_headers(cleaned)
    cleaned = _scrub_text_no_pem_auth(cleaned, allow_unquote=True)
    if not preserve_newlines:
        cleaned = cleaned.replace("\n", " ").strip()
    return cleaned


# ------------------------------------- dir_fd file I/O, atomic writes & env

def _fsync_dir_fd(dir_fd: int) -> None:
    """fsync a directory fd, tolerating filesystems that reject directory fsync."""
    try:
        os.fsync(dir_fd)
    except OSError as e:
        if e.errno not in _DIR_FSYNC_TOLERATED_ERRNOS:
            raise


def _verify_macos_alias_dir(fd: int, *, allow_sticky_tmp: bool) -> None:
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode):
        raise OSError(errno.ENOTDIR, "macOS root alias target is not a directory")
    if st.st_uid != 0:
        raise OSError(errno.EPERM, "macOS root alias target must be owned by root")
    mode = stat.S_IMODE(st.st_mode)
    if allow_sticky_tmp:
        if mode != 0o1777 and (mode & 0o022) != 0:
            raise OSError(errno.EPERM, "unsafe permissions on private/tmp")
    elif (mode & 0o022) != 0:
        raise OSError(errno.EPERM, "macOS root alias directory must not be group/other writable")


def _open_macos_root_alias(root_fd: int, part: str) -> int:
    """Safely traverse macOS root symlinks /var, /tmp, /etc without clearing O_NOFOLLOW."""
    if sys.platform != "darwin" or part not in _MACOS_ROOT_ALIASES:
        raise OSError(errno.ELOOP, f"symlink traversal refused for /{part}")
    lst = os.lstat(part, dir_fd=root_fd)
    if not stat.S_ISLNK(lst.st_mode):
        raise OSError(errno.ELOOP, f"expected root alias symlink for /{part}")
    if lst.st_uid != 0:
        raise OSError(errno.EPERM, f"root alias /{part} must be owned by root")
    target = os.readlink(part, dir_fd=root_fd)
    if type(target) is not str or target not in (f"private/{part}", f"/private/{part}"):
        raise OSError(errno.EPERM, f"unexpected root alias target for /{part}")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    private_fd = os.open("private", dir_flags, dir_fd=root_fd)
    try:
        _verify_macos_alias_dir(private_fd, allow_sticky_tmp=False)
        target_fd = os.open(part, dir_flags, dir_fd=private_fd)
    except BaseException:
        os.close(private_fd)
        raise
    os.close(private_fd)
    try:
        _verify_macos_alias_dir(target_fd, allow_sticky_tmp=(part == "tmp"))
    except BaseException:
        os.close(target_fd)
        raise
    return target_fd


def _open_parent_dir_fd(path: Path, *, sync_dirs: bool = False) -> tuple[int, str]:
    """Walk path components from '/' via dir_fd + O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC."""
    raw_str = os.fspath(path)
    if type(raw_str) is not str or not raw_str or "\x00" in raw_str or _has_bad_unicode(raw_str):
        raise ValueError("invalid filesystem path")
    if not os.path.isabs(raw_str):
        cwd = os.getcwd()
        if type(cwd) is not str or not os.path.isabs(cwd) or _has_bad_unicode(cwd):
            raise ValueError("invalid working directory")
        raw_str = os.path.join(cwd, raw_str)
    parts = [p for p in raw_str.split("/") if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        raise ValueError("path must be non-empty and must not contain '..'")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    cur_fd = os.open("/", dir_flags)
    try:
        if sync_dirs:
            _fsync_dir_fd(cur_fd)
        for idx, part in enumerate(parts[:-1]):
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as e:
                if e.errno == errno.ELOOP and idx == 0 and sys.platform == "darwin" and part in _MACOS_ROOT_ALIASES:
                    next_fd = _open_macos_root_alias(cur_fd, part)
                else:
                    raise
            os.close(cur_fd)
            cur_fd = next_fd
            if sync_dirs:
                _fsync_dir_fd(cur_fd)
    except BaseException:
        os.close(cur_fd)
        raise
    return cur_fd, parts[-1]


def _read_text_nofollow(
    path: Path,
    *,
    max_bytes: int = MAX_CONFIG_BYTES,
    missing_ok: bool = True,
) -> str | None:
    """Read a regular UTF-8 file via dir_fd + O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC with byte cap."""
    if type(max_bytes) is not int or max_bytes < 1:
        raise ValueError("max_bytes must be a positive exact int")
    try:
        dir_fd, leaf = _open_parent_dir_fd(path, sync_dirs=False)
    except (FileNotFoundError, NotADirectoryError):
        if missing_ok:
            return None
        raise
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    fd = -1
    try:
        try:
            fd = os.open(leaf, file_flags, dir_fd=dir_fd)
        except FileNotFoundError:
            if missing_ok:
                return None
            raise
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "path is not a regular file")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} byte limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = max_bytes - total + 1
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"file exceeds {max_bytes} byte limit")
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8")
    finally:
        if fd != -1:
            os.close(fd)
        os.close(dir_fd)


def _exists_regular_nofollow(path: Path) -> bool:
    """True when path resolves (without following symlinks) to a regular file; absent -> False."""
    try:
        dir_fd, leaf = _open_parent_dir_fd(path, sync_dirs=False)
    except (FileNotFoundError, NotADirectoryError):
        return False
    try:
        st = os.lstat(leaf, dir_fd=dir_fd)
    except FileNotFoundError:
        return False
    finally:
        os.close(dir_fd)
    return stat.S_ISREG(st.st_mode)


def _atomic_write_bytes(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    """Atomic dir_fd-pinned write (0o600, O_CREAT|O_EXCL|O_NOFOLLOW, fstat/lstat verify, fsync)."""
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    if type(mode) is not int or mode != 0o600:
        raise ValueError("atomic write mode must be exact 0o600")
    dir_fd, leaf = _open_parent_dir_fd(path, sync_dirs=True)
    if not leaf or leaf in (".", "..") or "/" in leaf:
        os.close(dir_fd)
        raise ValueError("invalid target filename")
    tmp_name = f".{leaf}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
    tmp_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = -1
    created_dev = -1
    created_ino = -1
    replaced = False
    try:
        fd = os.open(tmp_name, tmp_flags, 0o600, dir_fd=dir_fd)
        created_st = os.fstat(fd)
        if not stat.S_ISREG(created_st.st_mode):
            raise OSError(errno.EINVAL, "temp file is not a regular file")
        created_dev = created_st.st_dev
        created_ino = created_st.st_ino
        link_st = os.lstat(tmp_name, dir_fd=dir_fd)
        if not stat.S_ISREG(link_st.st_mode) or link_st.st_dev != created_dev or link_st.st_ino != created_ino:
            raise OSError(errno.EPERM, "temp file identity mismatch")
        view = memoryview(data)
        written = 0
        total = len(view)
        while written < total:
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(errno.EIO, "short write returned zero bytes")
            written += n
        os.fchmod(fd, 0o600)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, leaf, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        _fsync_dir_fd(dir_fd)
    finally:
        if fd != -1:
            os.close(fd)
        if not replaced and created_ino != -1:
            try:
                cur_st = os.lstat(tmp_name, dir_fd=dir_fd)
                if cur_st.st_dev == created_dev and cur_st.st_ino == created_ino:
                    os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)


def _atomic_write_text(path: Path, text: str, *, mode: int = 0o600) -> None:
    if type(text) is not str:
        raise ValueError("text must be exact str")
    _atomic_write_bytes(path, text.encode("utf-8"), mode=mode)


def _validate_abs_dir_str(raw: Any, label: str) -> str:
    if type(raw) is not str or not raw:
        raise ValueError(f"{label} must be a non-empty exact str")
    if _has_bad_unicode(raw):
        raise ValueError(f"{label} contains disallowed Unicode control/format characters")
    if not os.path.isabs(raw):
        raise ValueError(f"{label} must be an absolute path")
    if ".." in raw.split("/"):
        raise ValueError(f"{label} must not contain '..'")
    return raw


def _resolve_env_home(env: Mapping[str, Any] | None = None) -> Path:
    """Resolve HOME: absent -> pwd fallback; present-invalid -> fail closed (ValueError)."""
    source = os.environ if env is None else env
    if "HOME" not in source:
        fallback = pwd.getpwuid(os.getuid()).pw_dir
        return Path(_validate_abs_dir_str(fallback, "pwd HOME fallback"))
    return Path(_validate_abs_dir_str(source["HOME"], "HOME"))


def _validate_env_host(env: Mapping[str, Any] | None = None) -> tuple[bool, str | None]:
    """Return (present, normalized_host_or_none) for ADE_LOCAL_HOST; present-invalid fails closed."""
    source = os.environ if env is None else env
    if "ADE_LOCAL_HOST" not in source:
        return False, None
    raw = source["ADE_LOCAL_HOST"]
    if type(raw) is not str or not raw or len(raw) > MAX_HOST_LEN or _has_bad_unicode(raw):
        return True, None
    stripped = raw.strip()
    if not stripped:
        return True, None
    return True, normalize_host(stripped)


# ------------------------------------------- strict JSON pre-parse & loader

def _scan_json_string(raw: str, start: int) -> tuple[int, int]:
    """Scan a JSON string literal validating escapes and rejecting lone surrogates/controls."""
    n = len(raw)
    i = start + 1
    str_len = 0
    escapes = 0
    while i < n:
        ch = raw[i]
        code = ord(ch)
        if ch == '"':
            return i + 1, escapes
        if code < 0x20:
            raise ValueError("unescaped control character in JSON string")
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("lone surrogate in JSON string")
        if ch == "\\":
            escapes += 1
            if escapes > MAX_JSON_ESCAPES:
                raise ValueError("too many JSON escape sequences")
            if i + 1 >= n:
                raise ValueError("unterminated escape in JSON string")
            esc = raw[i + 1]
            if esc in _JSON_SIMPLE_ESCAPES:
                i += 2
                str_len += 1
            elif esc == "u":
                if i + 6 > n:
                    raise ValueError("truncated \\u escape in JSON string")
                hex_part = raw[i + 2:i + 6]
                if not all(h in _HEX_DIGITS for h in hex_part):
                    raise ValueError("invalid hex digits in \\u escape")
                cp = int(hex_part, 16)
                if 0xDC00 <= cp <= 0xDFFF:
                    raise ValueError("unpaired low surrogate escape in JSON string")
                if 0xD800 <= cp <= 0xDBFF:
                    escapes += 1
                    if escapes > MAX_JSON_ESCAPES:
                        raise ValueError("too many JSON escape sequences")
                    if i + 12 > n or raw[i + 6] != "\\" or raw[i + 7] != "u":
                        raise ValueError("unpaired high surrogate escape in JSON string")
                    hex2 = raw[i + 8:i + 12]
                    if not all(h in _HEX_DIGITS for h in hex2):
                        raise ValueError("invalid hex digits in low surrogate escape")
                    cp2 = int(hex2, 16)
                    if not (0xDC00 <= cp2 <= 0xDFFF):
                        raise ValueError("invalid low surrogate in surrogate pair")
                    i += 12
                else:
                    i += 6
                str_len += 1
            else:
                raise ValueError("invalid escape sequence in JSON string")
        else:
            i += 1
            str_len += 1
        if str_len > MAX_JSON_STRING_LEN:
            raise ValueError("JSON string exceeds length limit")
    raise ValueError("unterminated JSON string")


def _scan_json_number(raw: str, start: int) -> int:
    """Scan a JSON number enforcing digit bounds (<= 4300) and RFC 8259 grammar."""
    n = len(raw)
    i = start
    if raw[i] == "-":
        i += 1
        if i >= n:
            raise ValueError("invalid JSON number")
    digits = 0
    if raw[i] == "0":
        digits = 1
        i += 1
    elif "1" <= raw[i] <= "9":
        while i < n and "0" <= raw[i] <= "9":
            digits += 1
            if digits > MAX_JSON_DIGITS:
                raise ValueError("JSON number exceeds digit limit")
            i += 1
    else:
        raise ValueError("invalid JSON number")
    if i < n and raw[i] == ".":
        i += 1
        frac_digits = 0
        while i < n and "0" <= raw[i] <= "9":
            frac_digits += 1
            digits += 1
            if digits > MAX_JSON_DIGITS:
                raise ValueError("JSON number exceeds digit limit")
            i += 1
        if frac_digits == 0:
            raise ValueError("invalid JSON fractional number")
    if i < n and raw[i] in ("e", "E"):
        i += 1
        if i < n and raw[i] in ("+", "-"):
            i += 1
        exp_digits = 0
        while i < n and "0" <= raw[i] <= "9":
            exp_digits += 1
            if exp_digits > MAX_JSON_EXP_DIGITS:
                raise ValueError("JSON exponent exceeds digit limit")
            i += 1
        if exp_digits == 0:
            raise ValueError("invalid JSON exponent")
    return i


def _prevalidate_json(raw: str) -> None:
    """Non-recursive O(N) JSON pre-parse gate (size, depth <= 64, nodes, digits <= 4300, escapes, surrogates)."""
    if type(raw) is not str:
        raise ValueError("JSON input must be exact str")
    if len(raw) > MAX_JSON_BYTES:
        raise ValueError("JSON payload exceeds size limit")
    if len(raw.encode("utf-8", errors="surrogatepass")) > MAX_JSON_BYTES:
        raise ValueError("JSON payload exceeds byte limit")
    n = len(raw)
    i = 0
    depth = 0
    nodes = 0
    total_escapes = 0
    stack: list[int] = []  # 1 = object, 0 = array
    while i < n:
        ch = raw[i]
        if ch in (" ", "\t", "\r", "\n"):
            i += 1
            continue
        if ch == '"':
            i, esc = _scan_json_string(raw, i)
            total_escapes += esc
            if total_escapes > MAX_JSON_ESCAPES:
                raise ValueError("too many JSON escape sequences")
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError("JSON node count exceeds limit")
            continue
        if ch == "{" or ch == "[":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ValueError("JSON nesting depth exceeds limit")
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError("JSON node count exceeds limit")
            stack.append(1 if ch == "{" else 0)
            i += 1
            continue
        if ch == "}" or ch == "]":
            if not stack:
                raise ValueError("unmatched closing bracket in JSON")
            expected = stack.pop()
            if (ch == "}") != (expected == 1):
                raise ValueError("mismatched bracket in JSON")
            depth -= 1
            i += 1
            continue
        if ch == ":" or ch == ",":
            i += 1
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            i = _scan_json_number(raw, i)
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError("JSON node count exceeds limit")
            continue
        if raw.startswith("true", i):
            i += 4
            nodes += 1
        elif raw.startswith("false", i):
            i += 5
            nodes += 1
        elif raw.startswith("null", i):
            i += 4
            nodes += 1
        else:
            raise ValueError("invalid token in JSON")
        if nodes > MAX_JSON_NODES:
            raise ValueError("JSON node count exceeds limit")
    if stack:
        raise ValueError("unterminated container in JSON")
    if nodes == 0:
        raise ValueError("empty JSON payload")


def _json_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError("duplicate JSON object key")
        obj[key] = val
    return obj


def _json_parse_constant(token: str) -> Any:
    raise ValueError(f"disallowed JSON constant: {token}")


def _json_parse_float(token: str) -> float:
    if len(token) > MAX_JSON_DIGITS + MAX_JSON_EXP_DIGITS + 8:
        raise ValueError("JSON float token exceeds length limit")
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON float")
    return val


def _json_parse_int(token: str) -> int:
    digits = token[1:] if token.startswith("-") else token
    if len(digits) > MAX_JSON_DIGITS:
        raise ValueError("JSON integer exceeds digit limit")
    return int(token, 10)


def _loads_json_strict(raw: str) -> Any:
    """Validate with O(N) pre-parse gate then parse with strict json.loads hooks."""
    _prevalidate_json(raw)
    return json.loads(
        raw,
        strict=True,
        object_pairs_hook=_json_object_pairs_hook,
        parse_constant=_json_parse_constant,
        parse_float=_json_parse_float,
        parse_int=_json_parse_int,
    )


# ------------------------------------------- strict PyYAML SafeLoader subclass

_YAML_LOADER_CACHE: tuple[int, type[Any]] | None = None


def _build_strict_yaml_loader(yaml_mod: Any) -> type[Any]:
    global _YAML_LOADER_CACHE
    if _YAML_LOADER_CACHE is not None and _YAML_LOADER_CACHE[0] == id(yaml_mod):
        return _YAML_LOADER_CACHE[1]

    class _StrictSafeLoader(yaml_mod.SafeLoader):
        def __init__(self, stream: Any) -> None:
            super().__init__(stream)
            self._ade_depth = 0
            self._ade_nodes = 0

        def compose_node(self, parent: Any, index: Any) -> Any:
            if self.check_event(yaml_mod.AliasEvent):
                raise _StrictYamlError("YAML aliases are not allowed")
            ev = self.peek_event()
            if getattr(ev, "anchor", None) is not None:
                raise _StrictYamlError("YAML anchors are not allowed")
            self._ade_nodes += 1
            if self._ade_nodes > MAX_YAML_NODES:
                raise _StrictYamlError("YAML node count exceeds limit")
            is_container = self.check_event(yaml_mod.SequenceStartEvent, yaml_mod.MappingStartEvent)
            if is_container:
                self._ade_depth += 1
                if self._ade_depth > MAX_YAML_DEPTH:
                    raise _StrictYamlError("YAML nesting depth exceeds limit")
            try:
                node = super().compose_node(parent, index)
            finally:
                if is_container:
                    self._ade_depth -= 1
            if node.tag not in _ALLOWED_YAML_TAGS:
                raise _StrictYamlError("disallowed YAML tag")
            if type(node) is yaml_mod.ScalarNode and type(node.value) is str:
                if _SURROGATE_RE.search(node.value) is not None:
                    raise _StrictYamlError("YAML scalar contains surrogate code point")
            return node

        def construct_mapping(self, node: Any, deep: bool = False) -> dict[Any, Any]:
            if type(node) is not yaml_mod.MappingNode:
                raise _StrictYamlError("expected YAML mapping node")
            mapping: dict[Any, Any] = {}
            for key_node, value_node in node.value:
                if key_node.tag == "tag:yaml.org,2002:merge":
                    raise _StrictYamlError("YAML merge keys are not allowed")
                if key_node.tag not in _ALLOWED_YAML_TAGS:
                    raise _StrictYamlError("disallowed YAML mapping key tag")
                key = self.construct_object(key_node, deep=True)
                try:
                    exists = key in mapping
                except TypeError as e:
                    raise _StrictYamlError("unhashable YAML mapping key") from e
                if exists:
                    raise _StrictYamlError("duplicate YAML mapping key")
                mapping[key] = self.construct_object(value_node, deep=deep)
            return mapping

        def construct_yaml_float(self, node: Any) -> float:
            raw_scalar = self.construct_scalar(node)
            if type(raw_scalar) is not str:
                raise _StrictYamlError("invalid YAML float")
            val = super().construct_yaml_float(node)
            if type(val) is not float or not math.isfinite(val):
                raise _StrictYamlError("non-finite YAML float")
            return val

        def construct_yaml_int(self, node: Any) -> int:
            raw_scalar = self.construct_scalar(node)
            if type(raw_scalar) is not str:
                raise _StrictYamlError("invalid YAML integer")
            stripped = raw_scalar.strip()
            if stripped.lower() in _YAML_INT_BOOL_WORDS:
                raise _StrictYamlError("boolean value disallowed as YAML int")
            digits_only = stripped[1:] if stripped[:1] in ("+", "-") else stripped
            if len(digits_only.replace("_", "")) > MAX_YAML_INT_DIGITS:
                raise _StrictYamlError("YAML integer exceeds digit limit")
            val = super().construct_yaml_int(node)
            if type(val) is not int:
                raise _StrictYamlError("YAML int must not be bool")
            return val

        def construct_yaml_bool(self, node: Any) -> bool:
            raw_scalar = self.construct_scalar(node)
            if type(raw_scalar) is not str or raw_scalar.strip().lower() not in _YAML_BOOL_LITERALS:
                raise _StrictYamlError("non-canonical YAML boolean")
            val = super().construct_yaml_bool(node)
            if type(val) is not bool:
                raise _StrictYamlError("invalid YAML boolean")
            return val

    _StrictSafeLoader.add_constructor("tag:yaml.org,2002:map", _StrictSafeLoader.construct_mapping)
    _StrictSafeLoader.add_constructor("tag:yaml.org,2002:float", _StrictSafeLoader.construct_yaml_float)
    _StrictSafeLoader.add_constructor("tag:yaml.org,2002:int", _StrictSafeLoader.construct_yaml_int)
    _StrictSafeLoader.add_constructor("tag:yaml.org,2002:bool", _StrictSafeLoader.construct_yaml_bool)
    _YAML_LOADER_CACHE = (id(yaml_mod), _StrictSafeLoader)
    return _StrictSafeLoader


def _validate_yaml_events(raw: str, yaml_mod: Any, loader_cls: type[Any]) -> None:
    """Iterative YAML event gate rejecting anchors, aliases, multi-doc, deep nesting, and excess nodes."""
    depth = 0
    nodes = 0
    docs = 0
    loader = loader_cls(raw)
    try:
        while loader.check_event():
            ev = loader.get_event()
            if type(ev) is yaml_mod.AliasEvent:
                raise _StrictYamlError("YAML aliases are not allowed")
            if getattr(ev, "anchor", None) is not None:
                raise _StrictYamlError("YAML anchors are not allowed")
            ev_type = type(ev)
            if ev_type is yaml_mod.DocumentStartEvent:
                docs += 1
                if docs > 1:
                    raise _StrictYamlError("multiple YAML documents are not allowed")
            elif ev_type is yaml_mod.SequenceStartEvent or ev_type is yaml_mod.MappingStartEvent:
                depth += 1
                nodes += 1
                if depth > MAX_YAML_DEPTH:
                    raise _StrictYamlError("YAML nesting depth exceeds limit")
                if nodes > MAX_YAML_NODES:
                    raise _StrictYamlError("YAML node count exceeds limit")
            elif ev_type is yaml_mod.SequenceEndEvent or ev_type is yaml_mod.MappingEndEvent:
                depth -= 1
            elif ev_type is yaml_mod.ScalarEvent:
                nodes += 1
                if nodes > MAX_YAML_NODES:
                    raise _StrictYamlError("YAML node count exceeds limit")
                if ev.tag is not None and ev.tag not in _ALLOWED_YAML_TAGS:
                    raise _StrictYamlError("disallowed YAML tag")
    finally:
        loader.dispose()


def _loads_yaml_strict(raw: str) -> Any:
    """Parse YAML using strict SafeLoader subclass rejecting anchors, aliases, dups, NaN/inf, bool-as-int."""
    if yaml is None:
        raise RuntimeError("PyYAML is not importable")
    if type(raw) is not str:
        raise ValueError("YAML input must be exact str")
    if len(raw) > MAX_YAML_BYTES or len(raw.encode("utf-8", errors="surrogatepass")) > MAX_YAML_BYTES:
        raise ValueError("YAML payload exceeds size limit")
    loader_cls = _build_strict_yaml_loader(yaml)
    try:
        _validate_yaml_events(raw, yaml, loader_cls)
        loader = loader_cls(raw)
        try:
            return loader.get_single_data()
        finally:
            loader.dispose()
    except yaml.YAMLError:
        raise _StrictYamlError("YAMLError") from None


# -------------------------------------------- bounded subprocess execution

def _kill_and_reap_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Terminate the child's process group with SIGKILL and reap it."""
    try:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                try:
                    proc.kill()
                except OSError:
                    pass
    finally:
        try:
            proc.wait(timeout=2.0)
        except (subprocess.TimeoutExpired, OSError):
            pass


def _validate_subprocess_args(
    argv: Any,
    env: Any,
    timeout_s: Any,
    max_output_bytes: Any,
) -> tuple[list[str], dict[str, str], float, int]:
    if type(argv) is not list or not argv:
        raise ValueError("argv must be a non-empty list")
    clean_argv: list[str] = []
    for idx, arg in enumerate(argv):
        if type(arg) is not str or "\x00" in arg or len(arg) > MAX_ARG_LEN:
            raise ValueError("argv contains invalid element")
        if idx == 0 and (not arg or arg.startswith("-")):
            raise ValueError("argv[0] must be a non-empty executable path")
        clean_argv.append(arg)
    if type(env) is not dict:
        raise ValueError("env must be an exact dict")
    clean_env: dict[str, str] = {}
    for k, v in env.items():
        if type(k) is not str or not k or "=" in k or "\x00" in k:
            raise ValueError("env contains invalid key")
        if type(v) is not str or "\x00" in v:
            raise ValueError("env contains invalid value")
        clean_env[k] = v
    timeout = _validate_timeout(timeout_s)
    if type(max_output_bytes) is not int or max_output_bytes < 1 or max_output_bytes > MAX_SUBPROCESS_BYTES_LIMIT:
        raise ValueError("max_output_bytes must be a bounded positive exact int")
    return clean_argv, clean_env, timeout, max_output_bytes


def _run_bounded_subprocess(
    argv: list[str],
    env: dict[str, str],
    *,
    timeout_s: float = SKILL_CHECK_TIMEOUT_S,
    max_output_bytes: int = MAX_SUBPROCESS_BYTES,
) -> subprocess.CompletedProcess[str]:
    """Run argv in its own process group with combined output cap and monotonic deadline."""
    clean_argv, clean_env, timeout, cap = _validate_subprocess_args(argv, env, timeout_s, max_output_bytes)
    deadline = time.monotonic() + timeout
    proc = subprocess.Popen(
        clean_argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=clean_env,
        close_fds=True,
        start_new_session=True,
    )
    if proc.stdout is None or proc.stderr is None:
        _kill_and_reap_process_group(proc)
        raise OSError("subprocess pipes unavailable")
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    total_bytes = 0
    sel = selectors.DefaultSelector()
    try:
        os.set_blocking(proc.stdout.fileno(), False)
        os.set_blocking(proc.stderr.fileno(), False)
        sel.register(proc.stdout, selectors.EVENT_READ, data="stdout")
        sel.register(proc.stderr, selectors.EVENT_READ, data="stderr")
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                _kill_and_reap_process_group(proc)
                raise subprocess.TimeoutExpired(clean_argv, timeout)
            events = sel.select(timeout=min(remaining, 0.25))
            for key, _ in events:
                stream = key.fileobj
                fd = stream.fileno() if hasattr(stream, "fileno") else int(stream)
                try:
                    chunk = os.read(fd, min(65536, cap - total_bytes + 1))
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(stream)
                    continue
                total_bytes += len(chunk)
                if total_bytes > cap:
                    _kill_and_reap_process_group(proc)
                    raise ValueError(f"subprocess output exceeded {cap} byte cap")
                if key.data == "stdout":
                    out_chunks.append(chunk)
                else:
                    err_chunks.append(chunk)
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            _kill_and_reap_process_group(proc)
            raise subprocess.TimeoutExpired(clean_argv, timeout)
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            _kill_and_reap_process_group(proc)
            raise
    except BaseException:
        if proc.poll() is None:
            _kill_and_reap_process_group(proc)
        raise
    finally:
        sel.close()
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()
    return subprocess.CompletedProcess(
        clean_argv,
        rc,
        b"".join(out_chunks).decode("utf-8", errors="replace"),
        b"".join(err_chunks).decode("utf-8", errors="replace"),
    )


# ---------------------------------------------------------------- TUI roster

def tui_roster(root: Path) -> list[str]:
    """TUI ids from the ``targets`` table of bin/skill-everywhere, in its order."""
    text = _read_text_nofollow(root.joinpath(*SKILL_SCRIPT), max_bytes=MAX_CONFIG_BYTES, missing_ok=False)
    if type(text) is not str:
        raise ValueError("skill-everywhere script unreadable")
    lines = _split_lines_strict(text)
    ids: list[str] = []
    in_targets = False
    found_targets = False
    for ln in lines:
        if not in_targets:
            if ln == "targets='":
                in_targets = True
                found_targets = True
        elif ln.startswith("'"):
            in_targets = False
            break
        elif "|" in ln:
            ids.append(ln.split("|", 1)[0].strip())
    if not found_targets or in_targets:
        raise ValueError("skill-everywhere has no targets table")
    if not ids or any(not _validate_match_str(SAFE_ID, i, MAX_ID_LEN) for i in ids):
        raise ValueError("skill-everywhere targets table is unreadable")
    return ids


# ---------------------------------------------------------------- MCP registry

def default_roster_path(root: Path) -> Path:
    return root / "config" / "mcp-registry.toml"


def _validate_expected_value(sid: str, client: str, state: Any, transport: str) -> None:
    if type(state) is not str or not state:
        raise ValueError(f"server {sid}: expected[{client!r}] must be a non-empty string")
    if state in VALID_EXPECTED_EXACT:
        if state == "user-lazy" and transport != "stdio":
            raise ValueError(f"server {sid}: expected[{client!r}]='user-lazy' requires transport='stdio'")
        if transport == "injected" and state in ("user", "user-lazy"):
            raise ValueError(f"server {sid}: expected[{client!r}]={state!r} is not valid for transport='injected'")
        return
    if state.startswith("project:"):
        if transport == "injected":
            raise ValueError(f"server {sid}: expected[{client!r}]={state!r} is not valid for transport='injected'")
        proj = state[len("project:"):]
        if not proj or _has_bad_unicode(proj):
            raise ValueError(f"server {sid}: expected[{client!r}] has invalid project path {proj!r}")
        return
    raise ValueError(
        f"server {sid}: expected[{client!r}]={state!r} must be one of "
        f"{sorted(VALID_EXPECTED_EXACT)} or 'project:<path>'"
    )


def _validate_auth(sid: str, auth: Any) -> None:
    if type(auth) is not dict:
        raise ValueError(f"server {sid}: auth must be a table")
    unknown = set(auth.keys()) - ALLOWED_AUTH_KEYS
    if unknown:
        raise ValueError(f"server {sid}: unknown auth field(s) {sorted(unknown)}")
    kind = auth.get("kind")
    keys = auth.get("keys")
    store = auth.get("store")
    if type(kind) is not str or kind not in VALID_AUTH_KINDS:
        raise ValueError(f"server {sid}: auth.kind {kind!r} must be in {sorted(VALID_AUTH_KINDS)}")
    if type(keys) is not list or any(not _validate_match_str(SAFE_AUTH_KEY, k, 64) for k in keys):
        raise ValueError(f"server {sid}: auth.keys must be a list of key names only (no spaces or values)")
    if type(store) is not str or store not in VALID_AUTH_STORES:
        raise ValueError(f"server {sid}: auth.store {store!r} must be in {sorted(VALID_AUTH_STORES)}")


def validate_registry(data: Any, tuis: list[str] | None = None) -> list[dict[str, Any]]:
    if type(data) is not dict:
        raise ValueError("registry root must be a TOML table")
    ver = data.get("schema_version")
    if type(ver) is not int or ver != SCHEMA_VERSION:
        raise ValueError(f"unsupported schema_version {ver!r} (expected {SCHEMA_VERSION})")
    rows = data.get("server")
    if type(rows) is not list or not rows:
        raise ValueError("no [[server]] rows")
    seen: set[str] = set()
    for row in rows:
        if type(row) is not dict:
            raise ValueError("[[server]] row is not a table")
        sid = row.get("id")
        if not _validate_match_str(SAFE_ID, sid, MAX_ID_LEN) or sid in seen:
            raise ValueError(f"bad or duplicate server id {sid!r}")
        seen.add(sid)
        bad_secret_keys = FORBIDDEN_SERVER_KEYS.intersection(row.keys())
        if bad_secret_keys:
            raise ValueError(f"server {sid}: forbidden secret-bearing field(s) {sorted(bad_secret_keys)}")
        unknown_keys = set(row.keys()) - ALLOWED_SERVER_KEYS
        if unknown_keys:
            raise ValueError(f"server {sid}: unknown field(s) {sorted(unknown_keys)}")
        transport = row.get("transport")
        if type(transport) is not str or transport not in VALID_TRANSPORTS:
            raise ValueError(f"server {sid}: transport {transport!r} must be in {sorted(VALID_TRANSPORTS)}")
        if transport == "stdio":
            if "url" in row:
                raise ValueError(f"server {sid}: stdio server must not set url")
            cmd, args = row.get("command"), row.get("args", [])
            if not _validate_match_str(SAFE_CMD, cmd, MAX_CMD_LEN) or ".." in cmd.split("/"):
                raise ValueError(f"server {sid}: command must be a safe executable word or path")
            if type(args) is not list or any(not _validate_match_str(SAFE_ARG, a, MAX_ARG_LEN) for a in args):
                raise ValueError(f"server {sid}: args must be a list of plain words (no whitespace or shell metachars)")
            if "lazy_wrapper" in row:
                lw = row["lazy_wrapper"]
                if not _validate_match_str(SAFE_CMD, lw, MAX_CMD_LEN) or ".." in lw.split("/"):
                    raise ValueError(f"server {sid}: lazy_wrapper must be a safe path")
            if "lazy_idle_seconds" in row:
                idle = row["lazy_idle_seconds"]
                if type(idle) is not int or idle < 0:
                    raise ValueError(f"server {sid}: lazy_idle_seconds must be a non-negative int")
        elif transport in ("local-http", "remote-http"):
            if "command" in row:
                raise ValueError(f"server {sid}: HTTP server must not set command")
            url = row.get("url")
            if not _validate_match_str(SAFE_URL, url, MAX_URL_LEN):
                raise ValueError(f"server {sid}: url must be plain http(s) (letters, digits, . : / _ -)")
            _validate_http_url(url)
        else:  # injected
            if "url" in row or "command" in row:
                raise ValueError(f"server {sid}: injected server must not set url or command")
        owner = row.get("owner")
        if type(owner) is not str or not owner.strip() or _has_bad_unicode(owner):
            raise ValueError(f"server {sid}: owner must be a non-empty string")
        state = row.get("state")
        if type(state) is not str or state not in VALID_STATES:
            raise ValueError(f"server {sid}: state {state!r} must be in {sorted(VALID_STATES)}")
        if "hosts" in row:
            hosts = row["hosts"]
            if (
                type(hosts) is not list
                or not hosts
                or any(
                    not _validate_match_str(SAFE_HOST, h, 63) or h in UNRESOLVED_HOSTS
                    for h in hosts
                )
            ):
                raise ValueError(
                    f"server {sid}: hosts must be a non-empty list of short lowercase hostnames"
                )
        _validate_auth(sid, row.get("auth"))
        if "remote_auth" in row:
            _validate_auth(sid, row["remote_auth"])
        caps = row.get("capabilities")
        if type(caps) is not list or not caps or any(
                type(c) is not str or not c.strip() or _has_bad_unicode(c) for c in caps):
            raise ValueError(f"server {sid}: capabilities must be a non-empty list of printable strings")
        expected = row.get("expected")
        if type(expected) is not dict:
            raise ValueError(f"server {sid}: expected must be a table of client -> state")
        for client, exp_state in expected.items():
            if not _validate_match_str(SAFE_ID, client, MAX_ID_LEN):
                raise ValueError(f"server {sid}: bad client id {client!r} in expected")
            if tuis is not None and client not in tuis:
                raise ValueError(f"server {sid}: client {client!r} not in the skill-everywhere roster {tuis}")
            _validate_expected_value(sid, client, exp_state, transport)
        for opt_str in ("doc", "risk", "notes", "on_demand", "instead", "footprint_label"):
            if opt_str in row and type(row[opt_str]) is not str:
                raise ValueError(f"server {sid}: {opt_str} must be a string")
        if "measured" in row:
            measured = row["measured"]
            if type(measured) is not dict:
                raise ValueError(f"server {sid}: measured must be a table")
            unknown_m = set(measured.keys()) - ALLOWED_MEASURED_KEYS
            if unknown_m:
                raise ValueError(f"server {sid}: unknown measured field(s) {sorted(unknown_m)}")
            for mk, mv in measured.items():
                if type(mv) is float and not math.isfinite(mv):
                    raise ValueError(f"server {sid}: measured.{mk} must be finite")
    return rows


def load_registry(path: Path, tuis: list[str] | None = None) -> list[dict[str, Any]]:
    raw = _read_text_nofollow(path, max_bytes=MAX_CONFIG_BYTES, missing_ok=False)
    if type(raw) is not str:
        raise ValueError("registry file unreadable")
    data = tomllib.loads(raw)
    return validate_registry(data, tuis=tuis)


# Backward-compatible alias used by tests and callers.
load_roster = load_registry


def _expand_home(raw: str, home: Path) -> str:
    if raw == "~":
        return str(home)
    if raw.startswith("~/"):
        return str(home / raw[2:])
    return raw


def safe_url(url: Any, want: str) -> str:
    """Scheme and host:port only; the path is shown only when it equals the
    expected one (some endpoints carry an API key in the path). Never userinfo,
    query or fragment; control characters and secrets are sanitized."""
    if type(url) is not str:
        return "<non-string>"
    if type(want) is not str:
        want = ""
    if len(url) > MAX_URL_LEN:
        return "<unparseable>"
    if not url.startswith(("http://", "https://")):
        return "<non-http url>"
    try:
        p = urlsplit(url)
        if p.scheme not in ("http", "https"):
            return "<non-http url>"
        host = p.hostname or ""
        if ":" in host:
            host = f"[{host}]"
        if p.port is not None:
            _validate_port(p.port)
            host += f":{p.port}"
        want_path = urlsplit(want).path.rstrip("/") if want and len(want) <= MAX_URL_LEN else ""
        path = p.path if p.path.rstrip("/") == want_path else "/<other path>"
    except ValueError:
        return "<unparseable>"
    shown = f"{p.scheme}://{host}{path}"
    return _sanitize_text(shown, preserve_newlines=False)[:120]


def fix_add(tui: str, sid: str, url: str) -> str:
    q = shlex.quote
    if tui == "claude":
        return f"claude mcp add --scope user --transport http {q(sid)} {q(url)}"
    if tui == "codex":
        return f"codex mcp add {q(sid)} --url {q(url)}"
    if tui == "cursor-agent":
        return f'add "{sid}": {{"url": "{url}"}} under mcpServers in ~/.cursor/mcp.json'
    return f"add {sid}: url: {url} under mcp_servers in ~/.hermes/config.yaml"


def fix_remove(tui: str, sid: str) -> str:
    q = shlex.quote
    if tui == "claude":
        return f"claude mcp remove --scope user {q(sid)}"
    if tui == "codex":
        return f"codex mcp remove {q(sid)}"
    if tui == "cursor-agent":
        return f'remove "{sid}" from mcpServers in ~/.cursor/mcp.json'
    return f"remove {sid} from mcp_servers in ~/.hermes/config.yaml"


def fix_swap(tui: str, sid: str, url: str) -> str:
    if tui in ("claude", "codex"):
        return f"{fix_remove(tui, sid)} && {fix_add(tui, sid, url)}"
    return f"correct the {sid} entry: " + fix_add(tui, sid, url)


def _fix_stdio_add(tui: str, sid: str, cmd: str, args: list[str]) -> str:
    q = shlex.quote
    want = " ".join([q(cmd), *(q(a) for a in args)])
    if tui == "claude":
        return f"claude mcp add --scope user {q(sid)} -- {want}"
    if tui == "codex":
        return f"codex mcp add {q(sid)} -- {want}"
    if tui == "cursor-agent":
        return f'set "{sid}": {{"command": "{cmd}", "args": {json.dumps(args)}}} under mcpServers in ~/.cursor/mcp.json'
    return f"set {sid} command={cmd} under mcp_servers in ~/.hermes/config.yaml"


def _fix_stdio_swap(tui: str, sid: str, cmd: str, args: list[str]) -> str:
    add = _fix_stdio_add(tui, sid, cmd, args)
    if tui in ("claude", "codex"):
        return f"{fix_remove(tui, sid)} && {add}"
    return f"correct the {sid} entry: {add}"


# Loaders return (path, servers-dict-or-None-when-file-absent).
def _load_claude_data(home: Path) -> tuple[Path, dict[str, Any] | None, dict[str, dict[str, Any]]]:
    """Read ~/.claude.json once, returning (path, user_mcpServers_or_None, projects_mcp)."""
    path = home / ".claude.json"
    raw = _read_text_nofollow(path, max_bytes=MAX_JSON_BYTES, missing_ok=True)
    if raw is None:
        return path, None, {}
    data = _loads_json_strict(raw)
    if type(data) is not dict:
        return path, {}, {}
    raw_servers = data.get("mcpServers")
    servers = raw_servers if type(raw_servers) is dict else {}
    projects_mcp: dict[str, dict[str, Any]] = {}
    projs = data.get("projects")
    if type(projs) is dict:
        for proj_path, pdata in projs.items():
            if type(proj_path) is str and type(pdata) is dict:
                ms = pdata.get("mcpServers")
                if type(ms) is dict:
                    projects_mcp[proj_path] = ms
    return path, servers, projects_mcp


def _load_claude(home: Path) -> tuple[Path, dict[str, Any] | None]:
    path, servers, _ = _load_claude_data(home)
    return path, servers


def _load_claude_denied(home: Path) -> tuple[set[str], str | None]:
    """(denied_set, settings_error) from ~/.claude/settings.json only."""
    denied: set[str] = set()
    settings_path = home / ".claude" / "settings.json"
    try:
        raw = _read_text_nofollow(settings_path, max_bytes=MAX_JSON_BYTES, missing_ok=True)
        if raw is None:
            return denied, None
        sdata = _loads_json_strict(raw)
    except (OSError, ValueError, UnicodeDecodeError, RecursionError) as e:
        return denied, _sanitize_text(f"claude settings unreadable: {type(e).__name__}", preserve_newlines=False)
    raw_denied = sdata.get("deniedMcpServers") if type(sdata) is dict else None
    if type(raw_denied) is list:
        for item in raw_denied:
            if type(item) is str:
                denied.add(item)
            elif type(item) is dict and type(item.get("serverName")) is str:
                denied.add(item["serverName"])
    return denied, None


def _load_codex(home: Path) -> tuple[Path, dict[str, Any] | None]:
    path = home / ".codex" / "config.toml"
    raw = _read_text_nofollow(path, max_bytes=MAX_CONFIG_BYTES, missing_ok=True)
    if raw is None:
        return path, None
    data = tomllib.loads(raw)
    servers = data.get("mcp_servers")
    return path, servers if type(servers) is dict else {}


def _load_cursor(home: Path) -> tuple[Path, dict[str, Any] | None]:
    path = home / ".cursor" / "mcp.json"
    raw = _read_text_nofollow(path, max_bytes=MAX_JSON_BYTES, missing_ok=True)
    if raw is None:
        return path, None
    data = _loads_json_strict(raw)
    servers = data.get("mcpServers") if type(data) is dict else None
    return path, servers if type(servers) is dict else {}


def _load_hermes(home: Path) -> tuple[Path, dict[str, Any] | None]:
    path = home / ".hermes" / "config.yaml"
    raw = _read_text_nofollow(path, max_bytes=MAX_YAML_BYTES, missing_ok=True)
    if raw is None:
        return path, None
    data = _loads_yaml_strict(raw)
    servers = data.get("mcp_servers") if type(data) is dict else None
    return path, servers if type(servers) is dict else {}


_LOADERS: dict[str, Callable[[Path], tuple[Path, dict[str, Any] | None]]] = {
    "claude": _load_claude,
    "codex": _load_codex,
    "cursor-agent": _load_cursor,
    "hermes": _load_hermes,
}


def _safe_shown_type(t: Any, *, missing_label: str = "<odd>") -> str:
    if type(t) is str and len(t) <= 32:
        return repr(_sanitize_text(t, preserve_newlines=False))
    return missing_label


def _judge_stdio(tui: str, sid: str, cmd: str, args: list[str], entry: Any, *, home: Path) -> tuple[str, str]:
    """Stdio entry check; states: ok | missing | wrong-type | disabled | wrong-command."""
    q = shlex.quote
    expanded_cmd = _expand_home(cmd, home)
    want = " ".join([q(cmd), *(q(a) for a in args)])
    add = _fix_stdio_add(tui, sid, cmd, args)
    swap = _fix_stdio_swap(tui, sid, cmd, args)
    if entry is None:
        return "missing", f"not registered; run: {add}"
    if type(entry) is not dict:
        return "wrong-type", f"entry is not a table/object; run: {swap}"
    if tui == "claude" and entry.get("type") not in CLAUDE_STDIO_TYPES:
        shown = _safe_shown_type(entry.get("type"), missing_label="<odd>")
        return "wrong-type", f"entry type is {shown}, want 'stdio'; run: {swap}"
    if tui in ("codex", "cursor-agent") and "url" in entry:
        return "wrong-type", f"entry has url, want a stdio command; run: {swap}"
    if entry.get("enabled") is False:
        return "disabled", f"present but enabled = false; set enabled = true for {sid}"
    got_cmd = entry.get("command")
    raw_args = entry.get("args")
    got_args = [] if raw_args is None else raw_args
    cmd_ok = type(got_cmd) is str and (got_cmd == expanded_cmd or got_cmd == cmd)
    args_ok = (
        type(got_args) is list
        and len(got_args) == len(args)
        and all(type(a) is str and a == b for a, b in zip(got_args, args, strict=True))
    )
    if not cmd_ok or not args_ok:
        # Command and args only: never print env or differing args (they can hold secrets).
        note = "; the entry has env, re-add it" if "env" in entry and entry["env"] else ""
        return "wrong-command", f"command or args differ from the registry{note}; run: {swap}"
    return "ok", f"registered: {want}"


def _parse_lazy_head(before_sep: list[Any], sid: str, want_idle: int) -> str | None:
    """Validate mcp-lazy options before `--` against bin/mcp-lazy's grammar.

    Returns None when valid, else a secret-free diagnostic reason.
    Supported flags (both `--flag val` and `--flag=val`): --id, --idle, --cache-dir, --start-timeout.
    """
    if not all(type(tok) is str for tok in before_sep):
        return "mcp-lazy args contain non-string token"
    seen: dict[str, str] = {}
    i = 0
    n = len(before_sep)
    while i < n:
        tok = before_sep[i]
        if "=" in tok and tok.startswith("--"):
            flag, val = tok.split("=", 1)
            if flag not in LAZY_VALUE_FLAGS:
                return "mcp-lazy args contain unknown option"
            if flag in seen:
                return f"mcp-lazy args repeat {flag}"
            seen[flag] = val
            i += 1
            continue
        if tok in LAZY_VALUE_FLAGS:
            if tok in seen:
                return f"mcp-lazy args repeat {tok}"
            if i + 1 >= n:
                return f"mcp-lazy option {tok} is missing its value"
            val = before_sep[i + 1]
            # Match argparse: a separated value starting with '-' (unless a negative number
            # for numeric flags, which will still fail range validation below) is rejected as a missing value.
            if val.startswith("--") or (val.startswith("-") and tok not in ("--idle", "--start-timeout")):
                return f"mcp-lazy option {tok} is missing its value"
            seen[tok] = val
            i += 2
            continue
        return "mcp-lazy args contain unknown option or stray argument"

    got_id = seen.get("--id")
    if got_id != sid or not _validate_match_str(LAZY_ID_RE, got_id, MAX_ID_LEN):
        return f"mcp-lazy args missing '--id {sid}'"

    if "--cache-dir" in seen and not seen["--cache-dir"]:
        return "mcp-lazy --cache-dir must be non-empty"

    if "--start-timeout" in seen:
        try:
            _parse_strict_float_token(seen["--start-timeout"], allow_zero=False)
        except ValueError:
            return "mcp-lazy --start-timeout must be a finite number > 0"

    if "--idle" in seen:
        try:
            effective_idle = _parse_strict_float_token(seen["--idle"], allow_zero=True)
        except ValueError:
            return "mcp-lazy --idle must be a finite number >= 0"
    else:
        effective_idle = float(DEFAULT_LAZY_IDLE_SECONDS)

    if effective_idle != float(want_idle):
        return f"mcp-lazy effective --idle differs from registry lazy_idle_seconds ({want_idle})"
    return None


def _judge_stdio_lazy(
    tui: str,
    sid: str,
    cmd: str,
    args: list[str],
    entry: Any,
    *,
    home: Path,
    wrapper: str = DEFAULT_LAZY_WRAPPER,
    idle_seconds: int = DEFAULT_LAZY_IDLE_SECONDS,
) -> tuple[str, str]:
    """Validate a `user-lazy` stdio entry wrapped in `mcp-lazy`."""
    expanded_wrapper = _expand_home(wrapper, home)
    expanded_cmd = _expand_home(cmd, home)
    example_child = expanded_cmd if os.path.isabs(expanded_cmd) else f"/opt/homebrew/bin/{cmd}"
    lazy_args = ["--id", sid, "--idle", str(idle_seconds), "--", example_child, *args]
    add = _fix_stdio_add(tui, sid, wrapper, lazy_args)
    swap = _fix_stdio_swap(tui, sid, wrapper, lazy_args)
    if entry is None:
        return "missing", f"not registered (expected lazy wrapper); run: {add}"
    if type(entry) is not dict:
        return "wrong-type", f"entry is not a table/object; run: {swap}"
    if tui == "claude" and entry.get("type") not in CLAUDE_STDIO_TYPES:
        shown = _safe_shown_type(entry.get("type"), missing_label="<odd>")
        return "wrong-type", f"entry type is {shown}, want 'stdio'; run: {swap}"
    if tui in ("codex", "cursor-agent") and "url" in entry:
        return "wrong-type", f"entry has url, want a lazy stdio wrapper; run: {swap}"
    if entry.get("enabled") is False:
        return "disabled", f"present but enabled = false; set enabled = true for {sid}"
    got_cmd = entry.get("command")
    got_args = entry.get("args")
    note = "; the entry has env, re-add it" if "env" in entry and entry["env"] else ""
    if type(got_cmd) is not str or got_cmd not in (expanded_wrapper, wrapper):
        if type(got_cmd) is str and (got_cmd == expanded_cmd or got_cmd == cmd or Path(got_cmd).name == Path(cmd).name):
            return "unwrapped", f"registered directly without mcp-lazy wrapper{note}; run: {swap}"
        return "wrong-command", f"command is not {wrapper}{note}; run: {swap}"
    if type(got_args) is not list or "--" not in got_args:
        return "wrong-command", f"mcp-lazy args missing '--' separator{note}; run: {swap}"
    sep = got_args.index("--")
    before, after = got_args[:sep], got_args[sep + 1:]
    head_err = _parse_lazy_head(before, sid, idle_seconds)
    if head_err is not None:
        return "wrong-command", f"{head_err}{note}; run: {swap}"
    if not after or type(after[0]) is not str:
        return "wrong-command", f"mcp-lazy args missing wrapped child command{note}; run: {swap}"
    child_cmd, child_args = after[0], after[1:]
    if not os.path.isabs(child_cmd) or ".." in child_cmd.split("/"):
        return "wrong-command", f"mcp-lazy wrapped child command must be an absolute path without '..'{note}; run: {swap}"
    child_matches = (
        child_cmd == expanded_cmd if os.path.isabs(expanded_cmd) else Path(child_cmd).name == cmd
    )
    child_args_ok = (
        len(child_args) == len(args)
        and all(type(a) is str and a == b for a, b in zip(child_args, args, strict=True))
    )
    if not child_matches or not child_args_ok:
        return "wrong-command", f"mcp-lazy wrapped command or args differ from the registry{note}; run: {swap}"
    return "ok", f"registered (lazy): {wrapper} --id {sid} -- {cmd}"


def _judge(tui: str, sid: str, want: str, entry: Any) -> tuple[str, str]:
    """(state, detail): state is ok | missing | wrong-url | wrong-type | disabled."""
    add = fix_add(tui, sid, want)
    swap = fix_swap(tui, sid, want)
    if entry is None:
        return "missing", f"not registered; run: {add}"
    if type(entry) is not dict:
        return "wrong-type", f"entry is not a table/object; run: {swap}"
    if tui == "claude" and entry.get("type") not in CLAUDE_HTTP_TYPES:
        # An entry without type is read as stdio, so its url is ignored.
        shown = _safe_shown_type(entry.get("type"), missing_label="<missing or odd>")
        return "wrong-type", f"entry type is {shown}, want 'http'; run: {swap}"
    if entry.get("enabled") is False:
        return "disabled", f"present but enabled = false; set enabled = true for {sid}"
    got = entry.get("url")
    if type(got) is not str or got.rstrip("/") != want.rstrip("/"):
        return "wrong-url", f"url is {safe_url(got, want)}, want {want}; run: {swap}"
    return "ok", f"registered at {want}"


def _judge_absent(tui: str, sid: str, entry: Any) -> tuple[str, str]:
    if entry is None:
        return "ok", "absent from user scope (expected)"
    return "drift", f"expected absent, but present in user scope; run: {fix_remove(tui, sid)}"


def _judge_on_demand(tui: str, sid: str, entry: Any) -> tuple[str, str]:
    if entry is None:
        return "ok", "on-demand (absent from user scope)"
    # Only Codex and Hermes honor enabled = false on an entry; Claude Code and Cursor ignore it.
    if tui in ("codex", "hermes") and type(entry) is dict and entry.get("enabled") is False:
        return "ok", "on-demand (disabled in user scope)"
    return "drift", f"expected on-demand, but active in user scope; run: {fix_remove(tui, sid)}"


def _judge_denied(
    tui: str,
    sid: str,
    entry: Any,
    *,
    claude_denied: set[str],
    claude_settings_error: str | None,
) -> tuple[str, str]:
    if tui == "claude":
        if claude_settings_error is not None:
            return "error", claude_settings_error
        if sid in claude_denied:
            if entry is not None:
                return "ok", "denied in ~/.claude/settings.json (overrides ~/.claude.json entry)"
            return "ok", "denied in ~/.claude/settings.json"
        if entry is not None:
            return (
                "drift",
                f'expected denied, but active in user scope and not in deniedMcpServers; '
                f'add {{"serverName": "{sid}"}} to ~/.claude/settings.json and run: {fix_remove(tui, sid)}',
            )
        return (
            "drift",
            f'not listed in deniedMcpServers in ~/.claude/settings.json; '
            f'add {{"serverName": "{sid}"}} to deniedMcpServers',
        )
    if entry is None or (tui in ("codex", "hermes") and type(entry) is dict and entry.get("enabled") is False):
        return "ok", "denied (absent/disabled in user scope)"
    return "drift", f"expected denied, but active in user scope; run: {fix_remove(tui, sid)}"


def normalize_host(name: Any) -> str | None:
    """Return short lowercase hostname (domain dropped), or None if unresolved/invalid."""
    if type(name) is not str or len(name) > MAX_HOST_LEN or _has_bad_unicode(name):
        return None
    short = name.strip().split(".", 1)[0].lower()
    if not short or short in UNRESOLVED_HOSTS or not _validate_match_str(SAFE_HOST, short, 63):
        return None
    return short


def _resolve_host(host: str | None) -> str | None:
    """Resolve current short lowercase hostname: explicit arg -> ADE_LOCAL_HOST -> socket.gethostname()."""
    if host is not None:
        return normalize_host(host)
    present, env_host = _validate_env_host()
    if present:
        return env_host
    try:
        raw_host = socket.gethostname()
    except OSError:
        return None
    return normalize_host(raw_host)


def _is_loopback_url(url: str) -> bool:
    if type(url) is not str or len(url) > MAX_URL_LEN or _has_bad_unicode(url):
        return False
    try:
        parsed = urlsplit(url)
        if parsed.scheme not in ("http", "https"):
            return False
        if parsed.port is not None:
            _validate_port(parsed.port)
    except ValueError:
        return False
    h = (parsed.hostname or "").lower()
    if not h:
        return False
    if h in LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _is_bonjour_near_miss(cur_host: str, hosts: list[str]) -> str | None:
    """Return the matched owner host if cur_host looks like a macOS Bonjour suffix (e.g. bigmac-2)."""
    if type(cur_host) is not str:
        return None
    for h in hosts:
        prefix = h + "-"
        if cur_host.startswith(prefix):
            suffix = cur_host[len(prefix):]
            if suffix and suffix.isascii() and suffix.isdigit():
                return h
    return None


def _judge_host_scoped_remote(
    tui: str,
    sid: str,
    entry: Any,
    *,
    hosts: list[str],
    remote_auth: dict[str, Any] | None,
) -> tuple[str, str]:
    """Judge a host-scoped `local-http` server on a host outside `hosts`.

    Absent or disabled is `ok`; an `https://` non-loopback route (Tailscale Funnel)
    is `ok`; a loopback URL or plain `http://` remote URL warns so dead loopback
    configs on non-owner hosts are caught.
    """
    host_list = ", ".join(hosts)
    keys = [k for k in (remote_auth or {}).get("keys", []) if k.lower() != "authorization"]
    key_hint = f" with {', '.join(keys)}" if keys else ""
    if entry is None:
        return "ok", f"host-scoped to {host_list} (absent on this host; optional remote https:// route{key_hint})"
    if type(entry) is not dict:
        return "wrong-type", f"entry is not a table/object; run: {fix_remove(tui, sid)}"
    if entry.get("enabled") is False:
        return "ok", f"host-scoped to {host_list} (disabled on this host)"
    if tui == "claude" and entry.get("type") not in CLAUDE_HTTP_TYPES:
        shown = _safe_shown_type(entry.get("type"), missing_label="<missing or odd>")
        return "wrong-type", f"entry type is {shown}, want 'http' (or remove on non-{host_list} host)"
    got = entry.get("url")
    if type(got) is not str or len(got) > MAX_URL_LEN or _has_bad_unicode(got) or not got.startswith(("http://", "https://")):
        return "wrong-url", f"url is {safe_url(got, '')}, expected absent or remote https:// route to {host_list}"
    try:
        parsed = urlsplit(got)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("invalid url")
        if parsed.port is not None:
            _validate_port(parsed.port)
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("credentials disallowed")
    except ValueError:
        return "wrong-url", f"url is {safe_url(got, '')}, expected absent or remote https:// route to {host_list}"
    if _is_loopback_url(got):
        return (
            "wrong-host-loopback",
            f"local bridge runs only on {host_list}; remove loopback entry ({fix_remove(tui, sid)}) "
            f"or point at the site Funnel https:// route{key_hint} "
            f"(if this is actually {host_list}, set ADE_LOCAL_HOST={hosts[0]})",
        )
    if got.startswith("https://"):
        return "ok", f"registered via remote HTTPS route (local bridge runs on {host_list})"
    return (
        "insecure-remote-url",
        f"remote route to {host_list} must use https:// (Tailscale Funnel){key_hint}; run: {fix_remove(tui, sid)}",
    )


def observe_mcp(
    roster: list[dict[str, Any]],
    tuis: list[str],
    *,
    home: Path,
    host: str | None = None,
) -> dict[str, list[Row]]:
    """Per TUI, one row per expected server (``mcp`` kind; status ok|warn|unknown|error).
    Reads at most five config files; writes nothing."""
    cur_host = _resolve_host(host)
    out: dict[str, list[Row]] = {t: [] for t in tuis}
    for tui in tuis:
        wanted = [r for r in roster if tui in r.get("expected", {})]
        if not wanted:
            continue
        loader = _LOADERS.get(tui)
        reason = NO_MCP_FILE.get(tui, "no file-readable MCP config known for this TUI")
        if tui == "hermes" and yaml is None:
            loader, reason = None, "PyYAML is not importable here, so ~/.hermes/config.yaml is not read"
        if loader is None:
            out[tui].append(("mcp", f"{tui}/*", "unknown", reason))
            continue
        claude_projects: dict[str, dict[str, Any]] = {}
        claude_denied: set[str] = set()
        claude_settings_error: str | None = None
        try:
            if tui == "claude":
                path, servers, claude_projects = _load_claude_data(home)
            else:
                path, servers = loader(home)
        except (OSError, ValueError, UnicodeDecodeError, RecursionError) as e:
            label = "YAMLError" if type(e) is _StrictYamlError else type(e).__name__
            out[tui].append((
                "mcp",
                f"{tui}/*",
                "error",
                _sanitize_text(f"{tui} MCP config unreadable: {label}", preserve_newlines=False),
            ))
            continue
        if tui == "claude":
            claude_denied, claude_settings_error = _load_claude_denied(home)

        for r in wanted:
            sid = r["id"]
            exp = r["expected"][tui]
            entry = servers.get(sid) if servers is not None else None

            if exp == "absent":
                state, detail = _judge_absent(tui, sid, entry)
                out[tui].append(("mcp", f"{tui}/{sid}", "ok" if state == "ok" else "warn",
                                 detail if state == "ok" else f"{state}: {detail}"))
                continue

            if exp == "on-demand":
                state, detail = _judge_on_demand(tui, sid, entry)
                out[tui].append(("mcp", f"{tui}/{sid}", "ok" if state == "ok" else "warn",
                                 detail if state == "ok" else f"{state}: {detail}"))
                continue

            if exp == "denied":
                state, detail = _judge_denied(
                    tui, sid, entry,
                    claude_denied=claude_denied,
                    claude_settings_error=claude_settings_error,
                )
                status = "ok" if state == "ok" else ("error" if state == "error" else "warn")
                out[tui].append(("mcp", f"{tui}/{sid}", status,
                                 detail if status in ("ok", "error") else f"{state}: {detail}"))
                continue

            if exp.startswith("project:"):
                proj_raw = exp[len("project:"):]
                if tui != "claude":
                    out[tui].append(("mcp", f"{tui}/{sid}", "unknown",
                                     f"project-scoped MCP ({proj_raw}) is not checked for {tui}"))
                    continue
                proj_path = _expand_home(proj_raw, home)
                proj_entry = claude_projects.get(proj_path, {}).get(sid)
                if r["transport"] == "stdio":
                    state, detail = _judge_stdio(tui, sid, r["command"], r.get("args", []), proj_entry, home=home)
                else:
                    state, detail = _judge(tui, sid, r["url"], proj_entry)
                if servers is None:
                    detail = f"{path} absent (TUI not set up?); {detail}"
                out[tui].append(("mcp", f"{tui}/{sid}", "ok" if state == "ok" else "warn",
                                 f"project {proj_raw}: {detail}" if state == "ok" else f"{state} (project {proj_raw}): {detail}"))
                continue

            if exp == "user-lazy":
                state, detail = _judge_stdio_lazy(
                    tui,
                    sid,
                    r["command"],
                    r.get("args", []),
                    entry,
                    home=home,
                    wrapper=r.get("lazy_wrapper", DEFAULT_LAZY_WRAPPER),
                    idle_seconds=r.get("lazy_idle_seconds", DEFAULT_LAZY_IDLE_SECONDS),
                )
                if servers is None:
                    detail = f"{path} absent (TUI not set up?); {detail}"
                out[tui].append(("mcp", f"{tui}/{sid}", "ok" if state == "ok" else "warn",
                                 detail if state == "ok" else f"{state}: {detail}"))
                continue

            # exp == "user"
            hosts = r.get("hosts")
            if hosts and r["transport"] == "local-http":
                host_list = ", ".join(hosts)
                if cur_host is None:
                    out[tui].append((
                        "mcp",
                        f"{tui}/{sid}",
                        "unknown",
                        f"host-scoped to {host_list} (current host unknown; set ADE_LOCAL_HOST)",
                    ))
                    continue
                if cur_host not in hosts:
                    near = _is_bonjour_near_miss(cur_host, hosts)
                    if near is not None:
                        out[tui].append((
                            "mcp",
                            f"{tui}/{sid}",
                            "warn",
                            f"ambiguous-host: hostname {cur_host!r} looks like a Bonjour-suffixed {near!r} "
                            f"(owner hosts: {host_list}); set ADE_LOCAL_HOST={near} if this is the {sid} host, "
                            f"or fix the hostname",
                        ))
                        continue
                    try:
                        has_local_hermes = sid == "hermes" and _exists_regular_nofollow(home / ".hermes" / "config.yaml")
                    except (OSError, ValueError):
                        has_local_hermes = sid == "hermes"
                    if has_local_hermes:
                        out[tui].append((
                            "mcp",
                            f"{tui}/{sid}",
                            "warn",
                            f"ambiguous-host: local ~/.hermes/config.yaml exists on host {cur_host!r} "
                            f"(owner hosts: {host_list}); set ADE_LOCAL_HOST={hosts[0]} if this is the Hermes host",
                        ))
                        continue
                    if servers is None:
                        out[tui].append((
                            "mcp",
                            f"{tui}/{sid}",
                            "ok",
                            f"host-scoped to {host_list} (absent on this host)",
                        ))
                        continue
                    state, detail = _judge_host_scoped_remote(
                        tui, sid, entry, hosts=hosts, remote_auth=r.get("remote_auth"),
                    )
                    out[tui].append((
                        "mcp",
                        f"{tui}/{sid}",
                        "ok" if state == "ok" else "warn",
                        detail if state == "ok" else f"{state}: {detail}",
                    ))
                    continue

            if r["transport"] == "stdio":
                state, detail = _judge_stdio(tui, sid, r["command"], r.get("args", []), entry, home=home)
                if servers is None:
                    detail = f"{path} absent (TUI not set up?); {detail}"
                out[tui].append(("mcp", f"{tui}/{sid}", "ok" if state == "ok" else "warn",
                                 detail if state == "ok" else f"{state}: {detail}"))
                continue
            want = r["url"]
            if servers is None:
                out[tui].append(("mcp", f"{tui}/{sid}", "warn",
                                 f"missing: {path} absent (TUI not set up?); {fix_add(tui, sid, want)}"))
                continue
            state, detail = _judge(tui, sid, want, entry)
            out[tui].append(("mcp", f"{tui}/{sid}", "ok" if state == "ok" else "warn",
                             detail if state == "ok" else f"{state}: {detail}"))
    return out


# -------------------------------------------------------------------- skills

def _default_runner(argv: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return _run_bounded_subprocess(
        argv,
        env,
        timeout_s=SKILL_CHECK_TIMEOUT_S,
        max_output_bytes=MAX_SUBPROCESS_BYTES,
    )


def classify_skill_state(state: str) -> str:
    """ok | unknown | missing | dangling | elsewhere | other. Copy-target rows carry a
    trailing ``(<dest>)`` (``copied (/x)``), stripped first."""
    if type(state) is not str:
        return "other"
    idx = state.find(" (")
    if idx != -1 and state.endswith(")"):
        state = state[:idx]
    if state in ("linked", "copied", "present") or state.startswith(("via ", "self-managed by ")):
        return "ok"
    if state.startswith("not installed"):
        return "unknown"
    if state == "missing":
        return "missing"
    if state.startswith("dangling"):
        return "dangling"
    if state.startswith(("other link", "chained", "real", "stale copy")):
        return "elsewhere"
    return "other"


def parse_skill_check(text: str) -> tuple[dict[str, dict[str, str]], bool]:
    """(tui -> skill -> state, complete). Complete = the last non-empty line is the
    ``== end`` sentinel and every skill header has at least one row."""
    if type(text) is not str:
        return {}, False
    lines = [ln for ln in _split_lines_strict(text) if ln.strip()]
    complete = bool(lines) and lines[-1] == "== end"
    table: dict[str, dict[str, str]] = {}
    skill = None
    rowed: set[str] = set()
    headers: list[str] = []
    for line in lines[:-1] if complete else lines:
        if line.startswith("== "):
            skill = line[3:].strip()
            headers.append(skill)
        elif line.startswith("  ") and skill is not None:
            parts = line.split(None, 1)
            if len(parts) == 2:
                table.setdefault(parts[0], {})[skill] = parts[1].strip()
                rowed.add(skill)
    if any(h not in rowed for h in headers):
        complete = False
    return table, complete


def _stderr_warning_owner(text: str) -> str | None:
    """Linear-time structural check for 'warning: <tui-id> ' prefix."""
    prefix = "warning: "
    if not text.startswith(prefix):
        return None
    space = text.find(" ", len(prefix))
    if space <= len(prefix):
        return None
    cand = text[len(prefix):space]
    if _validate_match_str(SAFE_ID, cand, MAX_ID_LEN):
        return cand
    return None


def observe_skills(
    root: Path,
    tuis: list[str],
    *,
    home: Path | None = None,
    runner: Runner | None = None,
) -> tuple[dict[str, list[Row]], list[Row]]:
    """Per-TUI ``skill`` rows (ok summary or per-skill warns) plus global rows.
    Runs ``skill-everywhere --check --all`` and nothing else."""
    script = root.joinpath(*SKILL_SCRIPT)
    fix = f"{script} --all"
    glob: list[Row] = []
    out: dict[str, list[Row]] = {t: [] for t in tuis}
    # An inherited ONLY/NO_COPY/root override would narrow or redirect the check and still print a
    # complete-looking report (bin/ade-update helper_env, round 15): drop them all.
    drop = SKILL_ENV_OVERRIDES + (SKILL_ENV_HOME_RELATIVE if home is not None else ())
    env = {k: v for k, v in os.environ.items() if k not in drop}
    try:
        if home is not None:
            env["HOME"] = _validate_abs_dir_str(os.fspath(home), "home")
        else:
            env["HOME"] = str(_resolve_env_home(os.environ))
    except ValueError as e:
        glob.append((
            "skill",
            "skill-everywhere",
            "warn",
            _sanitize_text(f"check could not run ({type(e).__name__}: {e})", preserve_newlines=False),
        ))
        return out, glob
    run = runner or _default_runner
    try:
        cp = run([str(script), "--check", "--all"], env)
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        glob.append(("skill", "skill-everywhere", "warn", f"check could not run ({type(e).__name__})"))
        return out, glob
    stdout_text = cp.stdout if type(cp.stdout) is str else ""
    stderr_text = cp.stderr if type(cp.stderr) is str else ""
    table, complete = parse_skill_check(stdout_text)
    if not complete:
        glob.append(("skill", "skill-everywhere", "warn",
                     f"check ended early (rc {cp.returncode}, no '== end'); no skill result trusted"))
        return out, glob
    attached: dict[str, list[Row]] = {t: [] for t in tuis}
    counts: dict[str, int] = {}
    dropped = 0
    for line in _split_lines_strict(stderr_text):
        if line.strip():
            # Sanitize before truncating so a secret straddling column 200 is never partially emitted.
            text = _sanitize_text(line, preserve_newlines=False)[:200]
            if text:
                counts[text] = counts.get(text, 0) + 1
    for text, times in counts.items():
        shown = text + (f" (x{times})" if times > 1 else "")
        # The script's own TUI-specific warnings start `warning: <tui-id> ` (the mandatory space rejects the
        # per-skill form `warning: <skill>: ...`, so a skill named like a TUI stays global). Every line is
        # attributed; only the GLOBAL rows are capped, so a late Hermes warning is never lost.
        cand = _stderr_warning_owner(text)
        owner = cand if cand is not None and cand in attached else None
        if owner:
            attached[owner].append(("skill", f"{owner}/warning", "warn", shown))
        elif sum(1 for g in glob if g[1] == "skill-everywhere") < MAX_STDERR_ROWS:
            glob.append(("skill", "skill-everywhere", "warn", shown))
        else:
            dropped += 1
    if dropped:
        glob.append(("skill", "skill-everywhere", "warn", f"(+{dropped} more distinct stderr lines)"))
    if cp.returncode not in (0, 1):
        glob.append(("skill", "skill-everywhere", "warn", f"check exited rc {cp.returncode}"))
    # cursor-agent-style TUIs read ~/.claude/skills: judge claude first, independent of table order.
    claude_states = table.get("claude") or {}
    claude_gaps = any(classify_skill_state(st) not in ("ok", "unknown") for st in claude_states.values())
    claude_unchecked = bool(claude_states) and all(
        classify_skill_state(st) == "unknown" for st in claude_states.values())
    for tui in tuis:
        out[tui].extend(attached[tui])
        states = table.get(tui)
        if not states:
            out[tui].append(("skill", f"{tui}/*", "unknown", "skill-everywhere reported nothing for this TUI"))
            continue
        if all(st.startswith("via ") and "claude" in st for st in states.values()):
            if claude_gaps:
                out[tui].append(("skill", f"{tui}/via-claude", "warn",
                                 "reads ~/.claude/skills, which has gaps (see claude/* rows)"))
                continue
            if claude_unchecked or not claude_states:
                out[tui].append(("skill", f"{tui}/*", "unknown",
                                 "reads ~/.claude/skills, which was not checked (claude not installed or not reported)"))
                continue
        groups: dict[str, list[str]] = {}
        for skill, state in sorted(states.items()):
            groups.setdefault(classify_skill_state(state), []).append(skill)
        n = len(states)
        if len(groups.get("unknown", [])) == n:
            reason = _sanitize_text(next(iter(states.values())), preserve_newlines=False)[:160]
            out[tui].append(("skill", f"{tui}/*", "unknown", reason))
            continue
        bad = {k: v for k, v in groups.items() if k not in ("ok", "unknown")}
        if not bad:
            out[tui].append(("skill", f"{tui}/*", "ok", f"{len(groups.get('ok', []))}/{n} skills linked"))
            continue
        for kind in ("missing", "dangling", "elsewhere", "other"):
            names = bad.get(kind)
            if not names:
                continue
            safe_names = [_sanitize_text(nm, preserve_newlines=False) for nm in names[:MAX_DETAIL_LINES]]
            shown = ", ".join(safe_names) + (f" (+{len(names) - MAX_DETAIL_LINES} more)" if len(names) > MAX_DETAIL_LINES else "")
            label = {"elsewhere": "points elsewhere or not our link"}.get(kind, kind)
            out[tui].append(("skill", f"{tui}/{kind}", "warn", f"{len(names)} {label}: {shown}; run: {fix}"))
    return out, glob


# ------------------------------------------------------------------- combine

def observe(
    root: Path,
    *,
    home: Path | None = None,
    roster_path: Path | None = None,
    runner: Runner | None = None,
    host: str | None = None,
) -> list[Row]:
    """All rows: per TUI one ``tui`` summary then its ``mcp``/``skill`` detail rows
    (non-ok only, plus ok MCP rows), then global rows. ``[]`` when both the registry and
    skill-everywhere are absent (fixture catalogs); exactly one of them is an error row."""
    path = roster_path if roster_path is not None else default_roster_path(root)
    script_path = root.joinpath(*SKILL_SCRIPT)
    try:
        has_script = _exists_regular_nofollow(script_path)
    except (OSError, ValueError) as e:
        return [("tui", "roster", "error", _sanitize_text(f"skill-everywhere unreadable ({script_path}): {e}", preserve_newlines=False))]
    try:
        has_roster = _exists_regular_nofollow(path)
    except (OSError, ValueError) as e:
        return [("tui", "roster", "error", _sanitize_text(f"MCP roster unreadable ({path}): {e}", preserve_newlines=False))]
    if not has_script and not has_roster:
        return []
    if has_script and not has_roster:
        return [("tui", "roster", "error", _sanitize_text(f"MCP roster missing ({path}); skill-everywhere is present", preserve_newlines=False))]
    if not has_script:
        return [("tui", "roster", "error", _sanitize_text(f"{script_path} missing; the TUI roster cannot be read", preserve_newlines=False))]
    try:
        home_dir = Path(_validate_abs_dir_str(os.fspath(home), "home")) if home is not None else _resolve_env_home()
    except (OSError, ValueError) as e:
        return [("tui", "roster", "error", _sanitize_text(f"invalid HOME: {e}", preserve_newlines=False))]
    try:
        tuis = tui_roster(root)
        roster = load_registry(path, tuis)
    except (OSError, ValueError, UnicodeDecodeError) as e:
        return [("tui", "roster", "error", _sanitize_text(f"TUI/MCP roster unreadable ({path}): {e}", preserve_newlines=False))]
    mcp = observe_mcp(roster, tuis, home=home_dir, host=host)
    skills, glob = observe_skills(root, tuis, home=home, runner=runner)
    rows: list[Row] = []
    for tui in tuis:
        det = mcp[tui] + skills[tui]
        statuses = {r[2] for r in det}
        if "error" in statuses:
            status = "error"
        elif "warn" in statuses:
            status = "warn"
        elif "unknown" in statuses:
            status = "unknown"  # partly unchecked is never reported as ok
        else:
            status = "ok"
        parts = []
        for kind, label in (("mcp", "mcp"), ("skill", "skills")):
            sub = [r for r in det if r[0] == kind]
            if not sub:
                parts.append(f"{label}: none marked" if kind == "mcp" else f"{label}: n/a")
            elif all(r[2] == "ok" for r in sub):
                parts.append(f"{label}: ok" + (f" ({len(sub)})" if kind == "mcp" else f" ({sub[0][3].split()[0]})"))
            elif all(r[2] == "unknown" for r in sub):
                parts.append(f"{label}: unknown ({sub[0][3]})")
            else:
                parts.append(f"{label}: {sum(1 for r in sub if r[2] not in ('ok', 'unknown'))} gap(s)")
        rows.append(("tui", tui, status, "; ".join(parts)))
        rows.extend(r for r in det if r[2] != "unknown" and (r[0] == "mcp" or r[2] != "ok"))
    rows.extend(glob)
    return rows


if __name__ == "__main__":
    root_dir = Path(__file__).resolve().parent.parent
    rows = observe(root_dir)
    for kind, rid, st, detail in rows:
        print(f"{kind:<5} {rid:<28} {st:<7} {_sanitize_text(detail, preserve_newlines=False)}")
    sys.exit(1 if any(r[2] == "error" for r in rows) else 0)
