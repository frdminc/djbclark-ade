"""ade_gh_app_token: zero-disk GitHub App RS256 JWT signer and read-only installation token minter.

Pure stdlib Python 3.10+ using `openssl dgst -sha256 -sign /dev/fd/<pipe>` (zero
private-key temp files on disk, zero secrets on argv, zero third-party crypto dependencies).

Credentials are declared and stored solely in `sudo-secretspec`:
  - `FRDMINC_FLEET_RO_GH_APP_ID`
  - `FRDMINC_FLEET_RO_GH_APP_INSTALLATION_ID`
  - `FRDMINC_FLEET_RO_GH_APP_PRIVATE_KEY`

Short-lived (~1h) installation tokens are cached atomically (`0600`, `O_NOFOLLOW`, `flock`)
under `~/.local/state/djbclark-ade/gh-ro-token/token.json` (overridable via
`ADE_GH_RO_TOKEN_CACHE`) and refreshed whenever fewer than 300 s remain before expiry.
Never prints or logs private keys or installation tokens.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.message import Message
import errno
import fcntl
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import selectors
import shutil
import ssl
import stat
import subprocess
import sys
import time
from typing import Any, Callable, Mapping
import unicodedata
import urllib.error
import urllib.parse
import urllib.request

SECRET_APP_ID = "FRDMINC_FLEET_RO_GH_APP_ID"
SECRET_INSTALLATION_ID = "FRDMINC_FLEET_RO_GH_APP_INSTALLATION_ID"
SECRET_PRIVATE_KEY = "FRDMINC_FLEET_RO_GH_APP_PRIVATE_KEY"
ALL_SECRET_NAMES = (SECRET_APP_ID, SECRET_INSTALLATION_ID, SECRET_PRIVATE_KEY)

ENV_TOKEN_CACHE = "ADE_GH_RO_TOKEN_CACHE"
ENV_API_BASE = "ADE_GH_APP_API_BASE"

DEFAULT_API_BASE = "https://api.github.com"
DEFAULT_OPENSSL = "/usr/bin/openssl"
DEFAULT_SECRETSPEC = "sudo-secretspec"
STANDARD_SECRETSPEC_PATHS = (
    "/usr/local/bin/sudo-secretspec",
    "/usr/bin/sudo-secretspec",
    "/run/current-system/sw/bin/sudo-secretspec",
)
REFRESH_MARGIN_S = 300.0
MAX_TOKEN_CACHE_BYTES = 64 * 1024
DEFAULT_HTTP_TIMEOUT_S = 20.0

_MAX_PEM_BYTES = 16 * 1024
_MAX_SECRET_BYTES = 64 * 1024
_MAX_SIG_BYTES = 4096
_MAX_STDERR_BYTES = 8192
_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
_MAX_RESPONSE_HEADERS = 128
_MAX_RESPONSE_HEADER_BYTES = 64 * 1024
_MAX_TIMEOUT_S = 3600.0
_OPENSSL_SIGN_TIMEOUT_S = 15.0
_MAX_EPOCH_INT = 253402300799  # 9999-12-31T23:59:59Z
_MAX_EPOCH_S = float(_MAX_EPOCH_INT)
_MAX_SIGN_EPOCH_INT = _MAX_EPOCH_INT - 540
_MIN_SIGN_EPOCH_INT = 60
_MAX_TOKEN_STR_LEN = 4096
_MAX_PATH_LEN = 4096
_MAX_PATH_COMPONENT_BYTES = 255
_MAX_REASON_LEN = 1024
_MAX_PERM_ENTRIES = 128
_MAX_PERM_KEY_LEN = 128
_MAX_SANITIZE_INPUT = 65_536
_MAX_ERROR_DETAIL_LEN = 240
_MAX_UNQUOTE_PASSES = 5
_MAX_NESTED_URL_DEPTH = 3
_MAX_JSON_INT_DIGITS = 4300
_MAX_JSON_EXP_DIGITS = 6
_MAX_JSON_DEPTH = 32
_MAX_JSON_NODES = 20_000
_MAX_CACHE_JSON_DEPTH = 8
_MAX_CACHE_JSON_NODES = 256
_MAX_HEADER_SCAN_WINDOW = 128

_PEM_DASHES = "-" * 5
_PEM_BEGIN = _PEM_DASHES + "BEGIN "
_PEM_END = _PEM_DASHES + "END "
_PEM_BEGIN_BYTES = _PEM_BEGIN.encode("ascii")
_PEM_END_BYTES = _PEM_END.encode("ascii")
_PEM_DASHES_BYTES = _PEM_DASHES.encode("ascii")
_GH_TOKEN_PREFIXES = (
    "gh" + "p_",
    "gh" + "o_",
    "gh" + "u_",
    "gh" + "s_",
    "gh" + "r_",
    "github_" + "pat_",
)

READ_ONLY_PERMISSIONS: dict[str, str] = {
    "actions": "read",
    "checks": "read",
    "contents": "read",
    "issues": "read",
    "metadata": "read",
    "pull_requests": "read",
    "statuses": "read",
}

_NUMERIC_ID_RE = re.compile(r"\A[1-9][0-9]{0,14}\Z", re.ASCII)
_CONTENT_LENGTH_RE = re.compile(r"\A[0-9]{1,12}\Z", re.ASCII)
_SECRET_NAME_RE = re.compile(r"\A[A-Z][A-Z0-9_]{0,127}\Z", re.ASCII)
_HOST_LABEL_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z", re.ASCII)
_PEM_LABEL_RE = re.compile(r"\A[A-Z0-9][A-Z0-9 ]{0,95}\Z", re.ASCII)
_HEX4_RE = re.compile(r"\A[0-9a-fA-F]{4}\Z", re.ASCII)
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_AUTH_SCHEMES = frozenset(
    {"bearer", "basic", "token", "digest", "negotiate", "bot", "mac", "ssws", "aws4-hmac-sha256"}
)
_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "access_key",
        "access_token",
        "api_key",
        "apikey",
        "auth",
        "auth_key",
        "auth_token",
        "authorization",
        "bearer",
        "client_key",
        "client_secret",
        "code",
        "cookie",
        "credential",
        "credentials",
        "gh_token",
        "github_token",
        "id_token",
        "jwt",
        "oauth_token",
        "pass",
        "passwd",
        "password",
        "private_key",
        "pwd",
        "refresh_token",
        "secret",
        "secret_key",
        "session",
        "session_id",
        "session_key",
        "session_token",
        "sessionid",
        "set_cookie",
        "sig",
        "signature",
        "signing_key",
        "token",
        "x_amz_credential",
        "x_amz_security_token",
        "x_amz_signature",
        "x_goog_signature",
    }
)
_SENSITIVE_KEY_SUFFIXES = (
    "_token",
    "_secret",
    "_password",
    "_passwd",
    "_apikey",
    "_api_key",
    "_private_key",
    "_access_key",
    "_secret_key",
    "_signing_key",
    "_session_key",
    "_auth_key",
    "_signature",
    "_credential",
    "_credentials",
    "_jwt",
    "_auth",
)
_SENSITIVE_KEY_PREFIXES = (
    "token_",
    "secret_",
    "auth_",
    "oauth_",
    "api_key_",
    "access_token_",
    "id_token_",
)
_URL_STOP_CHARS = frozenset(" \t\r\n\v\f<>\"'`")
_AUTH_STOP_CHARS = frozenset(" \t\r\n\v\f,;\"'}>")
_KV_SEPS = frozenset("&;,")
_MACOS_ROOT_SYMLINKS = frozenset({"var", "tmp", "etc"})
_ALLOWED_HTTP_METHODS = frozenset({"GET", "POST"})
_SAFE_QUERY_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_=&-")
_SAFE_PATH_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/_-")


class GhAppTokenError(RuntimeError):
    """Non-secret error raised during GitHub App JWT signing or installation token minting."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse all 3xx redirects so Authorization Bearer JWT/tokens are never forwarded."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        safe_code = code if type(code) is int else 0
        raise urllib.error.HTTPError(
            req.full_url,
            safe_code,
            f"redirect refused ({safe_code})",
            Message(),
            fp,
        )


@dataclass(frozen=True)
class MintedToken:
    token: str = field(repr=False)
    expires_at: str
    expires_epoch: float
    app_id: str
    installation_id: str
    permissions: dict[str, str] = field(default_factory=dict)
    api_base: str = DEFAULT_API_BASE


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _has_forbidden_unicode(text: str) -> bool:
    for ch in text:
        if ch == "\x00" or unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            return True
    return False


def _has_lone_surrogate(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            return True
    return False


def _assert_no_lone_surrogates(obj: Any, *, max_nodes: int = 1024) -> None:
    """Iterative check rejecting lone surrogates in JSON-serializable values."""
    stack: list[Any] = [obj]
    nodes = 0
    while stack:
        cur = stack.pop()
        if nodes + len(stack) >= max_nodes:
            raise GhAppTokenError("JSON payload exceeds node limit")
        nodes += 1
        ctype = type(cur)
        if ctype is str:
            if _has_lone_surrogate(cur):
                raise GhAppTokenError("refused lone surrogate in JSON payload")
        elif ctype is dict:
            for k, v in cur.items():
                if nodes + len(stack) >= max_nodes:
                    raise GhAppTokenError("JSON payload exceeds node limit")
                if type(k) is not str or _has_lone_surrogate(k):
                    raise GhAppTokenError("refused invalid key in JSON payload")
                stack.append(v)
        elif ctype is list or ctype is tuple:
            if nodes + len(stack) + len(cur) >= max_nodes:
                raise GhAppTokenError("JSON payload exceeds node limit")
            stack.extend(cur)
        elif ctype is float:
            if not math.isfinite(cur):
                raise GhAppTokenError("refused non-finite float in JSON payload")


def _truncate_at_url_boundary(text: str, cap: int) -> str:
    if len(text) <= cap:
        return text
    clipped = text[:cap]
    tok_start = cap
    while tok_start > 0 and clipped[tok_start - 1] not in _URL_STOP_CHARS:
        tok_start -= 1
    tail = clipped[tok_start:]
    if tok_start > 0 and ("://" in tail or tail.endswith((":", ":/")) or _looks_like_scheme_prefix(tail)):
        return clipped[:tok_start]
    return clipped


def _looks_like_scheme_prefix(tail: str) -> bool:
    if not tail or len(tail) > 16:
        return False
    low = tail.lower()
    for scheme in ("http", "https", "ftp", "ftps", "git", "ssh", "ws", "wss"):
        if scheme.startswith(low) or low.startswith(scheme + ":"):
            return True
    return False


def _strip_ansi(text: str) -> str:
    """Linear-time O(N) ANSI/VT/C1 escape stripper."""
    n = len(text)
    if n == 0 or ("\x1b" not in text and text.isascii()):
        return text
    out: list[str] = []
    i = 0
    while i < n:
        ch = text[i]
        oc = ord(ch)
        if oc == 0x1B:
            if i + 1 >= n:
                i += 1
                continue
            nxt = text[i + 1]
            on = ord(nxt)
            if nxt == "[":
                # CSI: params 0x30..0x3f, intermediates 0x20..0x2f, final 0x40..0x7e
                j = i + 2
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    i = j + 1
                else:
                    i = j
                continue
            if nxt == "]":
                # OSC: terminated by BEL (0x07), ST (ESC \), or C1 ST (0x9c)
                i = _skip_string_seq(text, i + 2, allow_bel=True)
                continue
            if nxt in ("P", "X", "^", "_"):
                # DCS / SOS / PM / APC: terminated by ST (ESC \) or C1 ST (0x9c)
                i = _skip_string_seq(text, i + 2, allow_bel=False)
                continue
            if 0x20 <= on <= 0x2E:
                # nF sequence excluding '/' (0x2f) so ESC /def preserves '/def'
                j = i + 2
                while j < n and 0x20 <= ord(text[j]) <= 0x2E:
                    j += 1
                if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                    i = j + 1
                else:
                    i = j
                continue
            if 0x30 <= on <= 0x7E:
                i += 2
                continue
            # Unrecognized ESC (including ESC /): drop ESC alone and keep following text
            i += 1
            continue
        if oc == 0x9B:
            j = i + 1
            while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                j += 1
            if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                i = j + 1
            else:
                i = j
            continue
        if oc == 0x9D:
            i = _skip_string_seq(text, i + 1, allow_bel=True)
            continue
        if oc in (0x90, 0x98, 0x9E, 0x9F):
            i = _skip_string_seq(text, i + 1, allow_bel=False)
            continue
        if 0x80 <= oc <= 0x9F:
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _skip_string_seq(text: str, start: int, *, allow_bel: bool) -> int:
    n = len(text)
    j = start
    while j < n:
        c = text[j]
        oc = ord(c)
        if allow_bel and oc == 0x07:
            return j + 1
        if oc == 0x9C:
            return j + 1
        if oc == 0x1B and j + 1 < n and text[j + 1] == "\\":
            return j + 2
        j += 1
    return n


def _redact_pem_blocks(text: str) -> str:
    """Linear-time O(N) PEM block redactor with header scan capped at start + 128."""
    if _PEM_BEGIN not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    begin_len = len(_PEM_BEGIN)
    end_len = len(_PEM_END)
    dash_len = len(_PEM_DASHES)
    while pos < n:
        start = text.find(_PEM_BEGIN, pos)
        if start == -1:
            out.append(text[pos:])
            break
        label_start = start + begin_len
        hdr_limit = min(n, start + _MAX_HEADER_SCAN_WINDOW)
        hdr_end = text.find(_PEM_DASHES, label_start, hdr_limit)
        if hdr_end == -1:
            out.append(text[pos:label_start])
            pos = label_start
            continue
        label = text[label_start:hdr_end]
        if not _PEM_LABEL_RE.fullmatch(label) or ("PRIVATE" not in label and "KEY" not in label):
            out.append(text[pos:label_start])
            pos = label_start
            continue
        out.append(text[pos:start])
        out.append("[REDACTED_PEM]")
        end_start = text.find(_PEM_END, hdr_end + dash_len)
        if end_start == -1:
            pos = n
            break
        end_label_start = end_start + end_len
        end_limit = min(n, end_start + _MAX_HEADER_SCAN_WINDOW)
        end_hdr = text.find(_PEM_DASHES, end_label_start, end_limit)
        if end_hdr == -1:
            pos = n
            break
        pos = end_hdr + dash_len
    return "".join(out)


def _is_scheme_char(ch: str) -> bool:
    return ("a" <= ch <= "z") or ("A" <= ch <= "Z") or ("0" <= ch <= "9") or ch in "+.-"


def _is_valid_port(port: str) -> bool:
    if not port or len(port) > 5:
        return False
    if port[0] < "1" or port[0] > "9":
        return False
    for ch in port:
        if ch < "0" or ch > "9":
            return False
    return 1 <= int(port) <= 65535


def _is_valid_host(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    if "%" in host or "@" in host or "\\" in host:
        return False
    labels = host.split(".")
    for label in labels:
        if not _HOST_LABEL_RE.fullmatch(label):
            return False
    return True


def _is_valid_hostport(hostport: str) -> bool:
    if not hostport or "@" in hostport or "\\" in hostport or " " in hostport:
        return False
    if hostport[0] == "[":
        close = hostport.find("]")
        if close == -1:
            return False
        inner = hostport[1:close]
        if not inner or len(inner) > 64:
            return False
        addr_part = inner
        zone_idx = inner.find("%")
        if zone_idx != -1:
            addr_part = inner[:zone_idx]
            zone = inner[zone_idx + 1 :]
            if not zone:
                return False
        try:
            ipaddress.IPv6Address(addr_part)
        except ValueError:
            return False
        rest = hostport[close + 1 :]
        if not rest:
            return True
        if rest[0] != ":":
            return False
        return _is_valid_port(rest[1:])
    if "%" in hostport:
        return False
    colon = hostport.find(":")
    if colon == -1:
        return _is_valid_host(hostport)
    if hostport.find(":", colon + 1) != -1:
        return False
    return _is_valid_host(hostport[:colon]) and _is_valid_port(hostport[colon + 1 :])


def _multi_unquote(value: str, *, max_passes: int = _MAX_UNQUOTE_PASSES) -> str:
    cur = value
    cap = max(256, len(value) * 2)
    for _ in range(max_passes):
        if "%" not in cur:
            break
        nxt = urllib.parse.unquote(cur)
        if nxt == cur or len(nxt) > cap:
            break
        cur = nxt
    return cur


def _is_sensitive_key(raw_key: str) -> bool:
    key = raw_key
    if len(key) > 256:
        key = key[:256]
    norm = _multi_unquote(key).strip().lower().replace("-", "_")
    if not norm:
        return False
    if norm in _SENSITIVE_QUERY_KEYS:
        return True
    if norm.startswith(_SENSITIVE_KEY_PREFIXES) or norm.endswith(_SENSITIVE_KEY_SUFFIXES):
        return True
    return False


def _redact_kv_pairs(segment: str, *, depth: int = 0) -> tuple[str, bool]:
    if not segment or ("=" not in segment and "://" not in segment and "%" not in segment):
        return segment, False
    out: list[str] = []
    changed = False
    n = len(segment)
    i = 0
    while i < n:
        sep_idx = i
        while sep_idx < n and segment[sep_idx] not in _KV_SEPS:
            sep_idx += 1
        item = segment[i:sep_idx]
        sep = segment[sep_idx] if sep_idx < n else ""
        eq = item.find("=")
        if eq == -1:
            if depth < _MAX_NESTED_URL_DEPTH and item:
                unq_item = _multi_unquote(item)
                if "://" in unq_item:
                    scrubbed_item = _redact_urls(unq_item, _depth=depth + 1)
                    if scrubbed_item != unq_item:
                        out.append(scrubbed_item)
                        changed = True
                    else:
                        out.append(item)
                else:
                    out.append(item)
            else:
                out.append(item)
        else:
            k = item[:eq]
            v = item[eq + 1 :]
            unq_k = _multi_unquote(k) if (":" in k or "%" in k) else k
            if depth < _MAX_NESTED_URL_DEPTH and "://" in unq_k:
                unq_item = _multi_unquote(item)
                scrubbed_item = _redact_urls(unq_item, _depth=depth + 1)
                if scrubbed_item != unq_item:
                    out.append(scrubbed_item)
                    changed = True
                else:
                    out.append(item)
            elif _is_sensitive_key(k):
                out.append(f"{k}=[REDACTED]")
                changed = True
            elif depth < _MAX_NESTED_URL_DEPTH and v:
                unq = _multi_unquote(v)
                if "://" in unq:
                    scrubbed = _redact_urls(unq, _depth=depth + 1)
                    if scrubbed != unq:
                        out.append(f"{k}={scrubbed}")
                        changed = True
                    else:
                        out.append(item)
                elif "=" in unq and unq != v:
                    scrubbed_kv, sub_changed = _redact_kv_pairs(unq, depth=depth + 1)
                    if "?" in scrubbed_kv or "#" in scrubbed_kv:
                        scrubbed_nested = _redact_bare_fragments(scrubbed_kv, _depth=depth + 1)
                        if scrubbed_nested != scrubbed_kv:
                            scrubbed_kv = scrubbed_nested
                            sub_changed = True
                    if sub_changed:
                        out.append(f"{k}={scrubbed_kv}")
                        changed = True
                    else:
                        out.append(item)
                elif "=" in unq and ("?" in unq or "#" in unq):
                    scrubbed_nested = _redact_bare_fragments(unq, _depth=depth + 1)
                    if scrubbed_nested != unq:
                        out.append(f"{k}={scrubbed_nested}")
                        changed = True
                    else:
                        out.append(item)
                else:
                    out.append(item)
            else:
                out.append(item)
        if sep:
            out.append(sep)
        i = sep_idx + 1
    return ("".join(out), changed) if changed else (segment, False)


def _find_url_end(text: str, start: int) -> int:
    n = len(text)
    j = start
    while j < n:
        ch = text[j]
        oc = ord(ch)
        if ch in _URL_STOP_CHARS or oc < 0x20 or oc == 0x7F:
            break
        j += 1
    return j


def _find_scheme_start(text: str, sep: int, min_pos: int) -> int:
    s_start = sep
    limit = max(min_pos, sep - 32)
    while s_start > limit and _is_scheme_char(text[s_start - 1]):
        s_start -= 1
    return s_start


def _find_nested_url_end(text: str, auth_start: int, run_end: int) -> int:
    """Stop before a subsequent `,`/`;`-delimited or path-nested `scheme://` within `run_end`."""
    scan = auth_start
    qf_cursor = auth_start
    while scan < run_end:
        next_sep = text.find("://", scan, run_end)
        if next_sep == -1:
            return run_end
        if text.find("?", qf_cursor, next_sep) != -1 or text.find("#", qf_cursor, next_sep) != -1:
            return run_end
        qf_cursor = next_sep + 3
        s2 = _find_scheme_start(text, next_sep, auth_start)
        if s2 < next_sep and text[s2].isascii() and text[s2].isalpha():
            if s2 > auth_start and text[s2 - 1] in ",;":
                return s2 - 1
            return s2
        scan = next_sep + 3
    return run_end


def _find_path_end_after_at(path: str, start: int, cached_slash: int, cached_bslash: int) -> tuple[int, int, int]:
    """Return (cand_end, next_slash, next_bslash) using forward-only cached delimiter lookups."""
    n = len(path)
    if cached_slash != -1 and cached_slash < start:
        cached_slash = path.find("/", start)
    if cached_bslash != -1 and cached_bslash < start:
        cached_bslash = path.find("\\", start)
    if cached_slash != -1 and cached_bslash != -1:
        return min(cached_slash, cached_bslash), cached_slash, cached_bslash
    if cached_slash != -1:
        return cached_slash, cached_slash, cached_bslash
    if cached_bslash != -1:
        return cached_bslash, cached_slash, cached_bslash
    return n, cached_slash, cached_bslash


def _redact_authority_and_path(text: str, auth_start: int, qf_start: int) -> tuple[str, int]:
    """Redact userinfo (including malformed/slash-only/dotted/leading-zero ports with @+/).

    Returns (redacted_auth_and_path, qf_start).
    """
    auth_end = auth_start
    while auth_end < qf_start and text[auth_end] not in "/\\":
        auth_end += 1
    authority = text[auth_start:auth_end]
    path = text[auth_end:qf_start]

    if not authority:
        # Empty authority (e.g. file:/// or https://///@...) - avoid treating path as userinfo
        red_auth_path = path
    elif "@" in authority:
        at_idx = authority.rfind("@")
        hostport = authority[at_idx + 1 :]
        hostport_valid = bool(hostport and _is_valid_hostport(hostport))
        if "@" in path:
            red_tail = _redact_path_to_host_at(path, require_non_slash_before=hostport_valid)
            if red_tail is not None:
                red_auth_path = "[REDACTED]" + red_tail
            elif hostport_valid:
                red_auth_path = "[REDACTED]@" + hostport + path
            else:
                red_auth_path = "[REDACTED]" + path
        elif hostport and not hostport_valid:
            red_auth_path = "[REDACTED]" + path
        else:
            red_auth_path = "[REDACTED]@" + hostport + path
    elif not _is_valid_hostport(authority):
        # Malformed host/port (e.g. user:p/w@host, user:/@host, user:08080/@host, user:80.1/@host)
        if "@" in path:
            red_tail = _redact_path_to_host_at(path, require_non_slash_before=False)
            red_auth_path = "[REDACTED]" + (red_tail if red_tail is not None else path)
        else:
            red_auth_path = "[REDACTED]" + path
    elif "%" in authority:
        unq_auth = _multi_unquote(authority)
        if "@" in unq_auth or ":" in unq_auth or "\\" in unq_auth or "/" in unq_auth:
            red_auth_path = "[REDACTED]" + path
        elif "@" in path:
            red_tail = _redact_path_to_host_at(path, require_non_slash_before=True)
            red_auth_path = ("[REDACTED]" + red_tail) if red_tail is not None else (authority + path)
        else:
            red_auth_path = authority + path
    elif "@" in path:
        # Catch slash-only passwords (e.g. alice/SECRET@evil.test) while preserving `/@alice/repo`.
        red_tail = _redact_path_to_host_at(path, require_non_slash_before=True)
        red_auth_path = ("[REDACTED]" + red_tail) if red_tail is not None else (authority + path)
    else:
        red_auth_path = authority + path

    # Redact matrix parameters (`;key=val`) in path if present
    semi = red_auth_path.find(";")
    if semi != -1:
        after_semi = red_auth_path[semi + 1 :]
        if "=" in after_semi:
            scrubbed, changed = _redact_kv_pairs(after_semi)
            if changed:
                red_auth_path = red_auth_path[: semi + 1] + scrubbed
    return red_auth_path, qf_start


def _redact_path_to_host_at(path: str, *, require_non_slash_before: bool = False) -> str | None:
    """Scan forward linearly for the `@hostport` boundary inside a path segment."""
    n = len(path)
    scan = 0
    cached_slash = 0
    cached_bslash = 0
    last_valid_non_slash_at = -1
    first_valid_slash_at = -1
    last_non_slash_at = -1
    last_at = -1
    while scan < n:
        at_pos = path.find("@", scan)
        if at_pos == -1:
            break
        last_at = at_pos
        preceded_by_sep = at_pos > 0 and path[at_pos - 1] in "/\\"
        if not preceded_by_sep:
            last_non_slash_at = at_pos
        cand_end, cached_slash, cached_bslash = _find_path_end_after_at(
            path, at_pos + 1, cached_slash, cached_bslash
        )
        cand_len = cand_end - (at_pos + 1)
        if 0 < cand_len <= 320:
            cand_hostport = path[at_pos + 1 : cand_end]
            if _is_valid_hostport(cand_hostport):
                if not preceded_by_sep:
                    last_valid_non_slash_at = at_pos
                elif first_valid_slash_at == -1:
                    first_valid_slash_at = at_pos
        scan = at_pos + 1
    if last_valid_non_slash_at != -1:
        return path[last_valid_non_slash_at:]
    if not require_non_slash_before and first_valid_slash_at != -1:
        return path[first_valid_slash_at:]
    if last_non_slash_at != -1:
        return path[last_non_slash_at:]
    if not require_non_slash_before and last_at != -1:
        return path[last_at:]
    return None


def _redact_bare_fragments(text: str, *, _depth: int = 0) -> str:
    """Redact standalone `#id_token=SECRET` and `?access_token=SECRET` while preserving clean segments."""
    if "#" not in text and "?" not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    next_q = 0
    next_h = 0
    while pos < n:
        if next_q != -1 and next_q < pos:
            next_q = text.find("?", pos)
        if next_h != -1 and next_h < pos:
            next_h = text.find("#", pos)
        if next_q == -1 and next_h == -1:
            out.append(text[pos:])
            break
        if next_q != -1 and (next_h == -1 or next_q < next_h):
            delim_pos = next_q
        else:
            delim_pos = next_h
        out.append(text[pos : delim_pos + 1])
        seg_end = delim_pos + 1
        while seg_end < n:
            ch = text[seg_end]
            oc = ord(ch)
            if ch in _URL_STOP_CHARS or ch == "#" or ch == "?" or oc < 0x20 or oc == 0x7F:
                break
            seg_end += 1
        seg = text[delim_pos + 1 : seg_end]
        if "=" in seg:
            scrubbed, _ = _redact_kv_pairs(seg, depth=_depth)
            out.append(scrubbed)
        else:
            out.append(seg)
        pos = seg_end
    return "".join(out)


def _redact_urls(text: str, *, _depth: int = 0) -> str:
    """Manual O(N) URL scanner redacting userinfo, query, fragment, and bare `?`/`#` secrets."""
    if _depth > _MAX_NESTED_URL_DEPTH:
        return text
    if "://" not in text:
        return _redact_bare_fragments(text, _depth=_depth)
    n = len(text)
    out: list[str] = []
    pos = 0
    run_end = 0
    while pos < n:
        sep = text.find("://", pos)
        if sep == -1:
            out.append(_redact_bare_fragments(text[pos:], _depth=_depth))
            break
        # Walk backwards at most 32 chars to locate the ASCII scheme
        s_start = _find_scheme_start(text, sep, pos)
        if s_start == sep or not text[s_start].isascii() or not text[s_start].isalpha():
            out.append(_redact_bare_fragments(text[pos : sep + 3], _depth=_depth))
            pos = sep + 3
            continue

        if s_start > pos:
            out.append(_redact_bare_fragments(text[pos:s_start], _depth=_depth))
        scheme_sep = text[s_start : sep + 3]
        auth_start = sep + 3
        if auth_start >= run_end:
            run_end = _find_url_end(text, auth_start)
        url_end = _find_nested_url_end(text, auth_start, run_end)
        if url_end == auth_start:
            out.append(scheme_sep)
            pos = url_end
            continue
        q_idx = text.find("?", auth_start, url_end)
        f_idx = text.find("#", auth_start, url_end)
        if q_idx != -1 and f_idx != -1:
            qf_start = min(q_idx, f_idx)
        elif q_idx != -1:
            qf_start = q_idx
        elif f_idx != -1:
            qf_start = f_idx
        else:
            qf_start = url_end

        red_auth_path, _ = _redact_authority_and_path(text, auth_start, qf_start)
        out.append(scheme_sep)
        out.append(red_auth_path)

        if q_idx != -1 and (f_idx == -1 or q_idx < f_idx):
            q_end = f_idx if f_idx != -1 else url_end
            q_body = text[q_idx + 1 : q_end]
            red_q, _ = _redact_kv_pairs(q_body, depth=_depth)
            out.append("?")
            out.append(red_q)
            if f_idx != -1:
                f_body = text[f_idx + 1 : url_end]
                red_f, _ = _redact_kv_pairs(f_body, depth=_depth)
                out.append("#")
                out.append(red_f)
        elif f_idx != -1:
            f_body = text[f_idx + 1 : url_end]
            red_f, _ = _redact_kv_pairs(f_body, depth=_depth)
            out.append("#")
            out.append(red_f)
        pos = url_end
    return "".join(out)


def _redact_auth_headers(text: str) -> str:
    """Redact both two-token (`Bearer <secret>`) and single-token (`<secret>`) Authorization headers."""
    low = text.lower()
    if "authorization" not in low:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    needle = "authorization"
    nlen = len(needle)
    while pos < n:
        idx = low.find(needle, pos)
        if idx == -1:
            out.append(text[pos:])
            break
        if idx > 0 and (text[idx - 1].isalnum() or text[idx - 1] == "_"):
            out.append(text[pos : idx + nlen])
            pos = idx + nlen
            continue
        j = idx + nlen
        if j < n and text[j] in ("'", '"'):
            j += 1
        while j < n and text[j] in (" ", "\t"):
            j += 1
        if j >= n or text[j] != ":":
            out.append(text[pos : idx + nlen])
            pos = idx + nlen
            continue
        j += 1
        while j < n and text[j] in (" ", "\t"):
            j += 1
        if j < n and text[j] in ("'", '"'):
            j += 1
        while j < n and text[j] in (" ", "\t"):
            j += 1
        val_start = j
        t1_end = val_start
        while t1_end < n and text[t1_end] not in _AUTH_STOP_CHARS:
            t1_end += 1
        if t1_end == val_start:
            out.append(text[pos:val_start])
            pos = val_start
            continue
        tok1 = text[val_start:t1_end]
        sp_end = t1_end
        while sp_end < n and text[sp_end] in (" ", "\t"):
            sp_end += 1
        t2_end = sp_end
        while t2_end < n and text[t2_end] not in _AUTH_STOP_CHARS:
            t2_end += 1
        out.append(text[pos:val_start])
        tok1_low = tok1.lower()
        if tok1_low == "aws4-hmac-sha256":
            line_end = val_start
            while line_end < n and text[line_end] not in "\r\n\"'}>":
                line_end += 1
            out.append(tok1)
            if line_end > t1_end:
                out.append(" [REDACTED]")
            pos = line_end
        elif tok1_low in _AUTH_SCHEMES and t2_end > sp_end:
            out.append(tok1)
            out.append(text[t1_end:sp_end])
            out.append("[REDACTED]")
            pos = t2_end
        elif t2_end > sp_end:
            out.append("[REDACTED]")
            pos = t2_end
        else:
            out.append("[REDACTED]")
            pos = t1_end
    return "".join(out)


def _redact_gh_prefixed_tokens(text: str) -> str:
    cur = text
    for prefix in _GH_TOKEN_PREFIXES:
        if prefix not in cur:
            continue
        n = len(cur)
        plen = len(prefix)
        out: list[str] = []
        pos = 0
        while pos < n:
            idx = cur.find(prefix, pos)
            if idx == -1:
                out.append(cur[pos:])
                break
            if idx > 0 and (cur[idx - 1].isalnum() or cur[idx - 1] == "_"):
                out.append(cur[pos : idx + plen])
                pos = idx + plen
                continue
            end = idx + plen
            while end < n and (cur[end].isascii() and (cur[end].isalnum() or cur[end] == "_")):
                end += 1
            if end - (idx + plen) >= 8:
                out.append(cur[pos:idx])
                out.append("[REDACTED]")
                pos = end
            else:
                out.append(cur[pos : idx + plen])
                pos = idx + plen
        cur = "".join(out)
    return cur


def _sanitize_text(
    text: str,
    *,
    max_len: int | None = _MAX_ERROR_DETAIL_LEN,
    secrets_to_scrub: tuple[str, ...] = (),
) -> str:
    if type(text) is not str:
        return ""
    s = _truncate_at_url_boundary(text, _MAX_SANITIZE_INPUT)
    s = _strip_ansi(s)
    s = _redact_pem_blocks(s)
    s = _redact_auth_headers(s)
    s = _redact_urls(s)
    s = _redact_gh_prefixed_tokens(s)
    if secrets_to_scrub:
        uniq = sorted({sec for sec in secrets_to_scrub if type(sec) is str and sec}, key=len, reverse=True)
        for sec in uniq:
            if sec in s:
                s = s.replace(sec, "[REDACTED]")
    cleaned_chars: list[str] = []
    for ch in s:
        if ch in ("\r", "\n", "\t"):
            cleaned_chars.append(" ")
        elif ch == "\x00" or unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            continue
        else:
            cleaned_chars.append(ch)
    result = "".join(cleaned_chars)
    if max_len is not None and len(result) > max_len:
        return result[:max_len]
    return result


def _validate_timeout(value: Any, *, label: str = "timeout", max_value: float = _MAX_TIMEOUT_S) -> float:
    if type(value) is not int and type(value) is not float:
        raise GhAppTokenError(f"invalid {label} (expected finite positive number)")
    try:
        fval = float(value)
    except (OverflowError, ValueError, TypeError):
        raise GhAppTokenError(f"invalid {label} (numeric overflow)") from None
    if not math.isfinite(fval) or fval <= 0.0 or fval > max_value:
        raise GhAppTokenError(f"invalid {label} (out of bounds)")
    return fval


def _validate_epoch_float(value: Any, *, label: str) -> float:
    if type(value) is not int and type(value) is not float:
        raise GhAppTokenError(f"invalid {label} (expected finite epoch number)")
    try:
        fval = float(value)
    except (OverflowError, ValueError, TypeError):
        raise GhAppTokenError(f"invalid {label} (numeric overflow)") from None
    if not math.isfinite(fval) or fval < 0.0 or fval > _MAX_EPOCH_S:
        raise GhAppTokenError(f"invalid {label} (out of bounds)")
    return fval


def _validate_sign_epoch_int(value: Any, *, label: str = "now") -> int:
    if type(value) is not int:
        raise GhAppTokenError(f"invalid {label} (expected integer epoch seconds)")
    if value < _MIN_SIGN_EPOCH_INT or value > _MAX_SIGN_EPOCH_INT:
        raise GhAppTokenError(f"invalid {label} (epoch out of bounds)")
    return value


def _validate_token_str(value: Any, *, label: str = "token") -> str:
    if type(value) is not str:
        raise GhAppTokenError(f"invalid {label} (expected string)")
    if not value or len(value) > _MAX_TOKEN_STR_LEN or _has_forbidden_unicode(value):
        raise GhAppTokenError(f"invalid {label} (empty, oversized, or control chars)")
    if any(ch.isspace() for ch in value):
        raise GhAppTokenError(f"invalid {label} (contains whitespace)")
    return value


def _validate_pem_bytes(pem_bytes: Any) -> bytes:
    if type(pem_bytes) is not bytes and type(pem_bytes) is not bytearray:
        raise GhAppTokenError("invalid GitHub App private key material (expected bytes)")
    raw = bytes(pem_bytes)
    if not raw:
        raise GhAppTokenError("invalid GitHub App private key material (empty)")
    if len(raw) > _MAX_PEM_BYTES:
        raise GhAppTokenError("invalid GitHub App private key material (exceeds 16 KiB)")
    if b"\x00" in raw:
        raise GhAppTokenError("invalid GitHub App private key material (contains NUL byte)")
    start = raw.find(_PEM_BEGIN_BYTES)
    if start == -1 or _PEM_END_BYTES not in raw or b"PRIVATE KEY" not in raw:
        raise GhAppTokenError("invalid GitHub App private key material (missing PEM header)")
    hdr_end = raw.find(_PEM_DASHES_BYTES, start + len(_PEM_BEGIN_BYTES), min(len(raw), start + _MAX_HEADER_SCAN_WINDOW))
    if hdr_end == -1 or b"PRIVATE KEY" not in raw[start + len(_PEM_BEGIN_BYTES) : hdr_end]:
        raise GhAppTokenError("invalid GitHub App private key material (malformed PEM header)")
    for b in raw:
        if (b < 0x20 and b not in (0x09, 0x0A, 0x0D)) or b >= 0x7F:
            raise GhAppTokenError("invalid GitHub App private key material (non-ASCII or control byte)")
    return raw


def _validate_abs_path_str(raw: Any, *, label: str, require_file: bool) -> str:
    if type(raw) is not str:
        raise GhAppTokenError(f"invalid {label} (expected string path)")
    if not raw or len(raw) > _MAX_PATH_LEN:
        raise GhAppTokenError(f"invalid {label} (empty or exceeds length limit)")
    if raw != raw.strip():
        raise GhAppTokenError(f"invalid {label} (surrounding whitespace)")
    if _has_forbidden_unicode(raw):
        raise GhAppTokenError(f"invalid {label} (control or forbidden Unicode char)")
    if raw.startswith("~"):
        raise GhAppTokenError(f"invalid {label} (tilde expansion refused)")
    if not raw.startswith("/"):
        raise GhAppTokenError(f"invalid {label} (expected absolute path)")
    if require_file and raw.endswith("/"):
        raise GhAppTokenError(f"invalid {label} (expected file path, not directory)")
    raw_parts = raw.split("/")
    for part in raw_parts:
        if part in (".", ".."):
            raise GhAppTokenError(f"invalid {label} (dot path segment refused)")
        if part and len(part.encode("utf-8")) > _MAX_PATH_COMPONENT_BYTES:
            raise GhAppTokenError(f"invalid {label} (path component exceeds 255 bytes)")
    if require_file:
        leaf = raw_parts[-1]
        if not leaf or leaf in (".", ".."):
            raise GhAppTokenError(f"invalid {label} (missing filename)")
        if len(f"{leaf}.lock".encode("utf-8")) > _MAX_PATH_COMPONENT_BYTES:
            raise GhAppTokenError(f"invalid {label} (lock filename exceeds 255 bytes)")
    return raw


def _validate_bin_arg(value: str, *, label: str) -> str:
    if type(value) is not str or not value or len(value) > _MAX_PATH_LEN or _has_forbidden_unicode(value):
        raise GhAppTokenError(f"invalid {label} path")
    if value != value.strip():
        raise GhAppTokenError(f"invalid {label} path (surrounding whitespace)")
    return value


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant refused: {_sanitize_text(token, max_len=32)}")


def _strict_parse_float(token: str) -> float:
    fval = float(token)
    if not math.isfinite(fval):
        raise ValueError("non-finite JSON float refused")
    return fval


def _strict_parse_int(token: str) -> int:
    digits_len = len(token) - 1 if token.startswith("-") else len(token)
    if digits_len > _MAX_JSON_INT_DIGITS:
        raise ValueError("JSON integer exceeds digit limit")
    return int(token)


def _no_dup_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if type(k) is not str:
            raise ValueError("non-string JSON object key")
        if k in out:
            raise ValueError("duplicate JSON object key")
        out[k] = v
    return out


def _prescan_json_bounds(
    raw_text: str,
    *,
    max_depth: int,
    max_nodes: int,
    max_int_digits: int = _MAX_JSON_INT_DIGITS,
) -> None:
    """Single-pass O(N) pre-scanner rejecting excess nodes, depth, lone surrogates, and huge ints."""
    n = len(raw_text)
    stack: list[str] = []
    nodes = 0
    i = 0
    while i < n:
        ch = raw_text[i]
        if ch in (" ", "\t", "\r", "\n"):
            i += 1
            continue
        if ch == '"':
            if nodes + len(stack) >= max_nodes:
                raise ValueError("JSON node limit exceeded")
            nodes += 1
            i += 1
            while i < n:
                sc = raw_text[i]
                if sc == "\\":
                    if i + 1 >= n:
                        raise ValueError("unterminated JSON escape")
                    esc = raw_text[i + 1]
                    if esc == "u":
                        if i + 6 > n:
                            raise ValueError("truncated JSON unicode escape")
                        hex1 = raw_text[i + 2 : i + 6]
                        if not _HEX4_RE.fullmatch(hex1):
                            raise ValueError("invalid JSON unicode escape")
                        cp1 = int(hex1, 16)
                        if 0xD800 <= cp1 <= 0xDBFF:
                            if i + 12 > n or raw_text[i + 6 : i + 8] != "\\u":
                                raise ValueError("lone high surrogate in JSON string")
                            hex2 = raw_text[i + 8 : i + 12]
                            if not _HEX4_RE.fullmatch(hex2):
                                raise ValueError("invalid JSON low surrogate escape")
                            cp2 = int(hex2, 16)
                            if not (0xDC00 <= cp2 <= 0xDFFF):
                                raise ValueError("invalid JSON surrogate pair")
                            i += 12
                            continue
                        if 0xDC00 <= cp1 <= 0xDFFF:
                            raise ValueError("lone low surrogate in JSON string")
                        i += 6
                        continue
                    i += 2
                    continue
                if sc == '"':
                    i += 1
                    break
                osc = ord(sc)
                if osc < 0x20 or (0xD800 <= osc <= 0xDFFF):
                    raise ValueError("invalid character in JSON string")
                i += 1
            else:
                raise ValueError("unterminated JSON string")
            continue
        if ch == "{" or ch == "[":
            if len(stack) >= max_depth:
                raise ValueError("JSON nesting depth exceeded")
            if nodes + len(stack) >= max_nodes:
                raise ValueError("JSON node limit exceeded")
            nodes += 1
            stack.append("}" if ch == "{" else "]")
            i += 1
            continue
        if ch == "}" or ch == "]":
            if not stack or stack.pop() != ch:
                raise ValueError("mismatched JSON container delimiter")
            i += 1
            continue
        if ch == "," or ch == ":":
            i += 1
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            if nodes + len(stack) >= max_nodes:
                raise ValueError("JSON node limit exceeded")
            nodes += 1
            start = i
            if ch == "-":
                i += 1
                if i >= n or not ("0" <= raw_text[i] <= "9"):
                    raise ValueError("invalid JSON number")
            int_start = i
            while i < n and "0" <= raw_text[i] <= "9":
                i += 1
                if i - int_start > max_int_digits:
                    raise ValueError("JSON integer exceeds digit limit")
            if i < n and raw_text[i] == ".":
                i += 1
                frac_start = i
                while i < n and "0" <= raw_text[i] <= "9":
                    i += 1
                    if i - start > max_int_digits + 64:
                        raise ValueError("JSON number exceeds length limit")
                if i == frac_start:
                    raise ValueError("invalid JSON fraction")
            if i < n and raw_text[i] in ("e", "E"):
                i += 1
                if i < n and raw_text[i] in ("+", "-"):
                    i += 1
                exp_start = i
                while i < n and "0" <= raw_text[i] <= "9":
                    i += 1
                    if i - exp_start > _MAX_JSON_EXP_DIGITS:
                        raise ValueError("JSON exponent exceeds digit limit")
                if i == exp_start:
                    raise ValueError("invalid JSON exponent")
            continue
        if raw_text.startswith("true", i):
            if nodes + len(stack) >= max_nodes:
                raise ValueError("JSON node limit exceeded")
            nodes += 1
            i += 4
            continue
        if raw_text.startswith("false", i):
            if nodes + len(stack) >= max_nodes:
                raise ValueError("JSON node limit exceeded")
            nodes += 1
            i += 5
            continue
        if raw_text.startswith("null", i):
            if nodes + len(stack) >= max_nodes:
                raise ValueError("JSON node limit exceeded")
            nodes += 1
            i += 4
            continue
        raise ValueError("unexpected JSON token")
    if stack:
        raise ValueError("unclosed JSON container")


def _strict_json_loads(
    raw_bytes: bytes,
    *,
    max_bytes: int,
    max_depth: int = _MAX_JSON_DEPTH,
    max_nodes: int = _MAX_JSON_NODES,
) -> Any:
    if type(raw_bytes) is not bytes:
        raise ValueError("expected bytes for JSON parsing")
    if len(raw_bytes) > max_bytes:
        raise ValueError("JSON payload exceeds byte limit")
    raw_text = raw_bytes.decode("utf-8", "strict")
    if _has_lone_surrogate(raw_text):
        raise ValueError("lone surrogate in JSON text")
    _prescan_json_bounds(raw_text, max_depth=max_depth, max_nodes=max_nodes)
    return json.loads(
        raw_text,
        object_pairs_hook=_no_dup_object_pairs_hook,
        parse_constant=_reject_json_constant,
        parse_float=_strict_parse_float,
        parse_int=_strict_parse_int,
    )


def _safe_close_fd(fd: int) -> None:
    if fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    total = len(data)
    while written < total:
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError(errno.EIO, "short write returned zero bytes")
        written += n


def _read_all_fd_bounded(fd: int, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    limit = max_bytes + 1
    while total < limit:
        chunk = os.read(fd, min(65536, limit - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def _open_parent_dir_fd(parent: Path, *, create: bool) -> int:
    """Walk `parent` strictly via `O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`.

    Returns an open dir_fd (caller MUST close in a BaseException-safe finally),
    or `-1` if `create=False` and a directory segment does not exist.
    Allows macOS root-owned `/var`, `/tmp`, `/etc -> private/<part>` or `/private/<part>`
    only when `sys.platform == "darwin"` and `idx == 0`.
    """
    raw = _validate_abs_path_str(str(parent), label="token cache parent directory", require_file=False)
    parts = [p for p in raw.split("/") if p]
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    if not o_nofollow or not o_directory:
        raise GhAppTokenError("OS lacks O_NOFOLLOW or O_DIRECTORY support")
    dir_flags = os.O_RDONLY | o_directory | o_nofollow | o_cloexec

    try:
        cur_fd = os.open("/", dir_flags)
    except OSError as exc:
        raise GhAppTokenError(f"cannot open root directory ({type(exc).__name__})") from None

    try:
        for idx, part in enumerate(parts):
            next_fd = -1
            created = False
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    _safe_close_fd(cur_fd)
                    cur_fd = -1
                    return -1
                try:
                    os.mkdir(part, 0o700, dir_fd=cur_fd)
                    created = True
                except FileExistsError:
                    created = False
                except OSError as exc:
                    raise GhAppTokenError(f"cannot create token cache directory ({type(exc).__name__})") from None
                try:
                    next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise GhAppTokenError("refused symlink token cache parent directory") from None
                    raise GhAppTokenError(f"cannot open token cache directory ({type(exc).__name__})") from None
                if created:
                    try:
                        os.fchmod(next_fd, 0o700)
                        os.fsync(next_fd)
                        os.fsync(cur_fd)
                    except OSError as exc:
                        _safe_close_fd(next_fd)
                        next_fd = -1
                        raise GhAppTokenError(f"cannot finalize token cache directory ({type(exc).__name__})") from None
                    except BaseException:
                        _safe_close_fd(next_fd)
                        next_fd = -1
                        raise
            except OSError as exc:
                if (
                    sys.platform == "darwin"
                    and idx == 0
                    and part in _MACOS_ROOT_SYMLINKS
                    and exc.errno in (errno.ELOOP, errno.ENOTDIR)
                ):
                    next_fd = _open_macos_root_alias(cur_fd, part, dir_flags)
                elif exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise GhAppTokenError("refused symlink token cache parent directory") from None
                else:
                    raise GhAppTokenError(f"cannot open token cache directory ({type(exc).__name__})") from None

            try:
                st_next = os.fstat(next_fd)
                if not stat.S_ISDIR(st_next.st_mode):
                    raise GhAppTokenError("refused non-directory token cache parent")
            except BaseException:
                _safe_close_fd(next_fd)
                raise

            old_fd = cur_fd
            cur_fd = next_fd
            _safe_close_fd(old_fd)
        ret_fd = cur_fd
        cur_fd = -1
        return ret_fd
    except BaseException:
        _safe_close_fd(cur_fd)
        raise


def _open_macos_root_alias(root_fd: int, part: str, dir_flags: int) -> int:
    """Resolve macOS root `/var`, `/tmp`, `/etc -> private/<part>` or `/private/<part>` safely."""
    try:
        lst = os.lstat(part, dir_fd=root_fd)
        if not stat.S_ISLNK(lst.st_mode) or lst.st_uid != 0:
            raise GhAppTokenError("refused symlink token cache parent directory")
        target = os.readlink(part, dir_fd=root_fd)
    except OSError:
        raise GhAppTokenError("refused symlink token cache parent directory") from None
    if target not in (f"private/{part}", f"/private/{part}"):
        raise GhAppTokenError("refused symlink token cache parent directory")

    priv_fd = -1
    target_fd = -1
    try:
        priv_fd = os.open("private", dir_flags, dir_fd=root_fd)
        st_priv = os.fstat(priv_fd)
        if (
            not stat.S_ISDIR(st_priv.st_mode)
            or st_priv.st_uid != 0
            or ((st_priv.st_mode & 0o022) != 0 and not (st_priv.st_mode & stat.S_ISVTX))
        ):
            raise GhAppTokenError("refused symlink token cache parent directory")
        target_fd = os.open(part, dir_flags, dir_fd=priv_fd)
        st_target = os.fstat(target_fd)
        if (
            not stat.S_ISDIR(st_target.st_mode)
            or st_target.st_uid != 0
            or ((st_target.st_mode & 0o022) != 0 and not (st_target.st_mode & stat.S_ISVTX))
        ):
            raise GhAppTokenError("refused symlink token cache parent directory")
        ret_fd = target_fd
        target_fd = -1
        return ret_fd
    except OSError:
        raise GhAppTokenError("refused symlink token cache parent directory") from None
    finally:
        _safe_close_fd(target_fd)
        _safe_close_fd(priv_fd)


def resolve_openssl_bin(explicit: str | None = None) -> str:
    """Resolve an executable `openssl` binary portably across macOS, Linux, and NixOS."""
    if explicit is not None:
        cand = _validate_bin_arg(explicit, label="openssl")
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
        found = shutil.which(cand)
        if found:
            return found
        raise GhAppTokenError(f"openssl binary not executable: {_sanitize_text(explicit, max_len=120)!r}")
    if os.path.isfile(DEFAULT_OPENSSL) and os.access(DEFAULT_OPENSSL, os.X_OK):
        return DEFAULT_OPENSSL
    found = shutil.which("openssl")
    if found:
        return found
    raise GhAppTokenError("openssl binary not found on /usr/bin or PATH")


def resolve_secretspec_bin(explicit: str | None = None) -> str:
    """Resolve `sudo-secretspec` from explicit path, PATH, or standard managed-broker paths."""
    cand = DEFAULT_SECRETSPEC if explicit is None else _validate_bin_arg(explicit, label="sudo-secretspec")
    if os.path.sep in cand:
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
        raise GhAppTokenError(f"sudo-secretspec binary not executable: {_sanitize_text(cand, max_len=120)!r}")
    found = shutil.which(cand)
    if found:
        return found
    if cand == DEFAULT_SECRETSPEC:
        for std in STANDARD_SECRETSPEC_PATHS:
            if os.path.isfile(std) and os.access(std, os.X_OK):
                return std
    raise GhAppTokenError(f"sudo-secretspec binary not found: {_sanitize_text(cand, max_len=120)!r}")


def validate_numeric_id(value: str, label: str) -> str:
    safe_label = _sanitize_text(label, max_len=64) if type(label) is str else "id"
    if type(value) is not str or not _NUMERIC_ID_RE.fullmatch(value):
        raise GhAppTokenError(f"invalid {safe_label} (expected numeric GitHub ID)")
    return value


def validate_api_base(api_base: str) -> str:
    if type(api_base) is not str:
        raise GhAppTokenError("refused non-string API base")
    if not api_base:
        return DEFAULT_API_BASE
    if len(api_base) > 256 or api_base != api_base.strip() or _has_forbidden_unicode(api_base):
        raise GhAppTokenError(f"refused malformed API base: {_sanitize_text(api_base)!r}")
    if any(ch.isspace() for ch in api_base) or any(ch in api_base for ch in ("\\", "@", "?", "#", ";", "%")):
        raise GhAppTokenError(f"refused malformed API base: {_sanitize_text(api_base)!r}")
    if ".." in api_base:
        raise GhAppTokenError(f"refused malformed API base: {_sanitize_text(api_base)!r}")
    cleaned = api_base[:-1] if api_base.endswith("/") else api_base
    if cleaned.endswith("/"):
        raise GhAppTokenError(f"refused malformed API base: {_sanitize_text(api_base)!r}")
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment or parsed.path:
        raise GhAppTokenError(f"refused malformed API base: {_sanitize_text(api_base)!r}")
    try:
        port = parsed.port
    except ValueError:
        raise GhAppTokenError(f"refused invalid port in API base: {_sanitize_text(api_base)!r}") from None
    host = parsed.hostname
    if parsed.scheme == "https" and host == "api.github.com" and port in (None, 443):
        if parsed.netloc not in ("api.github.com", "api.github.com:443"):
            raise GhAppTokenError(f"refused malformed API base authority: {_sanitize_text(api_base)!r}")
        return DEFAULT_API_BASE
    if parsed.scheme == "http" and host in _LOOPBACK_HOSTS and type(port) is int and 1 <= port <= 65535:
        expected_netloc = f"[{host}]:{port}" if host == "::1" else f"{host}:{port}"
        if parsed.netloc != expected_netloc:
            raise GhAppTokenError(f"refused malformed loopback API base: {_sanitize_text(api_base)!r}")
        return f"http://{expected_netloc}"
    raise GhAppTokenError(f"refused non-GitHub/non-loopback API base: {_sanitize_text(api_base)!r}")


def _validate_request_url(url: str) -> urllib.parse.SplitResult:
    if type(url) is not str or not url or len(url) > 512 or _has_forbidden_unicode(url):
        raise GhAppTokenError("refused malformed GitHub API request URL")
    if any(ch.isspace() for ch in url) or any(ch in url for ch in ("\\", "@", "#", ";", "%")):
        raise GhAppTokenError("refused malformed GitHub API request URL")
    parsed = urllib.parse.urlsplit(url)
    if parsed.username is not None or parsed.password is not None or parsed.fragment:
        raise GhAppTokenError("refused malformed GitHub API request URL")
    if not parsed.path.startswith("/") or "//" in parsed.path or ".." in parsed.path:
        raise GhAppTokenError("refused invalid GitHub API request path")
    if not all(ch in _SAFE_PATH_CHARS for ch in parsed.path):
        raise GhAppTokenError("refused invalid GitHub API request path")
    if parsed.query and not all(ch in _SAFE_QUERY_CHARS for ch in parsed.query):
        raise GhAppTokenError("refused invalid GitHub API request query")
    base = validate_api_base(f"{parsed.scheme}://{parsed.netloc}")
    expected_prefix = f"{base}{parsed.path}"
    if parsed.query:
        expected_prefix = f"{expected_prefix}?{parsed.query}"
    if url != expected_prefix:
        raise GhAppTokenError("refused non-canonical GitHub API request URL")
    return parsed


def validate_read_only_permissions(perms: Any, *, label: str = "permissions") -> dict[str, str]:
    """Fail-closed check that `perms` is a non-empty dict of string keys with every value == 'read'."""
    safe_label = _sanitize_text(label, max_len=64) if type(label) is str else "permissions"
    if type(perms) is not dict or not perms or len(perms) > _MAX_PERM_ENTRIES:
        raise GhAppTokenError(f"refused missing/empty {safe_label}")
    clean: dict[str, str] = {}
    for k, v in perms.items():
        if type(k) is not str or not k or len(k) > _MAX_PERM_KEY_LEN or _has_forbidden_unicode(k) or type(v) is not str:
            raise GhAppTokenError(f"refused non-string entry in {safe_label}")
        if v != "read":
            raise GhAppTokenError(
                f"refused non-read permission in {safe_label}: "
                f"{_sanitize_text(k, max_len=64)}={_sanitize_text(v, max_len=64)!r}"
            )
        clean[k] = v
    return clean


def _run_openssl_pipe(
    resolved_openssl: str,
    key_payload: bytes,
    signing_input: bytes,
    *,
    timeout: float,
) -> tuple[int, bytes, bytes]:
    """Execute `openssl dgst -sha256 -sign /dev/fd/<r_fd>` with bounded non-blocking pipe I/O."""
    eff_timeout = _validate_timeout(timeout, label="openssl timeout", max_value=300.0)
    deadline = time.monotonic() + eff_timeout
    r_fd = -1
    w_fd = -1
    proc: subprocess.Popen[bytes] | None = None
    sel: selectors.BaseSelector | None = None
    open_writers: dict[int, tuple[memoryview, int, bool]] = {}
    out_chunks: list[bytes] = []
    out_len = 0
    err_chunks: list[bytes] = []
    err_len = 0
    stdout_fd = -1
    stderr_fd = -1
    stdin_fd = -1

    def _close_proc_stream(stream: Any) -> None:
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass

    try:
        r_fd, w_fd = os.pipe()
        os.set_inheritable(r_fd, True)
        os.set_inheritable(w_fd, False)
        proc = subprocess.Popen(
            [resolved_openssl, "dgst", "-sha256", "-sign", f"/dev/fd/{r_fd}"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            close_fds=True,
            pass_fds=(r_fd,),
        )
        close_r = r_fd
        r_fd = -1
        os.close(close_r)

        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        stdin_fd = proc.stdin.fileno()
        stdout_fd = proc.stdout.fileno()
        stderr_fd = proc.stderr.fileno()
        os.set_blocking(w_fd, False)
        os.set_blocking(stdin_fd, False)
        os.set_blocking(stdout_fd, False)
        os.set_blocking(stderr_fd, False)

        sel = selectors.DefaultSelector()
        open_writers[w_fd] = (memoryview(key_payload), 0, True)
        open_writers[stdin_fd] = (memoryview(signing_input), 0, False)
        sel.register(w_fd, selectors.EVENT_WRITE, data="key")
        sel.register(stdin_fd, selectors.EVENT_WRITE, data="stdin")
        sel.register(stdout_fd, selectors.EVENT_READ, data="stdout")
        sel.register(stderr_fd, selectors.EVENT_READ, data="stderr")

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise subprocess.TimeoutExpired(resolved_openssl, eff_timeout)
            events = sel.select(timeout=remaining)
            if not events:
                continue
            for key, _mask in events:
                fd = key.fd
                tag = key.data
                if tag in ("key", "stdin"):
                    view, offset, is_raw_w = open_writers[fd]
                    try:
                        chunk_end = min(len(view), offset + 4096)
                        n = os.write(fd, view[offset:chunk_end])
                        if n <= 0:
                            raise OSError(errno.EIO, "short write returned zero bytes")
                        offset += n
                        open_writers[fd] = (view, offset, is_raw_w)
                        done_write = offset >= len(view)
                    except (BlockingIOError, InterruptedError):
                        continue
                    except OSError as exc:
                        if exc.errno in (errno.EPIPE, errno.ECONNRESET, errno.EBADF):
                            done_write = True
                        else:
                            raise
                    if done_write:
                        sel.unregister(fd)
                        open_writers.pop(fd, None)
                        if is_raw_w:
                            close_w = w_fd
                            w_fd = -1
                            _safe_close_fd(close_w)
                        else:
                            _close_proc_stream(proc.stdin)
                elif tag == "stdout":
                    try:
                        data = os.read(fd, 4096)
                    except (BlockingIOError, InterruptedError):
                        continue
                    if not data:
                        sel.unregister(fd)
                        _close_proc_stream(proc.stdout)
                        continue
                    out_len += len(data)
                    if out_len > _MAX_SIG_BYTES:
                        raise GhAppTokenError("openssl signature exceeded maximum size")
                    out_chunks.append(data)
                elif tag == "stderr":
                    try:
                        data = os.read(fd, 4096)
                    except (BlockingIOError, InterruptedError):
                        continue
                    if not data:
                        sel.unregister(fd)
                        _close_proc_stream(proc.stderr)
                        continue
                    if err_len < _MAX_STDERR_BYTES:
                        keep = data[: _MAX_STDERR_BYTES - err_len]
                        err_chunks.append(keep)
                        err_len += len(keep)

        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            raise subprocess.TimeoutExpired(resolved_openssl, eff_timeout)
        rc = proc.wait(timeout=remaining)
        return rc, b"".join(out_chunks), b"".join(err_chunks)
    except (OSError, subprocess.SubprocessError) as exc:
        raise GhAppTokenError(f"openssl JWT signing failed ({type(exc).__name__})") from None
    finally:
        if sel is not None:
            try:
                sel.close()
            except OSError:
                pass
        if r_fd >= 0:
            close_r = r_fd
            r_fd = -1
            _safe_close_fd(close_r)
        if w_fd >= 0:
            close_w = w_fd
            w_fd = -1
            _safe_close_fd(close_w)
        if proc is not None:
            _close_proc_stream(proc.stdin)
            _close_proc_stream(proc.stdout)
            _close_proc_stream(proc.stderr)
            if proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=5.0)
                except (OSError, subprocess.SubprocessError):
                    pass


def sign_app_jwt(
    app_id: str,
    pem_bytes: bytes,
    *,
    now: int | None = None,
    openssl_bin: str | None = None,
) -> str:
    """Sign a GitHub App RS256 JWT using `/dev/fd` pipe so PEM material never touches disk or argv."""
    aid = validate_numeric_id(app_id, "app_id")
    raw_pem = _validate_pem_bytes(pem_bytes)
    resolved_openssl = resolve_openssl_bin(openssl_bin)

    ts = int(time.time()) if now is None else _validate_sign_epoch_int(now, label="now")
    if ts < _MIN_SIGN_EPOCH_INT or ts > _MAX_SIGN_EPOCH_INT:
        raise GhAppTokenError("invalid now (epoch out of bounds)")
    header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":"), allow_nan=False).encode("utf-8"))
    payload = _b64url(
        json.dumps({"iat": ts - 60, "exp": ts + 540, "iss": aid}, separators=(",", ":"), allow_nan=False).encode("utf-8")
    )
    signing_input_str = f"{header}.{payload}"
    signing_input = signing_input_str.encode("ascii")
    key_payload = raw_pem if raw_pem.endswith(b"\n") else raw_pem + b"\n"

    rc, sig, err = _run_openssl_pipe(
        resolved_openssl,
        key_payload,
        signing_input,
        timeout=_OPENSSL_SIGN_TIMEOUT_S,
    )
    if type(rc) is not int or rc != 0 or not sig:
        pem_text = raw_pem.decode("ascii", errors="ignore")
        pem_lines = tuple(line.strip() for line in pem_text.splitlines() if len(line.strip()) >= 12)
        err_text = (err or b"").decode("utf-8", errors="replace")
        scrubbed = _sanitize_text(
            err_text,
            max_len=120,
            secrets_to_scrub=(pem_text, signing_input_str, header, payload) + pem_lines,
        ).strip()
        msg = scrubbed if scrubbed else f"rc={rc if type(rc) is int else 'unknown'}"
        raise GhAppTokenError(f"openssl RS256 sign failed: {msg}")
    return f"{header}.{payload}.{_b64url(sig)}"


def parse_iso_utc(value: str) -> float:
    if type(value) is not str:
        raise GhAppTokenError("missing ISO-8601 expiry timestamp")
    if not value or len(value) > 64 or _has_forbidden_unicode(value) or value != value.strip():
        raise GhAppTokenError("invalid ISO-8601 timestamp")
    iso_val = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        dt = datetime.fromisoformat(iso_val)
    except (ValueError, TypeError, OverflowError):
        raise GhAppTokenError(f"invalid ISO-8601 timestamp: {_sanitize_text(value, max_len=64)!r}") from None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    try:
        ts = dt.timestamp()
    except (OverflowError, OSError, ValueError, TypeError):
        raise GhAppTokenError("expiry timestamp out of range") from None
    if not math.isfinite(ts) or ts < 0.0 or ts > _MAX_EPOCH_S:
        raise GhAppTokenError("non-finite or out-of-range expiry timestamp")
    return ts


def _build_opener(parsed: urllib.parse.ParseResult | urllib.parse.SplitResult) -> urllib.request.OpenerDirector:
    handlers: list[Any] = [_NoRedirectHandler()]
    if parsed.scheme == "https":
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    if parsed.hostname in _LOOPBACK_HOSTS:
        handlers.append(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers)


def _validate_and_read_response(resp: Any, *, max_bytes: int, method: str, safe_path: str) -> tuple[int, bytes]:
    raw_status = getattr(resp, "status", None)
    if raw_status is None:
        status = 200
    elif type(raw_status) is int:
        status = raw_status
    else:
        raise GhAppTokenError(f"GitHub API {method} {safe_path} returned invalid status")
    if status < 200 or status >= 300:
        raise GhAppTokenError(f"GitHub API {method} {safe_path} returned HTTP {status}")

    hdrs = getattr(resp, "headers", None)
    if hdrs is not None:
        items = list(hdrs.items())
        if len(items) > _MAX_RESPONSE_HEADERS:
            raise GhAppTokenError(f"GitHub API {method} {safe_path} returned too many headers")
        hdr_bytes = 0
        for hk, hv in items:
            hdr_bytes += len(str(hk)) + len(str(hv)) + 4
            if hdr_bytes > _MAX_RESPONSE_HEADER_BYTES:
                raise GhAppTokenError(f"GitHub API {method} {safe_path} returned oversized headers")
        get_all = getattr(hdrs, "get_all", None)
        cl_values = get_all("Content-Length") if callable(get_all) else None
        if cl_values:
            if len(cl_values) != 1:
                raise GhAppTokenError(f"GitHub API {method} {safe_path} returned duplicate Content-Length")
            cl_str = str(cl_values[0]).strip()
            if not _CONTENT_LENGTH_RE.fullmatch(cl_str):
                raise GhAppTokenError(f"GitHub API {method} {safe_path} returned invalid Content-Length")
            if int(cl_str) > max_bytes:
                raise GhAppTokenError(f"GitHub API {method} {safe_path} response exceeded size limit")

    chunks: list[bytes] = []
    total = 0
    limit = max_bytes + 1
    while total < limit:
        chunk = resp.read(min(65536, limit - total))
        if not chunk:
            break
        if type(chunk) is not bytes and type(chunk) is not bytearray:
            raise GhAppTokenError(f"GitHub API {method} {safe_path} returned non-bytes body")
        chunks.append(bytes(chunk))
        total += len(chunk)
    if total > max_bytes:
        raise GhAppTokenError(f"GitHub API {method} {safe_path} response exceeded size limit")
    return status, b"".join(chunks)


def _http_json(
    method: str,
    url: str,
    *,
    bearer: str,
    body_obj: dict[str, Any] | None = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT_S,
) -> tuple[int, dict[str, Any]]:
    if type(method) is not str or method not in _ALLOWED_HTTP_METHODS:
        raise GhAppTokenError("refused unsupported HTTP method")
    safe_bearer = _validate_token_str(bearer, label="bearer token")
    eff_timeout = _validate_timeout(timeout, label="HTTP timeout")
    parsed = _validate_request_url(url)
    safe_path = _sanitize_text(parsed.path, max_len=128, secrets_to_scrub=(safe_bearer,))
    data: bytes | None = None
    if body_obj is not None:
        if type(body_obj) is not dict:
            raise GhAppTokenError("HTTP JSON request body must be an object")
        _assert_no_lone_surrogates(body_obj)
        data = json.dumps(body_obj, separators=(",", ":"), allow_nan=False).encode("utf-8")
    headers = {
        "Authorization": f"Bearer {safe_bearer}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "ade-gh-ro-token",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = _build_opener(parsed)
    try:
        with opener.open(req, timeout=eff_timeout) as resp:
            status, raw = _validate_and_read_response(
                resp,
                max_bytes=_MAX_RESPONSE_BYTES,
                method=method,
                safe_path=safe_path,
            )
    except urllib.error.HTTPError as exc:
        code = exc.code if type(exc.code) is int else 0
        try:
            exc.close()
        except OSError:
            pass
        raise GhAppTokenError(f"GitHub API {method} {safe_path} returned HTTP {code}") from None
    except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError) as exc:
        raise GhAppTokenError(f"GitHub API {method} {safe_path} failed ({type(exc).__name__})") from None
    try:
        doc = _strict_json_loads(raw, max_bytes=_MAX_RESPONSE_BYTES)
    except (ValueError, UnicodeDecodeError):
        raise GhAppTokenError(f"GitHub API {method} {safe_path} returned non-JSON") from None
    if type(doc) is not dict:
        raise GhAppTokenError(f"GitHub API {method} {safe_path} returned non-object JSON")
    return status, doc


def _http_json_list(
    url: str,
    *,
    bearer: str,
    timeout: float = DEFAULT_HTTP_TIMEOUT_S,
) -> list[dict[str, Any]]:
    safe_bearer = _validate_token_str(bearer, label="bearer token")
    eff_timeout = _validate_timeout(timeout, label="HTTP timeout")
    parsed = _validate_request_url(url)
    safe_path = _sanitize_text(parsed.path, max_len=128, secrets_to_scrub=(safe_bearer,))
    headers = {
        "Authorization": f"Bearer {safe_bearer}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "ade-gh-ro-token",
    }
    req = urllib.request.Request(url, headers=headers, method="GET")
    opener = _build_opener(parsed)
    try:
        with opener.open(req, timeout=eff_timeout) as resp:
            _, raw = _validate_and_read_response(
                resp,
                max_bytes=_MAX_RESPONSE_BYTES,
                method="GET",
                safe_path=safe_path,
            )
    except urllib.error.HTTPError as exc:
        code = exc.code if type(exc.code) is int else 0
        try:
            exc.close()
        except OSError:
            pass
        raise GhAppTokenError(f"GitHub API GET {safe_path} returned HTTP {code}") from None
    except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError) as exc:
        raise GhAppTokenError(f"GitHub API GET {safe_path} failed ({type(exc).__name__})") from None
    try:
        doc = _strict_json_loads(raw, max_bytes=_MAX_RESPONSE_BYTES)
    except (ValueError, UnicodeDecodeError):
        raise GhAppTokenError(f"GitHub API GET {safe_path} returned non-JSON") from None
    if type(doc) is not list:
        raise GhAppTokenError(f"GitHub API GET {safe_path} returned non-list JSON")
    return [x for x in doc if type(x) is dict]


def get_app_metadata(
    app_id: str,
    pem_bytes: bytes,
    *,
    api_base: str = DEFAULT_API_BASE,
    openssl_bin: str | None = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT_S,
) -> dict[str, Any]:
    """Fetch the authenticated GitHub App's own metadata via JWT (`GET /app`)."""
    base = validate_api_base(api_base)
    jwt_tok = sign_app_jwt(app_id, pem_bytes, openssl_bin=openssl_bin)
    _, doc = _http_json("GET", f"{base}/app", bearer=jwt_tok, timeout=timeout)
    return doc


def list_app_installations(
    app_id: str,
    pem_bytes: bytes,
    *,
    api_base: str = DEFAULT_API_BASE,
    openssl_bin: str | None = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT_S,
) -> list[dict[str, Any]]:
    """List installations of this GitHub App via JWT (`GET /app/installations?per_page=100`)."""
    base = validate_api_base(api_base)
    jwt_tok = sign_app_jwt(app_id, pem_bytes, openssl_bin=openssl_bin)
    return _http_json_list(f"{base}/app/installations?per_page=100", bearer=jwt_tok, timeout=timeout)


def mint_installation_token(
    app_id: str,
    installation_id: str,
    pem_bytes: bytes,
    *,
    api_base: str = DEFAULT_API_BASE,
    openssl_bin: str | None = None,
    enforce_read_only: bool = True,
    now: int | None = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT_S,
) -> MintedToken:
    """Mint a short-lived (~1h) strictly read-only installation token for `installation_id`."""
    if type(enforce_read_only) is not bool:
        raise GhAppTokenError("invalid enforce_read_only flag")
    aid = validate_numeric_id(app_id, "app_id")
    iid = validate_numeric_id(installation_id, "installation_id")
    base = validate_api_base(api_base)
    jwt_tok = sign_app_jwt(aid, pem_bytes, now=now, openssl_bin=openssl_bin)
    payload: dict[str, Any] = {"permissions": dict(READ_ONLY_PERMISSIONS)} if enforce_read_only else {}
    _, doc = _http_json(
        "POST",
        f"{base}/app/installations/{iid}/access_tokens",
        bearer=jwt_tok,
        body_obj=payload,
        timeout=timeout,
    )
    tok = doc.get("token")
    exp_str = doc.get("expires_at")
    if type(tok) is not str or type(exp_str) is not str:
        raise GhAppTokenError("GitHub access_tokens response missing token or expires_at")
    clean_tok = _validate_token_str(tok, label="installation token")
    if enforce_read_only:
        clean_perms = validate_read_only_permissions(doc.get("permissions"), label="installation permissions")
    else:
        raw_perms = doc.get("permissions")
        clean_perms = (
            {k: v for k, v in raw_perms.items() if type(k) is str and type(v) is str}
            if type(raw_perms) is dict
            else {}
        )
    return MintedToken(
        token=clean_tok,
        expires_at=exp_str,
        expires_epoch=parse_iso_utc(exp_str),
        app_id=aid,
        installation_id=iid,
        permissions=clean_perms,
        api_base=base,
    )


def probe_rate_limit(
    token: str,
    *,
    api_base: str = DEFAULT_API_BASE,
    timeout: float = DEFAULT_HTTP_TIMEOUT_S,
) -> dict[str, Any]:
    """Read non-secret core and GraphQL quota buckets for `token` via `GET /rate_limit`."""
    safe_token = _validate_token_str(token, label="token")
    base = validate_api_base(api_base)
    _, doc = _http_json("GET", f"{base}/rate_limit", bearer=safe_token, timeout=timeout)
    resources = doc.get("resources")
    if type(resources) is not dict:
        raise GhAppTokenError("rate_limit response missing resources")
    out: dict[str, Any] = {}
    for key in ("core", "graphql"):
        bucket = resources.get(key)
        if type(bucket) is dict:
            out[key] = {
                "limit": bucket.get("limit"),
                "remaining": bucket.get("remaining"),
                "used": bucket.get("used"),
                "reset": bucket.get("reset"),
            }
    return out


def ss_get_secret_bytes(
    name: str,
    *,
    reason: str,
    secretspec_bin: str | None = None,
    timeout: float = 15.0,
) -> bytes:
    """Read one managed secret directly into memory via `sudo-secretspec get NAME --machine`.

    `sudo-secretspec get --machine` frames stdout with a 1-byte status prefix:
      - `b"M"` (0x4d, 1 byte): declared secret is unset
      - `b"V"` (0x56) + raw UTF-8 value bytes: exact secret value
    """
    if type(name) is not str or not _SECRET_NAME_RE.fullmatch(name):
        raise GhAppTokenError("invalid secret name")
    if type(reason) is not str or not reason or len(reason) > _MAX_REASON_LEN or _has_forbidden_unicode(reason):
        raise GhAppTokenError("invalid secret read reason")
    eff_timeout = _validate_timeout(timeout, label="sudo-secretspec timeout", max_value=300.0)
    resolved_ss = resolve_secretspec_bin(secretspec_bin)

    deadline = time.monotonic() + eff_timeout
    proc: subprocess.Popen[bytes] | None = None
    sel: selectors.BaseSelector | None = None
    chunks: list[bytes] = []
    total = 0
    max_frame = _MAX_SECRET_BYTES + 2
    try:
        proc = subprocess.Popen(
            [resolved_ss, "get", name, "--machine", "--reason", reason],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=0,
            close_fds=True,
        )
        assert proc.stdout is not None
        out_fd = proc.stdout.fileno()
        os.set_blocking(out_fd, False)
        sel = selectors.DefaultSelector()
        sel.register(out_fd, selectors.EVENT_READ)
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise subprocess.TimeoutExpired(resolved_ss, eff_timeout)
            events = sel.select(timeout=remaining)
            if not events:
                continue
            try:
                data = os.read(out_fd, min(65536, max_frame - total))
            except (BlockingIOError, InterruptedError):
                continue
            if not data:
                sel.unregister(out_fd)
                break
            chunks.append(data)
            total += len(data)
            if total >= max_frame:
                raise GhAppTokenError(f"sudo-secretspec get {name} exceeded maximum secret size")
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            raise subprocess.TimeoutExpired(resolved_ss, eff_timeout)
        rc = proc.wait(timeout=remaining)
    except (OSError, subprocess.SubprocessError) as exc:
        raise GhAppTokenError(f"sudo-secretspec get {name} failed ({type(exc).__name__})") from None
    finally:
        if sel is not None:
            try:
                sel.close()
            except OSError:
                pass
        if proc is not None:
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
            if proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=5.0)
                except (OSError, subprocess.SubprocessError):
                    pass

    raw = b"".join(chunks)
    if type(rc) is not int or rc != 0 or not raw:
        raise GhAppTokenError(f"sudo-secretspec get {name} unavailable (rc={rc if type(rc) is int else 'unknown'})")
    if raw == b"M":
        raise GhAppTokenError(f"sudo-secretspec secret {name} is declared but unset")
    if not raw.startswith(b"V"):
        raise GhAppTokenError(f"sudo-secretspec get {name} returned malformed machine frame")
    val = raw[1:]
    if not val:
        raise GhAppTokenError(f"sudo-secretspec get {name} returned empty value")
    if len(val) > _MAX_SECRET_BYTES:
        raise GhAppTokenError(f"sudo-secretspec get {name} exceeded maximum secret size")
    if b"\x00" in val:
        raise GhAppTokenError(f"sudo-secretspec get {name} returned NUL-containing value")
    return val


def default_token_cache_path(env: Mapping[str, str] | None = None) -> Path:
    src = os.environ if env is None else env
    if ENV_TOKEN_CACHE in src:
        raw_cache = src[ENV_TOKEN_CACHE]
        validated_cache = _validate_abs_path_str(raw_cache, label=ENV_TOKEN_CACHE, require_file=True)
        return Path(validated_cache)
    if "HOME" not in src:
        try:
            home_raw = str(Path.home())
        except (RuntimeError, OSError, ValueError):
            raise GhAppTokenError("cannot resolve HOME directory") from None
    else:
        home_raw = src["HOME"]
    validated_home = _validate_abs_path_str(home_raw, label="HOME", require_file=False)
    return Path(validated_home) / ".local" / "state" / "djbclark-ade" / "gh-ro-token" / "token.json"


def _ensure_cache_parent(parent: Path) -> None:
    if not isinstance(parent, Path):
        raise GhAppTokenError("invalid token cache parent directory")
    dir_fd = _open_parent_dir_fd(parent, create=True)
    _safe_close_fd(dir_fd)


def _read_cached_token_at(dir_fd: int, filename: str, now: float, *, expected_api_base: str) -> MintedToken | None:
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    flags = os.O_RDONLY | o_nofollow | o_cloexec | o_nonblock
    fd = -1
    try:
        fd = os.open(filename, flags, dir_fd=dir_fd)
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_nlink != 1
            or st.st_uid != os.geteuid()
            or (st.st_mode & 0o077) != 0
            or st.st_size > MAX_TOKEN_CACHE_BYTES
        ):
            return None
        raw = _read_all_fd_bounded(fd, MAX_TOKEN_CACHE_BYTES)
        if len(raw) > MAX_TOKEN_CACHE_BYTES:
            return None
    except OSError:
        return None
    finally:
        _safe_close_fd(fd)

    try:
        doc = _strict_json_loads(
            raw,
            max_bytes=MAX_TOKEN_CACHE_BYTES,
            max_depth=_MAX_CACHE_JSON_DEPTH,
            max_nodes=_MAX_CACHE_JSON_NODES,
        )
    except (ValueError, UnicodeDecodeError):
        return None
    if type(doc) is not dict:
        return None
    tok = doc.get("token")
    exp_at = doc.get("expires_at")
    exp_ep = doc.get("expires_epoch")
    aid = doc.get("app_id")
    iid = doc.get("installation_id")
    perms = doc.get("permissions")
    cached_base = doc.get("api_base")
    if (
        type(tok) is not str
        or type(exp_at) is not str
        or (type(exp_ep) is not int and type(exp_ep) is not float)
        or type(aid) is not str
        or not _NUMERIC_ID_RE.fullmatch(aid)
        or type(iid) is not str
        or not _NUMERIC_ID_RE.fullmatch(iid)
        or type(cached_base) is not str
        or cached_base != expected_api_base
    ):
        return None
    try:
        clean_tok = _validate_token_str(tok, label="cached token")
        exp_ep_f = _validate_epoch_float(exp_ep, label="cached expires_epoch")
        now_f = _validate_epoch_float(now, label="now")
        clean_perms = validate_read_only_permissions(perms, label="cached permissions")
        parsed_exp = parse_iso_utc(exp_at)
        diff = abs(parsed_exp - exp_ep_f)
        remaining = parsed_exp - now_f
    except (GhAppTokenError, OverflowError, ValueError, TypeError):
        return None
    if not math.isfinite(diff) or diff > 2.0:
        return None
    if not math.isfinite(remaining) or remaining <= REFRESH_MARGIN_S:
        return None
    return MintedToken(
        token=clean_tok,
        expires_at=exp_at,
        expires_epoch=parsed_exp,
        app_id=aid,
        installation_id=iid,
        permissions=clean_perms,
        api_base=cached_base,
    )


def _read_cached_token(path: Path, now: float, *, expected_api_base: str) -> MintedToken | None:
    if not isinstance(path, Path):
        return None
    try:
        raw_path = _validate_abs_path_str(str(path), label="token cache path", require_file=True)
        now_f = _validate_epoch_float(now, label="now")
        exp_base = validate_api_base(expected_api_base)
    except GhAppTokenError:
        return None
    dir_fd = -1
    try:
        dir_fd = _open_parent_dir_fd(Path(raw_path).parent, create=False)
        if dir_fd < 0:
            return None
        return _read_cached_token_at(dir_fd, Path(raw_path).name, now_f, expected_api_base=exp_base)
    except GhAppTokenError:
        return None
    finally:
        _safe_close_fd(dir_fd)


def _write_cached_token_at(dir_fd: int, filename: str, minted: MintedToken) -> None:
    try:
        lst = os.lstat(filename, dir_fd=dir_fd)
        if not stat.S_ISREG(lst.st_mode):
            return
    except FileNotFoundError:
        pass
    except OSError:
        return

    try:
        clean_tok = _validate_token_str(minted.token, label="token")
        aid = validate_numeric_id(minted.app_id, "app_id")
        iid = validate_numeric_id(minted.installation_id, "installation_id")
        exp_ep = _validate_epoch_float(minted.expires_epoch, label="expires_epoch")
        exp_at = minted.expires_at
        if type(exp_at) is not str:
            return
        parse_iso_utc(exp_at)
        api_base = validate_api_base(minted.api_base)
        perms = validate_read_only_permissions(minted.permissions, label="permissions")
        obj = {
            "api_base": api_base,
            "app_id": aid,
            "expires_at": exp_at,
            "expires_epoch": exp_ep,
            "installation_id": iid,
            "permissions": perms,
            "token": clean_tok,
        }
        _assert_no_lone_surrogates(obj)
        payload = json.dumps(obj, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
    except (GhAppTokenError, ValueError, TypeError, OverflowError):
        return
    if len(payload) > MAX_TOKEN_CACHE_BYTES:
        return

    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    create_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofollow | o_cloexec
    tmp_name: str | None = None
    fd = -1
    try:
        for _ in range(4):
            cand = f".tmp-{secrets.token_hex(12)}.json"
            try:
                fd = os.open(cand, create_flags, 0o600, dir_fd=dir_fd)
                tmp_name = cand
                break
            except FileExistsError:
                continue
        if fd < 0 or tmp_name is None:
            return
        _write_all_fd(fd, payload)
        os.fchmod(fd, 0o600)
        os.fsync(fd)
        close_fd = fd
        fd = -1
        os.close(close_fd)
        os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_name = None
        os.fsync(dir_fd)
    except OSError:
        return
    finally:
        _safe_close_fd(fd)
        if tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass


def _write_cached_token(path: Path, minted: MintedToken) -> None:
    if not isinstance(path, Path):
        return
    try:
        raw_path = _validate_abs_path_str(str(path), label="token cache path", require_file=True)
    except GhAppTokenError:
        return
    dir_fd = -1
    try:
        dir_fd = _open_parent_dir_fd(Path(raw_path).parent, create=True)
        _write_cached_token_at(dir_fd, Path(raw_path).name, minted)
    except (GhAppTokenError, OSError):
        return
    finally:
        _safe_close_fd(dir_fd)


def _check_not_symlink_at(dir_fd: int, filename: str) -> None:
    try:
        lst = os.lstat(filename, dir_fd=dir_fd)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise GhAppTokenError(f"cannot stat token cache path ({type(exc).__name__})") from None
    if stat.S_ISLNK(lst.st_mode):
        raise GhAppTokenError("refused symlink token cache path")


def _open_lockfile_at(dir_fd: int, lock_name: str) -> int:
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    created = False
    lock_fd = -1
    try:
        try:
            lock_fd = os.open(
                lock_name,
                os.O_CREAT | os.O_EXCL | os.O_RDWR | o_nofollow | o_cloexec | o_nonblock,
                0o600,
                dir_fd=dir_fd,
            )
            created = True
        except FileExistsError:
            lock_fd = os.open(
                lock_name,
                os.O_RDWR | o_nofollow | o_cloexec | o_nonblock,
                dir_fd=dir_fd,
            )
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise GhAppTokenError("refused symlink token cache lock") from None
        raise GhAppTokenError(f"cannot open token cache lock ({type(exc).__name__})") from None

    try:
        st_lock = os.fstat(lock_fd)
        if not stat.S_ISREG(st_lock.st_mode) or st_lock.st_nlink != 1 or st_lock.st_uid != os.geteuid():
            raise GhAppTokenError("refused non-regular, hardlinked, or foreign-owned token cache lock")
        if created:
            os.fchmod(lock_fd, 0o600)
            os.fsync(lock_fd)
            os.fsync(dir_fd)
        elif (st_lock.st_mode & 0o077) != 0:
            raise GhAppTokenError("refused over-permissive token cache lock")
        ret_fd = lock_fd
        lock_fd = -1
        return ret_fd
    except OSError as exc:
        raise GhAppTokenError(f"cannot validate token cache lock ({type(exc).__name__})") from None
    finally:
        _safe_close_fd(lock_fd)


def get_or_mint_token(
    *,
    reason: str = "mint read-only frdminc GitHub App installation token",
    cache_path: Path | None = None,
    api_base: str | None = None,
    secretspec_bin: str | None = None,
    openssl_bin: str | None = None,
    secret_reader: Callable[[str, str], bytes] | None = None,
    force_refresh: bool = False,
    env: Mapping[str, str] | None = None,
    now: float | None = None,
) -> MintedToken:
    """Return a cached or freshly minted strictly read-only installation token."""
    if type(force_refresh) is not bool:
        raise GhAppTokenError("invalid force_refresh flag")
    proc_env = os.environ if env is None else env
    ts = float(time.time()) if now is None else _validate_epoch_float(now, label="now")
    if cache_path is None:
        cpath = default_token_cache_path(proc_env)
    else:
        if not isinstance(cache_path, Path):
            raise GhAppTokenError("invalid cache_path (expected Path)")
        cpath = Path(_validate_abs_path_str(str(cache_path), label="cache_path", require_file=True))
    eff_base = validate_api_base(api_base if api_base is not None else (proc_env.get(ENV_API_BASE) or DEFAULT_API_BASE))

    filename = cpath.name
    lock_name = f"{filename}.lock"

    probe_fd = -1
    try:
        probe_fd = _open_parent_dir_fd(cpath.parent, create=False)
        if probe_fd >= 0:
            _check_not_symlink_at(probe_fd, filename)
            _check_not_symlink_at(probe_fd, lock_name)
            if not force_refresh:
                cached = _read_cached_token_at(probe_fd, filename, ts, expected_api_base=eff_base)
                if cached is not None:
                    return cached
    finally:
        _safe_close_fd(probe_fd)

    dir_fd = -1
    lock_fd = -1
    locked = False
    try:
        dir_fd = _open_parent_dir_fd(cpath.parent, create=True)
        _check_not_symlink_at(dir_fd, filename)
        _check_not_symlink_at(dir_fd, lock_name)
        lock_fd = _open_lockfile_at(dir_fd, lock_name)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            locked = True
        except OSError as exc:
            raise GhAppTokenError(f"cannot lock token cache ({type(exc).__name__})") from None
        _check_not_symlink_at(dir_fd, filename)
        if not force_refresh:
            cached = _read_cached_token_at(dir_fd, filename, ts, expected_api_base=eff_base)
            if cached is not None:
                return cached
        read_fn = secret_reader or (
            lambda name, rsn: ss_get_secret_bytes(name, reason=rsn, secretspec_bin=secretspec_bin)
        )
        raw_app_id = read_fn(SECRET_APP_ID, reason)
        raw_inst_id = read_fn(SECRET_INSTALLATION_ID, reason)
        if (type(raw_app_id) is not bytes and type(raw_app_id) is not bytearray) or len(raw_app_id) > 64 or b"\x00" in raw_app_id:
            raise GhAppTokenError("invalid GitHub App ID bytes")
        if (type(raw_inst_id) is not bytes and type(raw_inst_id) is not bytearray) or len(raw_inst_id) > 64 or b"\x00" in raw_inst_id:
            raise GhAppTokenError("invalid GitHub App installation ID bytes")
        try:
            app_id = bytes(raw_app_id).decode("utf-8", "strict")
            inst_id = bytes(raw_inst_id).decode("utf-8", "strict")
        except UnicodeDecodeError:
            raise GhAppTokenError("GitHub App ID or installation ID is not valid UTF-8") from None
        pem_bytes = read_fn(SECRET_PRIVATE_KEY, reason)
        sign_ts = _validate_sign_epoch_int(int(ts), label="now")
        minted = mint_installation_token(
            app_id,
            inst_id,
            pem_bytes,
            api_base=eff_base,
            openssl_bin=openssl_bin,
            enforce_read_only=True,
            now=sign_ts,
        )
        _write_cached_token_at(dir_fd, filename, minted)
        return minted
    finally:
        if locked and lock_fd >= 0:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
        _safe_close_fd(lock_fd)
        _safe_close_fd(dir_fd)
