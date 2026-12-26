"""Build and parse Paseo display names and read the structured window registry.

Current window names are LEAD <repo>, WORKERS <repo>, OTHER <repo> and WATCH all.
Registry boxes keep the stable singular WORKER value. Older display formats
are accepted for migration. Use structured labels and registry entries for
ownership and routing.
"""
from __future__ import annotations

import errno
import json
import math
import os
from pathlib import Path
import re
import secrets
import selectors
import signal
import stat
import subprocess
import sys
import time
from typing import NamedTuple
import unicodedata
from urllib.parse import unquote

KINDS = ("LEAD", "WORKER", "OTHER")  # structured boxes
DISPLAY_KIND = {"LEAD": "LEAD", "WORKER": "WORKERS", "OTHER": "OTHER"}
WATCH_NAME = "WATCH all"
LEGACY_KINDS = ("MAIN", "WORKERS", "USER")  # the 2026-11-13 names of the same three boxes
BOX_OF = {"LEAD": "LEAD", "WORKER": "WORKER", "OTHER": "OTHER", "MAIN": "LEAD", "WORKERS": "WORKER", "USER": "OTHER"}
NAME_LIMIT = 100  # docs/workspace-layout.md: keep a window or tab name under ~100 characters
MAX_REGISTRY_BYTES = 1_048_576  # bounded regular-file read for window registries
MAX_JSON_DEPTH = 32
MAX_JSON_ITEMS = 20_000
MAX_JSON_INT_DIGITS = 100
MAX_JSON_EXP_DIGITS = 4
MAX_JSON_EXP_VALUE = 308
GIT_TIMEOUT_SECONDS = 10.0
MAX_GIT_OUTPUT_BYTES = 1_048_576
_MAX_SANITIZE_DEPTH = 4
_MAX_PCT_ROUNDS = 4
_MAX_SCHEME_LEN = 32
_DIR_FSYNC_IGNORED_ERRNOS = frozenset({
    errno.EINVAL,
    errno.EROFS,
    getattr(errno, "ENOTSUP", errno.EINVAL),
    getattr(errno, "EOPNOTSUPP", errno.EINVAL),
})
_MACOS_ROOT_ALIASES = {"var": "private/var", "tmp": "private/tmp", "etc": "private/etc"}
_KNOWN_SCHEMES = frozenset({
    "http", "https", "ftp", "ftps", "ssh", "git", "ws", "wss",
    "postgres", "postgresql", "mysql", "mariadb", "redis", "rediss",
    "mongodb", "amqp", "amqps", "smtp", "smtps", "imap", "imaps",
    "ldap", "ldaps", "s3", "gs", "file", "mailto", "socks5", "socks5h",
})
_PEM_BEGIN = "-----BEG" + "IN "
_PEM_END = "-----E" + "ND "
_AUTH_HDR_NAME = "author" + "ization"
_PROXY_AUTH_PREFIX = "proxy-"
_REDACTED = "[REDACTED]"
_REDACTED_PEM = "[REDACTED-PEM]"
_AUTH_CONT_KEYS = (
    "realm=", "nonce=", "uri=", "resp" + "onse=", "cnonce=", "nc=", "qop=",
    "opaque=", "algorithm=", "mac=", "ts=", "ext=", "hash=", "dlg=",
    "signedheaders=", "sign" + "ature=", "cred" + "ential=",
)
_SECRET_KEYS = frozenset({
    "access_token", "accesstoken", "access-token",
    "refresh_token", "refreshtoken", "refresh-token",
    "id_token", "idtoken", "id-token",
    "auth_token", "authtoken", "auth-token",
    "api_key", "apikey", "api-key",
    "api_secret", "apisecret", "api-secret",
    "client_secret", "clientsecret", "client-secret",
    "private_key", "privatekey", "private-key",
    "secret", "secret_key", "secretkey", "secret-key",
    "token", "auth", _AUTH_HDR_NAME, _PROXY_AUTH_PREFIX + _AUTH_HDR_NAME,
    "pass" + "word", "passwd", "pwd", "pass", "passphrase",
    "key", "cred" + "ential", "credentials",
    "sig", "sign" + "ature", "hmac", "mac", "digest",
    "x-amz-signature", "x-amz-credential", "x-amz-security-token",
    "x-goog-signature", "x-goog-credential",
    "session", "sessionid", "session_id", "session-id",
    "jsessionid", "phpsessid", "aspsessionid", "asp.net_sessionid",
    "sid", "ssid", "csrf", "csrftoken", "csrf_token", "csrf-token",
    "jwt", "bear" + "er", "cookie", "set-cookie",
    "oauth_token", "oauth_token_secret", "oauth_signature",
    "aws_access_key_id", "aws_secret_access_key", "aws_session_token",
    "private_token", "private-token", "pat", "sas",
})
_NESTED_URL_KEYS = frozenset({
    "next", "redirect", "redirect_uri", "redirect_url",
    "return", "return_to", "return_url", "callback",
    "continue", "dest", "destination", "url", "target",
    "goto", "forward", "ref", "location", "back",
})
_WATCHER_ROLES = frozenset({
    "watch-all", "watcher", "load-watch", "load_watch", "load-watcher", "controller", "operator",
})
_BAD_UNICODE_CATS = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_ASCII_DIGITS = frozenset("0123456789")
_SCHEME_START_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_SCHEME_CHARS = _SCHEME_START_CHARS | _ASCII_DIGITS | frozenset("+.-")
_HOST_CHARS = _SCHEME_START_CHARS | _ASCII_DIGITS | frozenset(".-")
_IPV6_CHARS = _HEX_CHARS | frozenset(":.")
_WS_DELIMS = frozenset(" \t\r\n\v\f\"'`<>()")
_INTERESTING_PCT_BYTES = frozenset({"3f", "23", "3d", "26", "40", "3a", "25", "2f"})

REPO_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
UUID_RE = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
UUID_PAT = re.compile(UUID_RE)
WKS_RE = re.compile(r"wks_[A-Za-z0-9]+")
_CURRENT_RE = re.compile(rf"(LEAD|WORKERS|OTHER) ({REPO_RE.pattern})")
_OLD_RE = re.compile(rf"\A({'|'.join(KINDS + LEGACY_KINDS)}) ({REPO_RE.pattern}) \((.+)\)\Z")
_LEGACY_WORKERS_RE = re.compile(rf"\A(workers|WORKERS) (.+) ({UUID_RE})\Z")
_LEGACY_MAIN_RE = re.compile(r"\AMAIN (.+)\Z")


class Name(NamedTuple):
    kind: str   # display spelling, including historical kinds
    repo: str
    work: str

    @property
    def box(self) -> str:
        """LEAD, WORKER or OTHER, whichever spelling of the kind the name uses."""
        return BOX_OF[self.kind]

    @property
    def current(self) -> bool:
        """True when the display name uses the current format."""
        return not self.work and self.kind in DISPLAY_KIND.values()


class Legacy(NamedTuple):
    kind: str            # "WORKERS" or "MAIN" (legacy spellings; `migrated_name` maps them onto WORKER and LEAD)
    middle: str
    lead: str | None  # the lead id of a workers window, None for MAIN


def _has_control_chars(value: str) -> bool:
    """True if value contains C0/DEL, C1, format/bidi, surrogate, or Unicode line/paragraph separators."""
    for ch in value:
        o = ord(ch)
        if o < 0x20 or 0x7F <= o <= 0x9F or 0xD800 <= o <= 0xDFFF:
            return True
        if o >= 0x80 and unicodedata.category(ch) in _BAD_UNICODE_CATS:
            return True
    return False


_ASCII_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_HARD_DELIM_RE = re.compile(r"[ \t\r\n\v\f\"'`<>()\[\]]")


def _strip_ansi_controls(text: str) -> str:
    """Manual O(N) ECMA-48 ANSI and control character stripper.

    Strips 7-bit/C1 CSI (including unterminated and aborted CSI), multiline OSC/DCS/SOS/PM/APC,
    standard ESC sequences (preserving '/def' from '\\x1b/def'), C0 (except '\\n' and '\\t'), DEL,
    C1, surrogates, format/bidi chars, and Unicode line/paragraph separators.
    """
    if type(text) is not str:
        return ""
    if text.isascii() and _ASCII_CTRL_RE.search(text) is None:
        return text
    n = len(text)
    i = 0
    start = 0
    out: list[str] = []

    while i < n:
        ch = text[i]
        o = ord(ch)

        if 0x20 <= o < 0x7F:
            i += 1
            continue
        if o == 0x0A or o == 0x09:
            i += 1
            continue

        strip_end: int | None = None

        if o == 0x1B:
            if i + 1 >= n:
                strip_end = n
            else:
                nxt = text[i + 1]
                no = ord(nxt)
                if nxt == "[":
                    strip_end = _scan_csi_end(text, i + 2, n)
                elif nxt in ("]", "P", "X", "^", "_"):
                    strip_end = _scan_ctrl_string_end(text, i + 2, n, allow_bel=(nxt == "]"))
                elif nxt in ("(", ")", "*", "+", "#", "%"):
                    if i + 2 < n and 0x30 <= ord(text[i + 2]) <= 0x7E:
                        strip_end = i + 3
                    else:
                        strip_end = i + 2
                elif 0x30 <= no <= 0x7E:
                    strip_end = i + 2
                else:
                    # Leave non-sequence bytes such as '/def' in '\x1b/def' intact.
                    strip_end = i + 1
        elif o == 0x9B:
            strip_end = _scan_csi_end(text, i + 1, n)
        elif o in (0x9D, 0x90, 0x98, 0x9E, 0x9F):
            strip_end = _scan_ctrl_string_end(text, i + 1, n, allow_bel=(o == 0x9D))
        elif o < 0x20 or 0x7F <= o <= 0x9F or 0xD800 <= o <= 0xDFFF:
            strip_end = i + 1
        elif o >= 0x80 and unicodedata.category(ch) in _BAD_UNICODE_CATS:
            strip_end = i + 1

        if strip_end is not None:
            if i > start:
                out.append(text[start:i])
            i = strip_end
            start = strip_end
        else:
            i += 1

    if start == 0:
        return text
    if start < n:
        out.append(text[start:])
    return "".join(out)


def _scan_csi_end(text: str, pos: int, n: int) -> int:
    """Scan a CSI sequence body after introducer, stopping cleanly on abort/unterminated bytes."""
    j = pos
    in_interm = False
    while j < n:
        co = ord(text[j])
        if co in (0x18, 0x1A):  # CAN / SUB abort and are consumed
            return j + 1
        if co == 0x1B or co in (0x90, 0x98, 0x9B, 0x9D, 0x9E, 0x9F):
            return j
        if 0x30 <= co <= 0x3F:
            if in_interm:
                return j
            j += 1
        elif 0x20 <= co <= 0x2F:
            in_interm = True
            j += 1
        elif 0x40 <= co <= 0x7E:
            return j + 1
        else:
            return j
    return n


def _scan_ctrl_string_end(text: str, pos: int, n: int, *, allow_bel: bool) -> int:
    """Scan multiline OSC/DCS/SOS/PM/APC until ST (ESC \\ or C1 ST), BEL (OSC only), CAN/SUB, or EOF."""
    j = pos
    while j < n:
        c = text[j]
        co = ord(c)
        if allow_bel and co == 0x07:
            return j + 1
        if co in (0x9C, 0x18, 0x1A):
            return j + 1
        if co == 0x1B:
            if j + 1 < n and text[j + 1] == "\\":
                return j + 2
            return j
        j += 1
    return n


def _is_pem_body_line(line: str) -> bool:
    s = line.strip(" \t\r")
    if not s:
        return False
    low = s.lower()
    if low.startswith(("proc-type:", "dek-info:")):
        return True
    if len(s) < 4:
        return False
    has_b64_hint = len(s) >= 16
    for ch in s:
        if ch in _ASCII_DIGITS or ch in "+/=":
            has_b64_hint = True
        elif ch not in _SCHEME_START_CHARS:
            return False
    return has_b64_hint


def _redact_pem_blocks(text: str) -> str:
    """O(N) redaction of PEM blocks, truncated PEM bodies, and bare BEGIN headers."""
    if _PEM_BEGIN not in text:
        return text
    n = len(text)
    pos = 0
    out: list[str] = []
    cached_end = text.find(_PEM_END, 0)
    cached_nl = text.find("\n", 0)
    cached_next_b = -1
    b_len = len(_PEM_BEGIN)
    e_len = len(_PEM_END)

    while pos < n:
        if cached_next_b != -1 and cached_next_b >= pos:
            b = cached_next_b
        else:
            b = text.find(_PEM_BEGIN, pos)
        if b == -1:
            out.append(text[pos:])
            break
        if b > pos:
            out.append(text[pos:b])

        if cached_end != -1 and cached_end < b + b_len:
            cached_end = text.find(_PEM_END, b + b_len)
        if cached_nl != -1 and cached_nl < b + b_len:
            cached_nl = text.find("\n", b + b_len)
        if cached_next_b == -1 or cached_next_b <= b:
            cached_next_b = text.find(_PEM_BEGIN, b + b_len)

        line_end = cached_nl if cached_nl != -1 else n
        matched_block = cached_end != -1 and (cached_next_b == -1 or cached_end < cached_next_b)
        if matched_block:
            if cached_nl != -1 and cached_nl < cached_end + e_len:
                cached_nl = text.find("\n", cached_end + e_len)
            end_line_end = cached_nl if cached_nl != -1 else n
            close_dashes = text.find("-----", cached_end + e_len, end_line_end)
            stop = close_dashes + 5 if close_dashes != -1 else end_line_end
            out.append(_REDACTED_PEM)
            pos = stop
        else:
            if cached_next_b != -1 and cached_next_b < line_end:
                stop = cached_next_b
            else:
                stop = line_end
                # If header line closes with `-----` and no END marker exists, also redact base64 body lines.
                if text.find("-----", b + b_len, line_end) != -1 and line_end < n:
                    scan = line_end + 1
                    limit = cached_next_b if cached_next_b != -1 else n
                    while scan < limit:
                        nl2 = text.find("\n", scan, limit)
                        l_end = nl2 if nl2 != -1 else limit
                        if not _is_pem_body_line(text[scan:l_end]):
                            break
                        stop = l_end
                        if nl2 == -1:
                            break
                        scan = nl2 + 1
            out.append(_REDACTED_PEM)
            pos = stop

    return "".join(out)


def _is_auth_cont_line(line: str) -> bool:
    stripped = line.lstrip(" \t")
    if len(stripped) == len(line) or not stripped:
        return False
    low = stripped.lower()
    for prefix in _AUTH_CONT_KEYS:
        if low.startswith(prefix):
            return True
    return False


def _scan_quoted_value(text: str, quote_pos: int, n: int) -> int:
    quote = text[quote_pos]
    j = quote_pos + 1
    while j < n:
        c = text[j]
        if c == "\\":
            j += 2
            continue
        if c == quote:
            return j + 1
        if c == "\n":
            return j
        j += 1
    return n


def _scan_auth_value_end(text: str, pos: int, n: int) -> int:
    j = pos
    while j < n:
        c = text[j]
        if c == "\\" and j + 1 < n and text[j + 1] != "\n":
            j += 2
            continue
        if c == "\n":
            prev_ns = j - 1
            while prev_ns >= pos and text[prev_ns] in (" ", "\t"):
                prev_ns -= 1
            next_nl = text.find("\n", j + 1)
            next_end = next_nl if next_nl != -1 else n
            next_line = text[j + 1:next_end]
            has_cont_indent = bool(next_line) and next_line[0] in (" ", "\t") and bool(next_line.strip(" \t"))
            if (prev_ns >= pos and text[prev_ns] == "," and has_cont_indent) or _is_auth_cont_line(next_line):
                j = next_end
                continue
            return j
        j += 1
    return n


def _redact_auth_headers(text: str) -> str:
    """O(N) redaction of Authorization and Proxy-Authorization header values."""
    low = text.lower()
    if _AUTH_HDR_NAME not in low:
        return text
    n = len(text)
    auth_len = len(_AUTH_HDR_NAME)
    proxy_len = len(_PROXY_AUTH_PREFIX)
    pos = 0
    out: list[str] = []
    changed = False

    while pos < n:
        idx = low.find(_AUTH_HDR_NAME, pos)
        if idx == -1:
            if changed:
                out.append(text[pos:])
            break
        start = idx
        if idx >= proxy_len and low[idx - proxy_len:idx] == _PROXY_AUTH_PREFIX:
            start = idx - proxy_len
        if start > 0 and (low[start - 1].isalnum() or low[start - 1] == "_"):
            if changed:
                out.append(text[pos:idx + auth_len])
            pos = idx + auth_len
            continue

        after_name = idx + auth_len
        quote_char = ""
        if start > 0 and text[start - 1] in ('"', "'") and after_name < n and text[after_name] == text[start - 1]:
            quote_char = text[start - 1]
            after_name += 1

        colon = after_name
        while colon < n and text[colon] in (" ", "\t"):
            colon += 1
        if colon >= n or text[colon] != ":":
            if changed:
                out.append(text[pos:idx + auth_len])
            pos = idx + auth_len
            continue

        val_start = colon + 1
        while val_start < n and text[val_start] in (" ", "\t"):
            val_start += 1

        if quote_char and val_start < n and text[val_start] == quote_char:
            close_pos = _scan_quoted_value(text, val_start, n)
            inner_start = val_start + 1
            inner_end = close_pos - 1 if close_pos > val_start + 1 and text[close_pos - 1] == quote_char else close_pos
            if inner_end > inner_start:
                if not changed:
                    changed = True
                    out.append(text[:inner_start])
                else:
                    out.append(text[pos:inner_start])
                out.append(_REDACTED)
                pos = inner_end
            else:
                if changed:
                    out.append(text[pos:close_pos])
                pos = close_pos
            continue

        val_end = _scan_auth_value_end(text, val_start, n)
        if text[val_start:val_end].strip(" \t"):
            if not changed:
                changed = True
                out.append(text[:val_start])
            else:
                out.append(text[pos:val_start])
            out.append(_REDACTED)
            pos = val_end
        else:
            if changed:
                out.append(text[pos:val_end])
            pos = val_end

    return "".join(out) if changed else text


def _is_scheme_at(text: str, pos: int, n: int) -> bool:
    """O(1) check whether text[pos:] begins with RFC 3986 `<scheme>://`."""
    if pos >= n or text[pos] not in _SCHEME_START_CHARS:
        return False
    limit = min(n, pos + _MAX_SCHEME_LEN)
    j = pos + 1
    while j < limit and text[j] in _SCHEME_CHARS:
        j += 1
    return j + 2 < n and text[j] == ":" and text[j + 1] == "/" and text[j + 2] == "/"


def _scheme_start_before_sep(text: str, sep_pos: int, floor: int) -> int | None:
    """O(1) backward scan from `://` at `sep_pos` returning scheme start, or None."""
    limit = max(floor, sep_pos - _MAX_SCHEME_LEN)
    j = sep_pos
    while j > limit and text[j - 1] in _SCHEME_CHARS:
        j -= 1
    if j < sep_pos and text[j] in _SCHEME_START_CHARS:
        return j
    return None


def _is_normal_host_port(candidate: str) -> bool:
    """True when `candidate` is a valid hostname or bracketed IPv6 literal with optional `:digits` port."""
    if not candidate:
        return False
    if candidate[0] == "[":
        close = candidate.find("]")
        if close <= 1:
            return False
        inner = candidate[1:close]
        if ":" not in inner or any(c not in _IPV6_CHARS for c in inner):
            return False
        rest = candidate[close + 1:]
        if not rest:
            return True
        return rest[0] == ":" and len(rest) > 1 and all(c in _ASCII_DIGITS for c in rest[1:])
    colon = candidate.find(":")
    if colon != -1:
        host = candidate[:colon]
        port = candidate[colon + 1:]
        if not port or any(c not in _ASCII_DIGITS for c in port):
            return False
    else:
        host = candidate
    if not host or host[0] in ".-" or host[-1] in ".-":
        return False
    return all(c in _HOST_CHARS for c in host)


def _is_ipv6_start(text: str, pos: int, n: int) -> bool:
    if pos >= n or text[pos] != "[":
        return False
    limit = min(n, pos + 48)
    j = pos + 1
    has_colon = False
    while j < limit:
        c = text[j]
        if c == "]":
            return has_colon and j > pos + 1
        if c == ":":
            has_colon = True
        elif c not in _IPV6_CHARS:
            return False
        j += 1
    return False


def _pct_unquote_bounded(value: str, rounds: int = _MAX_PCT_ROUNDS) -> str:
    cur = value
    for _ in range(rounds):
        if "%" not in cur:
            break
        nxt = unquote(cur, encoding="utf-8", errors="replace")
        if nxt == cur:
            break
        cur = nxt
    return cur


def _has_interesting_pct(value: str) -> bool:
    pos = 0
    n = len(value)
    while pos < n:
        idx = value.find("%", pos)
        if idx == -1 or idx + 2 >= n:
            return False
        pair = value[idx + 1:idx + 3].lower()
        if pair in _INTERESTING_PCT_BYTES:
            return True
        pos = idx + 1
    return False


def _sanitize_param_value(raw_key: str, raw_val: str, depth: int) -> tuple[str, bool]:
    if not raw_val:
        return raw_val, False
    norm_key = (
        raw_key.strip()
        if ("%" not in raw_key and raw_key.islower())
        else _pct_unquote_bounded(raw_key).strip().lower()
    )
    if norm_key in _SECRET_KEYS:
        return _REDACTED, True
    if depth >= _MAX_SANITIZE_DEPTH:
        return raw_val, False
    if norm_key in _NESTED_URL_KEYS:
        decoded = _pct_unquote_bounded(raw_val)
        sanitized = _redact_urls_and_params(decoded, _depth=depth + 1)
        if sanitized != decoded:
            return sanitized, True
        return raw_val, False
    if "%" in raw_val and _has_interesting_pct(raw_val):
        decoded = _pct_unquote_bounded(raw_val)
        probe = decoded if (decoded.startswith("?") or decoded.startswith("#") or "://" in decoded) else "?" + decoded
        sanitized = _redact_urls_and_params(probe, _depth=depth + 1)
        if sanitized != probe:
            return (sanitized if probe is decoded else sanitized[1:]), True
    elif "://" in raw_val or "@" in raw_val:
        sanitized = _redact_urls_and_params(raw_val, _depth=depth + 1)
        if sanitized != raw_val:
            return sanitized, True
    return raw_val, False


def _redact_matrix_in_path(path: str, depth: int) -> tuple[str, bool]:
    """O(N) scrubber for `;name=val` matrix params within a URL path segment."""
    if ";" not in path:
        return path, False
    n = len(path)
    pos = 0
    out: list[str] = []
    changed = False
    next_semi = path.find(";", 0)
    next_slash = path.find("/", 0)

    while pos < n:
        if next_semi == -1:
            if changed:
                out.append(path[pos:])
            break
        if next_semi < pos:
            next_semi = path.find(";", pos)
            if next_semi == -1:
                if changed:
                    out.append(path[pos:])
                break
        semi = next_semi
        next_semi = path.find(";", semi + 1)
        if next_slash != -1 and next_slash < semi + 1:
            next_slash = path.find("/", semi + 1)
        end = n
        if next_semi != -1 and next_semi < end:
            end = next_semi
        if next_slash != -1 and next_slash < end:
            end = next_slash
        eq = path.find("=", semi + 1, end)
        if eq != -1:
            raw_key = path[semi + 1:eq]
            raw_val = path[eq + 1:end]
            if raw_key and not raw_key[0].isspace():
                new_val, val_changed = _sanitize_param_value(raw_key, raw_val, depth)
                if val_changed:
                    if not changed:
                        changed = True
                        out.append(path[:eq + 1])
                    else:
                        out.append(path[pos:eq + 1])
                    out.append(new_val)
                    pos = end
                    continue
        if changed:
            out.append(path[pos:end])
        pos = end

    return ("".join(out), True) if changed else (path, False)


def _redact_qf_params(qf: str, depth: int) -> tuple[str, bool]:
    """O(N) scrubber for `?` / `#` query and fragment key=value pairs (delimited by `&`, `;`, or `#`)."""
    n = len(qf)
    pos = 0
    out: list[str] = []
    changed = False
    next_amp = qf.find("&", 0)
    next_semi = qf.find(";", 0)
    next_hash = qf.find("#", 0)

    while pos < n:
        if qf[pos] in ("?", "#", "&", ";"):
            if changed:
                out.append(qf[pos])
            pos += 1
            continue
        if next_amp != -1 and next_amp < pos:
            next_amp = qf.find("&", pos)
        if next_semi != -1 and next_semi < pos:
            next_semi = qf.find(";", pos)
        if next_hash != -1 and next_hash < pos:
            next_hash = qf.find("#", pos)
        end = n
        if next_amp != -1 and next_amp < end:
            end = next_amp
        if next_semi != -1 and next_semi < end:
            end = next_semi
        if next_hash != -1 and next_hash < end:
            end = next_hash
        eq = qf.find("=", pos, end)
        if eq != -1:
            raw_key = qf[pos:eq]
            raw_val = qf[eq + 1:end]
            new_val, val_changed = _sanitize_param_value(raw_key, raw_val, depth)
            if val_changed:
                if not changed:
                    changed = True
                    out.append(qf[:eq + 1])
                else:
                    out.append(qf[pos:eq + 1])
                out.append(new_val)
                pos = end
                continue
        if changed:
            out.append(qf[pos:end])
        pos = end

    return ("".join(out), True) if changed else (qf, False)


def _redact_authority_and_path(segment: str, *, has_scheme: bool, scheme_end: int) -> tuple[str, bool]:
    """O(N) scrubber for URL/bare authority credentials, nested slash-@ tricks, and bare usr:/@ forms."""
    body_start = scheme_end if has_scheme else 0
    body = segment[body_start:]
    if "@" not in body:
        return segment, False

    bn = len(body)
    first_at = body.find("@")
    first_slash = body.find("/")

    if has_scheme:
        scheme = segment[:scheme_end - 3].lower()
        if first_at == 0:
            if scheme not in _KNOWN_SCHEMES:
                return _REDACTED + body, True
            return segment[:scheme_end] + _REDACTED + body, True
        if first_slash != -1 and first_at < first_slash:
            redact_at = first_at
            search_pos = first_at + 1
            while search_pos < bn:
                nxt_at = body.find("@", search_pos)
                if nxt_at == -1:
                    break
                if body[nxt_at - 1] != "/":
                    redact_at = nxt_at
                search_pos = nxt_at + 1
            return segment[:scheme_end] + _REDACTED + body[redact_at:], True

        before_slash = body[:first_slash] if first_slash != -1 else ""
        normal_prefix = _is_normal_host_port(before_slash)
        redact_at = -1
        search_pos = first_at
        next_sl = first_slash
        while search_pos < bn:
            nxt_at = body.find("@", search_pos)
            if nxt_at == -1:
                break
            prev_ch = body[nxt_at - 1] if nxt_at > 0 else ""
            if prev_ch != "/":
                redact_at = nxt_at
            elif not normal_prefix:
                if next_sl != -1 and next_sl < nxt_at + 1:
                    next_sl = body.find("/", nxt_at + 1)
                host_end = next_sl if next_sl != -1 else bn
                if "." in body[nxt_at + 1:host_end]:
                    redact_at = nxt_at
            search_pos = nxt_at + 1
        if redact_at != -1:
            return segment[:scheme_end] + _REDACTED + body[redact_at:], True
        return segment, False

    # Bare (no `scheme://`) segment containing `@`.
    if first_at == 0:
        return segment, False
    if first_slash != -1 and first_at < first_slash:
        redact_at = first_at
        search_pos = first_at + 1
        while search_pos < bn:
            nxt_at = body.find("@", search_pos)
            if nxt_at == -1:
                break
            if body[nxt_at - 1] != "/":
                redact_at = nxt_at
            search_pos = nxt_at + 1
        user_part = body[:first_at]
        next_sl = first_slash if first_slash > first_at else body.find("/", first_at + 1)
        host_end = next_sl if next_sl != -1 else bn
        host_after_first = body[first_at + 1:host_end]
        if redact_at != first_at or ":" in user_part or "." in host_after_first or ":" in host_after_first:
            return _REDACTED + body[redact_at:], True
        return segment, False

    # Bare segment where `/` precedes `@`: preserve `intranet:8080/@alice/repo` & `[::1]:8080/@alice/repo`.
    before_slash = body[:first_slash] if first_slash != -1 else ""
    normal_prefix = _is_normal_host_port(before_slash)
    redact_at = -1
    search_pos = first_at
    next_sl = first_slash
    while search_pos < bn:
        nxt_at = body.find("@", search_pos)
        if nxt_at == -1:
            break
        prev_ch = body[nxt_at - 1] if nxt_at > 0 else ""
        if prev_ch != "/":
            redact_at = nxt_at
        elif not normal_prefix:
            if next_sl != -1 and next_sl < nxt_at + 1:
                next_sl = body.find("/", nxt_at + 1)
            host_end = next_sl if next_sl != -1 else bn
            if "." in body[nxt_at + 1:host_end]:
                redact_at = nxt_at
        search_pos = nxt_at + 1
    if redact_at != -1:
        return _REDACTED + body[redact_at:], True
    return segment, False


def _redact_one_segment(seg: str, depth: int) -> tuple[str, bool]:
    if not seg:
        return seg, False
    n = len(seg)
    changed = False

    has_scheme = _is_scheme_at(seg, 0, n)
    scheme_end = seg.find("://") + 3 if has_scheme else 0

    qf_start = n
    q_pos = seg.find("?", scheme_end)
    h_pos = seg.find("#", scheme_end)
    if q_pos != -1 and q_pos < qf_start:
        qf_start = q_pos
    if h_pos != -1 and h_pos < qf_start:
        qf_start = h_pos

    auth_path = seg[:qf_start]
    qf_part = seg[qf_start:]

    if "@" in auth_path:
        new_ap, ap_changed = _redact_authority_and_path(auth_path, has_scheme=has_scheme, scheme_end=scheme_end)
        if ap_changed:
            auth_path = new_ap
            changed = True

    if ";" in auth_path:
        path_start = auth_path.find("/", scheme_end) if has_scheme else auth_path.find("/")
        if path_start == -1:
            path_start = scheme_end if has_scheme else 0
        prefix = auth_path[:path_start]
        path_body = auth_path[path_start:]
        new_path, p_changed = _redact_matrix_in_path(path_body, depth)
        if p_changed:
            auth_path = prefix + new_path
            changed = True

    if qf_part:
        new_qf, q_changed = _redact_qf_params(qf_part, depth)
        if q_changed:
            qf_part = new_qf
            changed = True
    elif "=" in auth_path and not has_scheme:
        new_bare, b_changed = _redact_qf_params(auth_path, depth)
        if b_changed:
            auth_path = new_bare
            changed = True

    result = auth_path + qf_part

    if depth < _MAX_SANITIZE_DEPTH and "%" in result and _has_interesting_pct(result):
        decoded = _pct_unquote_bounded(result)
        if decoded != result:
            sanitized = _redact_urls_and_params(decoded, _depth=depth + 1)
            if sanitized != decoded:
                return sanitized, True

    return result, changed


class _DelimCache:
    """Monotonic forward-only index cache for O(N) URL segment boundary detection."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.n = len(text)
        self.next_scheme = text.find("://", 0)
        self.next_comma = text.find(",", 0)
        self.next_semi = text.find(";", 0)
        self.next_q = text.find("?", 0)
        self.next_h = text.find("#", 0)
        self.next_hard = -1
        self.hard_scanned_from = -1

    def advance_hard(self, pos: int) -> int:
        if self.hard_scanned_from != -1 and self.hard_scanned_from <= pos and pos < self.next_hard:
            return self.next_hard
        self.hard_scanned_from = pos
        self.next_hard = _find_hard_seg_end(self.text, pos, self.n)
        return self.next_hard

    def advance_scheme(self, pos: int) -> int:
        if self.next_scheme != -1 and self.next_scheme < pos:
            self.next_scheme = self.text.find("://", pos)
        return self.next_scheme

    def advance_comma(self, pos: int) -> int:
        if self.next_comma != -1 and self.next_comma < pos:
            self.next_comma = self.text.find(",", pos)
        return self.next_comma

    def advance_semi(self, pos: int) -> int:
        if self.next_semi != -1 and self.next_semi < pos:
            self.next_semi = self.text.find(";", pos)
        return self.next_semi

    def advance_q(self, pos: int) -> int:
        if self.next_q != -1 and self.next_q < pos:
            self.next_q = self.text.find("?", pos)
        return self.next_q

    def advance_h(self, pos: int) -> int:
        if self.next_h != -1 and self.next_h < pos:
            self.next_h = self.text.find("#", pos)
        return self.next_h


def _find_hard_seg_end(text: str, start: int, n: int) -> int:
    j = start
    if _is_ipv6_start(text, start, n):
        close = text.find("]", start + 1, n)
        if close != -1:
            j = close + 1
    while j < n:
        m = _HARD_DELIM_RE.search(text, j)
        if m is None:
            return n
        idx = m.start()
        if text[idx] == "[" and _is_ipv6_start(text, idx, n):
            close = text.find("]", idx + 1, n)
            if close != -1:
                j = close + 1
                continue
        return idx
    return n


def _find_seg_end(cache: _DelimCache, start: int, hard_end: int) -> int:
    """Find segment end stopping at `,`/`;`+`<scheme>://` or nested path `<scheme>://` before `?`/`#`."""
    text = cache.text
    n = cache.n
    seg_end = hard_end
    if cache.advance_scheme(start) == -1:
        return seg_end

    c_pos = cache.advance_comma(start)
    while c_pos != -1 and c_pos < seg_end:
        if _is_scheme_at(text, c_pos + 1, n):
            seg_end = c_pos
            break
        c_pos = cache.advance_comma(c_pos + 1)

    s_pos = cache.advance_semi(start)
    while s_pos != -1 and s_pos < seg_end:
        if _is_scheme_at(text, s_pos + 1, n):
            seg_end = s_pos
            break
        s_pos = cache.advance_semi(s_pos + 1)

    scan_from = start
    if _is_scheme_at(text, start, n):
        own_sep = text.find("://", start, seg_end)
        if own_sep != -1:
            scan_from = own_sep + 3

    path_limit = seg_end
    q_pos = cache.advance_q(scan_from)
    if q_pos != -1 and q_pos < path_limit:
        path_limit = q_pos
    h_pos = cache.advance_h(scan_from)
    if h_pos != -1 and h_pos < path_limit:
        path_limit = h_pos

    sch_sep = cache.advance_scheme(scan_from)
    while sch_sep != -1 and sch_sep < path_limit:
        sch_start = _scheme_start_before_sep(text, sch_sep, scan_from)
        if sch_start is not None and sch_start > scan_from and text[sch_start - 1] == "/":
            seg_end = sch_start
            break
        sch_sep = cache.advance_scheme(sch_sep + 3)

    return seg_end


def _redact_urls_and_params(text: str, *, _depth: int = 0) -> str:
    """O(N) scrubber for URL credentials, nested slash-@, matrix/query/fragment secrets, and pct-encoded forms."""
    if not text or _depth > _MAX_SANITIZE_DEPTH:
        return text
    if (
        "@" not in text
        and ";" not in text
        and "?" not in text
        and "#" not in text
        and "=" not in text
        and "%" not in text
    ):
        return text

    n = len(text)
    pos = 0
    out: list[str] = []
    changed = False
    cache = _DelimCache(text)

    while pos < n:
        c = text[pos]
        if c in _WS_DELIMS or c in (",", ";", "]"):
            if c == "[" and _is_ipv6_start(text, pos, n):
                pass
            else:
                if changed:
                    out.append(c)
                pos += 1
                continue

        hard_end = cache.advance_hard(pos)
        seg_end = _find_seg_end(cache, pos, hard_end)
        if seg_end <= pos:
            if changed:
                out.append(text[pos])
            pos += 1
            continue

        seg = text[pos:seg_end]
        new_seg, seg_changed = _redact_one_segment(seg, _depth)
        if seg_changed:
            if not changed:
                changed = True
                if pos > 0:
                    out.append(text[:pos])
            out.append(new_seg)
        elif changed:
            out.append(seg)
        pos = seg_end

    return "".join(out) if changed else text


def _sanitize_diagnostic(text: str) -> str:
    """Strip ANSI/controls and redact PEM blocks, auth headers, URL credentials, and secret params."""
    if type(text) is not str:
        return ""
    cleaned = _strip_ansi_controls(text)
    cleaned = _redact_pem_blocks(cleaned)
    cleaned = _redact_auth_headers(cleaned)
    cleaned = _redact_urls_and_params(cleaned)
    return cleaned


def _strict_env_dir(name: str) -> str | None:
    """Return validated absolute path from env var `name`, or None if absent; fail closed if invalid."""
    if name not in os.environ:
        return None
    val = os.environ[name]
    if (
        type(val) is not str
        or not val
        or val.strip() != val
        or _has_control_chars(val)
        or not os.path.isabs(val)
        or ".." in Path(val).parts
    ):
        raise ValueError(f"invalid {name} environment value")
    return val


def _resolved_home() -> Path:
    env_home = _strict_env_dir("HOME")
    if env_home is not None:
        return Path(env_home)
    home = str(Path.home())
    if not home or _has_control_chars(home) or not os.path.isabs(home) or ".." in Path(home).parts:
        raise ValueError("invalid resolved home directory")
    return Path(home)


def is_home(cwd: str) -> bool:
    if type(cwd) is not str or not cwd.strip() or _has_control_chars(cwd):
        return False
    home_dir = _resolved_home()
    target = os.path.expanduser(cwd) if cwd.startswith("~") else cwd
    if not target or _has_control_chars(target):
        return False
    return os.path.realpath(target) == os.path.realpath(home_dir)


def is_watcher_role(role: object) -> bool:
    return type(role) is str and not _has_control_chars(role) and role.strip().lower() in _WATCHER_ROLES


def check_repo(repo: str) -> str:
    if type(repo) is not str or _has_control_chars(repo) or not REPO_RE.fullmatch(repo):
        shown = _sanitize_diagnostic(repo) if type(repo) is str else repr(repo)
        raise ValueError(f"repo name {shown!r} must match [A-Za-z0-9][A-Za-z0-9._-]*; pass an explicit --repo")
    return repo


def check_work(work: str) -> str:
    if type(work) is not str:
        raise ValueError(f"window work must be a string, trimmed and printable with fewer than {NAME_LIMIT} characters")
    if work and (_has_control_chars(work) or not work.isprintable() or work.strip() != work or len(work) >= NAME_LIMIT):
        raise ValueError(f"window work must be trimmed and printable with fewer than {NAME_LIMIT} characters")
    return work


def build(kind: str, repo: str, work: str | None = None) -> str:
    """Build a display name from a structured box. Older callers may still pass work."""
    if type(kind) is not str or kind not in DISPLAY_KIND:
        shown = _sanitize_diagnostic(kind) if type(kind) is str else repr(kind)
        raise ValueError(f"kind must be one of {KINDS}, not {shown!r}")
    if work is not None and (type(work) is not str or _has_control_chars(work)):
        raise ValueError("window work must be a string without control characters")
    name = f"{DISPLAY_KIND[kind]} {check_repo(repo)}"
    if len(name) > NAME_LIMIT:
        raise ValueError(f"window name `{name}` exceeds {NAME_LIMIT} characters; shorten the repo name")
    return name


def parse(name: str) -> Name | None:
    """Read a current repo title or a historical parenthesized title for display.

    Exact `str` is required and NUL bytes are rejected. Current titles are ASCII-only
    by regex; historical parenthesized titles preserve control/escape characters in
    the display `work` suffix so callers such as `ade-worker-run` recognize owned
    legacy windows and refuse them with escaped `!r` instead of failing open.
    Builders, validators, and registry writers continue to reject control characters.
    """
    if type(name) is not str or "\x00" in name:
        return None
    if m := _CURRENT_RE.fullmatch(name):
        return Name(*m.groups(), "")
    if m := _OLD_RE.fullmatch(name):
        return Name(*m.groups())
    return None


def parse_legacy(name: str) -> Legacy | None:
    """A pre-2026-11-13-ruling name (see module doc), or None. A name `parse` accepts is never legacy."""
    if type(name) is not str or _has_control_chars(name) or parse(name):
        return None
    m = _LEGACY_WORKERS_RE.fullmatch(name)
    if m and m.group(2).strip() == m.group(2):
        return Legacy("WORKERS", m.group(2), m.group(3))
    m = _LEGACY_MAIN_RE.fullmatch(name)
    if m and m.group(1).strip() == m.group(1):
        return Legacy("MAIN", m.group(1), None)
    return None


def normalize_work(middle: str, repo: str) -> str:
    """A legacy middle `<repo> Wave 7` becomes the work `Wave 7` (the repo is now its own field); else unchanged."""
    if type(middle) is not str or _has_control_chars(middle):
        raise ValueError("middle must be a string without control characters")
    if type(repo) is not str or _has_control_chars(repo):
        raise ValueError("repo must be a string without control characters")
    prefix = f"{repo} "
    rest = middle[len(prefix):].strip() if middle.startswith(prefix) else ""
    return rest or middle.strip()


def migrated_name(legacy: Legacy, repo: str) -> str:
    if type(legacy) is not Legacy:
        raise ValueError("legacy must be a Legacy instance")
    if type(legacy.kind) is not str or legacy.kind not in BOX_OF:
        raise ValueError(f"invalid legacy kind: {legacy.kind!r}")
    if type(legacy.middle) is not str or _has_control_chars(legacy.middle):
        raise ValueError("legacy middle must be a string without control characters")
    if legacy.lead is not None and (type(legacy.lead) is not str or _has_control_chars(legacy.lead)):
        raise ValueError("legacy lead must be a string without control characters")
    return build(BOX_OF[legacy.kind], repo)


def current_name(name: Name) -> str:
    """Format a parsed repo window under the current display convention."""
    if type(name) is not Name:
        raise ValueError("name must be a Name instance")
    if type(name.kind) is not str or name.kind not in BOX_OF:
        raise ValueError(f"invalid kind: {name.kind!r}")
    if type(name.work) is not str or _has_control_chars(name.work):
        raise ValueError("name work must be a string without control characters")
    return build(name.box, name.repo)


TAB_PREFIX = {"LEAD": "worker", "WORKER": "worker", "OTHER": "other"}  # the first word of a tab name, by box


_FILLER = re.compile(
    r"(?:please|(?:can|could|would) you|help me(?: with)?|"
    r"(?:fix|review|check|investigate|update|implement|add|remove|run|look at|work on|set up)"
    r"(?: (?:the|a|an|this|my))?)\b[\s,:-]*", re.IGNORECASE,
)
_TRIVIAL = re.compile(r"(?:hi|hello|hey|thanks|thank you|/steps)[.!?]*", re.IGNORECASE)


def tab_topic(raw: str) -> str | None:
    """Normalize supplied topic text into a compact, single-line tab label."""
    if type(raw) is not str:
        raise ValueError("topic must be a string")
    cleaned = _strip_ansi_controls(raw)
    text = " ".join("".join(c for c in cleaned if c.isprintable() or c.isspace()).split())
    if _TRIVIAL.fullmatch(text):
        return None
    text = re.sub(r"(?<=\w)[_-](?=[a-zA-Z])", " ", text)
    pos = 0
    while match := _FILLER.match(text, pos):
        end = match.end()
        if end <= pos:
            break
        pos = end
    text = text[pos:]
    words = text.strip(" .,:;!?-").split()[:4]
    topic = " ".join(words)
    if _TRIVIAL.fullmatch(topic):
        return None
    if len(topic) > 20:
        cut = topic[:20]
        if not topic[20].isspace() and " " in cut:
            cut = cut.rsplit(" ", 1)[0]
        topic = cut.rstrip(" .,:;!?-")
    return topic or None


def tab_name(box: str, slice_name: str, lead: str | None = None, worktree: str | None = None) -> str:
    """Concise, human-understandable tab name: `worker <slice>` (or `other <slice>` in the OTHER box), with
    ` [wt: <worktree dir basename>]` when the launch names a worktree.

    Operator ruling 2026-11-25: lead ownership lives in the structured `ade.lead` label, never in the display tab name;
    the optional `lead` parameter is accepted for call-site compatibility and ignored. The worktree part is a display hint,
    so a name over NAME_LIMIT shortens it (with `~`) rather than failing."""
    if type(box) is not str or box not in TAB_PREFIX:
        shown = _sanitize_diagnostic(box) if type(box) is str else repr(box)
        raise ValueError(f"invalid box: {shown!r}")
    if type(slice_name) is not str:
        raise ValueError("slice_name must be a string")
    if lead is not None and (type(lead) is not str or _has_control_chars(lead)):
        raise ValueError("lead must be a string without control characters")
    if worktree is not None and (type(worktree) is not str or _has_control_chars(worktree)):
        raise ValueError("worktree must be a string without control characters")
    _ = lead  # ownership is carried by --label ade.lead=<lead>, not the tab title
    topic = tab_topic(slice_name)
    base = f"{TAB_PREFIX[box]} {topic}" if topic else TAB_PREFIX[box]
    if not worktree:
        return base
    d = os.path.basename(os.path.realpath(worktree).rstrip("/")) or worktree
    d = _strip_ansi_controls(d)
    d = "".join(c for c in d if c.isprintable() and c not in "[]")
    room = NAME_LIMIT - len(base) - len(" [wt: ]")
    if not d or room < 1:
        return base
    return f"{base} [wt: {d if len(d) <= room else d[:room - 1] + '~'}]"


def _validate_fs_path(path: Path | str) -> tuple[str, list[str]]:
    if type(path) is str:
        raw = path
    elif isinstance(path, os.PathLike):
        raw = os.fspath(path)
        if type(raw) is not str:
            raise ValueError("filesystem path must be a string")
    else:
        raise ValueError("filesystem path must be a string or PathLike")
    if not raw or _has_control_chars(raw):
        raise ValueError("filesystem path must be non-empty without control characters")
    abs_raw = raw if os.path.isabs(raw) else os.path.join(os.getcwd(), raw)
    parts_all = Path(abs_raw).parts
    if ".." in parts_all:
        raise ValueError("filesystem path must not contain '..' segments")
    parts = [p for p in parts_all if p not in ("", "/", ".")]
    return abs_raw, parts


def _canon_alias_parts(parts: list[str]) -> list[str]:
    if sys.platform == "darwin" and parts and parts[0] in _MACOS_ROOT_ALIASES:
        return ["private", parts[0], *parts[1:]]
    return parts


def _dir_open_flags() -> int:
    return (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )


def _open_macos_root_alias(root_fd: int, part: str, dir_flags: int) -> int | None:
    """Safely traverse macOS root symlinks (/var, /tmp, /etc -> private/<part>) without clearing O_NOFOLLOW."""
    if sys.platform != "darwin" or part not in _MACOS_ROOT_ALIASES:
        return None
    # os.lstat does not accept dir_fd; os.stat(..., dir_fd=..., follow_symlinks=False) is fstatat(AT_SYMLINK_NOFOLLOW).
    lst = os.stat(part, dir_fd=root_fd, follow_symlinks=False)
    if not stat.S_ISLNK(lst.st_mode):
        return None
    if lst.st_uid != 0:
        raise OSError(errno.ELOOP, f"untrusted root symlink /{part}")
    target = os.readlink(part, dir_fd=root_fd)
    expected = _MACOS_ROOT_ALIASES[part]
    if type(target) is not str or target not in (expected, "/" + expected):
        shown = _sanitize_diagnostic(target) if type(target) is str else repr(target)
        raise OSError(errno.ELOOP, f"unexpected root symlink target for /{part}: {shown!r}")

    priv_fd = os.open("private", dir_flags, dir_fd=root_fd)
    try:
        priv_st = os.fstat(priv_fd)
        if not stat.S_ISDIR(priv_st.st_mode) or priv_st.st_uid != 0 or (priv_st.st_mode & 0o022) != 0:
            raise OSError(errno.EPERM, "unsafe /private directory")
        target_fd = os.open(part, dir_flags, dir_fd=priv_fd)
    finally:
        os.close(priv_fd)

    try:
        tst = os.fstat(target_fd)
        mode = stat.S_IMODE(tst.st_mode)
        ok_mode = (tst.st_mode & 0o022) == 0 or (part == "tmp" and mode == 0o1777)
        if not stat.S_ISDIR(tst.st_mode) or tst.st_uid != 0 or not ok_mode:
            raise OSError(errno.EPERM, f"unsafe /private/{part} directory")
    except BaseException:
        os.close(target_fd)
        raise
    return target_fd


def _open_dir_nofollow(path: Path | str, *, create: bool = False) -> int:
    """Walk from '/' to `path` with dir_fd + O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC."""
    _abs_raw, parts = _validate_fs_path(path)
    dir_flags = _dir_open_flags()
    fd = os.open("/", dir_flags)
    try:
        for idx, part in enumerate(parts):
            nxt: int | None = None
            if idx == 0 and sys.platform == "darwin" and part in _MACOS_ROOT_ALIASES:
                nxt = _open_macos_root_alias(fd, part, dir_flags)
            if nxt is None:
                try:
                    nxt = os.open(part, dir_flags, dir_fd=fd)
                except FileNotFoundError:
                    if not create:
                        raise
                    try:
                        os.mkdir(part, 0o700, dir_fd=fd)
                    except FileExistsError:
                        pass
                    nxt = os.open(part, dir_flags, dir_fd=fd)
            os.close(fd)
            fd = nxt
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            raise NotADirectoryError(_sanitize_diagnostic(_abs_raw))
        return fd
    except BaseException:
        os.close(fd)
        raise


def _read_regular_file(path: Path, *, max_bytes: int = MAX_REGISTRY_BYTES, anchor_dir: Path | None = None) -> str:
    """Bounded regular-file read via dir_fd walk (no symlinks, no FIFOs/devices/dirs, optional anchor dir)."""
    if type(max_bytes) is not int or max_bytes < 1:
        raise ValueError("max_bytes must be a positive integer")
    abs_path, path_parts = _validate_fs_path(path)
    if not path_parts:
        raise ValueError(f"registry path is not a regular file: {_sanitize_diagnostic(abs_path)}")
    filename = path_parts[-1]
    parent_parts = path_parts[:-1]
    parent_path = "/" + "/".join(parent_parts) if parent_parts else "/"

    dir_fd: int | None = None
    try:
        if anchor_dir is not None:
            abs_anchor, anchor_parts = _validate_fs_path(anchor_dir)
            if _canon_alias_parts(parent_parts) != _canon_alias_parts(anchor_parts):
                raise ValueError(
                    f"registry path {_sanitize_diagnostic(abs_path)} escapes anchor directory {_sanitize_diagnostic(abs_anchor)}"
                )
            try:
                anchor_fd = _open_dir_nofollow(abs_anchor)
            except FileNotFoundError:
                raise FileNotFoundError(_sanitize_diagnostic(abs_path)) from None
            if parent_parts != anchor_parts:
                try:
                    parent_fd = _open_dir_nofollow(parent_path)
                except BaseException:
                    os.close(anchor_fd)
                    raise
                try:
                    ast = os.fstat(anchor_fd)
                    pst = os.fstat(parent_fd)
                    if (ast.st_dev, ast.st_ino) != (pst.st_dev, pst.st_ino):
                        raise ValueError(
                            f"registry path {_sanitize_diagnostic(abs_path)} escapes anchor directory {_sanitize_diagnostic(abs_anchor)}"
                        )
                except BaseException:
                    os.close(parent_fd)
                    os.close(anchor_fd)
                    raise
                os.close(parent_fd)
            dir_fd = anchor_fd
        else:
            dir_fd = _open_dir_nofollow(parent_path)

        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        fd = os.open(filename, flags, dir_fd=dir_fd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"registry path is not a regular file: {_sanitize_diagnostic(abs_path)}")
            if st.st_size > max_bytes:
                raise ValueError(f"registry file exceeds {max_bytes} bytes: {_sanitize_diagnostic(abs_path)}")
            chunks: list[bytes] = []
            total = 0
            while True:
                buf = os.read(fd, min(65536, max_bytes - total + 1))
                if not buf:
                    break
                total += len(buf)
                if total > max_bytes:
                    raise ValueError(f"registry file exceeds {max_bytes} bytes: {_sanitize_diagnostic(abs_path)}")
                chunks.append(buf)
        finally:
            os.close(fd)
    finally:
        if dir_fd is not None:
            os.close(dir_fd)

    try:
        return b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"registry file is not valid UTF-8: {_sanitize_diagnostic(abs_path)}") from exc


def _precheck_json(
    text: str,
    *,
    max_depth: int = MAX_JSON_DEPTH,
    max_items: int = MAX_JSON_ITEMS,
    max_int_digits: int = MAX_JSON_INT_DIGITS,
) -> None:
    """O(N) non-recursive JSON pre-parse gate rejecting bombs, deep nesting, huge numbers, and lone surrogates."""
    if type(text) is not str:
        raise ValueError("JSON input must be a string")
    n = len(text)
    if n == 0:
        raise ValueError("empty JSON registry")
    if n > MAX_REGISTRY_BYTES:
        raise ValueError(f"JSON registry exceeds {MAX_REGISTRY_BYTES} characters")

    containers: list[str] = []
    items = 0
    root_done = False
    i = 0

    while i < n:
        ch = text[i]
        if ch in (" ", "\t", "\r", "\n"):
            i += 1
            continue
        if not containers and root_done:
            raise ValueError("trailing content after JSON root")

        if ch in ("{", "["):
            if len(containers) >= max_depth:
                raise ValueError(f"JSON nesting exceeds limit of {max_depth}")
            items += 1
            if items > max_items:
                raise ValueError(f"JSON token count exceeds limit of {max_items}")
            containers.append(ch)
            i += 1
        elif ch in ("}", "]"):
            if not containers:
                raise ValueError("unexpected JSON closing delimiter")
            opener = containers.pop()
            if (ch == "}" and opener != "{") or (ch == "]" and opener != "["):
                raise ValueError("mismatched JSON closing delimiter")
            if not containers:
                root_done = True
            i += 1
        elif ch in (",", ":"):
            if not containers:
                raise ValueError("unexpected JSON separator at root")
            i += 1
        elif ch == '"':
            items += 1
            if items > max_items:
                raise ValueError(f"JSON token count exceeds limit of {max_items}")
            i += 1
            closed = False
            while i < n:
                sc = text[i]
                oc = ord(sc)
                if oc < 0x20 or 0xD800 <= oc <= 0xDFFF:
                    raise ValueError("disallowed control or surrogate char in JSON string")
                if sc == '"':
                    i += 1
                    closed = True
                    break
                if sc == "\\":
                    i += 1
                    if i >= n:
                        raise ValueError("unterminated JSON escape")
                    esc = text[i]
                    if esc in '"\\/bfnrt':
                        i += 1
                    elif esc == "u":
                        hx = text[i + 1:i + 5]
                        if len(hx) != 4 or any(hc not in _HEX_CHARS for hc in hx):
                            raise ValueError("invalid JSON unicode escape")
                        code = int(hx, 16)
                        if 0xDC00 <= code <= 0xDFFF:
                            raise ValueError("lone low surrogate in JSON string")
                        if 0xD800 <= code <= 0xDBFF:
                            if i + 10 >= n or text[i + 5] != "\\" or text[i + 6] != "u":
                                raise ValueError("lone high surrogate in JSON string")
                            hx2 = text[i + 7:i + 11]
                            if len(hx2) != 4 or any(hc not in _HEX_CHARS for hc in hx2):
                                raise ValueError("invalid JSON low surrogate escape")
                            low_code = int(hx2, 16)
                            if not (0xDC00 <= low_code <= 0xDFFF):
                                raise ValueError("invalid JSON surrogate pair")
                            i += 11
                        else:
                            i += 5
                    else:
                        raise ValueError("invalid JSON escape sequence")
                else:
                    i += 1
            if not closed:
                raise ValueError("unterminated JSON string")
            if not containers:
                root_done = True
        elif ch == "-" or ch in _ASCII_DIGITS:
            items += 1
            if items > max_items:
                raise ValueError(f"JSON token count exceeds limit of {max_items}")
            if ch == "-":
                i += 1
                if i >= n or text[i] not in _ASCII_DIGITS:
                    raise ValueError("invalid JSON number")
            if text[i] == "0":
                int_digits = 1
                i += 1
                if i < n and text[i] in _ASCII_DIGITS:
                    raise ValueError("leading zero in JSON number")
            else:
                num_start = i
                while i < n and text[i] in _ASCII_DIGITS:
                    i += 1
                int_digits = i - num_start
            if int_digits > max_int_digits:
                raise ValueError("JSON integer exceeds digit limit")
            frac_digits = 0
            if i < n and text[i] == ".":
                i += 1
                frac_start = i
                while i < n and text[i] in _ASCII_DIGITS:
                    i += 1
                frac_digits = i - frac_start
                if frac_digits == 0:
                    raise ValueError("invalid JSON fraction")
                if int_digits + frac_digits > max_int_digits:
                    raise ValueError("JSON number exceeds digit limit")
            if i < n and text[i] in ("e", "E"):
                i += 1
                if i < n and text[i] in ("+", "-"):
                    i += 1
                exp_start = i
                while i < n and text[i] in _ASCII_DIGITS:
                    i += 1
                exp_len = i - exp_start
                if exp_len == 0 or exp_len > MAX_JSON_EXP_DIGITS:
                    raise ValueError("invalid JSON exponent")
                if int(text[exp_start:i]) > MAX_JSON_EXP_VALUE:
                    raise ValueError("JSON exponent out of range")
            if not containers:
                root_done = True
        elif text.startswith("true", i):
            items += 1
            if items > max_items:
                raise ValueError(f"JSON token count exceeds limit of {max_items}")
            i += 4
            if not containers:
                root_done = True
        elif text.startswith("false", i):
            items += 1
            if items > max_items:
                raise ValueError(f"JSON token count exceeds limit of {max_items}")
            i += 5
            if not containers:
                root_done = True
        elif text.startswith("null", i):
            items += 1
            if items > max_items:
                raise ValueError(f"JSON token count exceeds limit of {max_items}")
            i += 4
            if not containers:
                root_done = True
        else:
            raise ValueError("invalid JSON token")

    if containers:
        raise ValueError("unterminated JSON container")
    if not root_done:
        raise ValueError("empty JSON registry")


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if type(k) is not str:
            raise ValueError("JSON object key must be a string")
        if k in out:
            raise ValueError(f"duplicate JSON key: {_sanitize_diagnostic(k)!r}")
        out[k] = v
    return out


def _reject_json_constant(token: str) -> object:
    raise ValueError(f"disallowed JSON constant: {_sanitize_diagnostic(token)!r}")


def _strict_parse_int(token: str) -> int:
    digits = token[1:] if token.startswith("-") else token
    if len(digits) > MAX_JSON_INT_DIGITS:
        raise ValueError("JSON integer exceeds digit limit")
    return int(token)


def _strict_parse_float(token: str) -> float:
    if len(token) > MAX_JSON_INT_DIGITS:
        raise ValueError("JSON float exceeds length limit")
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON float")
    return val


def _parse_registry_json(text: str) -> object:
    _precheck_json(text)
    return json.loads(
        text,
        strict=True,
        object_pairs_hook=_no_duplicate_keys,
        parse_constant=_reject_json_constant,
        parse_float=_strict_parse_float,
        parse_int=_strict_parse_int,
    )


def normalize_window_entry(wks: str, raw: object) -> dict:
    """Validate and normalize one structured window metadata record.

    Raises ValueError on malformed authority (non-dict, mismatched windowId, invalid explicit box,
    or invalid typed metadata fields) so mutators fail closed rather than degrading to display titles.
    """
    if type(wks) is not str or not WKS_RE.fullmatch(wks):
        shown = _sanitize_diagnostic(wks) if type(wks) is str else repr(wks)
        raise ValueError(f"bad window id: {shown!r}")
    if type(raw) is not dict:
        raise ValueError(f"bad entry for {wks}")
    if any(type(k) is not str for k in raw):
        raise ValueError(f"bad entry key type for {wks}")
    out: dict[str, str] = {"windowId": wks}
    if "windowId" in raw:
        raw_wid = raw["windowId"]
        if type(raw_wid) is not str or raw_wid != wks:
            shown = _sanitize_diagnostic(raw_wid) if type(raw_wid) is str else repr(raw_wid)
            raise ValueError(f"mismatched windowId for {wks}: {shown!r}")
    if "box" in raw:
        raw_box = raw["box"]
        if type(raw_box) is not str or _has_control_chars(raw_box) or raw_box.strip().upper() not in BOX_OF:
            shown = _sanitize_diagnostic(raw_box) if type(raw_box) is str else repr(raw_box)
            raise ValueError(f"invalid box for {wks}: {shown!r}")
        out["box"] = BOX_OF[raw_box.strip().upper()]
    if "repo" in raw:
        raw_repo = raw["repo"]
        if type(raw_repo) is not str or _has_control_chars(raw_repo) or not REPO_RE.fullmatch(raw_repo.strip()):
            shown = _sanitize_diagnostic(raw_repo) if type(raw_repo) is str else repr(raw_repo)
            raise ValueError(f"invalid repo for {wks}: {shown!r}")
        out["repo"] = raw_repo.strip()
    if "lead" in raw:
        raw_lead = raw["lead"]
        if type(raw_lead) is not str or _has_control_chars(raw_lead) or not UUID_PAT.fullmatch(raw_lead.strip()):
            shown = _sanitize_diagnostic(raw_lead) if type(raw_lead) is str else repr(raw_lead)
            raise ValueError(f"invalid lead for {wks}: {shown!r}")
        out["lead"] = raw_lead.strip()
    for key in ("cwd", "work"):
        if key in raw:
            val = raw[key]
            if type(val) is not str or _has_control_chars(val) or not val.strip():
                shown = _sanitize_diagnostic(val) if type(val) is str else repr(val)
                raise ValueError(f"invalid {key} for {wks}: {shown!r}")
            out[key] = val
    return out


def read_window_registry(path: Path, *, anchor_dir: Path | None = None) -> tuple[set[str], dict[str, dict]]:
    """Read `<lead>.windows.json` -> `(window_ids, entries)`.

    Older records with only `{"windows": [...]}` (no `"entries"` key) load cleanly with empty `entries`.
    Corrupt JSON, symlinks/FIFOs, an explicit `"entries": null`, orphan entries absent from `"windows"`,
    or invalid explicit field values raise ValueError/OSError (callers fail closed).
    """
    try:
        text = _read_regular_file(path, anchor_dir=anchor_dir)
    except FileNotFoundError:
        return set(), {}
    data = _parse_registry_json(text)
    if type(data) is not dict:
        raise ValueError("registry root must be an object")
    if "windows" not in data:
        raise ValueError("missing windows list")
    ids = data["windows"]
    if type(ids) is not list or not all(type(i) is str and WKS_RE.fullmatch(i) for i in ids):
        raise ValueError("bad window id")
    id_set = set(ids)
    if "entries" not in data:
        return id_set, {}
    raw_entries = data["entries"]
    if type(raw_entries) is not dict:
        raise ValueError("bad entries map")
    entries: dict[str, dict] = {}
    for wks, raw in raw_entries.items():
        if type(wks) is not str or not WKS_RE.fullmatch(wks) or wks not in id_set:
            shown = _sanitize_diagnostic(wks) if type(wks) is str else repr(wks)
            raise ValueError(f"entry {shown!r} is not in windows list")
        entries[wks] = normalize_window_entry(wks, raw)
    return id_set, entries


def _fsync_dir_fd(dir_fd: int) -> None:
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in _DIR_FSYNC_IGNORED_ERRNOS:
            raise


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    total = len(data)
    while written < total:
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError(errno.EIO, "short write returned zero bytes")
        written += n


def write_window_registry(path: Path, ids: set[str], entries: dict[str, dict] | None = None) -> None:
    """Atomically write `<lead>.windows.json` pinned via `dir_fd` with `O_CREAT|O_EXCL|O_NOFOLLOW`."""
    abs_path, path_parts = _validate_fs_path(path)
    if not path_parts:
        raise ValueError(f"registry path is not a regular file: {_sanitize_diagnostic(abs_path)}")
    filename = path_parts[-1]
    parent_parts = path_parts[:-1]
    parent_path = "/" + "/".join(parent_parts) if parent_parts else "/"

    if type(ids) not in (set, frozenset, list, tuple):
        raise ValueError("ids must be a collection of window ids")
    for i in ids:
        if type(i) is not str or not WKS_RE.fullmatch(i):
            raise ValueError("bad window id")
    if entries is not None:
        if type(entries) is not dict or any(type(k) is not str for k in entries):
            raise ValueError("entries must be a dict keyed by strings")

    payload: dict[str, object] = {"windows": sorted(ids)}
    if entries:
        clean_entries = {w: normalize_window_entry(w, entries[w]) for w in sorted(ids) if w in entries and entries[w]}
        if clean_entries:
            payload["entries"] = clean_entries

    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=True, allow_nan=False).encode("utf-8")
    if len(encoded) > MAX_REGISTRY_BYTES:
        raise ValueError(f"registry payload exceeds {MAX_REGISTRY_BYTES} bytes")

    dir_fd = _open_dir_nofollow(parent_path, create=True)
    tmp_name: str | None = None
    tmp_fd: int | None = None
    replaced = False
    tmp_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        for _ in range(16):
            candidate = f".{filename}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
            if len(candidate.encode("utf-8")) > 250:
                candidate = f".tmp.{os.getpid()}.{secrets.token_hex(8)}"
            try:
                tmp_fd = os.open(candidate, tmp_flags, 0o600, dir_fd=dir_fd)
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if tmp_fd is None or tmp_name is None:
            raise OSError(errno.EEXIST, "could not create unique temporary registry file")

        fst = os.fstat(tmp_fd)
        lst = os.stat(tmp_name, dir_fd=dir_fd, follow_symlinks=False)
        if (
            not stat.S_ISREG(fst.st_mode)
            or not stat.S_ISREG(lst.st_mode)
            or (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino)
        ):
            raise OSError(errno.EINVAL, "temporary registry file identity mismatch")

        _write_all_fd(tmp_fd, encoded)
        os.fchmod(tmp_fd, 0o600)
        os.fsync(tmp_fd)
        os.close(tmp_fd)
        tmp_fd = None

        verify_st = os.stat(tmp_name, dir_fd=dir_fd, follow_symlinks=False)
        if not stat.S_ISREG(verify_st.st_mode) or (verify_st.st_dev, verify_st.st_ino) != (fst.st_dev, fst.st_ino):
            raise OSError(errno.EINVAL, "temporary registry file changed before replace")

        os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        _fsync_dir_fd(dir_fd)
    finally:
        if tmp_fd is not None:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        if tmp_name is not None and not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)


def default_worker_run_state_dir() -> Path:
    override = _strict_env_dir("ADE_WORKER_RUN_STATE")
    if override is not None:
        return Path(override)
    return _resolved_home() / ".local/state/ade/worker-run"


def all_registered_windows(state_dir: Path | None = None) -> dict[str, dict]:
    """Best-effort map of `workspaceId -> structured metadata` across all `<lead>.windows.json` files.

    Used by read-only classifiers (such as `ade-pin-workspaces`) so a human-renamed WORKER or OTHER box keeps
    its structured classification. Unreadable or malformed files are skipped (callers that mutate use
    `read_window_registry` directly and fail closed). Invalid explicit state_dir/HOME/env fails closed.
    """
    if state_dir is None:
        base = default_worker_run_state_dir()
    else:
        abs_state, _parts = _validate_fs_path(state_dir)
        base = Path(abs_state)
    try:
        base_fd = _open_dir_nofollow(base)
    except FileNotFoundError:
        return {}
    try:
        names = sorted(os.listdir(base_fd))
    finally:
        os.close(base_fd)

    out: dict[str, dict] = {}
    for name in names:
        if not name.endswith(".windows.json"):
            continue
        owner = name[:-len(".windows.json")]
        if not UUID_PAT.fullmatch(owner):
            continue
        path = base / name
        try:
            ids, entries = read_window_registry(path, anchor_dir=base)
        except (OSError, ValueError, KeyError, TypeError):
            continue
        for wks in ids:
            meta = dict(entries.get(wks) or {"windowId": wks})
            meta.setdefault("lead", owner)
            out.setdefault(wks, meta)
    return out


def _terminate_and_reap(proc: subprocess.Popen[bytes]) -> None:
    """Terminate the subprocess process group (with SIGKILL fallback) and reap."""
    try:
        if hasattr(os, "killpg"):
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            except OSError:
                proc.terminate()
        else:
            proc.terminate()
        try:
            proc.wait(timeout=0.5)
            return
        except subprocess.TimeoutExpired:
            pass
        if hasattr(os, "killpg"):
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                proc.kill()
        else:
            proc.kill()
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass
    except OSError:
        pass


def _run_bounded_command(
    cmd: list[str],
    *,
    env: dict[str, str],
    timeout: float = GIT_TIMEOUT_SECONDS,
    max_bytes: int = MAX_GIT_OUTPUT_BYTES,
) -> tuple[int | None, bytes, bytes, bool]:
    """Run a command with bounded combined stdout+stderr bytes, deadline, and process-group kill/reap."""
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        close_fds=True,
        start_new_session=True,
    )
    if proc.stdout is None or proc.stderr is None:
        _terminate_and_reap(proc)
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()
        return None, b"", b"", True

    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    total = 0
    truncated = False
    timed_out = False
    deadline = time.monotonic() + timeout
    sel = selectors.DefaultSelector()

    try:
        for label, stream in (("out", proc.stdout), ("err", proc.stderr)):
            fd = stream.fileno()
            os.set_blocking(fd, False)
            sel.register(stream, selectors.EVENT_READ, label)

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = sel.select(timeout=remaining)
            if not events:
                timed_out = True
                break
            for key, _mask in events:
                try:
                    chunk = os.read(key.fd, min(65536, max_bytes - total + 1))
                except BlockingIOError:
                    continue
                except OSError:
                    sel.unregister(key.fileobj)
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                if total + len(chunk) > max_bytes:
                    allow = max(0, max_bytes - total)
                    if allow > 0:
                        if key.data == "out":
                            out_chunks.append(chunk[:allow])
                        else:
                            err_chunks.append(chunk[:allow])
                    total = max_bytes + 1
                    truncated = True
                    break
                if key.data == "out":
                    out_chunks.append(chunk)
                else:
                    err_chunks.append(chunk)
                total += len(chunk)
            if truncated:
                break
    finally:
        sel.close()
        if timed_out or truncated:
            _terminate_and_reap(proc)
        else:
            rem = max(0.0, deadline - time.monotonic())
            try:
                proc.wait(timeout=rem)
            except subprocess.TimeoutExpired:
                timed_out = True
                _terminate_and_reap(proc)
        proc.stdout.close()
        proc.stderr.close()

    return proc.returncode, b"".join(out_chunks), b"".join(err_chunks), (truncated or timed_out)


def _git_with_diag(path: str, *argv: str) -> tuple[str, str]:
    """One bounded `git -C path ARGV` (GIT_* stripped, no stdin) -> `(stdout, sanitized_stderr)`."""
    if type(path) is not str or not path or _has_control_chars(path):
        return "", ""
    if any(type(a) is not str or _has_control_chars(a) for a in argv):
        return "", ""
    env = {k: v for k, v in os.environ.items() if type(k) is str and type(v) is str and not k.startswith("GIT_")}
    try:
        rc, out_b, err_b, limit_hit = _run_bounded_command(
            ["git", "-C", path, *argv],
            env=env,
            timeout=GIT_TIMEOUT_SECONDS,
            max_bytes=MAX_GIT_OUTPUT_BYTES,
        )
    except OSError as exc:
        return "", _sanitize_diagnostic(str(exc))
    diag = _sanitize_diagnostic(err_b.decode("utf-8", errors="replace").strip()) if err_b else ""
    if limit_hit or rc != 0:
        return "", diag
    try:
        stdout = out_b.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return "", diag
    return stdout.strip(), diag


def _git(path: str, *argv: str) -> str:
    """One `git -C path ARGV` (GIT_* stripped, bounded, no stdin); its stripped stdout, "" on any failure."""
    stdout, _diag = _git_with_diag(path, *argv)
    return stdout


def primary_checkout_of(cwd: str, _depth: int = 0) -> str:
    """The primary (non-worktree) checkout of the repo `cwd` is in, else `cwd` itself (not a repo, a missing directory, a bare
    repo with no main worktree). A submodule resolves through its superproject's primary checkout (the submodule's own path
    under it, when that exists): its git common dir is `.../modules/<name>`, not a `.git`. A common dir not named `.git`
    takes the first entry of `git worktree list` (the main worktree) unless that is the git dir itself (a bare repo, or a `--separate-git-dir` repo, whose main work tree git does not record: `cwd` comes back and `linked_worktree` says so).
    Never raises."""
    if type(cwd) is not str or not cwd or _has_control_chars(cwd):
        return ""
    path = os.path.realpath(cwd)
    if type(_depth) is not int or _depth < 0 or _depth > 4:
        return path
    sup = _git(path, "rev-parse", "--show-superproject-working-tree")
    if sup and not _has_control_chars(sup):
        sup = os.path.realpath(sup)
        primary = primary_checkout_of(sup, _depth + 1)
        top = _git(path, "rev-parse", "--show-toplevel")
        if top and not _has_control_chars(top):
            cand = os.path.join(primary, os.path.relpath(os.path.realpath(top), sup))
            if os.path.isdir(cand) and _git(cand, "rev-parse", "--show-toplevel") == os.path.realpath(cand):  # not an empty, uninitialised dir
                return os.path.realpath(cand)
        return path
    common = _git(path, "rev-parse", "--path-format=absolute", "--git-common-dir")
    if not common or "\x00" in common:
        return path
    if Path(common).name == ".git":
        parent = Path(common).parent
        if not parent.is_dir():
            return path
        if _has_control_chars(common) and not (os.path.isabs(common) and os.path.exists(common)):
            return path
        return os.path.realpath(parent)
    if _has_control_chars(common):
        return path
    first = _git(path, "worktree", "list", "--porcelain").split("\n")[:3]
    if first and first[0].startswith("worktree ") and "bare" not in first[1:]:
        raw_main = first[0][len("worktree "):]
        if raw_main and not _has_control_chars(raw_main):
            main = os.path.realpath(raw_main)
            if os.path.isdir(main) and main != os.path.realpath(common):
                return main
    return path


def linked_worktree(path: str, _depth: int = 0) -> bool:
    """True when `path` is a linked worktree of a repo (its git dir is not its common dir), or a submodule of one."""
    if type(path) is not str or not path or _has_control_chars(path):
        return False
    if type(_depth) is not int or _depth < 0 or _depth >= 4:
        return False
    gd = _git(path, "rev-parse", "--path-format=absolute", "--git-dir")
    common = _git(path, "rev-parse", "--path-format=absolute", "--git-common-dir")
    if gd and common and "\x00" not in gd and "\x00" not in common:
        valid = True
        if _has_control_chars(gd) or _has_control_chars(common):
            valid = os.path.isabs(gd) and os.path.isabs(common) and os.path.exists(gd) and os.path.exists(common)
        if valid and os.path.realpath(gd) != os.path.realpath(common):
            return True
    sup = _git(path, "rev-parse", "--show-superproject-working-tree")
    return bool(sup) and not _has_control_chars(sup) and linked_worktree(sup, _depth + 1)


def repo_of(cwd: str) -> str:
    """The repo name for a directory: the main checkout's name via git (so a linked worktree `repo-x-wt` still reads `repo`),
    else the directory's own basename. Never raises on a non-repo or a missing directory."""
    if type(cwd) is not str or not cwd or _has_control_chars(cwd):
        return ""
    path = os.path.realpath(cwd)
    common_str = _git(path, "rev-parse", "--path-format=absolute", "--git-common-dir")
    if common_str and not _has_control_chars(common_str):
        common = Path(common_str)
        name = common.parent.name if common.name == ".git" else common.name.removesuffix(".git")
        if name:
            return name
    return Path(path).name
