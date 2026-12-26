"""Private, read-only GitHub fork inventory projection; never promotion authority."""
from __future__ import annotations

import argparse
import errno
import fcntl
import ipaddress
import json
import math
import os
import re
import secrets
import stat
import subprocess
import sys
import unicodedata
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote_plus

from ade_forks import load_policy

OWNERS = ("djbclark", "djbcsipb", "frdminc")
OWNER_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9-]*\Z")
SLUG = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+\Z")
REPO_URL_RE = re.compile(r"\Ahttps://github\.com/([A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+)/?\Z")
TIMESTAMP_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})\Z")
DNS_LABEL_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_ANSI_TRIGGER_RE = re.compile(r"[\x1b\x80-\x9f]")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_HEX_RE = re.compile(r"\A[0-9A-Fa-f]{4}\Z")
_AUTH_HEADER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?P<prefix>(?:proxy-)?authorization[ \t]*:[ \t]*[\"'`]?)"
    r"(?:"
    r"(?P<param_scheme>digest|oauth|vapid|aws4-hmac-sha256)[ \t]+(?:<redacted>|[^\r\n;<>]+)"
    r"|(?P<known_scheme>basic|bearer|dpop|hoba|mutual|negotiate|scram-sha-1|scram-sha-256|token)[ \t]+(?:<redacted>|[\"'`]?[^\s\"'`,;<>]+)"
    r"|[A-Za-z][A-Za-z0-9._+-]*[ \t]+(?:<redacted>|[\"'`]?[^\s\"'`,;<>]+)"
    r"|(?:<redacted>|[^\s\"'`,;<>]+)"
    r")"
)

QUERY = """query($owner:String!,$cursor:String){
  rateLimit { remaining }
  repositoryOwner(login:$owner){login repositories(first:100,after:$cursor,
    isFork:true,ownerAffiliations:[OWNER],orderBy:{field:NAME,direction:ASC}){
    nodes{nameWithOwner url isPrivate isArchived parent{nameWithOwner url isPrivate}}
    pageInfo{hasNextPage endCursor}
  }}
}"""

MAX_SANITIZE_CHARS = 65_536
MAX_ERROR_CHARS = 512
MAX_URL_DEPTH = 4
MAX_SCHEME_LEN = 32
MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_JSON_CONTAINERS = 50_000
MAX_JSON_COMMAS = 100_000
MAX_JSON_INT_DIGITS = 4_300
MAX_PAGES_LIMIT = 100
MAX_NODES_PER_PAGE = 100
MAX_DISCOVERY_NODES = 2_000
MAX_NODES_LIMIT = 10_000
MAX_RATE_LIMIT = 1_000_000
MAX_RATE_OBSERVED = 1_000_000_000
MAX_SNAPSHOT_COMPONENTS = 10_000
MAX_CATALOG_IDS = 1_000
MAX_ID_LEN = 256
MAX_CURSOR_LEN = 512
MAX_PATH_LEN = 4_096
MAX_GH_ARGS = 16
MAX_GH_ARG_LEN = 4_096
DEFAULT_GH_TIMEOUT = 45.0
MAX_TIMEOUT_SECONDS = 300.0
MAX_TEMP_ATTEMPTS = 16

_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)

_BAD_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_SCHEME_LEAD = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_URL_STOP_CHARS = frozenset("<>{}|^\"'`")
_TRUNCATE_BOUNDARIES = frozenset(" \t\r\n\x0b\x0c\"'<>`")
_SENSITIVE_QUERY_KEYS = frozenset({
    "access_token",
    "api_key",
    "apikey",
    "auth",
    "auth_token",
    "authorization",
    "bearer",
    "client_secret",
    "code",
    "cookie",
    "credential",
    "credentials",
    "gh_token",
    "github_token",
    "id_token",
    "jwt",
    "key",
    "oauth_token",
    "pass",
    "passwd",
    "password",
    "pat",
    "private_token",
    "pwd",
    "refresh_token",
    "secret",
    "session",
    "session_id",
    "sessionid",
    "sid",
    "sig",
    "signature",
    "token",
    "x-amz-credential",
    "x-amz-security-token",
    "x-amz-signature",
    "x-api-key",
    "x-goog-credential",
    "x-goog-signature",
    "x_api_key",
})
_MACOS_SYSTEM_LINKS = frozenset({"var", "tmp", "etc"})
_ALLOWED_QUERY_ARGS = frozenset({"query", "owner", "cursor"})
_ALLOWED_UPSTREAM_SOURCES = frozenset({"curated", "github-parent"})


class InventoryError(ValueError):
    """Invalid or incomplete inventory transport or persistence."""


def _has_bad_unicode(value: str, *, allow_newline: bool = False) -> bool:
    for ch in value:
        if ch == "\x00":
            return True
        if allow_newline and ch == "\n":
            continue
        if unicodedata.category(ch) in _BAD_UNICODE_CATEGORIES:
            return True
    return False


def _is_safe_text_scalar(value: str) -> bool:
    return not _has_bad_unicode(value, allow_newline=False)


def _is_truncate_boundary(ch: str) -> bool:
    code = ord(ch)
    return ch.isspace() or code < 0x20 or code == 0x7F or ch in _TRUNCATE_BOUNDARIES


def _truncate_at_url_boundary(text: str, limit: int = MAX_SANITIZE_CHARS) -> str:
    """Cap input length before scanning, dropping any URL split across the limit."""
    if len(text) <= limit:
        return text
    end = limit
    if not _is_truncate_boundary(text[end - 1]) and not _is_truncate_boundary(text[end]):
        tok_start = end
        while tok_start > 0 and not _is_truncate_boundary(text[tok_start - 1]):
            tok_start -= 1
        probe_end = min(len(text), end + 3)
        tail = text[tok_start:probe_end]
        if "://" in tail or text[tok_start:end].endswith((":", ":/")):
            if tok_start == 0:
                idx = tail.find("://")
                if idx != -1:
                    s = idx
                    while s > 0 and text[s - 1] in _SCHEME_CHARS:
                        s -= 1
                    while s < idx and text[s] not in _SCHEME_LEAD:
                        s += 1
                    end = s
                else:
                    end = 0
            else:
                end = tok_start
    trimmed = text[:end]
    if trimmed.endswith(":/"):
        trimmed = trimmed[:-2]
    elif trimmed.endswith(":") and end < len(text) and text[end] == "/":
        trimmed = trimmed[:-1]
    return trimmed


def _strip_ansi(text: str) -> str:
    """Single-pass O(N) ECMA-48 escape/control stripper (7-bit ESC and 8-bit C1)."""
    match = _ANSI_TRIGGER_RE.search(text)
    if match is None:
        return text
    out: list[str] = []
    n = len(text)
    i = match.start()
    if i > 0:
        out.append(text[:i])
    while i < n:
        ch = text[i]
        code = ord(ch)
        if ch == "\x1b":
            j = i + 1
            if j >= n:
                break
            nxt = text[j]
            ncode = ord(nxt)
            if nxt == "[":
                # CSI: parameter bytes 0x30..0x3F, intermediate 0x20..0x2F, final 0x40..0x7E.
                j += 1
                in_intermediate = False
                while j < n:
                    c = ord(text[j])
                    if not in_intermediate and 0x30 <= c <= 0x3F:
                        j += 1
                    elif 0x20 <= c <= 0x2F:
                        in_intermediate = True
                        j += 1
                    elif 0x40 <= c <= 0x7E:
                        j += 1
                        break
                    else:
                        # Malformed/aborted CSI: leave the unexpected byte (e.g. next ESC) intact.
                        break
                i = j
            elif nxt in ("]", "P", "X", "^", "_"):
                # Multiline OSC/DCS/SOS/PM/APC terminated by ST (ESC \ or 0x9C) or BEL (OSC only).
                is_osc = nxt == "]"
                j += 1
                while j < n:
                    c = text[j]
                    if is_osc and c == "\x07":
                        j += 1
                        break
                    if c == "\x9c":
                        j += 1
                        break
                    if c == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                i = j
            elif 0x20 <= ncode <= 0x2E:
                # nF escape sequence (excluding 0x2F '/' lead so ESC / paths stay visible).
                j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
            elif 0x30 <= ncode <= 0x7E:
                # Two-byte escape sequence (e.g. ESC 7, ESC c, ESC M).
                i = j + 1
            else:
                i = j
        elif code == 0x9B:
            # 8-bit C1 CSI.
            j = i + 1
            in_intermediate = False
            while j < n:
                c = ord(text[j])
                if not in_intermediate and 0x30 <= c <= 0x3F:
                    j += 1
                elif 0x20 <= c <= 0x2F:
                    in_intermediate = True
                    j += 1
                elif 0x40 <= c <= 0x7E:
                    j += 1
                    break
                else:
                    break
            i = j
        elif code in (0x90, 0x98, 0x9D, 0x9E, 0x9F):
            # 8-bit C1 DCS/SOS/OSC/PM/APC.
            is_osc = code == 0x9D
            j = i + 1
            while j < n:
                c = text[j]
                if is_osc and c == "\x07":
                    j += 1
                    break
                if c == "\x9c":
                    j += 1
                    break
                if c == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                    j += 2
                    break
                j += 1
            i = j
        elif 0x80 <= code <= 0x9F:
            i += 1
        else:
            nxt_match = _ANSI_TRIGGER_RE.search(text, i)
            if nxt_match is None:
                out.append(text[i:])
                break
            out.append(text[i:nxt_match.start()])
            i = nxt_match.start()
    return "".join(out)


def _is_url_stop(ch: str) -> bool:
    code = ord(ch)
    if code < 0x80:
        return code <= 0x20 or code == 0x7F or ch in _URL_STOP_CHARS
    if ch.isspace() or code <= 0x9F:
        return True
    return unicodedata.category(ch) in _BAD_UNICODE_CATEGORIES


def _scan_url_end(text: str, start: int, n: int, *, stop_at_hash: bool = False) -> int:
    idx = start
    while idx < n:
        ch = text[idx]
        if stop_at_hash and ch == "#":
            break
        if ch == "<" and text.startswith("<redacted>", idx):
            idx += 10
            continue
        if _is_url_stop(ch):
            break
        idx += 1
    return idx


def _is_valid_port(port_str: str) -> bool:
    if not (1 <= len(port_str) <= 5):
        return False
    if not all("0" <= ch <= "9" for ch in port_str):
        return False
    if port_str[0] == "0":
        return False
    port = int(port_str)
    return 1 <= port <= 65_535


def _is_valid_host_port(candidate: str) -> bool:
    if not candidate:
        return False
    for ch in candidate:
        if _is_url_stop(ch) or ch in "/\\?#;,@%":
            return False
    if candidate[0] == "[":
        close = candidate.find("]")
        if close <= 1 or close > 46:
            return False
        ip_str = candidate[1:close]
        try:
            ipaddress.IPv6Address(ip_str)
        except ValueError:
            return False
        rest = candidate[close + 1:]
        if not rest:
            return True
        if rest[0] != ":":
            return False
        return _is_valid_port(rest[1:])
    if "]" in candidate:
        return False
    if ":" in candidate:
        if candidate.count(":") != 1:
            return False
        host, port_str = candidate.split(":", 1)
        if not _is_valid_port(port_str):
            return False
    else:
        host = candidate
    if host.endswith(".") and host != ".":
        host = host[:-1]
    if not host or len(host) > 253:
        return False
    labels = host.split(".")
    if all(label and all("0" <= ch <= "9" for ch in label) for label in labels):
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            return False
        return True
    return all(DNS_LABEL_RE.match(label) is not None for label in labels)


def _unquote_bounded(value: str, passes: int = 2) -> str:
    current = value
    for _ in range(passes):
        if "%" not in current and "+" not in current:
            break
        decoded = unquote_plus(current)
        if decoded == current:
            break
        current = decoded
    return current


def _normalize_query_key(raw_key: str) -> str:
    decoded = _unquote_bounded(raw_key)
    return "".join(ch for ch in decoded if not ch.isspace() and unicodedata.category(ch) not in _BAD_UNICODE_CATEGORIES).lower()


def _split_query_tokens(query: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    start = 0
    for idx, ch in enumerate(query):
        if ch in "&;,":
            tokens.append((query[start:idx], ch))
            start = idx + 1
    tokens.append((query[start:], ""))
    return tokens


def _scrub_query_string(query: str, *, _depth: int) -> str:
    tokens = _split_query_tokens(query)
    out: list[str] = []
    idx = 0
    total = len(tokens)
    while idx < total:
        part, sep = tokens[idx]
        eq_idx = part.find("=")
        colon_idx = part.find("://")
        if colon_idx != -1 and (eq_idx == -1 or colon_idx < eq_idx):
            if _depth >= MAX_URL_DEPTH:
                out.append("<redacted>" + sep)
            else:
                out.append(_scrub_urls(part, _depth=_depth + 1) + sep)
            idx += 1
            continue
        if eq_idx != -1:
            raw_key, raw_val = part[:eq_idx], part[eq_idx + 1:]
            norm_key = _normalize_query_key(raw_key)
            if norm_key in _SENSITIVE_QUERY_KEYS:
                trailing_sep = sep
                # Keep comma/semicolon continuations without "=" or "://" inside the redacted value.
                while trailing_sep in (",", ";") and idx + 1 < total:
                    nxt_part, nxt_sep = tokens[idx + 1]
                    if "=" in nxt_part or "://" in nxt_part:
                        break
                    idx += 1
                    trailing_sep = nxt_sep
                out.append(raw_key + "=<redacted>" + trailing_sep)
                idx += 1
                continue
            if "://" in raw_val:
                if _depth >= MAX_URL_DEPTH:
                    out.append(raw_key + "=<redacted>" + sep)
                else:
                    out.append(raw_key + "=" + _scrub_urls(raw_val, _depth=_depth + 1) + sep)
            elif "%" in raw_val:
                decoded = _unquote_bounded(raw_val)
                if "://" in decoded:
                    if _depth >= MAX_URL_DEPTH:
                        out.append(raw_key + "=<redacted>" + sep)
                    else:
                        scrubbed = _scrub_urls(decoded, _depth=_depth + 1)
                        out.append(raw_key + ("=<redacted>" if scrubbed != decoded else "=" + raw_val) + sep)
                else:
                    out.append(part + sep)
            else:
                out.append(part + sep)
        else:
            if "://" in part:
                if _depth >= MAX_URL_DEPTH:
                    out.append("<redacted>" + sep)
                else:
                    out.append(_scrub_urls(part, _depth=_depth + 1) + sep)
            elif "%" in part:
                decoded = _unquote_bounded(part)
                if "://" in decoded:
                    if _depth >= MAX_URL_DEPTH:
                        out.append("<redacted>" + sep)
                    else:
                        scrubbed = _scrub_urls(decoded, _depth=_depth + 1)
                        out.append(("<redacted>" if scrubbed != decoded else part) + sep)
                else:
                    out.append(part + sep)
            else:
                out.append(part + sep)
        idx += 1
    return "".join(out)


def _scrub_query_and_fragment(tail: str, *, _depth: int) -> str:
    if not tail:
        return tail
    lead = tail[0]
    body = tail[1:]
    if lead == "#":
        return "#" + _scrub_query_string(body, _depth=_depth)
    hash_idx = body.find("#")
    if hash_idx == -1:
        return "?" + _scrub_query_string(body, _depth=_depth)
    return (
        "?"
        + _scrub_query_string(body[:hash_idx], _depth=_depth)
        + "#"
        + _scrub_query_string(body[hash_idx + 1:], _depth=_depth)
    )


def _find_scheme_start(text: str, pos: int, colon: int) -> int | None:
    lower = max(pos, colon - MAX_SCHEME_LEN)
    idx = colon
    while idx > lower and text[idx - 1] in _SCHEME_CHARS:
        idx -= 1
    while idx < colon and text[idx] not in _SCHEME_LEAD:
        idx += 1
    if idx >= colon:
        return None
    return idx


def _find_first_in(text: str, start: int, end: int, chars: str) -> int:
    for idx in range(start, end):
        if text[idx] in chars:
            return idx
    return -1


def _advance_find(text: str, cached: int, start: int, needle: str) -> int:
    if cached != -1 and cached < start:
        return text.find(needle, start)
    return cached


def _min_in_range(limit: int, start: int, *positions: int) -> int:
    best = limit
    for pos in positions:
        if pos != -1 and start <= pos < best:
            best = pos
    return best


def _scrub_urls(text: str, *, _depth: int = 0) -> str:
    """Linear-time O(N) URL credential and sensitive query parameter redactor."""
    n = len(text)
    if "://" not in text:
        return text
    out: list[str] = []
    pos = 0
    cached_url_end = -1
    cached_at = -2
    cached_qmark = -2
    cached_hash = -2
    cached_comma = -2
    cached_semi = -2
    cached_slash = -2
    cached_next_colon = -2
    next_colon = text.find("://", 0)
    while next_colon != -1:
        scheme_start = _find_scheme_start(text, pos, next_colon)
        if scheme_start is None:
            out.append(text[pos:next_colon + 3])
            pos = next_colon + 3
            next_colon = text.find("://", pos)
            continue
        after_scheme = next_colon + 3
        if after_scheme >= cached_url_end:
            url_end = _scan_url_end(text, after_scheme, n)
            cached_url_end = url_end
        else:
            url_end = cached_url_end

        out.append(text[pos:after_scheme])
        pos = after_scheme

        cached_next_colon = _advance_find(text, cached_next_colon, after_scheme, "://")
        eff_end = url_end
        probe = cached_next_colon
        while probe != -1 and probe < url_end:
            next_scheme = _find_scheme_start(text, after_scheme, probe)
            if next_scheme is not None and next_scheme > after_scheme:
                eff_end = next_scheme
                break
            probe = text.find("://", probe + 3)
            cached_next_colon = probe

        cached_at = _advance_find(text, cached_at, after_scheme, "@")
        has_at = cached_at != -1 and cached_at < eff_end

        redacted_authority = False
        if has_at:
            first_delim = _find_first_in(text, after_scheme, cached_at, "/\\?#;,")
            if first_delim == -1:
                redact_auth = True
            else:
                delim_ch = text[first_delim]
                if delim_ch == "\\":
                    redact_auth = True
                elif delim_ch in ("?", "#"):
                    redact_auth = False
                elif delim_ch in (",", ";"):
                    candidate = text[after_scheme:first_delim]
                    redact_auth = not _is_valid_host_port(candidate)
                else:
                    # delim_ch == "/": catch invalid host:port and slash-only passwords
                    # (e.g. alice/SEC1@host) while preserving /@alice/repo and /pkg/@scope.
                    candidate = text[after_scheme:first_delim]
                    if not _is_valid_host_port(candidate):
                        redact_auth = True
                    elif first_delim + 1 == cached_at:
                        redact_auth = False
                    else:
                        cached_qmark = _advance_find(text, cached_qmark, first_delim + 1, "?")
                        cached_hash = _advance_find(text, cached_hash, first_delim + 1, "#")
                        cached_comma = _advance_find(text, cached_comma, first_delim + 1, ",")
                        cached_semi = _advance_find(text, cached_semi, first_delim + 1, ";")
                        if _min_in_range(cached_at, first_delim + 1, cached_qmark, cached_hash, cached_comma, cached_semi) < cached_at:
                            redact_auth = False
                        else:
                            cached_slash = _advance_find(text, cached_slash, first_delim + 1, "/")
                            has_inner_slash = cached_slash != -1 and first_delim + 1 <= cached_slash < cached_at
                            if not has_inner_slash:
                                redact_auth = True
                            elif "." not in candidate and ":" not in candidate and candidate[0] != "[":
                                redact_auth = True
                            else:
                                redact_auth = False
            if redact_auth:
                # Scan across '/' for passwords containing '@' + '/' (e.g. u:p@s/w@host),
                # stopping before query/fragment/list delimiters or the next nested scheme.
                scan_from = cached_at + 1
                cached_qmark = _advance_find(text, cached_qmark, scan_from, "?")
                cached_hash = _advance_find(text, cached_hash, scan_from, "#")
                cached_comma = _advance_find(text, cached_comma, scan_from, ",")
                cached_semi = _advance_find(text, cached_semi, scan_from, ";")
                limit = _min_in_range(eff_end, scan_from, cached_qmark, cached_hash, cached_comma, cached_semi)
                last_at = text.rfind("@", cached_at, limit)
                if last_at == -1:
                    last_at = cached_at
                out.append("<redacted>@")
                pos = last_at + 1
                redacted_authority = True
                next_colon = text.find("://", pos)

        if not redacted_authority:
            auth_delim = _find_first_in(text, after_scheme, eff_end, "/\\?#;,")
            auth_end = eff_end if auth_delim == -1 else auth_delim
            out.append(text[after_scheme:auth_end])
            pos = auth_end
            next_colon = text.find("://", pos)

        cached_qmark = _advance_find(text, cached_qmark, pos, "?")
        cached_hash = _advance_find(text, cached_hash, pos, "#")

        qf_candidates: list[int] = []
        if cached_qmark != -1 and pos <= cached_qmark < eff_end:
            qf_candidates.append(cached_qmark)
        if cached_hash != -1 and pos <= cached_hash < eff_end:
            qf_candidates.append(cached_hash)
        if qf_candidates:
            qf_idx = min(qf_candidates)
            out.append(text[pos:qf_idx])
            out.append(_scrub_query_and_fragment(text[qf_idx:url_end], _depth=_depth))
            pos = url_end
            next_colon = text.find("://", pos)
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _scrub_bare_fragments(text: str) -> str:
    """Scrub secret key=value pairs in '#' fragments independently of '://'."""
    if "#" not in text or "=" not in text:
        return text
    out: list[str] = []
    n = len(text)
    pos = 0
    hash_idx = text.find("#", 0)
    while hash_idx != -1:
        end = _scan_url_end(text, hash_idx + 1, n, stop_at_hash=True)
        out.append(text[pos:hash_idx + 1])
        frag = text[hash_idx + 1:end]
        eq = frag.find("=")
        if eq == -1:
            out.append(frag)
        elif (
            "%" not in frag
            and "&" not in frag
            and ";" not in frag
            and "," not in frag
            and "://" not in frag
            and (eq == 0 or (frag[:eq].isascii() and frag[:eq].lower() not in _SENSITIVE_QUERY_KEYS))
        ):
            out.append(frag)
        else:
            out.append(_scrub_query_string(frag, _depth=0))
        pos = end
        hash_idx = text.find("#", pos)
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _redact_auth_header(match: re.Match[str]) -> str:
    prefix = match.group("prefix")
    scheme = match.group("param_scheme") or match.group("known_scheme")
    if scheme is not None:
        return prefix + scheme + " <redacted>"
    return prefix + "<redacted>"


def _scrub_auth_headers(text: str) -> str:
    if "authorization" not in text.lower():
        return text
    return _AUTH_HEADER_RE.sub(_redact_auth_header, text)


def _sanitize_text(text: object, *, max_output: int = MAX_ERROR_CHARS) -> str:
    """Cap, strip ANSI, redact URL/fragment/header secrets, and remove unsafe control characters in O(N)."""
    if type(text) is not str:
        text = str(text)
    bounded = _truncate_at_url_boundary(text, MAX_SANITIZE_CHARS)
    cleaned = _strip_ansi(bounded)
    cleaned = _scrub_urls(cleaned)
    cleaned = _scrub_bare_fragments(cleaned)
    cleaned = _scrub_auth_headers(cleaned)
    chars: list[str] = []
    for ch in cleaned:
        if ch in ("\r", "\n", "\t"):
            chars.append(" ")
        elif unicodedata.category(ch) in _BAD_UNICODE_CATEGORIES:
            continue
        else:
            chars.append(ch)
    result = "".join(chars).strip()
    if len(result) > max_output:
        result = _truncate_at_url_boundary(result, max_output).rstrip()
    return result


def _validate_timeout(timeout: object) -> float:
    if type(timeout) is bool or type(timeout) not in (int, float):
        raise InventoryError("invalid timeout")
    try:
        value = float(timeout)
    except (OverflowError, ValueError, TypeError) as error:
        raise InventoryError("invalid timeout") from error
    if not math.isfinite(value) or value <= 0 or value > MAX_TIMEOUT_SECONDS:
        raise InventoryError("invalid timeout")
    return value


def _validate_json_number_run(raw: str, start: int, end: int) -> None:
    if end - start > MAX_JSON_INT_DIGITS:
        raise InventoryError("JSON numeric literal too large")


def _precheck_json(raw: str) -> None:
    """Single-pass O(N) pre-parse guard for size, depth, item count, big ints, and surrogates."""
    if type(raw) is not str:
        raise InventoryError("JSON payload must be text")
    if len(raw) > MAX_JSON_BYTES:
        raise InventoryError("JSON payload too large")
    if _SURROGATE_RE.search(raw) is not None:
        raise InventoryError("lone surrogate in JSON payload")
    n = len(raw)
    i = 0
    depth = 0
    containers = 0
    commas = 0
    next_q = -2
    next_bs = -2
    while i < n:
        ch = raw[i]
        if ch == '"':
            i += 1
            while i < n:
                if next_q != -1 and next_q < i:
                    next_q = raw.find('"', i)
                if next_bs != -1 and next_bs < i:
                    next_bs = raw.find("\\", i)
                if next_q == -1:
                    raise InventoryError("unterminated JSON string")
                if next_bs != -1 and next_bs < next_q:
                    esc = next_bs + 1
                    if esc >= n:
                        raise InventoryError("unterminated JSON escape")
                    esc_ch = raw[esc]
                    if esc_ch == "u":
                        hex_slice = raw[esc + 1:esc + 5]
                        if _HEX_RE.match(hex_slice) is None:
                            raise InventoryError("malformed JSON unicode escape")
                        code = int(hex_slice, 16)
                        if 0xDC00 <= code <= 0xDFFF:
                            raise InventoryError("lone low surrogate in JSON")
                        if 0xD800 <= code <= 0xDBFF:
                            if raw[esc + 5:esc + 7] != "\\u":
                                raise InventoryError("lone high surrogate in JSON")
                            low_slice = raw[esc + 7:esc + 11]
                            if _HEX_RE.match(low_slice) is None:
                                raise InventoryError("malformed JSON low surrogate escape")
                            low_code = int(low_slice, 16)
                            if not (0xDC00 <= low_code <= 0xDFFF):
                                raise InventoryError("invalid JSON surrogate pair")
                            i = esc + 11
                        else:
                            i = esc + 5
                    else:
                        i = esc + 1
                else:
                    i = next_q + 1
                    break
            else:
                raise InventoryError("unterminated JSON string")
            continue
        if ch == "{" or ch == "[":
            depth += 1
            containers += 1
            if depth > MAX_JSON_DEPTH or containers > MAX_JSON_CONTAINERS:
                raise InventoryError("JSON complexity limit exceeded")
            i += 1
            continue
        if ch == "}" or ch == "]":
            depth -= 1
            if depth < 0:
                raise InventoryError("malformed JSON nesting")
            i += 1
            continue
        if ch == ",":
            commas += 1
            if commas > MAX_JSON_COMMAS:
                raise InventoryError("JSON item limit exceeded")
            i += 1
            continue
        if "0" <= ch <= "9":
            start = i
            i += 1
            while i < n and "0" <= raw[i] <= "9":
                i += 1
            _validate_json_number_run(raw, start, i)
            continue
        if ch in ("N", "I"):
            raise InventoryError("non-finite JSON constant")
        i += 1
    if depth != 0:
        raise InventoryError("unterminated JSON container")


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise InventoryError("duplicate JSON key")
        obj[key] = value
    return obj


def _reject_json_constant(token: str) -> Any:
    raise InventoryError("non-finite JSON constant")


def _verify_json_values(root: Any) -> None:
    """Iterative post-parse verification for non-finite floats (e.g. 1e309) and lone surrogates."""
    stack: list[Any] = [root]
    while stack:
        item = stack.pop()
        item_type = type(item)
        if item_type is dict:
            for k, v in item.items():
                if type(k) is not str or _SURROGATE_RE.search(k) is not None:
                    raise InventoryError("invalid JSON key")
                stack.append(v)
        elif item_type is list:
            stack.extend(item)
        elif item_type is float:
            if not math.isfinite(item):
                raise InventoryError("non-finite JSON float")
        elif item_type is str:
            if _SURROGATE_RE.search(item) is not None:
                raise InventoryError("lone surrogate in JSON string")
        elif item_type not in (int, bool, type(None)):
            raise InventoryError("unsupported JSON value type")


def _loads_json_strict(raw: str) -> Any:
    _precheck_json(raw)
    try:
        parsed = json.loads(
            raw,
            strict=True,
            object_pairs_hook=_no_duplicate_keys_hook,
            parse_constant=_reject_json_constant,
        )
    except InventoryError:
        raise
    except (ValueError, RecursionError) as error:
        raise InventoryError("malformed JSON payload") from error
    _verify_json_values(parsed)
    return parsed


def _dumps_json_strict(payload_obj: Any) -> bytes:
    _verify_json_values(payload_obj)
    try:
        text = json.dumps(payload_obj, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n"
    except (TypeError, ValueError, OverflowError) as error:
        raise InventoryError("cannot serialize registry snapshot") from error
    if _SURROGATE_RE.search(text) is not None:
        raise InventoryError("lone surrogate in serialized registry")
    try:
        encoded = text.encode("utf-8", errors="strict")
    except UnicodeError as error:
        raise InventoryError("cannot encode registry snapshot") from error
    if len(encoded) > MAX_JSON_BYTES:
        raise InventoryError("serialized registry exceeds size limit")
    return encoded


def _validate_home_str(raw: object) -> Path:
    if type(raw) is not str or not raw or len(raw) > MAX_PATH_LEN:
        raise InventoryError("invalid HOME directory")
    if not raw.strip() or raw != raw.strip():
        raise InventoryError("invalid HOME directory")
    if _has_bad_unicode(raw, allow_newline=False):
        raise InventoryError("invalid HOME directory")
    if not raw.startswith("/") or raw.startswith("~"):
        raise InventoryError("invalid HOME directory")
    for part in raw.split("/"):
        if part in ("..", ".", "~"):
            raise InventoryError("invalid HOME directory")
    return Path(raw)


def _resolve_home(env: Mapping[str, object] | None = None) -> Path:
    """Fall back to validated Path.home() strictly when HOME is absent from env."""
    source = os.environ if env is None else env
    if "HOME" not in source:
        try:
            home = Path.home()
        except (RuntimeError, OSError, ValueError) as error:
            raise InventoryError("invalid HOME directory") from error
        return _validate_home_str(os.fspath(home))
    return _validate_home_str(source["HOME"])


def _validate_raw_path_text(raw: object, *, require_absolute: bool) -> str:
    if type(raw) is not str or not raw or len(raw) > MAX_PATH_LEN:
        raise InventoryError("unsafe registry path")
    if not raw.strip() or raw != raw.strip():
        raise InventoryError("unsafe registry path")
    if _has_bad_unicode(raw, allow_newline=False):
        raise InventoryError("unsafe registry path")
    if require_absolute and not raw.startswith("/"):
        raise InventoryError("unsafe registry path")
    for part in raw.split("/"):
        if part == "..":
            raise InventoryError("unsafe registry path")
    return raw


def _validate_registry_path(path: Path | str) -> tuple[str, str]:
    raw = _validate_raw_path_text(os.fspath(path), require_absolute=True)
    if raw.endswith("/"):
        raise InventoryError("unsafe registry path")
    stripped = raw.rstrip("/")
    slash = stripped.rfind("/")
    parent_raw = "/" if slash == 0 else stripped[:slash]
    name = stripped[slash + 1:]
    if not name or name in (".", "..") or "/" in name:
        raise InventoryError("unsafe registry path")
    return parent_raw, name


def _safe_close(fd: int) -> None:
    if fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass


def _is_safe_ancestor_stat(info: os.stat_result, uid: int) -> bool:
    if not stat.S_ISDIR(info.st_mode):
        return False
    if info.st_uid not in {0, uid}:
        return False
    if info.st_mode & 0o022 and not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX):
        return False
    return True


def _open_macos_system_link(cur_fd: int, part: str) -> int:
    sym_info = os.lstat(part, dir_fd=cur_fd)
    if not stat.S_ISLNK(sym_info.st_mode) or sym_info.st_uid != 0:
        raise InventoryError("unsafe registry directory")
    target = os.readlink(part, dir_fd=cur_fd)
    if target not in {f"private/{part}", f"/private/{part}"}:
        raise InventoryError("unsafe registry directory")
    priv_fd = -1
    target_fd = -1
    try:
        priv_fd = os.open("private", os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=cur_fd)
        priv_info = os.fstat(priv_fd)
        if (
            not stat.S_ISDIR(priv_info.st_mode)
            or priv_info.st_uid != 0
            or (priv_info.st_mode & 0o022 and not (priv_info.st_mode & stat.S_ISVTX))
        ):
            raise InventoryError("unsafe registry directory")
        target_fd = os.open(part, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=priv_fd)
        target_info = os.fstat(target_fd)
        if (
            not stat.S_ISDIR(target_info.st_mode)
            or target_info.st_uid != 0
            or (target_info.st_mode & 0o022 and not (target_info.st_mode & stat.S_ISVTX))
        ):
            raise InventoryError("unsafe registry directory")
        result_fd = target_fd
        target_fd = -1
        return result_fd
    finally:
        _safe_close(target_fd)
        _safe_close(priv_fd)


def _open_dir_chain(path: Path | str, *, create: bool) -> int:
    """Walk path components with O_NOFOLLOW|O_DIRECTORY|O_CLOEXEC and return pinned dirfd."""
    raw = _validate_raw_path_text(os.fspath(path), require_absolute=True)
    parts = [part for part in raw.split("/") if part]
    if any(part in (".", "..") for part in parts):
        raise InventoryError("unsafe registry directory")
    uid = os.getuid()
    cur_fd = -1
    next_fd = -1
    try:
        cur_fd = os.open("/", os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC)
        root_info = os.fstat(cur_fd)
        if not _is_safe_ancestor_stat(root_info, uid):
            raise InventoryError("unsafe registry directory")
        for idx, part in enumerate(parts):
            try:
                next_fd = os.open(part, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                created = False
                try:
                    os.mkdir(part, 0o700, dir_fd=cur_fd)
                    created = True
                except FileExistsError:
                    pass
                if created:
                    try:
                        os.fsync(cur_fd)
                    except OSError as error:
                        if error.errno not in {errno.EINVAL, errno.EROFS, errno.ENOTSUP}:
                            raise
                next_fd = os.open(part, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=cur_fd)
            except OSError as error:
                if error.errno == errno.ELOOP and sys.platform == "darwin" and idx == 0 and part in _MACOS_SYSTEM_LINKS:
                    next_fd = _open_macos_system_link(cur_fd, part)
                else:
                    raise InventoryError("unsafe registry directory") from error
            info = os.fstat(next_fd)
            if not _is_safe_ancestor_stat(info, uid):
                raise InventoryError("unsafe registry directory")
            old_fd = cur_fd
            cur_fd = next_fd
            next_fd = -1
            _safe_close(old_fd)
        final_info = os.fstat(cur_fd)
        if not stat.S_ISDIR(final_info.st_mode) or final_info.st_uid != uid or (final_info.st_mode & 0o077):
            raise InventoryError("registry directory must be owner-private")
        result_fd = cur_fd
        cur_fd = -1
        return result_fd
    except InventoryError:
        raise
    except FileNotFoundError as error:
        if not create:
            raise
        raise InventoryError("unsafe registry directory") from error
    except OSError as error:
        raise InventoryError("unsafe registry directory") from error
    finally:
        _safe_close(next_fd)
        _safe_close(cur_fd)


def _write_all(fd: int, payload: bytes) -> None:
    view = memoryview(payload)
    written = 0
    total = len(view)
    while written < total:
        count = os.write(fd, view[written:])
        if count <= 0:
            raise InventoryError("short write while persisting registry")
        written += count


def _read_bounded_fd(fd: int, limit: int = MAX_JSON_BYTES) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, min(65_536, limit + 1 - total))
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise InventoryError("previous registry too large")
        chunks.append(chunk)
    return b"".join(chunks)


def slug(value: object) -> str:
    if (
        type(value) is not str
        or ".." in value
        or SLUG.fullmatch(value) is None
    ):
        raise InventoryError("invalid GitHub repository slug")
    owner_part, repo_part = value.split("/", 1)
    if len(owner_part) > 64 or len(repo_part) > 100 or repo_part in {".", ".."}:
        raise InventoryError("invalid GitHub repository slug")
    return value


def repo_url(value: object) -> str:
    if type(value) is not str or len(value) > 512 or _has_bad_unicode(value, allow_newline=False):
        raise InventoryError("invalid repository URL")
    if ".." in value or "\\" in value or "%" in value:
        raise InventoryError("inventory requires canonical GitHub URLs")
    match = REPO_URL_RE.match(value)
    if match is None:
        raise InventoryError("inventory requires canonical GitHub URLs")
    return slug(match.group(1))


def _validate_cursor(cursor: object) -> str:
    if (
        type(cursor) is not str
        or not (1 <= len(cursor) <= MAX_CURSOR_LEN)
        or any(ch.isspace() for ch in cursor)
        or _has_bad_unicode(cursor, allow_newline=False)
    ):
        raise InventoryError("invalid or repeated pagination cursor")
    return cursor


def _validate_gh_args(args: object) -> list[str]:
    if type(args) not in (list, tuple) or not (1 <= len(args) <= MAX_GH_ARGS):
        raise InventoryError("invalid GitHub query arguments")
    validated: list[str] = []
    for item in args:
        if type(item) is not str or not (1 <= len(item) <= MAX_GH_ARG_LEN):
            raise InventoryError("invalid GitHub query arguments")
        if _has_bad_unicode(item, allow_newline=True):
            raise InventoryError("invalid GitHub query arguments")
        validated.append(item)
    if validated[0] != "graphql":
        raise InventoryError("unsupported GitHub query command")
    idx = 1
    if (len(validated) - 1) % 2 != 0:
        raise InventoryError("invalid GitHub query arguments")
    while idx < len(validated):
        flag = validated[idx]
        pair = validated[idx + 1]
        if flag != "-f" or "=" not in pair:
            raise InventoryError("invalid GitHub query arguments")
        key, val = pair.split("=", 1)
        if key not in _ALLOWED_QUERY_ARGS:
            raise InventoryError("invalid GitHub query field")
        if key == "owner":
            if val not in OWNERS:
                raise InventoryError("unknown maintained owner")
        elif key == "cursor":
            _validate_cursor(val)
        idx += 2
    return validated


def gh_json(args: list[str] | tuple[str, ...], *, timeout: int | float = DEFAULT_GH_TIMEOUT) -> dict[str, Any]:
    safe_args = _validate_gh_args(args)
    safe_timeout = _validate_timeout(timeout)
    try:
        result = subprocess.run(
            ["gh", "api", *safe_args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=safe_timeout,
            close_fds=True,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired, UnicodeError, ValueError) as error:
        raise InventoryError("GitHub query unavailable or malformed") from error
    if type(result.returncode) is not int or result.returncode != 0:
        # API errors can expose private names; scrub internally and never echo raw stderr.
        _ = _sanitize_text(result.stderr)
        raise InventoryError("GitHub query failed")
    stdout = result.stdout
    if type(stdout) is not str or len(stdout) > MAX_JSON_BYTES or len(stdout.encode("utf-8", errors="replace")) > MAX_JSON_BYTES:
        raise InventoryError("GitHub query unavailable or malformed")
    data = _loads_json_strict(stdout)
    if type(data) is not dict or data.get("errors"):
        raise InventoryError("GitHub query returned errors")
    return data


def _validate_int_range(value: object, *, low: int, high: int, message: str) -> int:
    if type(value) is not int:
        raise InventoryError(message)
    try:
        if value < low or value > high:
            raise InventoryError(message)
    except (OverflowError, ValueError, TypeError) as error:
        raise InventoryError(message) from error
    return value


def discovered_row(node: object, owner: object) -> dict[str, Any]:
    if type(owner) is not str or ".." in owner or OWNER_RE.match(owner) is None:
        raise InventoryError("unknown maintained owner")
    if type(node) is not dict or type(node.get("parent")) is not dict:
        raise InventoryError("fork parent inaccessible")
    fork = slug(node.get("nameWithOwner"))
    parent = node["parent"]
    upstream = slug(parent.get("nameWithOwner"))
    if (
        fork.split("/")[0].lower() != owner.lower()
        or repo_url(node.get("url", "")) != fork
        or repo_url(parent.get("url", "")) != upstream
        or any(type(node.get(k)) is not bool for k in ("isPrivate", "isArchived"))
        or type(parent.get("isPrivate")) is not bool
    ):
        raise InventoryError("invalid fork metadata")
    return {
        "id": "github-" + fork.lower().replace("/", "--"),
        "upstream_repo": upstream,
        "fork_repo": fork,
        "github_parent_repo": upstream,
        "upstream_source": "github-parent",
        "upstream": parent["url"],
        "fork": node["url"],
        "base_tag": None,
        "watch_releases": not node["isArchived"],
        "private": node["isPrivate"] or parent["isPrivate"],
        "catalog_ids": [],
    }


def discover(
    owner: object,
    *,
    query: Any = gh_json,
    max_pages: int = 20,
    minimum_remaining: int = 100,
    max_nodes: int = MAX_DISCOVERY_NODES,
) -> list[dict[str, Any]]:
    """Bounded pagination, with rate budget and inaccessible-parent failure."""
    if type(owner) is not str or ".." in owner or owner not in OWNERS:
        raise InventoryError("unknown maintained owner")
    safe_max_pages = _validate_int_range(max_pages, low=1, high=MAX_PAGES_LIMIT, message="invalid pagination limit")
    safe_min_remaining = _validate_int_range(
        minimum_remaining, low=0, high=MAX_RATE_LIMIT, message="invalid rate limit threshold"
    )
    safe_max_nodes = _validate_int_range(max_nodes, low=1, high=MAX_NODES_LIMIT, message="invalid node limit")

    preflight = query(["graphql", "-f", "query=query {rateLimit{remaining}}"])
    if type(preflight) is not dict:
        raise InventoryError("missing GraphQL result")
    data = preflight.get("data")
    budget = data.get("rateLimit") if type(data) is dict else None
    remaining = budget.get("remaining") if type(budget) is dict else None
    if type(remaining) is not int or remaining < safe_min_remaining or remaining > MAX_RATE_OBSERVED:
        raise InventoryError("GitHub rate budget unavailable")

    rows: list[dict[str, Any]] = []
    cursors: set[str] = set()
    cursor: str | None = None
    for _ in range(safe_max_pages):
        args = ["graphql", "-f", "query=" + QUERY, "-f", "owner=" + owner]
        if cursor is not None:
            args.extend(["-f", "cursor=" + cursor])
        response = query(args)
        if type(response) is not dict:
            raise InventoryError("missing GraphQL result")
        data = response.get("data")
        if type(data) is not dict:
            raise InventoryError("missing GraphQL result")
        budget = data.get("rateLimit")
        remaining = budget.get("remaining") if type(budget) is dict else None
        if type(remaining) is not int or remaining < safe_min_remaining or remaining > MAX_RATE_OBSERVED:
            raise InventoryError("GitHub rate budget unavailable")
        actor = data.get("repositoryOwner")
        if type(actor) is not dict or type(actor.get("login")) is not str or actor["login"].lower() != owner:
            raise InventoryError("owner inaccessible")
        connection = actor.get("repositories")
        if type(connection) is not dict or type(connection.get("nodes")) is not list:
            raise InventoryError("fork connection inaccessible")
        nodes = connection["nodes"]
        if len(nodes) > MAX_NODES_PER_PAGE or len(rows) + len(nodes) > safe_max_nodes:
            raise InventoryError("node budget exceeded")
        rows.extend(discovered_row(node, owner) for node in nodes)
        info = connection.get("pageInfo")
        if type(info) is not dict or type(info.get("hasNextPage")) is not bool:
            raise InventoryError("missing pagination evidence")
        if not info["hasNextPage"]:
            if len({r["fork_repo"].lower() for r in rows}) != len(rows):
                raise InventoryError("duplicate fork during pagination")
            return rows
        cursor = _validate_cursor(info.get("endCursor"))
        if cursor in cursors:
            raise InventoryError("invalid or repeated pagination cursor")
        cursors.add(cursor)
    raise InventoryError("pagination budget exceeded")


def validate_snapshot(snapshot: object) -> dict[str, Any]:
    if (
        type(snapshot) is not dict
        or type(snapshot.get("schema_version")) is not int
        or snapshot["schema_version"] != 1
        or type(snapshot.get("generated_at")) is not str
        or type(snapshot.get("owners")) is not dict
        or set(snapshot["owners"]) != set(OWNERS)
        or type(snapshot.get("components")) is not list
    ):
        raise InventoryError("invalid registry snapshot")
    generated_at = snapshot["generated_at"]
    if len(generated_at) > 64 or TIMESTAMP_RE.match(generated_at) is None:
        raise InventoryError("invalid registry timestamp")
    try:
        timestamp = datetime.fromisoformat(generated_at.replace("Z", "+00:00"))
        if timestamp.utcoffset() is None:
            raise ValueError("missing timezone offset")
    except (ValueError, OverflowError, TypeError) as error:
        raise InventoryError("invalid registry timestamp") from error
    for owner in snapshot["owners"].values():
        if type(owner) is not dict or type(owner.get("complete")) is not bool:
            raise InventoryError("invalid owner coverage")
        if "scope" in owner and owner["scope"] is not None:
            if type(owner["scope"]) is not str or not _is_safe_text_scalar(owner["scope"]):
                raise InventoryError("invalid owner coverage")
        if "error" in owner and owner["error"] is not None:
            if type(owner["error"]) is not str or _SURROGATE_RE.search(owner["error"]) is not None:
                raise InventoryError("invalid owner coverage")
    components = snapshot["components"]
    if len(components) > MAX_SNAPSHOT_COMPONENTS:
        raise InventoryError("snapshot component limit exceeded")
    ids: set[str] = set()
    forks: set[str] = set()
    for row in components:
        if type(row) is not dict:
            raise InventoryError("invalid component")
        fork, upstream = slug(row.get("fork_repo")), slug(row.get("upstream_repo"))
        identifier = row.get("id")
        if (
            type(identifier) is not str
            or not (1 <= len(identifier) <= MAX_ID_LEN)
            or ".." in identifier
            or not _is_safe_text_scalar(identifier)
            or identifier in ids
            or fork.lower() in forks
            or fork.split("/")[0].lower() not in OWNERS
            or repo_url(row.get("fork", "")) != fork
            or repo_url(row.get("upstream", "")) != upstream
            or type(row.get("watch_releases")) is not bool
            or type(row.get("private")) is not bool
            or (
                row.get("base_tag") is not None
                and (
                    type(row["base_tag"]) is not str
                    or len(row["base_tag"]) > MAX_ID_LEN
                    or not _is_safe_text_scalar(row["base_tag"])
                )
            )
            or type(row.get("catalog_ids")) is not list
            or len(row["catalog_ids"]) > MAX_CATALOG_IDS
            or any(
                type(v) is not str
                or not (1 <= len(v) <= MAX_ID_LEN)
                or not _is_safe_text_scalar(v)
                for v in row["catalog_ids"]
            )
        ):
            raise InventoryError("invalid or duplicate component")
        if "github_parent_repo" in row and row["github_parent_repo"] is not None:
            slug(row["github_parent_repo"])
        if "upstream_source" in row and row["upstream_source"] is not None:
            if type(row["upstream_source"]) is not str or row["upstream_source"] not in _ALLOWED_UPSTREAM_SOURCES:
                raise InventoryError("invalid component upstream source")
        ids.add(identifier)
        forks.add(fork.lower())
    return snapshot


def project(
    policy: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    previous: dict[str, Any] | None = None,
    *,
    discover_owner: Any = discover,
    now: str | None = None,
) -> dict[str, Any]:
    if type(policy) not in (list, tuple) or len(policy) > MAX_SNAPSHOT_COMPONENTS:
        raise InventoryError("invalid policy")
    if previous is not None:
        validate_snapshot(previous)
    if now is not None and type(now) is not str:
        raise InventoryError("invalid registry timestamp")
    rows: dict[str, dict[str, Any]] = {}
    coverage: dict[str, dict[str, Any]] = {}
    generated = now if now is not None else datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    for owner in OWNERS:
        try:
            found = discover_owner(owner)
            if type(found) is not list or len(found) > MAX_NODES_LIMIT:
                raise InventoryError("invalid discovery result")
            # Validate even injected/custom transport results before trusting coverage.
            probe = {
                "schema_version": 1,
                "generated_at": generated,
                "owners": {o: {"complete": True} for o in OWNERS},
                "components": found,
            }
            validate_snapshot(probe)
            if any(r["fork_repo"].split("/")[0].lower() != owner for r in found):
                raise InventoryError("foreign owner in discovery")
            coverage[owner] = {"complete": True, "scope": "credential-visible", "error": None}
        except InventoryError as error:
            found = [
                dict(r)
                for r in (previous or {}).get("components", [])
                if r["fork_repo"].split("/")[0].lower() == owner
            ]
            coverage[owner] = {
                "complete": False,
                "scope": "credential-visible",
                "error": _sanitize_text(str(error), max_output=MAX_ERROR_CHARS),
            }
        rows.update((r["fork_repo"].lower(), dict(r)) for r in found)
    for row in policy:
        if type(row) is not dict:
            raise InventoryError("invalid policy row")
        if any(k not in row for k in ("id", "fork", "upstream", "catalog_ids")):
            raise InventoryError("invalid policy row")
        if type(row["catalog_ids"]) is not list:
            raise InventoryError("invalid policy catalog_ids")
        fork, upstream = repo_url(row["fork"]), repo_url(row["upstream"])
        if fork.split("/")[0].lower() not in OWNERS:
            raise InventoryError("curated fork outside maintained owners")
        key = fork.lower()
        existing = rows.get(key)
        # GitHub lineage and the owner's chosen synchronization source differ
        # for forks intentionally following a maintained sibling fork.
        merged = existing or {
            "base_tag": None,
            "watch_releases": fork.lower() != upstream.lower(),
            "private": False,
        }
        merged.setdefault("github_parent_repo", None)
        merged["upstream_source"] = "curated"
        merged.update(
            id=row["id"],
            fork_repo=fork,
            upstream_repo=upstream,
            fork=row["fork"],
            upstream=row["upstream"],
            catalog_ids=list(row["catalog_ids"]),
        )
        rows[key] = merged
    return validate_snapshot({
        "schema_version": 1,
        "generated_at": generated,
        "owners": coverage,
        "components": sorted(rows.values(), key=lambda r: r["fork_repo"].lower()),
    })


def private_directory(path: Path | str) -> None:
    """Reject links and foreign/writable ancestors; create private missing parents."""
    dir_fd = _open_dir_chain(path, create=True)
    _safe_close(dir_fd)


def _read_snapshot_at(dir_fd: int, name: str) -> dict[str, Any] | None:
    fd = -1
    try:
        fd = os.open(name, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise InventoryError("cannot open previous registry") from error
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
            or (info.st_mode & 0o077)
            or info.st_size > MAX_JSON_BYTES
        ):
            raise InventoryError("unsafe previous registry")
        raw_bytes = _read_bounded_fd(fd, MAX_JSON_BYTES)
        raw_text = raw_bytes.decode("utf-8", errors="strict")
        return validate_snapshot(_loads_json_strict(raw_text))
    except InventoryError:
        raise
    except (OSError, UnicodeError, ValueError) as error:
        raise InventoryError("invalid previous registry") from error
    finally:
        _safe_close(fd)


def read_snapshot(path: Path | str) -> dict[str, Any] | None:
    parent_raw, name = _validate_registry_path(path)
    dir_fd = -1
    try:
        dir_fd = _open_dir_chain(parent_raw, create=False)
    except FileNotFoundError:
        return None
    try:
        return _read_snapshot_at(dir_fd, name)
    finally:
        _safe_close(dir_fd)


def _lock_name_for(name: str) -> str:
    lock_name = Path(name).with_suffix(".lock").name
    if not lock_name or lock_name in (".", "..") or "/" in lock_name or lock_name == name:
        raise InventoryError("unsafe registry lock path")
    return lock_name


def _create_temp_file(dir_fd: int) -> tuple[int, str]:
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | _O_NOFOLLOW | _O_CLOEXEC
    for _ in range(MAX_TEMP_ATTEMPTS):
        tmp_name = f".registry-{secrets.token_hex(12)}.tmp"
        try:
            fd = os.open(tmp_name, flags, 0o600, dir_fd=dir_fd)
        except FileExistsError:
            continue
        return fd, tmp_name
    raise InventoryError("cannot allocate temporary registry file")


def refresh(
    path: Path | str,
    policy: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    *,
    discover_owner: Any = discover,
) -> dict[str, Any]:
    parent_raw, name = _validate_registry_path(path)
    lock_name = _lock_name_for(name)
    uid = os.getuid()
    dir_fd = -1
    lock_fd = -1
    locked = False
    tmp_fd = -1
    tmp_name: str | None = None
    replaced = False
    try:
        dir_fd = _open_dir_chain(parent_raw, create=True)
        lock_fd = os.open(
            lock_name,
            os.O_CREAT | os.O_RDWR | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
            0o600,
            dir_fd=dir_fd,
        )
        lock_info = os.fstat(lock_fd)
        if (
            not stat.S_ISREG(lock_info.st_mode)
            or lock_info.st_uid != uid
            or lock_info.st_nlink != 1
            or (lock_info.st_mode & 0o777) != 0o600
        ):
            raise InventoryError("unsafe registry lock")
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        locked = True
        lstat_info = os.lstat(lock_name, dir_fd=dir_fd)
        if (
            not stat.S_ISREG(lstat_info.st_mode)
            or lstat_info.st_nlink != 1
            or lstat_info.st_dev != lock_info.st_dev
            or lstat_info.st_ino != lock_info.st_ino
        ):
            raise InventoryError("unsafe registry lock")

        previous = _read_snapshot_at(dir_fd, name)
        snapshot = project(policy, previous, discover_owner=discover_owner)
        payload = _dumps_json_strict(snapshot)

        tmp_fd, tmp_name = _create_temp_file(dir_fd)
        _write_all(tmp_fd, payload)
        os.fsync(tmp_fd)
        tmp_info = os.fstat(tmp_fd)
        if (
            not stat.S_ISREG(tmp_info.st_mode)
            or tmp_info.st_uid != uid
            or tmp_info.st_nlink != 1
            or (tmp_info.st_mode & 0o777) != 0o600
        ):
            raise InventoryError("unsafe temporary registry file")
        _safe_close(tmp_fd)
        tmp_fd = -1
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        os.fsync(dir_fd)
        return snapshot
    except InventoryError:
        raise
    except OSError as error:
        raise InventoryError("registry persistence unavailable") from error
    finally:
        _safe_close(tmp_fd)
        if tmp_name is not None and not replaced and dir_fd >= 0:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        if locked and lock_fd >= 0:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
        _safe_close(lock_fd)
        _safe_close(dir_fd)


def _resolve_output_arg(raw_output: str | None) -> Path:
    if raw_output is None:
        return _resolve_home() / ".local/state/djbclark-ade/forks/registry.json"
    cleaned = _validate_raw_path_text(raw_output, require_absolute=False)
    if cleaned.startswith("-") or cleaned.endswith("/"):
        raise InventoryError("unsafe registry path")
    if not cleaned.startswith("/"):
        try:
            cwd = _validate_raw_path_text(os.getcwd(), require_absolute=True)
        except OSError as error:
            raise InventoryError("unsafe registry path") from error
        cleaned = cwd.rstrip("/") + "/" + cleaned
    _validate_registry_path(cleaned)
    return Path(cleaned)


def main(argv: list[str] | None = None) -> int:
    if argv is not None:
        if type(argv) not in (list, tuple) or any(
            type(item) is not str or _has_bad_unicode(item, allow_newline=False) for item in argv
        ):
            print("fork inventory: refresh held (policy, registry, coverage or filesystem invalid)")
            return 2
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default=None)
    args = parser.parse_args(argv)
    try:
        output_path = _resolve_output_arg(args.output)
        result = refresh(output_path, load_policy())
        # Never echo private repository names or raw API errors.
        print(json.dumps({
            "schema_version": 1,
            "components": len(result["components"]),
            "owners": {o: r["complete"] for o, r in result["owners"].items()},
            "promotion_authority": False,
        }))
        return 0 if all(r["complete"] for r in result["owners"].values()) else 1
    except ValueError:
        print("fork inventory: refresh held (policy, registry, coverage or filesystem invalid)")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
