"""Provision the user-owned ADE baseline shared by Linux and macOS Paseo seats."""
from __future__ import annotations

import errno
import json
import math
import os
import re
import selectors
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
import unicodedata
from collections.abc import Mapping
from pathlib import Path
from urllib.parse import unquote

import ade_claude_account as accounts
import ade_settings_apply as claude_settings

MAX_CONFIG_BYTES = 2 * 1024 * 1024
MAX_STRUCT_DEPTH = 128
MAX_STRUCT_NODES = 100_000
MAX_INT_DIGITS = 4300
MAX_TIMEOUT_S = 30.0
MAX_SUBPROCESS_BYTES = 64 * 1024
MAX_DIAG_CHARS = 4096

_MAX_INT_BOUND = 10**MAX_INT_DIGITS
_DARWIN_ROOT_SYMLINKS = {
    "var": ("private", "var"),
    "tmp": ("private", "tmp"),
    "etc": ("private", "etc"),
}
_FSYNC_IGNORED_ERRNOS = frozenset({
    errno.EINVAL,
    errno.EROFS,
    getattr(errno, "ENOTSUP", errno.EINVAL),
    getattr(errno, "EOPNOTSUPP", errno.EINVAL),
})
_STRING_INTROS_7BIT = frozenset({"]", "P", "X", "^", "_"})
_STRING_INTROS_C1 = frozenset({0x9D, 0x90, 0x98, 0x9E, 0x9F})
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_OCT_DIGITS = frozenset("01234567")
_BIN_DIGITS = frozenset("01")
_TOML_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+\Z")
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*\Z")

_PEM_BEGIN_WORD = "-" * 5 + "BEGIN"
_PEM_END_WORD = "-" * 5 + "END"
_PEM_BEGIN_RE = re.compile(rf"(?i){_PEM_BEGIN_WORD}[ \t]+[^-\r\n]{{1,80}}-{{5}}")
_PEM_END_RE = re.compile(rf"(?i){_PEM_END_WORD}[ \t]+[^-\r\n]{{1,80}}-{{5}}")
_PEM_B64_RE = re.compile(r"^[A-Za-z0-9+/=_-]{4,}\Z")
_PEM_HDR_PREFIXES = ("proc-type:", "dek-info:", "version:", "comment:")

_AUTH_HEADER_RE = re.compile(r"(?i)\b(?:proxy-)?authorization(?:[\"']?[ \t]*[:=][ \t]*)")
_MULTI_PARAM_SCHEMES = frozenset({"digest", "oauth", "mac", "aws4-hmac-sha256"})
_STANDALONE_SCHEME_RE = re.compile(r"(?i)\b(bearer|basic|digest)([ \t]+)")
_SCHEME_PREFIX_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{1,31}\Z")
_ANY_SCHEME_SEP_RE = re.compile(r"(?i)://|%3a%2f%2f|%253a%252f%252f")
_SENSITIVE_KEY_PART_RE = re.compile(
    r"(?i)(?:^|[_-])(?:token|secret|password|passwd|pwd|api[-_]?key|apikey|"
    r"private[-_]?key|client[-_]?secret|access[-_]?key|auth(?:[-_]?token)?|"
    r"authorization|session(?:[-_]?id)?|jsessionid|cookie|credential|creds|"
    r"sig|signature|key|code|jwt|sas|bearer|oauth)(?:$|[_-])"
)
_SENSITIVE_HINTS = (
    "token", "secret", "pass", "pwd", "key", "auth", "session",
    "cookie", "cred", "sig", "code", "jwt", "sas", "bearer", "oauth",
)
_STANDALONE_KV_PLAIN_RE = re.compile(
    r"(?i)\b([A-Za-z0-9_.-]{1,64})([ \t]*[:=][ \t]*)"
    r"(\[REDACTED\]|\"[^\"\r\n]{0,512}\"|'[^'\r\n]{0,512}'|[^\s\"'`,;)\]}>&]{1,512})"
)
_STANDALONE_KV_PCT_RE = re.compile(
    r"(?i)(?:(?<![A-Za-z0-9_.-])(?<!%)(?<!%[0-9A-Fa-f])(?<!%25)(?<!%25[0-9A-Fa-f])"
    r"|(?<=%26)|(?<=%2526)|(?<=%3b)|(?<=%253b)|(?<=%3f)|(?<=%253f))"
    r"([A-Za-z0-9_.-]{1,64})([ \t]*(?:[:=]|%253d|%3d)[ \t]*)"
    r"(\[REDACTED\]|\"[^\"\r\n]{0,512}\"|'[^'\r\n]{0,512}'|(?:[^%\s\"'`,;)\]}>&]|%(?!2526|26)){1,512})"
)
_URL_STOP_RE = re.compile(r"[ \t\r\n\"'`<>)\]}]")
_IPV6_LIT_RE = re.compile(r"\[[0-9A-Fa-f:.%]+\]")
_URL_SCAN_PLAIN_RE = re.compile(r"[/?#;@]")
_URL_SCAN_PCT_RE = re.compile(r"[/?#;@%]")
_URL_BODY_PLAIN_RE = re.compile(r"[/?#;@:]")
_URL_BODY_PCT_RE = re.compile(r"[/?#;@:%]")
_URL_PATH_PLAIN_RE = re.compile(r"[?#;]")
_URL_PATH_PCT_RE = re.compile(r"[?#;%]")
_URL_MATRIX_END_PLAIN_RE = re.compile(r"[/?#]")
_URL_MATRIX_END_PCT_RE = re.compile(r"[/?#%]")
_URL_TRAIL_PUNCT = frozenset(".,;:")
_PCT_URL_DELIMS = {
    "2f": "/",
    "2F": "/",
    "3f": "?",
    "3F": "?",
    "23": "#",
    "3b": ";",
    "3B": ";",
    "40": "@",
    "3a": ":",
    "3A": ":",
}
_PCT_LIST_SEPS = frozenset({"2c", "2C", "3b", "3B"})
_PCT_BARE_DELIM_HINT_RE = re.compile(r"(?i)%(?:25)?(?:3f|23|3b)")
_BARE_DELIM_PLAIN_RE = re.compile(r"[?#;]")
_BARE_DELIM_RE = re.compile(r"(?i)[?#;]|%(?:25)?(?:3f|23|3b)")
_BARE_Q_BREAK_PLAIN_RE = re.compile(r"[ \t\r\n\"'`<>)\]}/?#;]")
_BARE_Q_BREAK_RE = re.compile(r"(?i)[ \t\r\n\"'`<>)\]}/?#;]|%(?:25)?(?:2f|3f|23|3b)")
_AMP_PCT_RE = re.compile(r"(?i)%2526|%26")
_EQ_PCT_RE = re.compile(r"(?i)=|%253d|%3d")


def _is_control_char(ch: str) -> bool:
    code = ord(ch)
    return code < 32 or code == 127 or 0x80 <= code <= 0x9F


def _has_control_or_nul(value: str) -> bool:
    return any(_is_control_char(ch) for ch in value)


def _skip_ecma_string(text: str, pos: int, *, allow_bel: bool) -> int:
    n = len(text)
    while pos < n:
        code = ord(text[pos])
        if code == 0x9C:
            return pos + 1
        if allow_bel and code == 0x07:
            return pos + 1
        if code == 0x1B:
            if pos + 1 < n and text[pos + 1] == "\\":
                return pos + 2
            return pos
        pos += 1
    return n


_HAS_CTRL_OR_ESC_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")


def _strip_ansi_and_controls(text: str) -> str:
    """Manual single-pass O(N) ECMA-48 escape stripper keeping \\n for line-aware redaction."""
    if text.isascii() and not _HAS_CTRL_OR_ESC_RE.search(text):
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        code = ord(ch)
        if code == 0x1B:
            if i + 1 >= n:
                break
            nxt = text[i + 1]
            nc = ord(nxt)
            if nxt == "[":
                k = i + 2
                while k < n and 0x30 <= ord(text[k]) <= 0x3F:
                    k += 1
                while k < n and 0x20 <= ord(text[k]) <= 0x2F:
                    k += 1
                if k < n and 0x40 <= ord(text[k]) <= 0x7E:
                    i = k + 1
                else:
                    i = k
            elif nxt in _STRING_INTROS_7BIT:
                i = _skip_ecma_string(text, i + 2, allow_bel=(nxt == "]"))
            elif 0x20 <= nc <= 0x2E:
                k = i + 2
                while k < n and 0x20 <= ord(text[k]) <= 0x2F:
                    k += 1
                if k < n and 0x30 <= ord(text[k]) <= 0x7E:
                    i = k + 1
                else:
                    i = k
            elif 0x30 <= nc <= 0x7E:
                i += 2
            else:
                # Keeps '\x1b/def' -> '/def' because '/' is 0x2F (outside 0x20..0x2E and 0x30..0x7E).
                i += 1
        elif code == 0x9B:
            k = i + 1
            while k < n and 0x30 <= ord(text[k]) <= 0x3F:
                k += 1
            while k < n and 0x20 <= ord(text[k]) <= 0x2F:
                k += 1
            if k < n and 0x40 <= ord(text[k]) <= 0x7E:
                i = k + 1
            else:
                i = k
        elif code in _STRING_INTROS_C1:
            i = _skip_ecma_string(text, i + 1, allow_bel=(code == 0x9D))
        elif code == 0x0D:
            out.append("\n")
            if i + 1 < n and text[i + 1] == "\n":
                i += 2
            else:
                i += 1
        elif code == 0x0A:
            out.append("\n")
            i += 1
        elif 0xD800 <= code <= 0xDFFF:
            out.append("\ufffd")
            i += 1
        elif code < 32 or code == 127 or 0x80 <= code <= 0x9F:
            out.append(" ")
            i += 1
        elif code >= 0xA0 and unicodedata.category(ch) == "Cf":
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _redact_pem(text: str) -> str:
    out: list[str] = []
    n = len(text)
    pos = 0
    no_more_end = False
    while pos < n:
        match = _PEM_BEGIN_RE.search(text, pos)
        if not match:
            out.append(text[pos:])
            break
        out.append(text[pos:match.start()])
        out.append("[REDACTED]")
        end_pos = match.end()
        end_match = None if no_more_end else _PEM_END_RE.search(text, end_pos)
        if end_match is not None:
            pos = end_match.end()
            continue
        no_more_end = True
        k = end_pos
        while k < n and text[k] in " \t":
            k += 1
        while k < n and (text[k].isalnum() or text[k] in "+/=_-"):
            k += 1
        while k < n and text[k] in " \t\n":
            line_start = k
            while line_start < n and text[line_start] in " \t":
                line_start += 1
            if line_start < n and text[line_start] == "\n":
                line_start += 1
                while line_start < n and text[line_start] in " \t":
                    line_start += 1
            else:
                break
            line_end = text.find("\n", line_start)
            if line_end == -1:
                line_end = n
            line = text[line_start:line_end].strip()
            if not line:
                break
            if _PEM_B64_RE.match(line) or line.lower().startswith(_PEM_HDR_PREFIXES):
                k = line_end
            else:
                break
        pos = k
    return "".join(out)


def _consume_quoted(text: str, pos: int) -> int:
    quote = text[pos]
    n = len(text)
    k = pos + 1
    while k < n:
        ch = text[k]
        if ch == "\n":
            return k
        if ch == "\\" and k + 1 < n and text[k + 1] != "\n":
            k += 2
            continue
        if ch == quote:
            return k + 1
        k += 1
    return n


def _consume_auth_value(text: str, pos: int, *, quoted_outer: bool = False) -> tuple[int, str]:
    n = len(text)
    if pos >= n:
        return pos, "[REDACTED]"
    if text[pos] in ('"', "'"):
        end = _consume_quoted(text, pos)
        if quoted_outer or (end > pos + 1 and text[end - 1] == text[pos]):
            return end, f"{text[pos]}[REDACTED]{text[pos]}"
        return end, "[REDACTED]"

    stop = frozenset(" \t\n;,)]}>")
    k = pos
    while k < n and text[k] not in stop:
        k += 1
    first = text[pos:k]
    if not first:
        return pos, ""

    ws = k
    while ws < n and text[ws] in " \t":
        ws += 1
    if ws == k or ws >= n or text[ws] in "\n;,)]}>":
        return k, "[REDACTED]"

    if text[ws] in ('"', "'"):
        end = _consume_quoted(text, ws)
        return end, "[REDACTED]"

    t2_end = ws
    while t2_end < n and text[t2_end] not in stop:
        t2_end += 1
    second = text[ws:t2_end]
    if first.lower() in _MULTI_PARAM_SCHEMES or "=" in second:
        cur = ws
        while cur < n:
            while cur < n and text[cur] in " \t":
                cur += 1
            if cur >= n or text[cur] in "\n;)]}>":
                break
            pk = cur
            while pk < n and text[pk] not in " \t\n=;,)]}>":
                pk += 1
            if pk < n and text[pk] == "=":
                cur = pk + 1
                while cur < n and text[cur] in " \t":
                    cur += 1
                if cur < n and text[cur] in ('"', "'"):
                    cur = _consume_quoted(text, cur)
                else:
                    while cur < n and text[cur] not in " \t\n;,)]}>":
                        cur += 1
            else:
                cur = pk
            while cur < n and text[cur] in " \t":
                cur += 1
            if cur < n and text[cur] == ",":
                cur += 1
                continue
            break
        return cur, "[REDACTED]"
    return t2_end, "[REDACTED]"


def _redact_auth_headers(text: str) -> str:
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        match = _AUTH_HEADER_RE.search(text, pos)
        if not match:
            out.append(text[pos:])
            break
        out.append(text[pos:match.end()])
        end, repl = _consume_auth_value(text, match.end(), quoted_outer=True)
        out.append(repl)
        pos = end
    return "".join(out)


def _decode_delim(text: str, pos: int, end: int) -> tuple[str, int]:
    """Return (canonical_delim, token_len) at pos for / ? # ; @ :, else ('', 0)."""
    ch = text[pos]
    if ch in "/?#;@:":
        return ch, 1
    if ch == "%" and pos + 3 <= end:
        code = text[pos + 1:pos + 3]
        mapped = _PCT_URL_DELIMS.get(code)
        if mapped is not None:
            return mapped, 3
        if code == "25" and pos + 5 <= end:
            mapped = _PCT_URL_DELIMS.get(text[pos + 3:pos + 5])
            if mapped is not None:
                return mapped, 5
    return "", 0


def _prev_list_sep_len(text: str, pos: int) -> int:
    """Return length of comma/semicolon (or single/double pct-encoded) right before pos, else 0."""
    if pos >= 1 and text[pos - 1] in ",;":
        return 1
    if pos >= 3 and text[pos - 3] == "%" and text[pos - 2:pos] in _PCT_LIST_SEPS:
        return 3
    if pos >= 5 and text[pos - 5:pos - 2] == "%25" and text[pos - 2:pos] in _PCT_LIST_SEPS:
        return 5
    return 0


def _looks_like_host_port(text: str, start: int, end: int) -> bool:
    """Return True if text[start:end] is a plain host or host:valid_port (not user:pass or user:)."""
    if start >= end:
        return False
    if text[start] == "[":
        close_idx = text.find("]", start + 1, end)
        if close_idx == -1:
            return False
        rest_start = close_idx + 1
        if rest_start >= end:
            return True
        d_ch, d_len = _decode_delim(text, rest_start, end)
        if d_ch != ":":
            return False
        port = text[rest_start + d_len:end]
        return port.isascii() and port.isdigit() and 1 <= len(port) <= 5 and 1 <= int(port) <= 65535

    colon_pos = -1
    colon_len = 0
    i = start
    while i < end:
        ch = text[i]
        if ch == ":":
            if colon_pos != -1:
                return False
            colon_pos = i
            colon_len = 1
            i += 1
            continue
        if ch == "%":
            d_ch, d_len = _decode_delim(text, i, end)
            if d_ch == ":":
                if colon_pos != -1:
                    return False
                colon_pos = i
                colon_len = d_len
                i += d_len
                continue
        i += 1
    if colon_pos == -1:
        return True
    if colon_pos == start:
        return False
    port = text[colon_pos + colon_len:end]
    return port.isascii() and port.isdigit() and 1 <= len(port) <= 5 and 1 <= int(port) <= 65535


def _redact_url_path_params(body: str, start: int, end: int, *, has_pct: bool) -> str:
    """Redact matrix (;), query (?), and fragment (#) segments including single/double pct-encoding."""
    path_re = _URL_PATH_PCT_RE if has_pct else _URL_PATH_PLAIN_RE
    matrix_re = _URL_MATRIX_END_PCT_RE if has_pct else _URL_MATRIX_END_PLAIN_RE
    out: list[str] = []
    plain_start = start
    i = start
    while i < end:
        m = path_re.search(body, i, end)
        if m is None:
            break
        pos = m.start()
        if has_pct and body[pos] == "%":
            d_ch, d_len = _decode_delim(body, pos, end)
            if not d_ch:
                i = pos + 1
                continue
        else:
            d_ch = body[pos]
            d_len = 1
        if d_ch == "?":
            if pos + d_len < end:
                if pos > plain_start:
                    out.append(body[plain_start:pos])
                out.append("?[REDACTED]")
                return "".join(out)
            i = pos + d_len
            continue
        if d_ch == "#":
            if pos + d_len < end:
                if pos > plain_start:
                    out.append(body[plain_start:pos])
                out.append("#[REDACTED]")
                return "".join(out)
            i = pos + d_len
            continue
        if d_ch == ";":
            if pos + d_len < end:
                if pos > plain_start:
                    out.append(body[plain_start:pos])
                out.append(";[REDACTED]")
                j = pos + d_len
                while j < end:
                    mm = matrix_re.search(body, j, end)
                    if mm is None:
                        j = end
                        break
                    mp = mm.start()
                    if has_pct and body[mp] == "%":
                        d2, d2_len = _decode_delim(body, mp, end)
                        if d2 in ("/", "?", "#"):
                            j = mp
                            break
                        j = mp + (d2_len if d2_len else 1)
                    else:
                        j = mp
                        break
                i = j
                plain_start = j
                continue
            i = pos + d_len
            continue
        i = pos + d_len
    if plain_start == start:
        return body[start:end]
    if plain_start < end:
        out.append(body[plain_start:end])
    return "".join(out)


def _redact_url_body(body: str) -> str:
    n = len(body)
    if n == 0:
        return body

    has_pct = "%" in body
    has_at = "@" in body
    if not has_at and has_pct:
        body_low = body.lower()
        has_at = "%40" in body_low or "%2540" in body_low
    if not has_at:
        return _redact_url_path_params(body, 0, n, has_pct=has_pct)

    body_re = _URL_BODY_PCT_RE if has_pct else _URL_BODY_PLAIN_RE
    out: list[str] = []
    cur = 0
    while cur < n:
        # Scan up to '?'/'#' for userinfo '@' (incl. non-slash '@' past '/', usr:/@, usr://@),
        # or a nested scheme separator '://' inside a path after a valid authority slash.
        last_at_pos = -1
        last_at_len = 0
        seg_start = cur
        first_slash = -1
        first_slash_run_end = -1
        auth_ok: bool | None = None
        prev_slash_end = -1
        prev_slash_count = 0
        in_matrix = False
        nested_sep_end = -1
        i = cur
        while i < n:
            m = body_re.search(body, i, n)
            if m is None:
                break
            pos = m.start()
            if has_pct and body[pos] == "%":
                d_ch, d_len = _decode_delim(body, pos, n)
                if not d_ch:
                    i = pos + 1
                    continue
            else:
                d_ch = body[pos]
                d_len = 1
            if d_ch == "?" or d_ch == "#":
                break
            if d_ch == "@":
                eligible = False
                if pos > cur:
                    if prev_slash_end != pos:
                        eligible = True
                    else:
                        if auth_ok is None and first_slash != -1:
                            auth_ok = _looks_like_host_port(body, seg_start, first_slash)
                        if auth_ok is False:
                            eligible = True
                        elif pos == first_slash_run_end and prev_slash_count >= 2:
                            eligible = True
                if eligible:
                    last_at_pos = pos
                    last_at_len = d_len
                    seg_start = pos + d_len
                    first_slash = -1
                    first_slash_run_end = -1
                    auth_ok = None
                    prev_slash_end = -1
                    prev_slash_count = 0
                    in_matrix = False
                i = pos + d_len
                continue
            if d_ch == "/":
                in_matrix = False
                if first_slash == -1:
                    first_slash = pos
                    prev_slash_count = 1
                    first_slash_run_end = pos + d_len
                elif prev_slash_end == pos:
                    prev_slash_count += 1
                    if first_slash_run_end == pos:
                        first_slash_run_end = pos + d_len
                else:
                    prev_slash_count = 1
                prev_slash_end = pos + d_len
                i = pos + d_len
                continue
            if d_ch == ";":
                if first_slash == -1:
                    first_slash = pos
                in_matrix = True
                i = pos + d_len
                continue
            if d_ch == ":":
                if first_slash != -1 and not in_matrix:
                    sep_m = _ANY_SCHEME_SEP_RE.match(body, pos)
                    if sep_m is not None:
                        if auth_ok is None:
                            auth_ok = _looks_like_host_port(body, seg_start, first_slash)
                        if auth_ok:
                            nested_sep_end = sep_m.end()
                            break
                i = pos + d_len
                continue
            i = pos + d_len

        if last_at_pos != -1:
            out.append("[REDACTED]")
            out.append(body[last_at_pos:last_at_pos + last_at_len])
            path_start = last_at_pos + last_at_len
        else:
            path_start = cur

        if nested_sep_end != -1:
            out.append(_redact_url_path_params(body, path_start, nested_sep_end, has_pct=has_pct))
            cur = nested_sep_end
            continue

        out.append(_redact_url_path_params(body, path_start, n, has_pct=has_pct))
        break
    return "".join(out)


def _find_next_url(text: str, start: int, *, has_pct_sep: bool) -> tuple[int, int] | None:
    """Find next (scheme_start, body_start) URL prefix at or after start without backtracking."""
    n = len(text)
    search_pos = start
    while search_pos < n:
        if has_pct_sep:
            sep_m = _ANY_SCHEME_SEP_RE.search(text, search_pos)
            if sep_m is None:
                return None
            sep_pos = sep_m.start()
            sep_end = sep_m.end()
        else:
            sep_pos = text.find("://", search_pos)
            if sep_pos == -1:
                return None
            sep_end = sep_pos + 3
        lo = start if sep_pos - 32 < start else sep_pos - 32
        pm = _SCHEME_PREFIX_RE.search(text, lo, sep_pos)
        if pm is not None:
            scheme_start = pm.start()
            if (
                scheme_start >= 2
                and text[scheme_start - 2] == "%"
                and text[scheme_start - 1:scheme_start + 1] in _PCT_LIST_SEPS
                and sep_pos - (scheme_start + 1) >= 2
                and text[scheme_start + 1].isascii()
                and text[scheme_start + 1].isalpha()
            ):
                scheme_start += 1
            return scheme_start, sep_end
        search_pos = sep_end
    return None


def _redact_urls(text: str) -> str:
    has_pct = "%" in text
    has_pct_sep = False
    if has_pct:
        text_low = text.lower()
        has_pct_sep = "%3a%2f%2f" in text_low or "%253a%252f%252f" in text_low
    if "://" not in text and not has_pct_sep:
        return text
    scan_re = _URL_SCAN_PCT_RE if has_pct else _URL_SCAN_PLAIN_RE
    out: list[str] = []
    n = len(text)
    pos = 0
    stop_pos = -1
    next_url = _find_next_url(text, 0, has_pct_sep=has_pct_sep)
    while next_url is not None:
        m_start, body_start = next_url
        if m_start > pos:
            out.append(text[pos:m_start])
        if stop_pos < body_start:
            stop_scan_start = body_start
            while True:
                stop_m = _URL_STOP_RE.search(text, stop_scan_start)
                if stop_m is None:
                    stop_pos = n
                    break
                sp = stop_m.start()
                if text[sp] == "]":
                    lb = text.rfind("[", body_start, sp)
                    if lb != -1 and (
                        lb == body_start
                        or text[lb - 1] == "@"
                        or (lb >= 3 and text[lb - 3:lb].lower() == "%40")
                        or (lb >= 5 and text[lb - 5:lb].lower() == "%2540")
                    ):
                        if _IPV6_LIT_RE.fullmatch(text, lb, sp + 1) is not None:
                            stop_scan_start = sp + 1
                            continue
                stop_pos = sp
                break

        cand = _find_next_url(text, body_start, has_pct_sep=has_pct_sep)
        k = stop_pos
        scan = body_start
        seen_qh = False
        seen_slash = False
        seen_at = False
        first_slash = -1
        seg_start = body_start
        while cand is not None and cand[0] < stop_pos:
            cand_start, cand_end = cand
            while scan < cand_start and not seen_qh:
                sm = scan_re.search(text, scan, cand_start)
                if sm is None:
                    scan = cand_start
                    break
                sp = sm.start()
                if has_pct and text[sp] == "%":
                    d_ch, d_len = _decode_delim(text, sp, cand_start)
                    if not d_ch:
                        scan = sp + 1
                        continue
                else:
                    d_ch = text[sp]
                    d_len = 1
                if d_ch == "?" or d_ch == "#":
                    seen_qh = True
                    break
                if d_ch == "@":
                    seen_at = True
                    if first_slash == -1:
                        seg_start = sp + d_len
                    scan = sp + d_len
                    continue
                if d_ch == "/":
                    if first_slash == -1:
                        first_slash = sp
                    seen_slash = True
                    scan = sp + d_len
                    continue
                if d_ch == ";":
                    if first_slash == -1:
                        first_slash = sp
                    scan = sp + d_len
                    continue
                scan = sp + d_len
            if seen_qh:
                k = stop_pos
                while cand is not None and cand[0] < stop_pos:
                    cand = _find_next_url(text, cand[1], has_pct_sep=has_pct_sep)
                break
            if cand_start > body_start:
                sep_len = _prev_list_sep_len(text, cand_start)
                if sep_len:
                    auth_end = first_slash if first_slash != -1 else cand_start - sep_len
                    if seen_at or seen_slash or _looks_like_host_port(text, seg_start, auth_end):
                        k = cand_start
                        break
                elif seen_slash:
                    if seen_at or _looks_like_host_port(text, seg_start, first_slash):
                        k = cand_start
                        break
            cand = _find_next_url(text, cand_end, has_pct_sep=has_pct_sep)

        trail_end = k
        while trail_end > body_start and text[trail_end - 1] in _URL_TRAIL_PUNCT:
            trail_end -= 1
        out.append(text[m_start:body_start])
        out.append(_redact_url_body(text[body_start:trail_end]))
        if k > trail_end:
            out.append(text[trail_end:k])
        pos = k
        if cand is not None and cand[0] < k:
            next_url = _find_next_url(text, k, has_pct_sep=has_pct_sep)
        else:
            next_url = cand
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _is_sensitive_key(raw_key: str) -> bool:
    key = raw_key
    if "%" in key and len(key) <= 128:
        for _ in range(2):
            if "%" not in key:
                break
            try:
                decoded = unquote(key)
            except (ValueError, TypeError, UnicodeError):
                break
            if decoded == key:
                break
            key = decoded
    return bool(_SENSITIVE_KEY_PART_RE.search(key))


def _redact_bare_delims_and_tokens(text: str) -> str:
    """Redact standalone query/fragment/matrix secrets, scheme tokens, and sensitive k=v pairs."""
    has_pct = "%" in text
    if has_pct:
        has_sens_hint = True
    else:
        text_low = text.lower()
        has_sens_hint = any(h in text_low for h in _SENSITIVE_HINTS)
    has_bare_delim = (
        "#" in text
        or (has_sens_hint and ("?" in text or ";" in text))
        or (has_pct and _PCT_BARE_DELIM_HINT_RE.search(text) is not None)
    )
    if has_bare_delim:
        delim_re = _BARE_DELIM_RE if has_pct else _BARE_DELIM_PLAIN_RE
        break_re = _BARE_Q_BREAK_RE if has_pct else _BARE_Q_BREAK_PLAIN_RE
        sens_search = _SENSITIVE_KEY_PART_RE.search
        out: list[str] = []
        n = len(text)
        i = 0
        plain_start = 0
        stop_pos = -1
        next_m = delim_re.search(text, 0)
        while next_m is not None:
            m = next_m
            next_m = None
            d_pos = m.start()
            d_end = m.end()
            if has_pct and d_end - d_pos > 1:
                ch = _PCT_URL_DELIMS.get(text[d_end - 2:d_end], text[d_pos:d_end])
            else:
                ch = text[d_pos]
            if d_end < n and text[d_end] == "[" and text.startswith("[REDACTED]", d_end):
                i = d_end + 10
                next_m = delim_re.search(text, i)
                continue
            if ch == "#":
                if stop_pos < d_end:
                    stop_m = _URL_STOP_RE.search(text, d_end)
                    stop_pos = stop_m.start() if stop_m else n
                k = stop_pos
            else:
                brk_m = break_re.search(text, d_end)
                if brk_m is not None:
                    k = brk_m.start()
                    brk_ch = text[k]
                    if brk_ch in ("?", "#", ";"):
                        next_m = brk_m
                    elif has_pct and brk_ch == "%" and brk_m.end() - k > 1 and text[brk_m.end() - 2:brk_m.end()].lower() in ("3f", "23", "3b"):
                        next_m = brk_m
                else:
                    k = n
            if d_end < k:
                segment = text[d_end:k]
                seg_has_pct = has_pct and "%" in segment
                if "=" in segment or (seg_has_pct and _EQ_PCT_RE.search(segment) is not None):
                    should_redact = False
                    if ch == "#":
                        should_redact = True
                    elif not seg_has_pct:
                        if "&" not in segment:
                            eq = segment.find("=")
                            if eq > 0 and sens_search(segment[:eq]) is not None:
                                should_redact = True
                        else:
                            for part in segment.split("&"):
                                eq = part.find("=")
                                if eq > 0 and sens_search(part[:eq]) is not None:
                                    should_redact = True
                                    break
                    else:
                        norm_seg = _AMP_PCT_RE.sub("&", segment)
                        for part in norm_seg.split("&"):
                            eq_m = _EQ_PCT_RE.search(part)
                            if eq_m is None:
                                continue
                            eq = eq_m.start()
                            eq_len = eq_m.end() - eq
                            if eq > 0 and _is_sensitive_key(part[:eq]):
                                should_redact = True
                                break
                            if eq > 0 and eq + eq_len < len(part) and ch == "?" and "%" in part[:eq]:
                                should_redact = True
                                break
                    if should_redact:
                        if d_pos > plain_start:
                            out.append(text[plain_start:d_pos])
                        out.append(f"{ch}[REDACTED]")
                        i = k
                        plain_start = k
                        if next_m is None and i < n:
                            next_m = delim_re.search(text, i)
                        continue
            i = k
            if next_m is None and i < n:
                next_m = delim_re.search(text, i)
        if plain_start > 0:
            if plain_start < n:
                out.append(text[plain_start:])
            text = "".join(out)

    # Standalone scheme-prefixed credentials (outside explicit Authorization headers).
    out = []
    pos = 0
    n = len(text)
    while pos < n:
        match = _STANDALONE_SCHEME_RE.search(text, pos)
        if not match:
            out.append(text[pos:])
            break
        scheme = match.group(1).lower()
        val_start = match.end()
        if text.startswith("[REDACTED]", val_start):
            out.append(text[pos:val_start + 10])
            pos = val_start + 10
            continue
        if scheme == "basic":
            if val_start < n and text[val_start] in ('"', "'"):
                end = _consume_quoted(text, val_start)
                out.append(text[pos:val_start])
                out.append("[REDACTED]")
                pos = end
                continue
            k = val_start
            while k < n and text[k] not in " \t\n;,)]}>":
                k += 1
            tok = text[val_start:k]
            if tok and (any(c.isdigit() or c in "+/=" for c in tok) or len(tok) >= 12):
                out.append(text[pos:val_start])
                out.append("[REDACTED]")
                pos = k
                continue
            out.append(text[pos:val_start])
            pos = val_start
        elif scheme == "digest":
            k = val_start
            while k < n and text[k] not in " \t\n;,)]}>":
                k += 1
            tok = text[val_start:k]
            if "=" in tok or (val_start < n and text[val_start] in ('"', "'")):
                end, repl = _consume_auth_value(text, match.start())
                out.append(text[pos:match.start()])
                out.append(repl)
                pos = end
                continue
            out.append(text[pos:val_start])
            pos = val_start
        else:  # bearer
            if val_start < n and text[val_start] in ('"', "'"):
                end = _consume_quoted(text, val_start)
                out.append(text[pos:val_start])
                out.append("[REDACTED]")
                pos = end
                continue
            k = val_start
            while k < n and text[k] not in " \t\n;,)]}>":
                k += 1
            if k > val_start:
                out.append(text[pos:val_start])
                out.append("[REDACTED]")
                pos = k
                continue
            out.append(text[pos:val_start])
            pos = val_start
    text = "".join(out)

    if not has_sens_hint:
        return text

    sens_search = _SENSITIVE_KEY_PART_RE.search

    def _repl_kv(match: re.Match[str]) -> str:
        key, sep, val = match.group(1), match.group(2), match.group(3)
        if val == "[REDACTED]" or val in ('"[REDACTED]"', "'[REDACTED]'"):
            return match.group(0)
        is_sens = _is_sensitive_key(key) if "%" in key else (sens_search(key) is not None)
        if is_sens:
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                return f"{key}{sep}{val[0]}[REDACTED]{val[0]}"
            return f"{key}{sep}[REDACTED]"
        return match.group(0)

    kv_re = _STANDALONE_KV_PCT_RE if has_pct else _STANDALONE_KV_PLAIN_RE
    return kv_re.sub(_repl_kv, text)


def _sanitize_message(raw: object, *, limit: int | None = None) -> str:
    """O(N) diagnostic sanitizer for ANSI/controls, PEM blocks, auth headers, and URL secrets."""
    text = raw if type(raw) is str else str(raw)
    cleaned = _strip_ansi_and_controls(text)
    cleaned = _redact_pem(cleaned)
    cleaned = _redact_auth_headers(cleaned)
    cleaned = _redact_urls(cleaned)
    cleaned = _redact_bare_delims_and_tokens(cleaned)
    cleaned = cleaned.replace("\n", " ")
    cleaned = " ".join(cleaned.split())
    cap = MAX_DIAG_CHARS if limit is None else limit
    if cap > 0 and len(cleaned) > cap:
        if cap <= 3:
            return cleaned[:cap]
        return cleaned[:cap - 3] + "..."
    return cleaned


class ParityInstallError(ValueError):
    """The candidate home cannot be provisioned without overwriting user state."""

    def __init__(self, message: object = "") -> None:
        super().__init__(_sanitize_message(message))


CLAUDE_BASELINE = {
    "adversary_marker_gate.py",
    "agent_footer_gate.py",
    "archived_send_gate.py",
    "bash_habits_gate.py",
    "bg_test_gate.py",
    "context_size_nudge.py",
    "frontier_agent_gate.py",
    "handed_off_predecessor_guard.py",
    "peer_trust_gate.py",
    "post-edit-check",
    "precompact_handoff.py",
    "ref_integrity_gate.py",
    "secret_read_gate.py",
    "upstream_review_gate.py",
}
SKILLS = ("steps", "self-handoff", "session-handoff")
PI_EXTENSIONS = ("dynamic-defaults", "service-context", "context-handoff", "wait-guard")
REPO_TOOLS = ("git-commit-own", "ade-self-session", "ade-tell-all-local", "ref", "ref-append")
SITE_TOOLS = ("bgrun", "hermes-ping")


def _as_path(value: object, label: str = "path") -> Path:
    try:
        raw = os.fspath(value)
    except (TypeError, ValueError):
        raise ParityInstallError(f"invalid {label} value") from None
    if type(raw) is not str or not raw or _has_control_or_nul(raw):
        raise ParityInstallError(f"invalid {label} value")
    return Path(raw)


def _safe_resolve(path: Path, label: str = "path") -> Path:
    try:
        resolved = path.resolve()
    except (OSError, RuntimeError, ValueError, TypeError):
        raise ParityInstallError(f"cannot resolve {label}: {path}") from None
    raw = str(resolved)
    if _has_control_or_nul(raw):
        raise ParityInstallError(f"invalid resolved {label}")
    return resolved


def _validate_abs_clean_path(
    value: object,
    label: str = "path",
    *,
    allow_tilde_home: Path | None = None,
) -> Path:
    path = _as_path(value, label)
    raw = str(path)
    if raw.startswith("~"):
        if allow_tilde_home is not None and raw.startswith("~/"):
            rest = raw[2:]
            if not rest or _has_control_or_nul(rest):
                raise ParityInstallError(f"invalid {label} value")
            path = allow_tilde_home / rest
        else:
            raise ParityInstallError(f"unexpanded tilde in {label}: {raw}")
    if not path.is_absolute():
        raise ParityInstallError(f"{label} must be an absolute path: {path}")
    if any(part == ".." for part in path.parts):
        raise ParityInstallError(f"{label} must not contain '..' segments: {path}")
    return path


def _resolve_home(env: Mapping[str, str] | None = None) -> Path:
    environ = os.environ if env is None else env
    if "HOME" not in environ:
        try:
            fallback = Path.home()
        except (OSError, RuntimeError, ValueError):
            raise ParityInstallError("cannot determine HOME directory") from None
        return _safe_resolve(_validate_abs_clean_path(fallback, "HOME"), "HOME")
    raw = environ["HOME"]
    if type(raw) is not str or not raw or raw.strip() != raw or _has_control_or_nul(raw):
        raise ParityInstallError("HOME environment variable is invalid")
    if raw.startswith("~"):
        raise ParityInstallError("HOME environment variable must not use an unexpanded tilde")
    if not raw.startswith("/") or ".." in raw.split("/"):
        raise ParityInstallError("HOME environment variable must be a clean absolute path")
    return _safe_resolve(Path(raw), "HOME")


def _fsync_dir(fd: int) -> None:
    try:
        os.fsync(fd)
    except OSError as exc:
        if exc.errno not in _FSYNC_IGNORED_ERRNOS:
            raise


def _check_darwin_root_dir_fd(fd: int) -> bool:
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0:
        return False
    if (st.st_mode & 0o022) != 0 and not (st.st_mode & stat.S_ISVTX):
        return False
    return True


def _open_verified_darwin_root_link(root_fd: int, part: str) -> int | None:
    """Allow only verified root-owned macOS root symlinks (/var, /tmp, /etc)."""
    if sys.platform != "darwin" or part not in _DARWIN_ROOT_SYMLINKS:
        return None
    expected_parts = _DARWIN_ROOT_SYMLINKS[part]
    expected_target = "/".join(expected_parts)
    try:
        lst = os.lstat(part, dir_fd=root_fd)
        if not stat.S_ISLNK(lst.st_mode) or lst.st_uid != 0:
            return None
        target = os.readlink(part, dir_fd=root_fd)
        if target not in (expected_target, "/" + expected_target):
            return None
    except OSError:
        return None

    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    cur_fd = os.dup(root_fd)
    try:
        for comp in expected_parts:
            next_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
            if not _check_darwin_root_dir_fd(cur_fd):
                os.close(cur_fd)
                return None
        return cur_fd
    except OSError:
        try:
            os.close(cur_fd)
        except OSError:
            pass
        return None


def _dir_stat_ok(st: os.stat_result, *, uid: int, allow_root_sticky: bool) -> bool:
    if not stat.S_ISDIR(st.st_mode):
        return False
    if allow_root_sticky:
        if st.st_uid not in (0, uid):
            return False
        if (st.st_mode & 0o022) != 0 and not (st.st_uid == 0 and (st.st_mode & stat.S_ISVTX)):
            return False
        return True
    return st.st_uid == uid and (st.st_mode & 0o022) == 0


def _open_dir_fd(
    directory: Path,
    *,
    create: bool = False,
    mode: int = 0o700,
    strict_from: Path | None = None,
    allow_missing: bool = False,
) -> int | None:
    """Walk from '/' pinning every ancestor with O_DIRECTORY | O_NOFOLLOW."""
    clean_dir = _validate_abs_clean_path(directory, "directory")
    parts = [part for part in clean_dir.parts[1:] if part and part != "."]
    uid = os.getuid()
    strict_parts = (
        [part for part in strict_from.parts[1:] if part and part != "."]
        if strict_from is not None and strict_from.is_absolute()
        else None
    )
    strict_len = len(strict_parts) if strict_parts is not None else None

    root_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    step_flags = root_flags | getattr(os, "O_NOFOLLOW", 0)
    try:
        cur_fd = os.open("/", root_flags)
    except OSError as exc:
        raise ParityInstallError(f"cannot open root directory: {exc}") from None

    try:
        if not parts:
            st = os.fstat(cur_fd)
            if not _dir_stat_ok(st, uid=uid, allow_root_sticky=True):
                raise ParityInstallError(f"unsafe directory: {clean_dir}")
            return cur_fd

        for idx, part in enumerate(parts):
            created = False
            try:
                next_fd = os.open(part, step_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if create:
                    try:
                        os.mkdir(part, mode, dir_fd=cur_fd)
                        created = True
                    except FileExistsError:
                        pass
                    except OSError as exc:
                        raise ParityInstallError(f"cannot create directory {clean_dir}: {exc}") from None
                    if created:
                        try:
                            _fsync_dir(cur_fd)
                        except OSError as exc:
                            raise ParityInstallError(f"cannot sync parent directory for {clean_dir}: {exc}") from None
                    try:
                        next_fd = os.open(part, step_flags, dir_fd=cur_fd)
                    except OSError as exc:
                        raise ParityInstallError(f"unsafe user directory in {clean_dir}: {exc}") from None
                elif allow_missing:
                    os.close(cur_fd)
                    return None
                else:
                    raise ParityInstallError(f"missing directory: {clean_dir}") from None
            except OSError as exc:
                if idx == 0 and exc.errno == errno.ELOOP and sys.platform == "darwin":
                    sys_fd = _open_verified_darwin_root_link(cur_fd, part)
                    if sys_fd is None:
                        raise ParityInstallError(f"refusing symlink directory component in {clean_dir}") from None
                    next_fd = sys_fd
                else:
                    raise ParityInstallError(f"refusing unsafe directory component in {clean_dir}: {exc}") from None

            os.close(cur_fd)
            cur_fd = next_fd
            if created:
                try:
                    os.fchmod(cur_fd, mode)
                except OSError as exc:
                    raise ParityInstallError(f"cannot set mode on {clean_dir}: {exc}") from None

            st = os.fstat(cur_fd)
            in_strict = (
                strict_len is not None
                and idx + 1 >= strict_len
                and parts[:strict_len] == strict_parts
            )
            if not _dir_stat_ok(st, uid=uid, allow_root_sticky=not in_strict):
                raise ParityInstallError(f"unsafe user directory: {clean_dir}")
        return cur_fd
    except BaseException:
        try:
            os.close(cur_fd)
        except OSError:
            pass
        raise


def _read_at(
    dir_fd: int,
    name: str,
    path: Path,
    *,
    allow_root_owner: bool = False,
    max_bytes: int | None = None,
) -> bytes | None:
    if not name or name in (".", "..") or "/" in name or _has_control_or_nul(name):
        raise ParityInstallError(f"invalid file name at {path}")
    cap = MAX_CONFIG_BYTES if max_bytes is None else max_bytes
    try:
        lst = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ParityInstallError(f"cannot stat settings at {path}: {exc}") from None

    uid = os.getuid()
    allowed_uids = (uid, 0) if allow_root_owner else (uid,)
    if (
        stat.S_ISLNK(lst.st_mode)
        or not stat.S_ISREG(lst.st_mode)
        or lst.st_uid not in allowed_uids
        or (lst.st_mode & 0o022) != 0
    ):
        raise ParityInstallError(f"refusing to edit unmanaged settings at {path}")

    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(name, open_flags, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ParityInstallError(f"refusing symlink settings at {path}") from None
        raise ParityInstallError(f"cannot open settings at {path}: {exc}") from None

    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino)
            or st.st_uid not in allowed_uids
            or (st.st_mode & 0o022) != 0
        ):
            raise ParityInstallError(f"refusing to edit unmanaged settings at {path}")
        if st.st_size > cap:
            raise ParityInstallError(f"settings file exceeds size limit at {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, cap + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > cap:
                raise ParityInstallError(f"settings file exceeds size limit at {path}")
        return b"".join(chunks)
    except OSError as exc:
        raise ParityInstallError(f"cannot read settings at {path}: {exc}") from None
    finally:
        os.close(fd)


def _read(path: Path, *, allow_root_owner: bool = False, max_bytes: int | None = None) -> bytes | None:
    clean = _validate_abs_clean_path(path, "settings path")
    if not clean.name or clean.name in (".", ".."):
        raise ParityInstallError(f"invalid settings path: {clean}")
    dir_fd = _open_dir_fd(clean.parent, create=False, allow_missing=True)
    if dir_fd is None:
        return None
    try:
        return _read_at(
            dir_fd,
            clean.name,
            clean,
            allow_root_owner=allow_root_owner,
            max_bytes=max_bytes,
        )
    finally:
        os.close(dir_fd)


def _has_lone_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _check_json_string(text: str, pos: int, path: Path) -> int:
    """Validate a JSON string starting at opening quote; returns index after closing quote."""
    n = len(text)
    i = pos + 1
    while i < n:
        ch = text[i]
        code = ord(ch)
        if ch == '"':
            return i + 1
        if code < 0x20 or 0xD800 <= code <= 0xDFFF:
            raise ParityInstallError(f"invalid JSON settings at {path}")
        if ch == "\\":
            if i + 1 >= n:
                raise ParityInstallError(f"invalid JSON settings at {path}")
            esc = text[i + 1]
            if esc in ('"', "\\", "/", "b", "f", "n", "r", "t"):
                i += 2
                continue
            if esc == "u":
                if i + 6 > n:
                    raise ParityInstallError(f"invalid JSON settings at {path}")
                hex_part = text[i + 2:i + 6]
                if any(c not in _HEX_DIGITS for c in hex_part):
                    raise ParityInstallError(f"invalid JSON settings at {path}")
                unit = int(hex_part, 16)
                if 0xD800 <= unit <= 0xDBFF:
                    if i + 12 > n or text[i + 6:i + 8] != "\\u":
                        raise ParityInstallError(f"invalid JSON settings at {path}")
                    low_hex = text[i + 8:i + 12]
                    if any(c not in _HEX_DIGITS for c in low_hex):
                        raise ParityInstallError(f"invalid JSON settings at {path}")
                    low = int(low_hex, 16)
                    if not (0xDC00 <= low <= 0xDFFF):
                        raise ParityInstallError(f"invalid JSON settings at {path}")
                    i += 12
                    continue
                if 0xDC00 <= unit <= 0xDFFF:
                    raise ParityInstallError(f"invalid JSON settings at {path}")
                i += 6
                continue
            raise ParityInstallError(f"invalid JSON settings at {path}")
        i += 1
    raise ParityInstallError(f"invalid JSON settings at {path}")


def _check_json_number(text: str, pos: int, path: Path) -> int:
    n = len(text)
    max_digits = MAX_INT_DIGITS
    i = pos
    if i < n and text[i] == "-":
        i += 1
    if i >= n:
        raise ParityInstallError(f"invalid JSON settings at {path}")
    int_digits = 0
    total_digits = 0
    if text[i] == "0":
        int_digits = 1
        total_digits = 1
        i += 1
        if i < n and "0" <= text[i] <= "9":
            raise ParityInstallError(f"invalid JSON settings at {path}")
    elif "1" <= text[i] <= "9":
        while i < n and "0" <= text[i] <= "9":
            int_digits += 1
            total_digits += 1
            if int_digits > max_digits:
                raise ParityInstallError(f"JSON number exceeds digit limit at {path}")
            i += 1
    else:
        raise ParityInstallError(f"invalid JSON settings at {path}")
    if i < n and text[i] == ".":
        i += 1
        frac_digits = 0
        while i < n and "0" <= text[i] <= "9":
            frac_digits += 1
            total_digits += 1
            if total_digits > max_digits:
                raise ParityInstallError(f"JSON number exceeds digit limit at {path}")
            i += 1
        if frac_digits == 0:
            raise ParityInstallError(f"invalid JSON settings at {path}")
    if i < n and text[i] in ("e", "E"):
        i += 1
        if i < n and text[i] in ("+", "-"):
            i += 1
        exp_digits = 0
        while i < n and "0" <= text[i] <= "9":
            exp_digits += 1
            total_digits += 1
            if total_digits > max_digits:
                raise ParityInstallError(f"JSON number exceeds digit limit at {path}")
            i += 1
        if exp_digits == 0:
            raise ParityInstallError(f"invalid JSON settings at {path}")
    return i


def _validate_json_text(text: str, path: Path) -> None:
    """Iterative pre-parse JSON validator enforcing depth, node, digit, and surrogate caps."""
    max_depth = MAX_STRUCT_DEPTH
    max_nodes = MAX_STRUCT_NODES
    n = len(text)
    i = 0
    depth = 0
    nodes = 0
    while i < n:
        ch = text[i]
        if ch in " \t\r\n":
            i += 1
            continue
        if ch in ("{", "["):
            depth += 1
            nodes += 1
            if depth > max_depth or nodes > max_nodes:
                raise ParityInstallError(f"JSON settings exceed structural limits at {path}")
            i += 1
            continue
        if ch in ("}", "]"):
            depth -= 1
            if depth < 0:
                raise ParityInstallError(f"invalid JSON settings at {path}")
            i += 1
            continue
        if ch in (",", ":"):
            i += 1
            continue
        if ch == '"':
            nodes += 1
            if nodes > max_nodes:
                raise ParityInstallError(f"JSON settings exceed node limit at {path}")
            i = _check_json_string(text, i, path)
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            nodes += 1
            if nodes > max_nodes:
                raise ParityInstallError(f"JSON settings exceed node limit at {path}")
            i = _check_json_number(text, i, path)
            continue
        if text.startswith("true", i):
            nodes += 1
            if nodes > max_nodes:
                raise ParityInstallError(f"JSON settings exceed node limit at {path}")
            i += 4
            continue
        if text.startswith("false", i):
            nodes += 1
            if nodes > max_nodes:
                raise ParityInstallError(f"JSON settings exceed node limit at {path}")
            i += 5
            continue
        if text.startswith("null", i):
            nodes += 1
            if nodes > max_nodes:
                raise ParityInstallError(f"JSON settings exceed node limit at {path}")
            i += 4
            continue
        raise ParityInstallError(f"invalid JSON settings at {path}")
    if depth != 0:
        raise ParityInstallError(f"invalid JSON settings at {path}")


def _reject_json_constant(token: str) -> None:
    raise ParityInstallError(f"non-finite JSON constant rejected: {token}")


def _parse_finite_float(token: str) -> float:
    try:
        value = float(token)
    except (OverflowError, ValueError):
        raise ParityInstallError("invalid JSON float") from None
    if not math.isfinite(value):
        raise ParityInstallError("non-finite JSON float rejected")
    return value


def _no_dup_pairs(pairs: list[tuple[str, object]]) -> dict:
    out: dict = {}
    for key, value in pairs:
        if type(key) is not str or _has_lone_surrogate(key):
            raise ParityInstallError("invalid JSON object key")
        if key in out:
            raise ParityInstallError("duplicate JSON object key")
        out[key] = value
    return out


def _validate_structure_iterative(root_obj: object, label: str) -> None:
    max_depth = MAX_STRUCT_DEPTH
    max_nodes = MAX_STRUCT_NODES
    max_int_bound = 10**MAX_INT_DIGITS if MAX_INT_DIGITS != 4300 else _MAX_INT_BOUND
    stack: list[tuple[object, int]] = [(root_obj, 0)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes:
            raise ParityInstallError(f"{label} exceeds node limit")
        cur_type = type(current)
        if cur_type is dict:
            if depth + 1 > max_depth:
                raise ParityInstallError(f"{label} exceeds nesting depth limit")
            for k, v in current.items():
                if type(k) is not str or _has_lone_surrogate(k):
                    raise ParityInstallError(f"invalid key in {label}")
                nodes += 1
                if nodes > max_nodes:
                    raise ParityInstallError(f"{label} exceeds node limit")
                stack.append((v, depth + 1))
        elif cur_type is list:
            if depth + 1 > max_depth:
                raise ParityInstallError(f"{label} exceeds nesting depth limit")
            for item in current:
                stack.append((item, depth + 1))
        elif cur_type is str:
            if _has_lone_surrogate(current):
                raise ParityInstallError(f"lone surrogate rejected in {label}")
        elif cur_type is float:
            if not math.isfinite(current):
                raise ParityInstallError(f"non-finite float rejected in {label}")
        elif cur_type is int:
            if abs(current) >= max_int_bound:
                raise ParityInstallError(f"integer exceeds digit limit in {label}")


def _json_object(raw: bytes | None, path: Path) -> dict:
    if raw is None:
        return {}
    if type(raw) is not bytes:
        raise ParityInstallError(f"invalid JSON settings at {path}")
    if len(raw) > MAX_CONFIG_BYTES:
        raise ParityInstallError(f"JSON settings exceed size limit at {path}")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise ParityInstallError(f"invalid JSON settings at {path}") from None
    _validate_json_text(text, path)
    try:
        obj = json.loads(
            text,
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_float,
            object_pairs_hook=_no_dup_pairs,
        )
    except ParityInstallError:
        raise
    except (ValueError, TypeError, RecursionError):
        raise ParityInstallError(f"invalid JSON settings at {path}") from None
    if type(obj) is not dict:
        raise ParityInstallError(f"expected JSON object at {path}")
    _validate_structure_iterative(obj, f"JSON settings at {path}")
    return obj


def _json_bytes(obj: dict) -> bytes:
    if type(obj) is not dict:
        raise ParityInstallError("expected JSON object for serialization")
    _validate_structure_iterative(obj, "JSON output")
    try:
        raw = (json.dumps(obj, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode(
            "utf-8", errors="strict"
        )
    except (ValueError, TypeError, RecursionError, UnicodeEncodeError):
        raise ParityInstallError("cannot serialize JSON settings") from None
    if len(raw) > MAX_CONFIG_BYTES:
        raise ParityInstallError("serialized JSON settings exceed size limit")
    return raw


def _check_toml_basic_string(text: str, pos: int, path: Path, *, multiline: bool) -> int:
    n = len(text)
    i = pos + (3 if multiline else 1)
    while i < n:
        ch = text[i]
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ParityInstallError(f"invalid TOML settings at {path}")
        if ch == "\\":
            if i + 1 >= n:
                raise ParityInstallError(f"invalid TOML settings at {path}")
            esc = text[i + 1]
            if esc == "u":
                if i + 6 > n:
                    raise ParityInstallError(f"invalid TOML settings at {path}")
                hex_part = text[i + 2:i + 6]
                if any(c not in _HEX_DIGITS for c in hex_part):
                    raise ParityInstallError(f"invalid TOML settings at {path}")
                cp = int(hex_part, 16)
                if 0xD800 <= cp <= 0xDFFF:
                    raise ParityInstallError(f"invalid TOML settings at {path}")
                i += 6
                continue
            if esc == "U":
                if i + 10 > n:
                    raise ParityInstallError(f"invalid TOML settings at {path}")
                hex_part = text[i + 2:i + 10]
                if any(c not in _HEX_DIGITS for c in hex_part):
                    raise ParityInstallError(f"invalid TOML settings at {path}")
                cp = int(hex_part, 16)
                if cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
                    raise ParityInstallError(f"invalid TOML settings at {path}")
                i += 10
                continue
            i += 2
            continue
        if ch == '"':
            if multiline:
                qcount = 0
                while i + qcount < n and text[i + qcount] == '"':
                    qcount += 1
                if qcount >= 3:
                    if qcount > 5:
                        raise ParityInstallError(f"invalid TOML settings at {path}")
                    return i + qcount
                i += qcount
                continue
            return i + 1
        i += 1
    raise ParityInstallError(f"invalid TOML settings at {path}")


def _check_toml_literal_string(text: str, pos: int, path: Path, *, multiline: bool) -> int:
    n = len(text)
    i = pos + (3 if multiline else 1)
    while i < n:
        ch = text[i]
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ParityInstallError(f"invalid TOML settings at {path}")
        if ch == "'":
            if multiline:
                qcount = 0
                while i + qcount < n and text[i + qcount] == "'":
                    qcount += 1
                if qcount >= 3:
                    if qcount > 5:
                        raise ParityInstallError(f"invalid TOML settings at {path}")
                    return i + qcount
                i += qcount
                continue
            return i + 1
        i += 1
    raise ParityInstallError(f"invalid TOML settings at {path}")


def _check_toml_number(text: str, pos: int, path: Path) -> int:
    n = len(text)
    max_digits = MAX_INT_DIGITS
    i = pos
    if i < n and text[i] in ("+", "-"):
        i += 1
    if i + 1 < n and text[i] == "0" and text[i + 1] in ("x", "X", "o", "O", "b", "B"):
        base = text[i + 1].lower()
        allowed = _HEX_DIGITS if base == "x" else (_OCT_DIGITS if base == "o" else _BIN_DIGITS)
        i += 2
        digits = 0
        while i < n and (text[i] in allowed or text[i] == "_"):
            if text[i] != "_":
                digits += 1
                if digits > max_digits:
                    raise ParityInstallError(f"TOML number exceeds digit limit at {path}")
            i += 1
        return i

    digits = 0
    while i < n and (text[i].isalnum() or text[i] in "._+-:"):
        ch = text[i]
        if "0" <= ch <= "9":
            digits += 1
            if digits > max_digits:
                raise ParityInstallError(f"TOML number exceeds digit limit at {path}")
        i += 1
    return i


def _validate_toml_text(text: str, path: Path) -> None:
    """Iterative pre-parse TOML validator enforcing depth, node, digit, and surrogate caps."""
    max_depth = MAX_STRUCT_DEPTH
    max_nodes = MAX_STRUCT_NODES
    n = len(text)
    i = 0
    nodes = 0
    table_depth = 0
    container_stack: list[str] = []
    at_line_start = True
    in_key_lhs = True
    key_dots = 0

    while i < n:
        ch = text[i]
        if ch in " \t":
            i += 1
            continue
        if ch in ("\r", "\n"):
            if ch == "\r" and i + 1 < n and text[i + 1] == "\n":
                i += 2
            else:
                i += 1
            at_line_start = True
            if not container_stack or container_stack[-1] == "{":
                in_key_lhs = True
                key_dots = 0
            continue
        if ch == "#":
            end = text.find("\n", i)
            i = n if end == -1 else end
            continue
        if ch == '"':
            multiline = text.startswith('"""', i)
            nodes += 1
            if nodes > max_nodes:
                raise ParityInstallError(f"TOML settings exceed node limit at {path}")
            i = _check_toml_basic_string(text, i, path, multiline=multiline)
            at_line_start = False
            continue
        if ch == "'":
            multiline = text.startswith("'''", i)
            nodes += 1
            if nodes > max_nodes:
                raise ParityInstallError(f"TOML settings exceed node limit at {path}")
            i = _check_toml_literal_string(text, i, path, multiline=multiline)
            at_line_start = False
            continue
        if at_line_start and not container_stack and ch == "[":
            is_array = i + 1 < n and text[i + 1] == "["
            i += 2 if is_array else 1
            dots = 0
            nodes += 1
            while i < n:
                hc = text[i]
                if hc == '"':
                    i = _check_toml_basic_string(text, i, path, multiline=text.startswith('"""', i))
                    continue
                if hc == "'":
                    i = _check_toml_literal_string(text, i, path, multiline=text.startswith("'''", i))
                    continue
                if hc == ".":
                    dots += 1
                    i += 1
                    continue
                if hc == "]":
                    if is_array and i + 1 < n and text[i + 1] == "]":
                        i += 2
                    else:
                        i += 1
                    break
                if hc == "\n":
                    raise ParityInstallError(f"invalid TOML settings at {path}")
                i += 1
            table_depth = 1 + dots
            if table_depth > max_depth or nodes > max_nodes:
                raise ParityInstallError(f"TOML settings exceed structural limits at {path}")
            at_line_start = False
            in_key_lhs = False
            continue
        if ch in ("[", "{"):
            container_stack.append(ch)
            nodes += 1
            if table_depth + len(container_stack) > max_depth or nodes > max_nodes:
                raise ParityInstallError(f"TOML settings exceed structural limits at {path}")
            in_key_lhs = ch == "{"
            key_dots = 0
            at_line_start = False
            i += 1
            continue
        if ch in ("]", "}"):
            if not container_stack:
                raise ParityInstallError(f"invalid TOML settings at {path}")
            expected = "[" if ch == "]" else "{"
            if container_stack[-1] != expected:
                raise ParityInstallError(f"invalid TOML settings at {path}")
            container_stack.pop()
            in_key_lhs = False
            at_line_start = False
            i += 1
            continue
        if ch == ",":
            if container_stack and container_stack[-1] == "{":
                in_key_lhs = True
                key_dots = 0
            at_line_start = False
            i += 1
            continue
        if ch == "=":
            nodes += 1
            if nodes > max_nodes:
                raise ParityInstallError(f"TOML settings exceed node limit at {path}")
            in_key_lhs = False
            key_dots = 0
            at_line_start = False
            i += 1
            continue
        if in_key_lhs and ch == ".":
            key_dots += 1
            if table_depth + len(container_stack) + 1 + key_dots > max_depth:
                raise ParityInstallError(f"TOML settings exceed nesting depth limit at {path}")
            at_line_start = False
            i += 1
            continue
        if not in_key_lhs and (("0" <= ch <= "9") or (ch in ("+", "-") and i + 1 < n and "0" <= text[i + 1] <= "9")):
            nodes += 1
            if nodes > max_nodes:
                raise ParityInstallError(f"TOML settings exceed node limit at {path}")
            i = _check_toml_number(text, i, path)
            at_line_start = False
            continue
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ParityInstallError(f"invalid TOML settings at {path}")
        at_line_start = False
        i += 1


def _toml_object(raw: bytes, path: Path) -> dict:
    if type(raw) is not bytes:
        raise ParityInstallError(f"invalid TOML settings at {path}")
    if len(raw) > MAX_CONFIG_BYTES:
        raise ParityInstallError(f"TOML settings exceed size limit at {path}")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise ParityInstallError(f"invalid TOML settings at {path}") from None
    _validate_toml_text(text, path)
    try:
        parsed = tomllib.loads(text)
    except (ValueError, RecursionError):
        raise ParityInstallError(f"invalid TOML settings at {path}") from None
    if type(parsed) is not dict:
        raise ParityInstallError(f"expected TOML table at {path}")
    _validate_structure_iterative(parsed, f"TOML settings at {path}")
    return parsed


def _destination(path: Path, home: Path) -> Path:
    clean_home = _validate_abs_clean_path(home, "home")
    clean_path = _validate_abs_clean_path(path, "destination")
    if not clean_path.name or clean_path.name in (".", "..") or "/" in clean_path.name:
        raise ParityInstallError(f"invalid destination name: {clean_path}")
    home_real = _safe_resolve(clean_home, "home")
    parent = _safe_resolve(clean_path.parent, "destination directory")
    if not parent.is_relative_to(home_real):
        raise ParityInstallError(f"destination directory escapes the user home: {clean_path.parent}")
    uid = os.getuid()
    for part in (parent, *parent.parents):
        if not part.is_relative_to(home_real):
            break
        try:
            info = os.lstat(part)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise ParityInstallError(f"cannot inspect user directory {part}: {exc}") from None
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or (info.st_mode & 0o022) != 0:
            raise ParityInstallError(f"unsafe user directory: {part}")
    return parent / clean_path.name


def _new_link(path: Path, target: Path) -> bool:
    clean_path = _validate_abs_clean_path(path, "link destination")
    clean_target = _validate_abs_clean_path(target, "link target")
    try:
        target_exists = clean_target.exists()
    except (OSError, RuntimeError):
        raise ParityInstallError(f"cannot inspect installation source: {clean_target}") from None
    if not target_exists:
        raise ParityInstallError(f"required installation source is missing: {clean_target}")
    try:
        is_symlink = clean_path.is_symlink()
    except (OSError, RuntimeError):
        raise ParityInstallError(f"cannot inspect link destination: {clean_path}") from None
    if is_symlink and _safe_resolve(clean_path, "link destination") == _safe_resolve(clean_target, "link target"):
        return False
    try:
        exists = os.path.lexists(clean_path)
    except (OSError, RuntimeError):
        raise ParityInstallError(f"cannot inspect link destination: {clean_path}") from None
    if exists:
        raise ParityInstallError(f"refusing to replace an existing entry: {clean_path}")
    return True


def _validate_timeout(timeout: object) -> float:
    if type(timeout) is bool or type(timeout) not in (int, float):
        raise ParityInstallError("subprocess timeout must be a finite positive number")
    try:
        value = float(timeout)
    except (OverflowError, ValueError, TypeError):
        raise ParityInstallError("subprocess timeout must be a finite positive number") from None
    if not math.isfinite(value) or value <= 0.0 or value > MAX_TIMEOUT_S:
        raise ParityInstallError("subprocess timeout must be a finite positive number")
    return value


def _validate_argv(argv: object, *, allowed_flags: frozenset[str] = frozenset()) -> list[str]:
    if type(argv) is not list or not argv:
        raise ParityInstallError("subprocess argv must be a non-empty list")
    validated: list[str] = []
    for idx, arg in enumerate(argv):
        if type(arg) is not str or not arg or _has_control_or_nul(arg):
            raise ParityInstallError("subprocess argument is invalid")
        if idx == 0:
            if arg.startswith("-") or not os.path.isabs(arg) or ".." in Path(arg).parts:
                raise ParityInstallError("subprocess binary path is invalid")
        elif arg.startswith("-") and arg not in allowed_flags:
            raise ParityInstallError("unexpected subprocess option rejected")
        validated.append(arg)
    return validated


def _reap_process_group(proc: subprocess.Popen[bytes], *, force: bool, wait_timeout: float) -> None:
    if force and proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
    try:
        proc.wait(timeout=max(0.05, wait_timeout))
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
        proc.wait(timeout=1.0)


def _run_bounded(
    argv: list[str],
    *,
    timeout: float = 4.0,
    max_bytes: int | None = None,
    allowed_flags: frozenset[str] = frozenset(),
) -> tuple[int, str, str]:
    clean_argv = _validate_argv(argv, allowed_flags=allowed_flags)
    timeout_s = _validate_timeout(timeout)
    cap = MAX_SUBPROCESS_BYTES if max_bytes is None else max_bytes
    if type(cap) is not int or cap <= 0 or cap > 10 * 1024 * 1024:
        raise ParityInstallError("subprocess output cap is invalid")

    deadline = time.monotonic() + timeout_s
    proc = subprocess.Popen(
        clean_argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        close_fds=True,
        start_new_session=True,
    )
    out_buf = bytearray()
    err_buf = bytearray()
    total = 0
    aborted_reason: str | None = None
    sel = selectors.DefaultSelector()
    completed = False
    try:
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, data=out_buf)
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(proc.stderr, selectors.EVENT_READ, data=err_buf)

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                aborted_reason = "timeout"
                break
            events = sel.select(timeout=remaining)
            if not events:
                aborted_reason = "timeout"
                break
            for key, _ in events:
                to_read = min(8192, cap + 1 - total)
                try:
                    chunk = os.read(key.fd, to_read)
                except BlockingIOError:
                    continue
                except OSError:
                    sel.unregister(key.fileobj)
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                key.data.extend(chunk)
                total += len(chunk)
                if total > cap:
                    aborted_reason = "output-limit"
                    break
            if aborted_reason is not None:
                break
        completed = aborted_reason is None
    finally:
        sel.close()
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        if not completed:
            _reap_process_group(proc, force=True, wait_timeout=1.0)
        else:
            _reap_process_group(proc, force=False, wait_timeout=max(0.05, deadline - time.monotonic()))

    if aborted_reason == "timeout":
        raise subprocess.TimeoutExpired(clean_argv, timeout_s)
    if aborted_reason == "output-limit":
        raise subprocess.SubprocessError(f"subprocess output exceeded {cap} bytes")
    return (
        proc.returncode if proc.returncode is not None else -1,
        bytes(out_buf).decode("utf-8", errors="replace"),
        bytes(err_buf).decode("utf-8", errors="replace"),
    )


def _gnu_tool(alias: str, native: str, product: str) -> Path:
    if (
        type(alias) is not str
        or type(native) is not str
        or type(product) is not str
        or not _TOOL_NAME_RE.fullmatch(alias)
        or not _TOOL_NAME_RE.fullmatch(native)
        or not product
        or _has_control_or_nul(product)
    ):
        raise ParityInstallError("invalid GNU tool probe specification")
    for name in (alias, native):
        program = shutil.which(name)
        if not program:
            continue
        if (
            type(program) is not str
            or _has_control_or_nul(program)
            or program.startswith("-")
            or not os.path.isabs(program)
            or ".." in Path(program).parts
        ):
            continue
        try:
            rc, stdout, _ = _run_bounded(
                [program, "--version"],
                timeout=4.0,
                allowed_flags=frozenset({"--version"}),
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if rc == 0 and product in stdout.partition("\n")[0]:
            # Keep a stable package-manager path, even if it points to a versioned binary.
            return Path(program).absolute()
    raise ParityInstallError(f"GNU {native} is missing (needed for {alias})")


def _groups(hooks: dict, event: str) -> list[dict]:
    if type(hooks) is not dict:
        raise ParityInstallError(f"invalid settings hook groups for {event}")
    group = hooks.get(event, [])
    if type(group) is not list or any(
        type(entry) is not dict
        or (entry.get("matcher") is not None and type(entry["matcher"]) is not str)
        or type(entry.get("hooks", [])) is not list
        or any(type(handler) is not dict or type(handler.get("command", "")) is not str
               for handler in entry.get("hooks", []))
        for entry in group
    ):
        raise ParityInstallError(f"invalid settings hook groups for {event}")
    return group


def _selected_claude_hooks(root: Path, home: Path) -> dict:
    clean_root = _safe_resolve(_validate_abs_clean_path(root, "root"), "root")
    clean_home = _safe_resolve(_validate_abs_clean_path(home, "home"), "home")
    template = clean_root / "agents/claude/settings.json.tmpl"
    template_raw = _read(template, allow_root_owner=True)
    if template_raw is None:
        raise ParityInstallError(f"required Claude template is missing: {template}")
    try:
        template_text = template_raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise ParityInstallError(f"invalid Claude template encoding: {template}") from None
    hooks: dict = {}
    raw = claude_settings.render(template_text, str(clean_home)).encode("utf-8", errors="strict")
    parsed = _json_object(raw, template)
    for event, group, handler in claude_settings._hooks(parsed):
        command = handler.get("command", "")
        key = claude_settings.hook_key(command, str(clean_home))
        if key is None or Path(key[0]).name not in CLAUDE_BASELINE:
            continue
        if "hook-deadline" in command:
            deadline = clean_home / "ops/site-private-djbclark/bin/hook-deadline"
            if not os.access(deadline, os.X_OK):
                raise ParityInstallError(f"required Claude hook runner is missing: {deadline}")
        if key[0].startswith("~/src/djbclark-ade/") and clean_root != clean_home / "src/djbclark-ade":
            # The existing merger keys repo hooks by their canonical home path.
            # The configured checkout is linked at that path by the host adapter.
            canonical = clean_home / "src/djbclark-ade"
            if _safe_resolve(canonical, "ADE checkout link") != clean_root:
                raise ParityInstallError(f"ADE checkout must be reachable at {canonical}")
        hooks.setdefault(event, []).append({**group, "hooks": [handler]})
    return hooks


def _hook_source(path: Path, home: Path, root: Path) -> Path:
    clean_path = _validate_abs_clean_path(path, "hook path")
    clean_home = _validate_abs_clean_path(home, "home")
    clean_root = _validate_abs_clean_path(root, "root")
    home_real = _safe_resolve(clean_home, "home")
    root_real = _safe_resolve(clean_root, "root")

    for base in (clean_home, home_real):
        shared = base / ".claude/hooks"
        checkout = base / "src/djbclark-ade"
        if clean_path.is_relative_to(shared):
            if not _safe_resolve(clean_path.parent, "hook directory").is_relative_to(home_real):
                raise ParityInstallError(f"unexpected managed hook location: {clean_path.name}")
            rel = clean_path.relative_to(shared)
            if any(part == ".." for part in rel.parts):
                raise ParityInstallError(f"unexpected managed hook location: {clean_path.name}")
            source = root_real / "claude/hooks" / rel
            if not _safe_resolve(source, "hook source").is_relative_to(root_real):
                raise ParityInstallError(f"hook source escapes ADE root: {clean_path.name}")
            return source
        if clean_path.is_relative_to(checkout):
            try:
                checkout_exists = os.path.lexists(checkout)
            except (OSError, RuntimeError):
                raise ParityInstallError(f"unexpected managed hook location: {clean_path.name}") from None
            if checkout_exists and _safe_resolve(checkout, "ADE checkout") != root_real:
                raise ParityInstallError(f"unexpected managed hook location: {clean_path.name}")
            parent_real = _safe_resolve(clean_path.parent, "hook directory")
            if not (parent_real.is_relative_to(home_real) or parent_real.is_relative_to(root_real)):
                raise ParityInstallError(f"unexpected managed hook location: {clean_path.name}")
            rel = clean_path.relative_to(checkout)
            if any(part == ".." for part in rel.parts):
                raise ParityInstallError(f"unexpected managed hook location: {clean_path.name}")
            source = root_real / rel
            if not _safe_resolve(source, "hook source").is_relative_to(root_real):
                raise ParityInstallError(f"hook source escapes ADE root: {clean_path.name}")
            return source
    raise ParityInstallError(f"unexpected managed hook location: {clean_path.name}")


def _claude_hook_files(hooks: dict, home: Path, root: Path) -> dict[Path, Path]:
    if type(hooks) is not dict:
        raise ParityInstallError("invalid Claude hook map")
    clean_home = _validate_abs_clean_path(home, "home")
    clean_root = _validate_abs_clean_path(root, "root")
    files = {}
    for event in hooks:
        for group in _groups(hooks, event):
            for handler in group["hooks"]:
                key = claude_settings.hook_key(handler["command"], str(clean_home))
                if key is None:
                    raise ParityInstallError(f"managed Claude hook has no recognized script for {event}")
                script = key[0]
                if not script.startswith("~/") or _has_control_or_nul(script):
                    raise ParityInstallError(f"invalid managed Claude hook path for {event}")
                rel = script.removeprefix("~/")
                if not rel or any(part == ".." for part in Path(rel).parts):
                    raise ParityInstallError(f"invalid managed Claude hook path for {event}")
                path = clean_home / rel
                files[path] = _hook_source(path, clean_home, clean_root)
    return files


def _upgrade_archive_matcher(hooks: dict, desired: dict, home: Path) -> bool:
    """Expand the shipped legacy matcher while preserving unrelated handlers."""
    legacy = "Bash|mcp__.*send_agent_prompt"
    current = legacy + "|mcp__paseo__cancel_agent|mcp__.*respond_to_permission"
    key = ("~/.claude/hooks/archived_send_gate.py", "")
    event = "PreToolUse"

    def archived_send(handler):
        return claude_settings.hook_key(handler.get("command", ""), str(home)) == key

    canonical = next((handler for group in _groups(desired, event)
                      if group.get("matcher") == current
                      for handler in group["hooks"] if archived_send(handler)), None)
    if canonical is None:
        return False
    groups = _groups(hooks, event)
    for group in groups:
        handlers = group.get("hooks", [])
        matches = [handler for handler in handlers if archived_send(handler)]
        if group.get("matcher") == legacy and len(matches) == 1:
            others = [handler for handler in handlers if handler is not matches[0]]
            replacement = {**group, "matcher": current, "hooks": [canonical]}
            position = groups.index(group)
            groups[position:position + 1] = ([{**group, "hooks": others}] if others else []) + [replacement]
            return True
    return False


def _hooks_present(hooks: dict, desired: dict, home: Path) -> bool:
    def normalized(command: str) -> str:
        return claude_settings.unrender(command, str(home)).replace(
            claude_settings.HOME_TAG, "$HOME"
        ).replace("${HOME}", "$HOME")

    ready = True
    for event, groups in desired.items():
        current = [
            (group.get("matcher"), handler)
            for group in _groups(hooks, event)
            for handler in group.get("hooks", [])
        ]
        for group in groups:
            for handler in group["hooks"]:
                command = handler["command"]
                key = claude_settings.hook_key(command, str(home))
                existing = [item for item in current
                            if claude_settings.hook_key(item[1].get("command", ""), str(home)) == key]
                if not existing:
                    ready = False
                elif not any(matcher == group.get("matcher") and actual.get("type") == "command"
                             and normalized(actual["command"]) == normalized(command)
                             for matcher, actual in existing):
                    raise ParityInstallError(f"existing Claude hook differs from the baseline for {event}")
    return ready


def _codex_groups(root: Path, home: Path) -> dict:
    # The rest of this template contains operator and SecretSpec placeholders.
    clean_root = _safe_resolve(_validate_abs_clean_path(root, "root"), "root")
    clean_home = _safe_resolve(_validate_abs_clean_path(home, "home"), "home")
    template = clean_root / "agents/codex/config.toml.tmpl"
    template_raw = _read(template, allow_root_owner=True)
    if template_raw is None:
        raise ParityInstallError(f"canonical Codex hook template is missing: {template}")
    try:
        source = template_raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise ParityInstallError(f"invalid Codex hook template encoding: {template}") from None
    tables = re.search(r"(?ms)^\[\[hooks\.[^\n]+\n.*?(?=^\[(?!\[hooks\.))", source)
    if not tables:
        raise ParityInstallError(f"canonical Codex hook tables are missing from {template}")
    parsed = _toml_object(tables.group().encode("utf-8", errors="strict"), template)
    result = parsed.get("hooks")
    if type(result) is not dict:
        raise ParityInstallError(f"canonical Codex hook tables are missing from {template}")
    for event in result:
        for group in _groups(result, event):
            for handler in group["hooks"]:
                command = handler["command"]
                if "{{ .home }}" not in command:
                    raise ParityInstallError(f"canonical Codex hook missing home placeholder in {template}")
                prefix, path = command.split("{{ .home }}", 1)
                executable, sep, args = path.partition(" ")
                handler["command"] = prefix + shlex.quote(str(clean_home) + executable) + sep + args
    return result


def _codex_hook_identity(command: str, *, resolve: bool = True) -> tuple[Path, tuple[str, ...]] | None:
    if type(command) is not str or not command or _has_control_or_nul(command):
        return None
    try:
        parts = shlex.split(command)
    except ValueError:
        return None
    if not parts:
        return None
    first = _as_path(parts[0], "codex hook executable")
    if first.name in {"python3", "python"}:
        parts = parts[1:]
    if not parts:
        return None
    path = _as_path(parts[0], "codex hook script")
    if any(part == ".." for part in path.parts):
        raise ParityInstallError("codex hook path must not contain '..' segments")
    if path.is_absolute():
        return (_safe_resolve(path, "codex hook path") if resolve else path), tuple(parts[1:])
    return None


def _codex_hook_files(hooks: dict, home: Path, root: Path) -> dict[Path, Path]:
    if type(hooks) is not dict:
        raise ParityInstallError("invalid Codex hook map")
    clean_home = _validate_abs_clean_path(home, "home")
    clean_root = _validate_abs_clean_path(root, "root")
    files = {}
    for event in hooks:
        for group in _groups(hooks, event):
            for handler in group["hooks"]:
                target = _codex_hook_identity(handler["command"], resolve=False)
                if target is None:
                    raise ParityInstallError("canonical Codex hook has no absolute executable")
                path, _ = target
                files[path] = _hook_source(path, clean_home, clean_root)
    return files


def _codex_additions(existing: dict, desired: dict) -> dict:
    additions = {}
    for event, groups in desired.items():
        current = [
            (group.get("matcher"), handler)
            for group in _groups(existing, event)
            for handler in group.get("hooks", [])
        ]
        for group in groups:
            for handler in group["hooks"]:
                target = _codex_hook_identity(handler["command"])
                if target is None:
                    raise ParityInstallError(f"canonical Codex hook has no absolute executable for {event}")
                equivalent = [
                    matcher for matcher, current_handler in current
                    if _codex_hook_identity(current_handler.get("command", "")) == target
                ]
                if equivalent:
                    if group.get("matcher") not in equivalent:
                        raise ParityInstallError(f"existing Codex hook has a different matcher for {event}")
                    continue
                additions.setdefault(event, []).append({**group, "hooks": [handler]})
    return additions


def _toml_scalar(value: object, key: str) -> str:
    val_type = type(value)
    if val_type is str:
        if _has_lone_surrogate(value):
            raise ParityInstallError(f"invalid Codex hook value for {key}")
        return json.dumps(value, ensure_ascii=False, allow_nan=False)
    if val_type is bool:
        return "true" if value else "false"
    if val_type is int:
        if abs(value) >= (10**MAX_INT_DIGITS if MAX_INT_DIGITS != 4300 else _MAX_INT_BOUND):
            raise ParityInstallError(f"Codex hook integer out of range for {key}")
        return str(value)
    if val_type is float:
        if not math.isfinite(value):
            raise ParityInstallError(f"non-finite Codex hook float for {key}")
        return json.dumps(value, ensure_ascii=False, allow_nan=False)
    raise ParityInstallError(f"unsupported Codex hook value type for {key}")


def _codex_update(root: Path, home: Path, *, desired: dict | None = None) -> tuple[Path, bytes | None, bytes | None]:
    clean_root = _validate_abs_clean_path(root, "root")
    clean_home = _validate_abs_clean_path(home, "home")
    config = _destination(clean_home / ".codex/config.toml", clean_home)
    json_path = _destination(clean_home / ".codex/hooks.json", clean_home)
    raw = _read(config)
    cfg = _toml_object(raw or b"", config)
    inline = cfg.get("hooks", {})
    if type(inline) is not dict:
        raise ParityInstallError(f"expected Codex hooks table in {config}")
    json_raw = _read(json_path)
    external = _json_object(json_raw, json_path)
    hooks = external.get("hooks", {})
    if type(hooks) is not dict:
        raise ParityInstallError(f"expected Codex hooks object in {json_path}")
    features = cfg.get("features", {})
    if type(features) is dict and features.get("hooks") is False:
        raise ParityInstallError(f"Codex native hooks are disabled in {config}")
    if desired is None:
        desired = _codex_groups(clean_root, clean_home)
    elif type(desired) is not dict:
        raise ParityInstallError("invalid desired Codex hooks map")
    using_inline = any(event != "state" for event in inline)
    if json_raw is not None and not using_inline:
        additions = _codex_additions(hooks, desired)
        for event, groups in additions.items():
            hooks.setdefault(event, []).extend(groups)
        if additions:
            external["hooks"] = hooks
        return json_path, json_raw, _json_bytes(external) if additions else None
    existing = {event: _groups(inline, event) + _groups(hooks, event) for event in desired}
    additions = _codex_additions(existing, desired)
    if not additions:
        return config, raw, None
    append = []
    for event, groups in additions.items():
        if type(event) is not str or not _TOML_KEY_RE.fullmatch(event):
            raise ParityInstallError("invalid Codex hook event name")
        for group in groups:
            append.append(f"[[hooks.{event}]]")
            if "matcher" in group:
                append.append("matcher = " + _toml_scalar(group["matcher"], "matcher"))
            for handler in group["hooks"]:
                append.append(f"[[hooks.{event}.hooks]]")
                for key, value in handler.items():
                    if type(key) is not str or not _TOML_KEY_RE.fullmatch(key):
                        raise ParityInstallError("invalid Codex hook field name")
                    append.append(f"{key} = {_toml_scalar(value, key)}")
            append.append("")
    new = (raw or b"") + ("\n" + "\n".join(append)).encode("utf-8", errors="strict")
    if len(new) > MAX_CONFIG_BYTES:
        raise ParityInstallError(f"TOML settings exceed size limit at {config}")
    _toml_object(new, config)
    return config, raw, new


def _pi_home(home: Path) -> Path:
    clean_home = _validate_abs_clean_path(home, "home")
    if "PI_CODING_AGENT_DIR" not in os.environ:
        return clean_home / ".pi/agent"
    override = os.environ["PI_CODING_AGENT_DIR"]
    if type(override) is not str or not override or override.strip() != override or _has_control_or_nul(override):
        raise ParityInstallError("PI_CODING_AGENT_DIR environment variable is invalid")
    candidate = _validate_abs_clean_path(
        override,
        "PI_CODING_AGENT_DIR",
        allow_tilde_home=clean_home,
    )
    return _safe_resolve(candidate, "PI_CODING_AGENT_DIR")


def _pi_update(root: Path, home: Path) -> tuple[Path, bytes | None, bytes | None]:
    clean_root = _validate_abs_clean_path(root, "root")
    clean_home = _validate_abs_clean_path(home, "home")
    path = _destination(_pi_home(clean_home) / "settings.json", clean_home)
    raw = _read(path)
    settings = _json_object(raw, path)
    extensions = settings.get("extensions", [])
    if type(extensions) is not list or any(type(entry) is not str for entry in extensions):
        raise ParityInstallError(f"invalid Pi extensions list in {path}")
    known = set()
    for entry in extensions:
        if _has_control_or_nul(entry):
            raise ParityInstallError(f"invalid Pi extension entry in {path}")
        candidate = Path(entry.replace("~/", str(clean_home) + "/", 1)) if entry.startswith("~/") else Path(entry)
        known.add(_safe_resolve(path.parent / candidate, "Pi extension"))
    extensions_dir = path.parent / "extensions"
    try:
        ext_is_dir = extensions_dir.is_dir()
    except (OSError, RuntimeError):
        raise ParityInstallError(f"cannot inspect Pi extensions directory: {extensions_dir}") from None
    if ext_is_dir:
        try:
            items = list(extensions_dir.iterdir())
        except OSError as exc:
            raise ParityInstallError(f"cannot list Pi extensions directory {extensions_dir}: {exc}") from None
        for item in items:
            try:
                is_dir = item.is_dir()
            except (OSError, RuntimeError):
                raise ParityInstallError(f"cannot inspect Pi extension entry: {item}") from None
            known.add(_safe_resolve(item / "index.mjs" if is_dir else item, "Pi extension"))
    additions = [
        str(clean_root / f"pi-extensions/{name}/index.mjs")
        for name in PI_EXTENSIONS
        if _safe_resolve(clean_root / f"pi-extensions/{name}/index.mjs", "ADE Pi extension") not in known
    ]
    if additions:
        settings["extensions"] = [*extensions, *additions]
    return path, raw, _json_bytes(settings) if additions else None


def _write_config(path: Path, old: bytes | None, new: bytes, *, home: Path | None = None) -> None:
    if old is not None and type(old) is not bytes:
        raise ParityInstallError("invalid previous settings payload")
    if type(new) is not bytes or len(new) > MAX_CONFIG_BYTES:
        raise ParityInstallError("invalid settings payload size")
    clean_path = _validate_abs_clean_path(path, "settings path")
    if not clean_path.name or clean_path.name in (".", "..") or "/" in clean_path.name:
        raise ParityInstallError(f"invalid settings path: {clean_path}")
    strict_from = None
    if home is not None:
        clean_path = _destination(clean_path, home)
        strict_from = _safe_resolve(_validate_abs_clean_path(home, "home"), "home")

    dir_fd = _open_dir_fd(clean_path.parent, create=True, mode=0o700, strict_from=strict_from)
    if dir_fd is None:
        raise ParityInstallError(f"cannot open parent directory for {clean_path}")
    temp_name: str | None = None
    fd: int | None = None
    try:
        dir_fd_stat = os.fstat(dir_fd)
        parent_stat = os.lstat(clean_path.parent)
        if (dir_fd_stat.st_dev, dir_fd_stat.st_ino) != (parent_stat.st_dev, parent_stat.st_ino):
            raise ParityInstallError(f"parent directory changed during provisioning at {clean_path}")
        fd, temp_path = tempfile.mkstemp(prefix=f".{clean_path.name}.", dir=clean_path.parent)
        temp_name = os.path.basename(temp_path)
        temp_fd_stat = os.fstat(fd)
        temp_dir_stat = os.lstat(temp_name, dir_fd=dir_fd)
        if (
            not stat.S_ISREG(temp_fd_stat.st_mode)
            or not stat.S_ISREG(temp_dir_stat.st_mode)
            or (temp_fd_stat.st_dev, temp_fd_stat.st_ino) != (temp_dir_stat.st_dev, temp_dir_stat.st_ino)
            or temp_fd_stat.st_uid != os.getuid()
        ):
            raise ParityInstallError(f"temporary file verification failed at {clean_path}")

        view = memoryview(new)
        written = 0
        while written < len(new):
            n_bytes = os.write(fd, view[written:])
            if n_bytes <= 0:
                raise ParityInstallError(f"short write while updating {clean_path}")
            written += n_bytes
        os.fchmod(fd, 0o600)
        os.fsync(fd)
        os.close(fd)
        fd = None

        post_temp_stat = os.lstat(temp_name, dir_fd=dir_fd)
        if (
            not stat.S_ISREG(post_temp_stat.st_mode)
            or (post_temp_stat.st_dev, post_temp_stat.st_ino) != (temp_fd_stat.st_dev, temp_fd_stat.st_ino)
            or post_temp_stat.st_uid != os.getuid()
        ):
            raise ParityInstallError(f"temporary file changed during provisioning at {clean_path}")

        if _read_at(dir_fd, clean_path.name, clean_path) != old:
            raise ParityInstallError(f"settings changed during provisioning at {clean_path}; rerun")
        if old is None:
            try:
                os.link(temp_name, clean_path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            except FileExistsError:
                raise ParityInstallError(f"settings changed during provisioning at {clean_path}; rerun") from None
            os.unlink(temp_name, dir_fd=dir_fd)
            temp_name = None
        else:
            os.replace(temp_name, clean_path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            temp_name = None
        _fsync_dir(dir_fd)
    except ParityInstallError:
        raise
    except (OSError, RuntimeError) as exc:
        raise ParityInstallError(f"failed to update settings at {clean_path}: {exc}") from None
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if temp_name is not None:
            try:
                os.unlink(temp_name, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)


def provision(root: Path, home: Path, prefix: Path, instructions: Path, account_ids: list[str], *,
              apply: bool = False) -> dict:
    """Plan first, then apply only the user-owned links and baseline hook changes."""
    clean_root = _safe_resolve(_validate_abs_clean_path(root, "root"), "root")
    clean_home = _safe_resolve(_validate_abs_clean_path(home, "home"), "home")
    clean_prefix = _validate_abs_clean_path(prefix, "prefix")
    clean_instructions = _validate_abs_clean_path(instructions, "instructions")

    links = {clean_home / name: clean_instructions for name in ("AGENTS.md", "CLAUDE.md", ".claude/CLAUDE.md")}
    codex_instructions = clean_home / ".codex/AGENTS.md"
    try:
        codex_inst_exists = os.path.lexists(codex_instructions)
    except (OSError, RuntimeError):
        raise ParityInstallError(f"cannot inspect {codex_instructions}") from None
    if not codex_inst_exists:
        links[codex_instructions] = clean_instructions
    hooks = _selected_claude_hooks(clean_root, clean_home)
    for path, target in _claude_hook_files(hooks, clean_home, clean_root).items():
        if path.is_relative_to(clean_home / ".claude/hooks"):
            links[path] = target
    # Codex's secret-read gate uses the same link as the Claude baseline.
    links[clean_home / ".claude/hooks/handoff-tools"] = clean_root / "claude/hooks/handoff-tools"
    for name in ("adversary", "backend", "fable-deep", "ux"):
        links[clean_home / f".claude/agents/{name}.md"] = clean_root / f"claude/agents/{name}.md"
    # Codex and Pi share .agents/skills. Additional links can shadow that copy.
    for client in (".agents", ".claude"):
        for skill in SKILLS:
            links[clean_home / client / "skills" / skill] = clean_root / "skills" / skill
    for name in REPO_TOOLS:
        links[clean_prefix / name] = clean_root / "bin" / name
    if (clean_root / "bin/ade-host-parity").is_file():
        links[clean_prefix / "ade-host-parity"] = clean_root / "bin/ade-host-parity"
    for name in SITE_TOOLS:
        links[clean_prefix / name] = clean_instructions.parent / "bin" / name
    for alias, native, product in (("gsed", "sed", "GNU sed"), ("gdate", "date", "GNU coreutils")):
        wanted = _gnu_tool(alias, native, product)
        if wanted.name != alias:
            links[clean_prefix / alias] = wanted
    planned_links = {}
    for dest, target in links.items():
        path = _destination(dest, clean_home)
        if _new_link(path, target):
            planned_links[path] = target

    settings_path = _destination(clean_home / ".claude/settings.json", clean_home)
    old = _read(settings_path)
    current = _json_object(old, settings_path)
    if current.get("disableAllHooks") is True:
        raise ParityInstallError(f"Claude hooks are disabled in {settings_path}")
    installed_hooks = current.get("hooks", {})
    if type(installed_hooks) is not dict:
        raise ParityInstallError(f"expected Claude hooks object at {settings_path}")
    for event in installed_hooks:
        _groups(installed_hooks, event)
    matcher_upgraded = _upgrade_archive_matcher(installed_hooks, hooks, clean_home)
    needs_claude = not _hooks_present(installed_hooks, hooks, clean_home) or matcher_upgraded
    codex_update = _codex_update(clean_root, clean_home)
    pi_update = _pi_update(clean_root, clean_home)

    selected = []
    if account_ids:
        try:
            loaded_accounts = accounts.load_accounts(clean_root / "config/claude-accounts.toml", clean_home)
        except (OSError, ValueError, RuntimeError) as exc:
            raise ParityInstallError(f"cannot load Claude accounts config: {exc}") from None
        indexed = {account.id: account for account in loaded_accounts}
        for name in dict.fromkeys(account_ids):
            if name not in indexed:
                raise ParityInstallError(f"unknown configured Claude account {name!r}")
            account = indexed[name]
            directory = _validate_abs_clean_path(account.config_dir, "Claude account directory")
            if not _safe_resolve(directory, "Claude account directory").is_relative_to(clean_home):
                raise ParityInstallError(f"Claude account {name!r} must be inside the user home")
            if refusals := accounts._refusals(directory):
                raise ParityInstallError("; ".join(refusals))
            for label in (*accounts.REQUIRED_LINKS, *accounts.OPTIONAL_LINKS):
                path = directory / label
                expected = clean_home / ".claude" / label
                try:
                    exists = os.path.lexists(path)
                except (OSError, RuntimeError):
                    raise ParityInstallError(f"cannot inspect Claude account entry: {path}") from None
                if exists and (
                    not path.is_symlink()
                    or _safe_resolve(path, "Claude account entry") != _safe_resolve(expected, "default Claude entry")
                ):
                    raise ParityInstallError(f"refusing to replace an existing Claude account entry: {path}")
            selected.append(account)

    updates = [str(path) for path, _, new in (codex_update, pi_update) if new is not None]
    if needs_claude:
        updates.append(str(settings_path))
    profile_changes = []
    if apply:
        for path, target in planned_links.items():
            dir_fd = _open_dir_fd(path.parent, create=True, mode=0o700, strict_from=clean_home)
            if dir_fd is None:
                raise ParityInstallError(f"cannot create parent directory for {path}")
            try:
                try:
                    os.lstat(path.name, dir_fd=dir_fd)
                    raise ParityInstallError(f"refusing to replace an existing entry: {path}")
                except FileNotFoundError:
                    pass
                os.symlink(str(target), path.name, dir_fd=dir_fd)
                _fsync_dir(dir_fd)
            except ParityInstallError:
                raise
            except OSError as exc:
                raise ParityInstallError(f"cannot create link at {path}: {exc}") from None
            finally:
                os.close(dir_fd)
        if needs_claude:
            merged, _, _ = claude_settings.merge(current, {"hooks": hooks}, str(clean_home), roots=[clean_root])
            if not _hooks_present(merged.get("hooks", {}), hooks, clean_home):
                raise ParityInstallError("existing Claude hook matcher conflicts with the managed baseline")
            _write_config(settings_path, old, _json_bytes(merged), home=clean_home)
        for path, before, new in (codex_update, pi_update):
            if new is not None:
                _write_config(path, before, new, home=clean_home)
        for account in selected:
            try:
                prepared = accounts.prepare(account, clean_home)
            except (OSError, ValueError, RuntimeError) as exc:
                raise ParityInstallError(f"cannot prepare Claude account {account.id!r}: {exc}") from None
            profile_changes.extend(step for step in prepared
                                   if step.startswith(("created ", "linked ", "tightened ")))
    return {
        "id": "host-parity",
        "action": "applied" if apply else "planned",
        "links": [str(path) for path in planned_links],
        "settings": updates,
        "claude_accounts": [account.id for account in selected],
        "changed": apply and bool(planned_links or updates or profile_changes),
    }
