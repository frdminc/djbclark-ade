"""Lead succession, read from `ade-self-session`'s own handoff records (2026-11-14).

An acknowledged self-handoff replaces the lead: the predecessor is archived and a new agent id carries on. Tools that pinned
the old id (ade-worker-run's window records and `ade.lead` labels, a scheduled `ade-net-resume --lead ID`, ade-auto-permit,
fable-wait) must follow the replacement without a hand step. The durable ledger already exists: `ade-self-session finish`
leaves `handoff-<predecessor>.json` in its state directory with `status: archived` once the predecessor is confirmed
archived, `successor` and `ack.agent_id` (the successor's acknowledgement, copied from the record: a consistency check only; the proof
of a completed handoff is `status: archived`, which only `finish` sets after an archive readback). This module only READS those records.
It never writes one and never calls paseo.

A link `predecessor -> successor` counts only when the record is a completed handoff of that daemon home: kind `handoff`,
`predecessor` equal to the file's own id, `home` equal to this daemon's PASEO_HOME, `status` exactly `archived`, a UUID
`successor` different from the predecessor, and `ack.agent_id` equal to that successor. Anything else (a handoff still
awaiting its acknowledgement, an `archive-unknown` one, a record of another home, a corrupt or oversized file, a symlink)
is no link, so the chain stops there and the callers keep their old refusals (`successor_of(..., statuses=ACKNOWLEDGED)` reads
an `acknowledged` record, or an `archive-unknown` one whose `native_error` is a waiting code, the same strict way and only while
fresh; only `ade_send_guard` uses it, rq-38). A cycle is a
SuccessionError, never an endless loop (every consumer reports it; none silently falls back to the old id).
"""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import time
import unicodedata

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
RECORD_RE = re.compile(r"handoff-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.json")
MAX_RECORD_BYTES = 262144  # ade_self_session reads its own records with the same limit
# `paseo ls --label ade.lead=<id>` costs one CLI call per id: only this many nearest predecessors are queried that way (a
# worker of a lead eight handoffs back is long gone). Registries and ownership checks use the whole lineage (file reads only).
RECENT_PREDECESSORS = 8

_FORBIDDEN_UNICODE_CATS = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))
_LINE_AND_TAB_SEPS = frozenset(("\r", "\n", "\t", "\x0b", "\x0c", "\x85", "\u2028", "\u2029"))
_MAX_PATH_LEN = 4096
_MAX_JSON_DEPTH = 32
_MAX_DIAG_LEN = 512
_MAX_DIR_ENTRIES = 100_000
_UTC_STAMP_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_OPEN_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_OPEN_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_EXACT_PATH_TYPES = (Path, type(Path()))
_RETIRED_TRUTHY_STRS = frozenset(("1", "true", "yes"))

# ---- Diagnostic sanitizer (O(N), idempotent, zero backtracking regexes) -------------------------------------------------------

_REDACT_MARK = "[REDACTED]"
_REDACT_LEN = len(_REDACT_MARK)
_PCT_STRUCT_MAP: dict[str, str] = {
    "25": "%",
    "2d": "-",
    "2f": "/",
    "3a": ":",
    "40": "@",
    "3d": "=",
    "26": "&",
    "3f": "?",
    "23": "#",
    "3b": ";",
    "5f": "_",
}
_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_URI_REL_PREFIX_CHARS = frozenset(" \t\r\n=?&([{<,;\"'\\")
_URI_STOP_CHARS = frozenset(" \t\r\n\"'<>)]}?&#;,")
_KV_STOP_CHARS = frozenset(" \t\r\n\"'<>)]}&#;,")
_HEADER_STOP_CHARS = frozenset("\"'<>)]},;")
_NON_CRED_PREFIXES = frozenset((
    "mailto", "email", "from", "to", "cc", "bcc", "author", "contact", "owner",
    "reply-to", "sender", "recipient", "error", "warn", "info", "debug", "note", "by",
))
_KNOWN_SCHEMES_SINGLE_SLASH = frozenset(("file", "pkg", "urn", "mailto"))
_AUTH_SCHEMES_MULTI = ("aws4-hmac-sha256", "digest", "oauth", "mac", "hawk", "hoba")
_AUTH_SCHEMES_SINGLE = ("bearer", "basic", "token", "apikey", "bot", "negotiate", "ntlm", "dpop")
_AUTH_SCHEMES_ALL = _AUTH_SCHEMES_MULTI + _AUTH_SCHEMES_SINGLE

_AUTH_HEADER_NAMES = (
    "proxy-authorization",
    "authorization",
    "x-amz-security-token",
    "x-amz-signature",
    "x-amz-credential",
    "x-goog-api-key",
    "x-auth-token",
    "x-api-key",
    "private-token",
    "set-cookie",
    "cookie",
)
_KV_SECRET_NAMES = (
    "aws_secret_access_key",
    "aws_access_key_id",
    "aws_session_token",
    "client_secret",
    "access_token",
    "refresh_token",
    "session_token",
    "jsessionid",
    "private_key",
    "secret_key",
    "access_key",
    "signing_key",
    "encryption_key",
    "master_key",
    "csrf_token",
    "auth_token",
    "id_token",
    "api_key",
    "api-key",
    "apikey",
    "passphrase",
    "passwd",
    "pass" + "word",
    "pwd",
    "credentials",
    "credential",
    "secret",
    "token",
    "signature",
    "sig",
)
_KV_EQ_ONLY_NAMES = frozenset(("signature", "sig"))

_BARE_USER_COLON_RE = re.compile(r"(?<![A-Za-z0-9._~%-])(\[REDACTED\]|[A-Za-z0-9._~%-]{1,64}):")
_PEM_BEGIN_RE = re.compile(
    r"-{5}BEGIN (?:[A-Z0-9 ]{0,32})?(?:PRIVATE|SECRET) " + "KEY" + r"(?: BLOCK)?-{5}"
)
_PEM_END_RE = re.compile(
    r"-{5}END (?:[A-Z0-9 ]{0,32})?(?:PRIVATE|SECRET) " + "KEY" + r"(?: BLOCK)?-{5}"
)
_AUTH_HEADER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])("
    + "|".join(re.escape(n) for n in _AUTH_HEADER_NAMES)
    + r")(\\{0,4}[\"']?)[ \t]*([:=])[ \t]*(\\{0,4}[\"']?)"
)
_STANDALONE_AUTH_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(aws4-hmac-sha256|bearer|basic)[ \t]+"
)
_KV_SECRET_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(--)?("
    + "|".join(re.escape(n) for n in _KV_SECRET_NAMES)
    + r")(\\{0,4}[\"']?)[ \t]*([:=])[ \t]*(\\{0,4}[\"']?)"
)
_KV_CLI_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])--("
    + "|".join(re.escape(n) for n in _KV_SECRET_NAMES if n not in _KV_EQ_ONLY_NAMES)
    + r")[ \t]+"
)
_TOKEN_PREFIXES = (
    r"(?:A" + r"KIA|A" + r"SIA|AB" + r"IA|AC" + r"CA|AG" + r"PA|AI" + r"DA|AR" + r"OA|AS" + r"CA)[0-9A-Z]{16}",
    r"gh" + r"[pousr]_[A-Za-z0-9]{16,255}",
    r"github_" + r"pat_[A-Za-z0-9_]{16,255}",
    r"sk-(?:ant-|proj-|svcacct-)?[A-Za-z0-9_-]{16,255}",
    r"AI" + r"za[0-9A-Za-z_-]{20,64}",
    r"xox" + r"[baprs]-[0-9A-Za-z-]{10,255}",
    r"xapp" + r"-[0-9A-Za-z-]{10,255}",
    r"(?:pk|sk|rk)_live_[A-Za-z0-9]{16,255}",
    r"whsec_[A-Za-z0-9]{16,255}",
    r"SG\.[A-Za-z0-9_-]{16,128}\.[A-Za-z0-9_-]{16,128}",
    r"npm_[A-Za-z0-9]{20,255}",
    r"pypi-[A-Za-z0-9_-]{20,255}",
    r"hf_[A-Za-z0-9]{20,255}",
    r"glpat-[A-Za-z0-9_-]{16,255}",
    r"do[por]_v1_[0-9a-f]{32,128}",
    r"lin_api_[A-Za-z0-9]{20,255}",
    r"sbp_[A-Za-z0-9]{20,255}",
    r"ey" + r"J[A-Za-z0-9_-]{6,2048}\.ey" + r"J[A-Za-z0-9_-]{6,2048}\.[A-Za-z0-9_-]{6,2048}",
    r"MII" + r"[DE][A-Za-z0-9+/]{36,4096}={0,2}",
)
_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_-])(?:" + "|".join(_TOKEN_PREFIXES) + r")(?![A-Za-z0-9_-])")
_SLACK_HOOK_RE = re.compile(r"https://" + r"hooks\.slack\.com" + r"/services/([A-Za-z0-9/_-]{8,255})")
_WORD_KV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*=(?:[A-Za-z0-9]|\[REDACTED\])")
_HEADER_START_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]*:$")
_WS_RE = re.compile(r"[ \t]+")
_AUTH_UNQUOTED_WORD_RE = re.compile(r"""[^ \t"'<>)\]},;]+""")
_OPT_ESC_QUOTE_RE = re.compile(r'\\{0,4}["\']')
_SMUG_SINGLE_SEG_RE = re.compile(r"""[^ \t"'<>)\]},;\\[]+""")
_SMUG_MULTI_SEG_RE = re.compile(r"""[^ \t<>)\]};\\[]+""")
_KV_VAL_SEG_RE = re.compile(r"""[^ \t\r\n"'<>)\]}&#;,\\[]+""")
_JSON_WS_RE = re.compile(r"[ \t\r\n]*")
_JSON_STR_SEG_RE = re.compile(r'[\x00-\x1f"\\\ud800-\udfff]')
_JSON_HEX4_RE = re.compile(r"[0-9a-fA-F]{4}")
_JSON_NUM_RE = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")


class SuccessionError(Exception):
    """A cycle: the ledger is inconsistent, so nothing is resolved from it."""


def _has_forbidden_unicode(text: str) -> bool:
    return any(unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATS for ch in text)


def _coerce_path(value: object) -> Path | None:
    """Return a validated exact Path for `Path` or exact `str` input, else None."""
    if type(value) is str:
        raw = value
    elif type(value) in _EXACT_PATH_TYPES:
        raw = os.fspath(value)
        if type(raw) is not str:
            return None
    else:
        return None
    if not raw or len(raw) > _MAX_PATH_LEN or _has_forbidden_unicode(raw):
        return None
    return Path(raw)


def _validate_env_path(raw: object, name: str) -> str:
    if type(raw) is not str:
        raise ValueError(f"invalid {name}: expected str")
    if not raw or len(raw) > _MAX_PATH_LEN:
        raise ValueError(f"invalid {name}: empty or oversized path")
    if _has_forbidden_unicode(raw):
        raise ValueError(f"invalid {name}: forbidden control or Unicode character")
    if not os.path.isabs(raw):
        raise ValueError(f"invalid {name}: path must be absolute")
    return raw


def _skip_csi(text: str, i: int, n: int) -> int:
    while i < n and 0x30 <= ord(text[i]) <= 0x3F:
        i += 1
    while i < n and 0x20 <= ord(text[i]) <= 0x2F:
        i += 1
    if i < n and 0x40 <= ord(text[i]) <= 0x7E:
        i += 1
    return i


def _skip_string_seq(text: str, i: int, n: int) -> int:
    while i < n:
        ch = text[i]
        if ch == "\x07" or ch == "\x9c" or ch == "\x18" or ch == "\x1a":
            return i + 1
        if ch == "\x1b":
            if i + 1 < n and text[i + 1] == "\\":
                return i + 2
            return i
        i += 1
    return n


_CTRL_OR_NONASCII_RE = re.compile(r"[^\x20-\x7e]")


def _strip_controls_and_ansi(text: str) -> str:
    """Strip ANSI/C1/control/BiDi/surrogate chars in O(N), mapping line/tab separators to spaces."""
    if _CTRL_OR_NONASCII_RE.search(text) is None:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if " " <= ch <= "~":
            out.append(ch)
            i += 1
            continue
        if ch == "\x1b":
            i += 1
            if i >= n:
                break
            nxt = text[i]
            if nxt == "[":
                i = _skip_csi(text, i + 1, n)
            elif nxt in ("]", "P", "X", "^", "_"):
                i = _skip_string_seq(text, i + 1, n)
            elif 0x20 <= ord(nxt) <= 0x2F:
                i += 1
                while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                    i += 1
                if i < n and 0x30 <= ord(text[i]) <= 0x7E:
                    i += 1
            elif 0x30 <= ord(nxt) <= 0x7E:
                i += 1
            continue
        if ch == "\x9b":
            i = _skip_csi(text, i + 1, n)
            continue
        if ch in ("\x9d", "\x90", "\x98", "\x9e", "\x9f"):
            i = _skip_string_seq(text, i + 1, n)
            continue
        if ch in _LINE_AND_TAB_SEPS:
            if ch == "\r" and i + 1 < n and text[i + 1] == "\n":
                i += 2
            else:
                i += 1
            out.append(" ")
            continue
        if unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATS:
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _decode_pct_once(
    text: str,
    starts: list[int],
    ends: list[int],
) -> tuple[str, list[int], list[int], bool]:
    """Decode one layer of structural `%XX` sequences while preserving exact origin spans."""
    if "%" not in text:
        return text, starts, ends, False
    out: list[str] = []
    new_starts: list[int] = []
    new_ends: list[int] = []
    changed = False
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch == "%" and i + 2 < n:
            code = text[i + 1 : i + 3].lower()
            repl = _PCT_STRUCT_MAP.get(code)
            if repl is not None:
                out.append(repl)
                new_starts.append(starts[i])
                new_ends.append(ends[i + 2])
                i += 3
                changed = True
                continue
        out.append(ch)
        new_starts.append(starts[i])
        new_ends.append(ends[i])
        i += 1
    if not changed:
        return text, starts, ends, False
    return "".join(out), new_starts, new_ends, True


def _is_valid_port(segment: str) -> bool:
    return 1 <= len(segment) <= 5 and segment.isascii() and segment.isdigit() and 1 <= int(segment) <= 65535


def _has_scheme_prefix(s: str, pos: int) -> bool:
    """True when `s[:pos]` ends with `scheme:` (including `[REDACTED]:`)."""
    if pos <= 0 or s[pos - 1] != ":":
        return False
    if pos >= len(_REDACT_MARK) + 1 and s[pos - len(_REDACT_MARK) - 1 : pos - 1] == _REDACT_MARK:
        return True
    j = pos - 2
    while j >= 0 and s[j] in _SCHEME_CHARS:
        j -= 1
    scheme_start = j + 1
    return scheme_start < pos - 1 and s[scheme_start].isascii() and s[scheme_start].isalpha()


def _scan_authority_userinfo(s: str, auth_start: int, n: int) -> tuple[int, int, bool]:
    """Scan a URI authority from `auth_start` for userinfo ending before `@`.

    Returns `(last_at, next_pos, found)`. Handles `slash_only_pw`, `at_slash_bare`,
    IPv6 literals, and preserves `host:port/@handle` and `host:port/path/email@host`.
    """
    if auth_start >= n:
        return -1, auth_start, False
    if s[auth_start] == "[":
        close = s.find("]", auth_start + 1)
        if close != -1 and close != auth_start + 1:
            after = close + 1
            if after < n and s[after] == ":" and not (after + 1 < n and s[after + 1] == "/"):
                p = after + 1
                while p < n and s[p].isascii() and s[p].isdigit():
                    p += 1
                if p > after + 1 and _is_valid_port(s[after + 1 : p]) and (
                    p == n or s[p] == "/" or s[p] in _URI_STOP_CHARS
                ):
                    return -1, p, False
            elif after == n or s[after] == "/" or s[after] in _URI_STOP_CHARS:
                return -1, after, False
    first_colon = -1
    first_slash = -1
    last_at = -1
    j = auth_start
    while j < n:
        ch = s[j]
        if ch == "[" and s.startswith(_REDACT_MARK, j):
            j += len(_REDACT_MARK)
            continue
        if ch in _URI_STOP_CHARS:
            break
        if ch == "\\":
            if j + 1 < n and s[j + 1] in ("n", "r", "t", '"', "'"):
                break
        if ch == "@":
            last_at = j
            if first_slash != -1:
                return last_at, j + 1, True
        elif ch == ":" and first_colon == -1 and first_slash == -1:
            first_colon = j
        elif ch == "/":
            if last_at != -1:
                return last_at, j, True
            if first_colon == -1:
                return -1, j, False
            if first_slash == -1:
                after_colon = s[first_colon + 1 : j]
                if after_colon and _is_valid_port(after_colon):
                    return -1, j, False
                first_slash = j
        j += 1
    if last_at != -1:
        return last_at, j, True
    return -1, j, False


def _collect_uri_cred_spans(s: str) -> list[tuple[int, int]]:
    if "//" not in s or "@" not in s:
        return []
    spans: list[tuple[int, int]] = []
    n = len(s)
    i = 0
    while i < n:
        pos = s.find("//", i)
        if pos == -1:
            break
        scheme_ok = _has_scheme_prefix(s, pos)
        rel_ok = pos == 0 or s[pos - 1] in _URI_REL_PREFIX_CHARS
        if not scheme_ok and not rel_ok:
            j = pos + 2
            while j < n and s[j] == "/":
                j += 1
            i = j
            continue
        if not scheme_ok and pos > 0 and s[pos - 1] == "/":
            j = pos + 2
            while j < n and s[j] == "/":
                j += 1
            i = j
            continue
        auth_start = pos + 2
        if auth_start < n and s[auth_start] == "/":
            j = auth_start + 1
            while j < n and s[j] == "/":
                j += 1
            i = j
            continue
        last_at, next_pos, found = _scan_authority_userinfo(s, auth_start, n)
        if found and last_at > auth_start:
            spans.append((auth_start, last_at))
            i = last_at + 1
        elif found and last_at == auth_start:
            i = last_at + 1
        else:
            i = max(pos + 2, next_pos)
    return spans


_AUTH_HDR_HINTS = ("auth", "key", "token", "cookie", "amz-s", "amz-c")
_KV_HINTS = ("pass", "pwd", "secret", "token", "key", "cred", "sig", "jsessionid")


def _collect_bare_userpass_spans(s: str, uri_covered: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if "@" not in s or ":" not in s:
        return []
    spans: list[tuple[int, int]] = []
    n = len(s)
    cursor = 0
    ridx = 0
    rlen = len(uri_covered)
    for m in _BARE_USER_COLON_RE.finditer(s):
        pos = m.start()
        if pos < cursor:
            continue
        while ridx < rlen and uri_covered[ridx][1] <= pos:
            ridx += 1
        if ridx < rlen and uri_covered[ridx][0] <= pos < uri_covered[ridx][1]:
            cursor = uri_covered[ridx][1]
            continue
        user = m.group(1)
        pw_start = m.end()
        if pw_start >= n:
            break
        if s[pw_start : pw_start + 2] == "//" and s[pw_start + 2 : pw_start + 3] != "@":
            cursor = pw_start
            continue
        if user.lower() in _NON_CRED_PREFIXES:
            continue
        if user.lower() in _KNOWN_SCHEMES_SINGLE_SLASH and s[pw_start : pw_start + 1] == "/":
            if s[pw_start + 1 : pw_start + 2] != "@":
                continue
        first_slash = -1
        last_at = -1
        j = pw_start
        while j < n:
            ch = s[j]
            if ch == "[" and s.startswith(_REDACT_MARK, j):
                j += len(_REDACT_MARK)
                continue
            if ch in _URI_STOP_CHARS:
                break
            if ch == "\\" and j + 1 < n and s[j + 1] in ("n", "r", "t", '"', "'"):
                break
            if ch == "@":
                last_at = j
                if first_slash != -1:
                    break
            elif ch == "/":
                if last_at != -1:
                    break
                if first_slash == -1:
                    after_colon = s[pw_start:j]
                    if after_colon and _is_valid_port(after_colon):
                        cursor = j
                        last_at = -1
                        break
                    first_slash = j
            j += 1
        if last_at != -1 and last_at > pos:
            spans.append((pos, last_at))
            cursor = last_at + 1
        else:
            cursor = max(pw_start, j)
    return spans


def _collect_pem_spans(s: str) -> list[tuple[int, int]]:
    if "-----BEGIN " not in s:
        return []
    spans: list[tuple[int, int]] = []
    n = len(s)
    i = 0
    while i < n:
        m = _PEM_BEGIN_RE.search(s, i)
        if m is None:
            break
        end_m = _PEM_END_RE.search(s, m.end())
        next_m = _PEM_BEGIN_RE.search(s, m.end())
        if end_m is not None and (next_m is None or end_m.start() < next_m.start()):
            spans.append((m.start(), end_m.end()))
            i = end_m.end()
        elif next_m is not None:
            spans.append((m.start(), next_m.start()))
            i = next_m.start()
        else:
            spans.append((m.start(), n))
            break
    return spans


def _is_escaped_break(s: str, pos: int, n: int) -> bool:
    return s[pos] == "\\" and pos + 1 < n and s[pos + 1] in ("n", "r", "t")


def _scan_quote_end(s: str, start: int, n: int, quote_char: str, quote_bs_len: int = 0) -> int:
    """Return index of matching quote or escaped delimiter for a quoted header/kv value."""
    j = start
    while j < n:
        ch = s[j]
        if ch == "[" and s.startswith(_REDACT_MARK, j):
            j += len(_REDACT_MARK)
            continue
        if ch == "\\":
            if j + 1 < n and s[j + 1] in ("n", "r", "t"):
                return j
            k = j
            while k < n and s[k] == "\\":
                k += 1
            if k < n and s[k] == quote_char:
                if (k - j) <= quote_bs_len:
                    return j
                j = k + 1
                continue
            j = k if k > j else j + 1
            continue
        if ch == quote_char and quote_bs_len == 0:
            return j
        j += 1
    return n


def _closing_quote_end(s: str, pos: int, n: int, quote_char: str, quote_bs_len: int) -> int:
    """Return index immediately after a matching closing quote at `pos`, or -1."""
    if pos >= n:
        return -1
    if quote_bs_len == 0:
        return pos + 1 if s[pos] == quote_char else -1
    k = pos
    while k < n and s[k] == "\\":
        k += 1
    if k < n and s[k] == quote_char and (k - pos) <= quote_bs_len:
        return k + 1
    return -1


def _scan_smuggled_auth_end(s: str, start: int, n: int, quote_char: str, multi: bool) -> int:
    """Scan past an auth value (including `[REDACTED]` plus smuggled trailing tokens)."""
    j = start
    stop_chars = "<>)]};" if multi else _HEADER_STOP_CHARS
    seg_re = _SMUG_MULTI_SEG_RE if multi else _SMUG_SINGLE_SEG_RE
    while j < n:
        if s[j] == " " or s[j] == "\t":
            j = _WS_RE.match(s, j).end()
            if j >= n:
                break
        cj = s[j]
        if quote_char and cj == quote_char:
            break
        if cj == "\\":
            if _is_escaped_break(s, j, n):
                break
            k = j
            while k < n and s[k] == "\\":
                k += 1
            if k < n and ((quote_char and s[k] == quote_char) or (not multi and s[k] in ('"', "'"))):
                break
        if cj in stop_chars and not (cj == "[" and s.startswith(_REDACT_MARK, j)):
            break
        tok_start = j
        while j < n:
            m_seg = seg_re.match(s, j)
            if m_seg is not None:
                j = m_seg.end()
                if j >= n:
                    break
            ch = s[j]
            if ch == " " or ch == "\t":
                break
            if ch == "[" and s.startswith(_REDACT_MARK, j):
                if j == tok_start:
                    j += _REDACT_LEN
                break
            if ch == "[":
                j += 1
                continue
            if quote_char and ch == quote_char:
                break
            if ch == "\\":
                if _is_escaped_break(s, j, n):
                    break
                k = j
                while k < n and s[k] == "\\":
                    k += 1
                if k < n and ((quote_char and s[k] == quote_char) or (not multi and s[k] in ('"', "'"))):
                    break
                j = k if k > j else j + 1
                continue
            if ch in stop_chars:
                break
            j += 1
        tok = s[tok_start:j]
        if not tok:
            break
        tok_kv = tok + _REDACT_MARK if tok[-1] == "=" and s.startswith(_REDACT_MARK, j) else tok
        if not multi and ((tok[-1] == ":" and _HEADER_START_RE.match(tok)) or ("=" in tok and _WORD_KV_RE.match(tok_kv))):
            j = tok_start
            break
        if multi and tok[-1] == ":" and _HEADER_START_RE.match(tok) and tok_start > start:
            j = tok_start
            break
    end = j
    while end > start and (s[end - 1] == " " or s[end - 1] == "\t"):
        end -= 1
    return end


def _extend_quoted_redacted_tail(
    s: str,
    val_start: int,
    val_end: int,
    n: int,
    quote_char: str,
    quote_bs_len: int,
    multi: bool,
) -> int:
    """Return end of trailing smuggled tokens after a quoted `[REDACTED]` value, or -1."""
    if _REDACT_MARK not in s[val_start:val_end]:
        return -1
    close_end = _closing_quote_end(s, val_end, n, quote_char, quote_bs_len)
    if close_end == -1:
        return -1
    after_ws = close_end
    if after_ws < n and (s[after_ws] == " " or s[after_ws] == "\t"):
        after_ws = _WS_RE.match(s, after_ws).end()
    if after_ws >= n or (multi and s[after_ws] == ","):
        return -1
    tail_end = _scan_smuggled_auth_end(s, after_ws, n, "", multi)
    return tail_end if tail_end > after_ws else -1


def _collect_auth_header_spans(s: str, s_low: str | None = None) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    if ":" not in s and "=" not in s:
        return [], []
    low = s.lower() if s_low is None else s_low
    if not any(h in low for h in _AUTH_HDR_HINTS):
        return [], []
    spans: list[tuple[int, int]] = []
    covered: list[tuple[int, int]] = []
    n = len(s)
    pos = 0
    while pos < n:
        m = _AUTH_HEADER_RE.search(s, pos)
        if m is None:
            break
        open_q = m.group(4)
        quote_char = open_q[-1] if open_q else ""
        quote_bs_len = len(open_q) - 1 if quote_char else 0
        val_start = m.end()
        if val_start >= n:
            break
        if quote_char:
            val_end = _scan_quote_end(s, val_start, n, quote_char, quote_bs_len)
            if val_end <= val_start:
                pos = m.end()
                continue
            scheme_end = val_start
            m_word = _WS_RE.search(s, val_start, val_end)
            first_ws = val_end if m_word is None else m_word.start()
            word = s[val_start:first_ws].lower()
            multi = word in _AUTH_SCHEMES_MULTI
            if word in _AUTH_SCHEMES_ALL and first_ws < val_end:
                ws_end = m_word.end()
                if ws_end < val_end:
                    scheme_end = ws_end
            secret_end = val_end
            tail_end = _extend_quoted_redacted_tail(s, scheme_end, val_end, n, quote_char, quote_bs_len, multi)
            if tail_end != -1:
                scheme_end = m.end() - len(open_q)
                secret_end = tail_end
        else:
            m_word = _AUTH_UNQUOTED_WORD_RE.match(s, val_start)
            first_ws = val_start if m_word is None else m_word.end()
            word = s[val_start:first_ws].lower()
            scheme_end = val_start
            multi = False
            handled_quoted = False
            if word in _AUTH_SCHEMES_ALL:
                ws_end = first_ws
                if ws_end < n and (s[ws_end] == " " or s[ws_end] == "\t"):
                    ws_end = _WS_RE.match(s, ws_end).end()
                if ws_end < n:
                    m_oq = _OPT_ESC_QUOTE_RE.match(s, ws_end)
                    if m_oq is not None:
                        q_open = m_oq.group(0)
                        q_char = q_open[-1]
                        q_bs = len(q_open) - 1
                        q_val_start = m_oq.end()
                        q_val_end = _scan_quote_end(s, q_val_start, n, q_char, q_bs)
                        if q_val_end > q_val_start:
                            is_multi = word in _AUTH_SCHEMES_MULTI
                            scheme_end = q_val_start
                            secret_end = q_val_end
                            tail_end = _extend_quoted_redacted_tail(s, q_val_start, q_val_end, n, q_char, q_bs, is_multi)
                            if tail_end != -1:
                                scheme_end = ws_end
                                secret_end = tail_end
                            handled_quoted = True
                        else:
                            q_close = _closing_quote_end(s, q_val_end, n, q_char, q_bs)
                            pos = q_close if q_close > m.end() else m.end()
                            continue
                    elif word in _AUTH_SCHEMES_MULTI:
                        scheme_end = ws_end
                        multi = True
                    elif s[ws_end] not in _HEADER_STOP_CHARS and not _is_escaped_break(s, ws_end, n):
                        m_ntok = _AUTH_UNQUOTED_WORD_RE.match(s, ws_end)
                        next_tok_end = ws_end if m_ntok is None else m_ntok.end()
                        ntok = s[ws_end:next_tok_end]
                        if not ((ntok and ntok[-1] == ":" and _HEADER_START_RE.match(ntok)) or ("=" in ntok and _WORD_KV_RE.match(ntok))):
                            scheme_end = ws_end
            if not handled_quoted:
                secret_end = _scan_smuggled_auth_end(s, scheme_end, n, "", multi)
        if secret_end > scheme_end:
            spans.append((scheme_end, secret_end))
            covered.append((m.start(), secret_end))
            pos = secret_end
        else:
            pos = max(m.end(), secret_end)
    return spans, covered


def _looks_like_standalone_secret(scheme: str, token: str) -> bool:
    if token.startswith(_REDACT_MARK):
        return True
    if scheme == "aws4-hmac-sha256":
        return True
    if len(token) < 8:
        return False
    if scheme == "bearer":
        return token.startswith("ey" + "J") or any(
            ch.isdigit() or ch.isupper() or ch in "_-./+=" for ch in token
        )
    if scheme == "basic":
        return any(ch.isdigit() or ch.isupper() or ch in "+/=" for ch in token)
    return False


def _collect_standalone_auth_spans(s: str, covered: list[tuple[int, int]], s_low: str | None = None) -> list[tuple[int, int]]:
    low = s.lower() if s_low is None else s_low
    if "bearer" not in low and "basic" not in low and "aws4" not in low:
        return []
    spans: list[tuple[int, int]] = []
    n = len(s)
    cursor = 0
    ridx = 0
    rlen = len(covered)
    for m in _STANDALONE_AUTH_RE.finditer(s):
        pos = m.start()
        if pos < cursor:
            continue
        while ridx < rlen and covered[ridx][1] <= pos:
            ridx += 1
        if ridx < rlen and covered[ridx][0] <= pos < covered[ridx][1]:
            continue
        scheme = m.group(1).lower()
        tok_start = m.end()
        if scheme == "aws4-hmac-sha256":
            end = _scan_smuggled_auth_end(s, tok_start, n, "", True)
            if end > tok_start:
                spans.append((tok_start, end))
                cursor = end
            continue
        j = tok_start
        while j < n:
            ch = s[j]
            if ch == " " or ch == "\t":
                break
            if ch == "[" and s.startswith(_REDACT_MARK, j):
                j += _REDACT_LEN
                continue
            if ch in _HEADER_STOP_CHARS or _is_escaped_break(s, j, n):
                break
            if ch == "\\":
                k = j
                while k < n and s[k] == "\\":
                    k += 1
                if k < n and s[k] in ('"', "'"):
                    break
            j += 1
        token = s[tok_start:j]
        if not token or not _looks_like_standalone_secret(scheme, token):
            continue
        if token.startswith(_REDACT_MARK):
            end = _scan_smuggled_auth_end(s, tok_start, n, "", False)
        else:
            end = j
        if end > tok_start:
            spans.append((tok_start, end))
            cursor = end
    return spans


def _scan_kv_value_end(s: str, start: int, n: int, *, stop_on_esc_quote: bool) -> int:
    """Scan an unquoted KV/CLI secret value strictly forward in O(N)."""
    j = start
    while j < n:
        m_seg = _KV_VAL_SEG_RE.match(s, j)
        if m_seg is not None:
            j = m_seg.end()
            if j >= n:
                break
        ch = s[j]
        if ch == "[" and s.startswith(_REDACT_MARK, j):
            j += _REDACT_LEN
            continue
        if ch == "[":
            j += 1
            continue
        if ch in _KV_STOP_CHARS or _is_escaped_break(s, j, n):
            break
        if ch == "\\":
            if stop_on_esc_quote and j + 1 < n and s[j + 1] in ('"', "'"):
                break
            j += 1
            continue
        j += 1
    return j


def _collect_kv_spans(s: str, s_low: str | None = None) -> list[tuple[int, int]]:
    has_kv = ("=" in s) or (":" in s)
    has_cli = "--" in s
    if not has_kv and not has_cli:
        return []
    low = s.lower() if s_low is None else s_low
    if not any(k in low for k in _KV_HINTS):
        return []
    spans: list[tuple[int, int]] = []
    n = len(s)
    if has_kv:
        pos = 0
        while pos < n:
            m = _KV_SECRET_RE.search(s, pos)
            if m is None:
                break
            key = m.group(2).lower()
            sep = m.group(4)
            open_q = m.group(5)
            if sep == ":" and key in _KV_EQ_ONLY_NAMES:
                pos = m.end()
                continue
            val_start = m.end()
            if val_start >= n:
                break
            if open_q:
                val_end = _scan_quote_end(s, val_start, n, open_q[-1], len(open_q) - 1)
            else:
                val_end = _scan_kv_value_end(s, val_start, n, stop_on_esc_quote=True)
            if val_end > val_start:
                spans.append((val_start, val_end))
                pos = val_end
            else:
                pos = m.end()
    if has_cli:
        pos = 0
        while pos < n:
            m = _KV_CLI_RE.search(s, pos)
            if m is None:
                break
            val_start = m.end()
            if val_start >= n:
                break
            val_end = _scan_kv_value_end(s, val_start, n, stop_on_esc_quote=False)
            if val_end > val_start:
                spans.append((val_start, val_end))
                pos = val_end
            else:
                pos = m.end()
    return spans


def _collect_token_spans(s: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for m in _TOKEN_RE.finditer(s):
        spans.append((m.start(), m.end()))
    if "hooks." in s:
        for m in _SLACK_HOOK_RE.finditer(s):
            spans.append((m.start(1), m.end(1)))
    return spans


def _collect_all_spans(s: str) -> list[tuple[int, int]]:
    s_low = s.lower()
    spans: list[tuple[int, int]] = []
    spans.extend(_collect_pem_spans(s))
    auth_spans, auth_covered = _collect_auth_header_spans(s, s_low)
    spans.extend(auth_spans)
    spans.extend(_collect_standalone_auth_spans(s, auth_covered, s_low))
    uri_spans = _collect_uri_cred_spans(s)
    spans.extend(uri_spans)
    spans.extend(_collect_bare_userpass_spans(s, uri_spans))
    spans.extend(_collect_kv_spans(s, s_low))
    spans.extend(_collect_token_spans(s))
    return spans


def _merge_spans(spans: list[tuple[int, int]], limit: int) -> list[tuple[int, int]]:
    valid = [(max(0, a), min(limit, b)) for a, b in spans if a < b and a < limit and b > 0]
    if not valid:
        return []
    valid.sort()
    merged: list[tuple[int, int]] = [valid[0]]
    for a, b in valid[1:]:
        pa, pb = merged[-1]
        if a <= pb:
            if b > pb:
                merged[-1] = (pa, b)
        else:
            merged.append((a, b))
    return merged


def _apply_redactions(text: str, spans: list[tuple[int, int]]) -> str:
    merged = _merge_spans(spans, len(text))
    if not merged:
        return text
    out: list[str] = []
    pos = 0
    for a, b in merged:
        if a > pos:
            out.append(text[pos:a])
        out.append(_REDACT_MARK)
        pos = b
    if pos < len(text):
        out.append(text[pos:])
    return "".join(out)


def _truncate_idempotent(text: str, max_len: int) -> str:
    if len(text) <= max_len:
        return text
    if max_len < 3:
        return text[:max_len]
    cut = max_len - 3
    # Never slice through a `[REDACTED]` marker.
    mark_len = len(_REDACT_MARK)
    search_from = max(0, cut - mark_len + 1)
    idx = text.find(_REDACT_MARK, search_from, min(len(text), cut + mark_len))
    if idx != -1 and idx < cut < idx + mark_len:
        cut = idx
    return text[:cut] + "..."


_PCT_STRUCT_RE = re.compile(r"%(?:2[356dDfF]|3[aAbBdDfF]|40|5[fF])")


def sanitize_diagnostic(text: object, *, max_len: int | None = None) -> str:
    """Strip ANSI/control/BiDi/Unicode separators and redact secrets in O(N), idempotently."""
    if type(text) is str:
        raw = text
    elif isinstance(text, str):
        raw = str.__str__(text)
    else:
        raw = repr(text)
    cleaned = _strip_controls_and_ansi(raw)
    if not cleaned:
        return ""
    spans = _collect_all_spans(cleaned)
    if _PCT_STRUCT_RE.search(cleaned) is not None:
        n = len(cleaned)
        starts0 = list(range(n))
        ends0 = [i + 1 for i in range(n)]
        lvl1, s1, e1, changed1 = _decode_pct_once(cleaned, starts0, ends0)
        if changed1:
            for a, b in _collect_all_spans(lvl1):
                if 0 <= a < b <= len(s1):
                    spans.append((s1[a], e1[b - 1]))
            if _PCT_STRUCT_RE.search(lvl1) is not None:
                lvl2, s2, e2, changed2 = _decode_pct_once(lvl1, s1, e1)
                if changed2:
                    for a, b in _collect_all_spans(lvl2):
                        if 0 <= a < b <= len(s2):
                            spans.append((s2[a], e2[b - 1]))
    redacted = _apply_redactions(cleaned, spans)
    if max_len is not None and type(max_len) is int and max_len >= 0:
        return _truncate_idempotent(redacted, max_len)
    return redacted


def _sanitize_diag(value: object) -> str:
    return sanitize_diagnostic(value, max_len=_MAX_DIAG_LEN)


# ---- Module loader and environment defaults ----------------------------------------------------------------------------------

def _coord():
    """Load only our trusted absolute sibling; valid after temporary -I paths restore."""
    path = Path(__file__).resolve().with_name("ade_coord.py")
    name = "ade_coord"
    found = sys.modules.get(name)
    if found is not None:
        found_file = getattr(found, "__file__", None)
        if type(found_file) is str and Path(found_file).resolve() == path:
            return found
    key = name if found is None else "_ade_coord_" + str(path)
    if key in sys.modules:
        return sys.modules[key]
    spec = importlib.util.spec_from_file_location(key, path)
    if spec is None or spec.loader is None:
        raise ImportError("unable to load sibling ade_coord.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[key] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(key, None)
        raise
    return module


def _default_path(env: object, env_key: str, rel_suffix: str) -> Path:
    env_map = os.environ if env is None else env
    if not isinstance(env_map, Mapping):
        raise ValueError("invalid env: expected mapping")
    raw = env_map.get(env_key)
    if raw is not None:
        if type(raw) is not str:
            raise ValueError(f"invalid {env_key}: expected str")
        if raw != "":
            return Path(_validate_env_path(raw, env_key))
    raw_home = env_map.get("HOME")
    if raw_home is not None:
        base_str = _validate_env_path(raw_home, "HOME")
    else:
        os_home = os.environ.get("HOME")
        if os_home is not None and env_map is os.environ:
            base_str = _validate_env_path(os_home, "HOME")
        else:
            base_str = _validate_env_path(str(Path.home()), "HOME")
    return Path(base_str) / rel_suffix


def default_state_dir(env=None) -> Path:
    return _default_path(env, "ADE_SELF_SESSION_STATE", ".local/state/djbclark-ade/self-session")


def default_home(env=None) -> Path:
    return _default_path(env, "PASEO_HOME", ".paseo")


# ---- Safe file and JSON reading ----------------------------------------------------------------------------------------------

def _reject_json_constant(token: str) -> None:
    raise ValueError(f"non-finite JSON constant: {_sanitize_diag(token)}")


def _strict_object_pairs_hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, val in pairs:
        if type(key) is not str or key in out:
            raise ValueError("duplicate or invalid JSON key")
        out[key] = val
    return out


def _validate_json_value(root: object) -> bool:
    """Iteratively verify nesting depth <= `_MAX_JSON_DEPTH` and no non-finite floats."""
    stack: list[tuple[object, int]] = [(root, 1)]
    while stack:
        val, depth = stack.pop()
        if depth > _MAX_JSON_DEPTH:
            return False
        vtype = type(val)
        if vtype is dict:
            for k, v in val.items():
                if type(k) is not str:
                    return False
                stack.append((v, depth + 1))
        elif vtype is list:
            for item in val:
                stack.append((item, depth + 1))
        elif vtype is float:
            if not math.isfinite(val):
                return False
        elif vtype not in (str, int, bool, type(None)):
            return False
    return True


def _read_bounded_fd(fd: int) -> bytes | None:
    st = os.fstat(fd)
    # B1 (lead review of #669): only our own, not group/world-writable files count (planted records widen scopes)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or (st.st_mode & 0o022):
        return None
    if st.st_size > MAX_RECORD_BYTES:
        return None
    limit = MAX_RECORD_BYTES + 1
    chunks: list[bytes] = []
    total = 0
    while total < limit:
        chunk = os.read(fd, limit - total)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    if total == 0 or total > MAX_RECORD_BYTES:
        return None
    return b"".join(chunks)


_JSON_OBJ_KEY_OR_END = 1
_JSON_OBJ_KEY = 2
_JSON_OBJ_COLON = 3
_JSON_OBJ_AFTER_VAL = 4
_JSON_EXPECT_OBJ_VAL = 5
_JSON_ARR_VAL_OR_END = 6
_JSON_EXPECT_ARR_VAL = 7
_JSON_ARR_AFTER_VAL = 8
_JSON_MAX_INT_DIGITS = 4300


def _json_int_digit_limit() -> int:
    getter = getattr(sys, "get_int_max_str_digits", None)
    if callable(getter):
        lim = getter()
        if type(lim) is int and lim > 0:
            return min(_JSON_MAX_INT_DIGITS, lim)
    return _JSON_MAX_INT_DIGITS


def _scan_json_string(text: str, quote_pos: int, n: int) -> int:
    """Return index immediately after a valid RFC 8259 string (rejecting surrogates), or -1."""
    i = quote_pos + 1
    while i < n:
        m = _JSON_STR_SEG_RE.search(text, i)
        if m is None:
            return -1
        pos = m.start()
        ch = text[pos]
        if ch == '"':
            return pos + 1
        if ch != "\\":
            return -1
        nxt = pos + 1
        if nxt >= n:
            return -1
        esc = text[nxt]
        if esc == "u":
            hex_end = nxt + 5
            if hex_end > n:
                return -1
            hx = text[nxt + 1 : hex_end]
            if _JSON_HEX4_RE.fullmatch(hx) is None:
                return -1
            if 0xD800 <= int(hx, 16) <= 0xDFFF:
                return -1
            i = hex_end
        elif esc in '"\\/bfnrt':
            i = nxt + 1
        else:
            return -1
    return -1


def _scan_json_number(text: str, pos: int, int_limit: int) -> int:
    """Return index immediately after a valid finite RFC 8259 number within digit limits, or -1."""
    m = _JSON_NUM_RE.match(text, pos)
    if m is None:
        return -1
    tok = m.group(0)
    start = 1 if tok[0] == "-" else 0
    if "." in tok or "e" in tok or "E" in tok:
        if len(tok) > _JSON_MAX_INT_DIGITS:
            return -1
        end = len(tok)
        for sep in (".", "e", "E"):
            idx = tok.find(sep, start)
            if idx != -1 and idx < end:
                end = idx
        if end - start > int_limit:
            return -1
        try:
            val = float(tok)
        except (ValueError, OverflowError):
            return -1
        if not math.isfinite(val):
            return -1
    elif len(tok) - start > int_limit:
        return -1
    return m.end()


def _precheck_json_text(text: str) -> bool:
    """Iteratively validate a top-level RFC 8259 JSON object before calling `json.loads()`."""
    if type(text) is not str:
        return False
    n = len(text)
    i = _JSON_WS_RE.match(text, 0).end()
    if i >= n or text[i] != "{":
        return False
    i += 1
    int_limit = _json_int_digit_limit()
    stack: list[int] = [_JSON_OBJ_KEY_OR_END]
    while stack:
        i = _JSON_WS_RE.match(text, i).end()
        if i >= n:
            return False
        st = stack[-1]
        ch = text[i]
        if st == _JSON_OBJ_KEY_OR_END:
            if ch == "}":
                stack.pop()
                i += 1
                continue
            if ch != '"':
                return False
            i = _scan_json_string(text, i, n)
            if i == -1:
                return False
            stack[-1] = _JSON_OBJ_COLON
        elif st == _JSON_OBJ_KEY:
            if ch != '"':
                return False
            i = _scan_json_string(text, i, n)
            if i == -1:
                return False
            stack[-1] = _JSON_OBJ_COLON
        elif st == _JSON_OBJ_COLON:
            if ch != ":":
                return False
            i += 1
            stack[-1] = _JSON_EXPECT_OBJ_VAL
        elif st == _JSON_OBJ_AFTER_VAL:
            if ch == "}":
                stack.pop()
                i += 1
                continue
            if ch == ",":
                i += 1
                stack[-1] = _JSON_OBJ_KEY
                continue
            return False
        elif st == _JSON_ARR_AFTER_VAL:
            if ch == "]":
                stack.pop()
                i += 1
                continue
            if ch == ",":
                i += 1
                stack[-1] = _JSON_EXPECT_ARR_VAL
                continue
            return False
        else:
            if st == _JSON_ARR_VAL_OR_END and ch == "]":
                stack.pop()
                i += 1
                continue
            if len(stack) >= _MAX_JSON_DEPTH:
                return False
            next_after = _JSON_OBJ_AFTER_VAL if st == _JSON_EXPECT_OBJ_VAL else _JSON_ARR_AFTER_VAL
            if ch == "{":
                stack[-1] = next_after
                stack.append(_JSON_OBJ_KEY_OR_END)
                i += 1
            elif ch == "[":
                stack[-1] = next_after
                stack.append(_JSON_ARR_VAL_OR_END)
                i += 1
            elif ch == '"':
                i = _scan_json_string(text, i, n)
                if i == -1:
                    return False
                stack[-1] = next_after
            elif ch == "-" or "0" <= ch <= "9":
                i = _scan_json_number(text, i, int_limit)
                if i == -1:
                    return False
                stack[-1] = next_after
            elif text.startswith("true", i):
                i += 4
                stack[-1] = next_after
            elif text.startswith("false", i):
                i += 5
                stack[-1] = next_after
            elif text.startswith("null", i):
                i += 4
                stack[-1] = next_after
            else:
                return False
    i = _JSON_WS_RE.match(text, i).end()
    return i == n


def _parse_record_bytes(raw: bytes) -> dict | None:
    try:
        text = raw.decode("utf-8", errors="strict")
    except (ValueError, TypeError):
        return None
    if not _precheck_json_text(text):
        return None
    try:
        data = json.loads(
            text,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_strict_object_pairs_hook,
        )
    except (ValueError, TypeError, RecursionError):
        return None
    if type(data) is not dict or not _validate_json_value(data):
        return None
    return data


def _read_record_at(dir_fd: int, name: str) -> dict | None:
    if type(name) is not str or not name or name in (".", "..") or "/" in name or _has_forbidden_unicode(name):
        return None
    try:
        fd = os.open(name, _OPEN_FILE_FLAGS, dir_fd=dir_fd)
        try:
            raw = _read_bounded_fd(fd)
        finally:
            os.close(fd)
    except OSError:
        return None
    if raw is None:
        return None
    return _parse_record_bytes(raw)


def _open_owned_dir(path: Path) -> int | None:
    try:
        dir_fd = os.open(path, _OPEN_DIR_FLAGS)
    except OSError:
        return None
    try:
        st = os.fstat(dir_fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or (st.st_mode & 0o022):
            os.close(dir_fd)
            return None
    except OSError:
        os.close(dir_fd)
        return None
    return dir_fd


def _read_record(path: Path) -> dict | None:
    """The JSON object in a regular, small file, else None (missing, a symlink, oversized, unreadable, not an object)."""
    coerced = _coerce_path(path)
    if coerced is None:
        return None
    name = coerced.name
    if not name or name in (".", "..") or "/" in name or _has_forbidden_unicode(name):
        return None
    parent_fd = _open_owned_dir(coerced.parent)
    if parent_fd is None:
        return None
    try:
        return _read_record_at(parent_fd, name)
    finally:
        os.close(parent_fd)


# ---- Succession record validation --------------------------------------------------------------------------------------------

COMPLETED = ("archived",)  # a finished handoff: the only status every consumer but the send guard follows
# The successor attested, the predecessor not yet archived (rq-38: peers must stop waking it). `finish` saves `archive-unknown`
# before every `agent archive` call and keeps it after Paseo refuses with AGENT_RUNNING, so that status counts too, but only
# with a waiting `native_error` (see _ack_is_fresh): a crashed archive with no recorded reason has an unknown outcome.
ACKNOWLEDGED = ("acknowledged", "archive-unknown")
# An `acknowledged` record is only a link while it can still be about to finish: `finish` waits at most 25 min for an idle
# predecessor, so the window is generous at one hour. Past it (or after any recorded failure but a wait) the handoff is taken as
# abandoned and the predecessor is the real lead again: no command ends an `acknowledged` record, so age is the only ending.
ACK_WINDOW_SECONDS = 3600.0
ACK_CLOCK_SKEW = 300.0  # a stamp this far in the future is not believed
ACK_WAIT_CODES = ("PREDECESSOR_NOT_IDLE", "AGENT_RUNNING")  # the `native_error` codes of a `finish` that is just waiting


def _validate_statuses(statuses: object) -> tuple[str, ...] | None:
    if type(statuses) not in (tuple, list, set, frozenset):
        return None
    out: list[str] = []
    for item in statuses:
        if type(item) is not str:
            return None
        out.append(item)
    return tuple(out)


def _ack_is_fresh(record: dict) -> bool:
    """An `acknowledged` (or `archive-unknown` refused for waiting) record counts as a handoff in progress: `acknowledged_at` (written by `accept`) is a recent UTC stamp and
    `finish` has recorded no failure other than waiting for the predecessor. A record without the stamp is no link."""
    if type(record) is not dict:
        return False
    stamp = record.get("acknowledged_at")
    if type(stamp) is not str or not _UTC_STAMP_RE.fullmatch(stamp):
        return False
    try:
        at = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except (ValueError, OverflowError):
        return False
    now = time.time()
    if not math.isfinite(now) or not math.isfinite(at):
        return False
    age = now - at
    if not math.isfinite(age) or age > ACK_WINDOW_SECONDS or age < -ACK_CLOCK_SKEW:
        return False
    error = record.get("native_error")
    if error is None:
        status = record.get("status")
        return type(status) is str and status == "acknowledged"  # `archive-unknown` without a recorded reason: unknown outcome, no link
    if type(error) is not dict:
        return False
    code = error.get("code")
    return type(code) is str and code in ACK_WAIT_CODES


def _link(record: dict | None, predecessor: str, home: Path, statuses: tuple = COMPLETED) -> str | None:
    """The successor id when `record` is a handoff of `predecessor` on this home in one of `statuses` (default: completed)."""
    if type(record) is not dict or type(predecessor) is not str or not UUID_RE.fullmatch(predecessor):
        return None
    allowed = _validate_statuses(statuses)
    if allowed is None:
        return None
    home_path = _coerce_path(home)
    if home_path is None:
        return None
    if "schema_version" in record:
        sv = record["schema_version"]
        if type(sv) is not int or sv != 1:
            return None
    raw_home = record.get("home")
    if type(raw_home) is not str or not raw_home or len(raw_home) > _MAX_PATH_LEN:
        return None
    if _has_forbidden_unicode(raw_home) or not os.path.isabs(raw_home):  # ade-self-session writes an absolute resolved path
        return None
    try:
        same_home = Path(raw_home).resolve() == home_path.resolve()
    except (OSError, RuntimeError, ValueError):
        return None
    kind = record.get("kind")
    pred_field = record.get("predecessor")
    status = record.get("status")
    successor = record.get("successor")
    ack = record.get("ack")
    if (type(kind) is not str or kind != "handoff"
            or type(pred_field) is not str or pred_field != predecessor
            or not same_home
            or type(status) is not str or status not in allowed
            or type(successor) is not str or not UUID_RE.fullmatch(successor)
            or successor == predecessor
            or type(ack) is not dict):
        return None
    ack_agent = ack.get("agent_id")
    if type(ack_agent) is not str or ack_agent != successor:
        return None
    if status != "archived" and not _ack_is_fresh(record):  # an unfinished handoff must still be current
        return None
    return successor


def successor_of(lead: str, state_dir: Path | None = None, home: Path | None = None,
                 statuses: tuple = COMPLETED) -> str | None:
    """The agent that replaced `lead` through a completed self-handoff, or None. `statuses=ACKNOWLEDGED` asks about a handoff
    the successor accepted but whose predecessor `finish` has not archived yet (only ade_send_guard asks that)."""
    if type(lead) is not str or not UUID_RE.fullmatch(lead):
        return None
    state = default_state_dir() if state_dir is None else _coerce_path(state_dir)
    if state is None:
        return None
    eff_home = default_home() if home is None else _coerce_path(home)
    if eff_home is None:
        return None
    return _link(_read_record(state / f"handoff-{lead}.json"), lead, eff_home, statuses)


def _iter_record_names(dir_fd: int) -> list[tuple[str, str]] | None:
    """Return sorted `(filename, predecessor_uuid)` pairs from an open ledger `dir_fd`, or None on error."""
    try:
        entries = os.listdir(dir_fd)
    except OSError:
        return None
    if len(entries) > _MAX_DIR_ENTRIES:
        raise SuccessionError("lead succession ledger exceeds maximum entry count")
    matched: list[tuple[str, str]] = []
    for name in entries:
        if type(name) is not str or _has_forbidden_unicode(name):
            continue
        m = RECORD_RE.fullmatch(name)
        if m is not None:
            matched.append((name, m.group(1)))
    matched.sort()
    return matched


def acknowledged_predecessors(lead: str, state_dir: Path | None = None, home: Path | None = None) -> list[str]:
    """Agents whose FRESH acknowledged self-handoff (`ACKNOWLEDGED`, `_ack_is_fresh`) names `lead` as the successor, sorted.
    Only a link to `lead` itself: a record naming another agent, a stale or failed one, or a completed one (that is `predecessors`)
    is not listed. The caller still decides whether the predecessor has stopped acting (bin/ade-worker-run window adoption, hf-38c)."""
    if type(lead) is not str or not UUID_RE.fullmatch(lead):
        return []
    state = default_state_dir() if state_dir is None else _coerce_path(state_dir)
    if state is None:
        return []
    eff_home = default_home() if home is None else _coerce_path(home)
    if eff_home is None:
        return []
    dir_fd = _open_owned_dir(state)
    if dir_fd is None:
        return []
    try:
        try:
            records = _iter_record_names(dir_fd)
        except SuccessionError:
            return []
        if records is None:
            return []
        out: list[str] = []
        for name, pred in records:
            if _link(_read_record_at(dir_fd, name), pred, eff_home, ACKNOWLEDGED) == lead:
                out.append(pred)
        return out
    finally:
        os.close(dir_fd)


def chain(lead: str, state_dir: Path | None = None, home: Path | None = None) -> list[str]:
    """[lead, its successor, that one's successor, ...] up to the agent no completed handoff replaces."""
    if type(lead) is not str:
        raise SuccessionError("invalid lead id")
    out = [lead]
    seen = {lead}
    while True:
        nxt = successor_of(out[-1], state_dir, home)
        if nxt is None:
            return out
        if nxt in seen:
            raise SuccessionError(f"lead succession from {_sanitize_diag(lead)} is cyclic")
        seen.add(nxt)
        out.append(nxt)


def effective_lead(lead: str, state_dir: Path | None = None, home: Path | None = None) -> str:
    """The current holder of `lead`'s role: the end of its chain (`lead` itself when it was never replaced)."""
    if type(lead) is not str:
        raise SuccessionError("invalid lead id")
    current_role = _coord().current_role
    enrolled = current_role(lead)
    if enrolled is not None:
        if type(enrolled) is not str or not enrolled or _has_forbidden_unicode(enrolled):
            raise SuccessionError("invalid enrolled lead id")
        return enrolled
    return chain(lead, state_dir, home)[-1]


def _label_dict(value):
    """A registered host is remote input: labels that are not a mapping read as none (never an AttributeError)."""
    return value if type(value) is dict else {}


def _is_retired_label(value: object) -> bool:
    if type(value) is bool:
        return value
    if type(value) is int:
        return value == 1
    if type(value) is str:
        return value.lower() in _RETIRED_TRUTHY_STRS
    return False


def _registered_successor(row, fleet):
    """Only native retirement plus corroborated lineage can replace a remote ID."""
    if type(row) is not dict:
        raise SuccessionError("registered host agent row is invalid")
    labels = _label_dict(row.get("Labels"))
    ident = row.get("Id")
    server = row.get("ServerId")
    if type(ident) is not str or not ident or _has_forbidden_unicode(ident):
        raise SuccessionError("registered host agent row is missing a valid Id")
    if type(server) is not str or not server or _has_forbidden_unicode(server):
        raise SuccessionError("registered host agent row is missing a valid ServerId")
    target = labels.get("ade.retired_to")
    if _is_retired_label(labels.get("ade.retired")):
        if type(target) is not str or not UUID_RE.fullmatch(target) or target == ident:
            raise SuccessionError("registered host retirement is missing its successor identity")
        successor = fleet.inspect(target, server)
        if type(successor) is not dict:
            raise SuccessionError("registered host retirement successor row is invalid")
        next_labels = _label_dict(successor.get("Labels"))
        chain_label = labels.get("ade.chain")
        expected_chain = chain_label if (type(chain_label) is str and chain_label) else ident
        pred_label = next_labels.get("ade.predecessor")
        next_chain = next_labels.get("ade.chain")
        if (type(pred_label) is str and pred_label == ident
                and type(next_chain) is str and next_chain == expected_chain):
            return successor
        raise SuccessionError("registered host retirement labels disagree")

    if row.get("Archived") is not True:
        return None
    provenance = f"{server}:{ident}"
    agents = fleet.agents(include_archived=True)
    if type(agents) not in (list, tuple):
        raise SuccessionError("registered host agent listing is invalid")
    matches: list[dict] = []
    for candidate in agents:
        if type(candidate) is not dict:
            continue
        cand_server = candidate.get("serverId")
        cand_id = candidate.get("id")
        if type(cand_server) is not str or not cand_server or cand_server == server or _has_forbidden_unicode(cand_server):
            continue
        if type(cand_id) is not str or not cand_id or _has_forbidden_unicode(cand_id):
            continue
        transferred_from = _label_dict(candidate.get("labels")).get("ade.transferred_from")
        if type(transferred_from) is str and transferred_from == provenance:
            matches.append(candidate)
    if len(matches) > 1:
        raise SuccessionError("multiple registered agents claim the same transfer provenance")
    if matches:
        inspected = fleet.inspect(matches[0]["id"], matches[0]["serverId"])
        if type(inspected) is not dict:
            raise SuccessionError("registered host transfer successor row is invalid")
        return inspected
    return None


def registered_lead(lead, fleet, state_dir=None, home=None, *, allow_draining=False):
    """Resolve exact addresses through local records and daemon-observed succession."""
    if type(lead) is not str or not lead or _has_forbidden_unicode(lead):
        raise SuccessionError("invalid lead id")
    if type(allow_draining) is not bool:
        raise SuccessionError("invalid allow_draining flag")
    seen: set[str] = set()
    row = None
    while lead not in seen:
        seen.add(lead)
        owner = _coord().message_owner_address(lead, allow_draining=allow_draining)
        if owner is not None:
            if type(owner) is not dict:
                raise SuccessionError("invalid message owner address")
            owner_agent = owner.get("agent")
            owner_server = owner.get("server")
            if (type(owner_agent) is not str or not owner_agent or _has_forbidden_unicode(owner_agent)
                    or type(owner_server) is not str or not owner_server or _has_forbidden_unicode(owner_server)):
                raise SuccessionError("invalid message owner address")
            return fleet.inspect(owner_agent, owner_server)
        successor = successor_of(lead, state_dir, home)
        if successor is not None:
            lead, row = successor, None
            continue
        successor = successor_of(lead, state_dir, home, statuses=ACKNOWLEDGED)
        if successor is not None:
            try:
                pending = fleet.inspect(successor)
            except LookupError:
                pending = None
            if type(pending) is dict and pending.get("Archived") is False:
                lead, row = successor, pending
                continue
        row = row if row is not None else fleet.inspect(lead)
        next_row = _registered_successor(row, fleet)
        if next_row is None:
            return row
        next_id = next_row.get("Id")
        if type(next_id) is not str or not next_id or _has_forbidden_unicode(next_id):
            raise SuccessionError("registered host successor row is missing a valid Id")
        lead, row = next_id, next_row
    raise SuccessionError("registered-host lead succession is cyclic")


def predecessors_by_distance(lead: str, state_dir: Path | None = None, home: Path | None = None) -> list[str]:
    """Every archived agent whose completed-handoff chain ends at `lead` (not `lead` itself), nearest handoff first. A chain
    that comes back to `lead` is a cycle: SuccessionError."""
    if type(lead) is not str or not UUID_RE.fullmatch(lead):
        return []
    state = default_state_dir() if state_dir is None else _coerce_path(state_dir)
    if state is None:
        return []
    eff_home = default_home() if home is None else _coerce_path(home)
    if eff_home is None:
        return []
    dir_fd = _open_owned_dir(state)
    if dir_fd is None:
        return []
    by_successor: dict[str, set[str]] = {}
    try:
        records = _iter_record_names(dir_fd)
        if records is None:
            return []
        for name, pred in records:
            nxt = _link(_read_record_at(dir_fd, name), pred, eff_home)
            if nxt is not None:
                by_successor.setdefault(nxt, set()).add(pred)
    finally:
        os.close(dir_fd)
    found: list[str] = []
    found_set: set[str] = set()
    level = [lead]
    while level:
        nxt_level: list[str] = []
        for cur in level:
            for pred in sorted(by_successor.get(cur, ())):
                if pred == lead:
                    raise SuccessionError(f"lead succession reaches {_sanitize_diag(lead)} again: the ledger is cyclic")
                if pred not in found_set:
                    found_set.add(pred)
                    found.append(pred)
                    nxt_level.append(pred)
        level = nxt_level
    return found


def predecessors(lead: str, state_dir: Path | None = None, home: Path | None = None) -> set[str]:
    return set(predecessors_by_distance(lead, state_dir, home))


def lineage(lead: str, state_dir: Path | None = None, home: Path | None = None) -> set[str]:
    """`lead` plus every archived predecessor it inherits from: the ids whose registries, labels and windows are `lead`'s."""
    return {lead} | predecessors(lead, state_dir, home)


def recent_lineage(lead: str, state_dir: Path | None = None, home: Path | None = None,
                   limit: int = RECENT_PREDECESSORS) -> list[str]:
    """`lead` and its `limit` nearest predecessors: the ids worth one `paseo ls --label` call each."""
    if type(limit) is not int or limit < 0:
        raise ValueError("limit must be a non-negative int")
    return [lead, *predecessors_by_distance(lead, state_dir, home)[:limit]]
