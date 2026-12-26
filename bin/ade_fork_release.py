"""Qualification evidence and local binary-only deployment core; no live adapters."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, dataclass
import errno
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from typing import Callable
from urllib.parse import unquote
import uuid

# Match ade_fork_plugins.MAX_BYTES (64 MiB) for canonical/parse snapshots; keep
# receipts (16 MiB) and journal records (1 MiB) strictly smaller.
_MAX_JSON_BYTES = 64 * 1024 * 1024
_MAX_RECEIPT_BYTES = 16 * 1024 * 1024
_MAX_JOURNAL_BYTES = 1 * 1024 * 1024
_MAX_JSON_DEPTH = 128
_MAX_JSON_NODES = 250_000
_MAX_INT_DIGITS = 4300
_MAX_INT_LIMIT = 10 ** _MAX_INT_DIGITS
_MAX_INT_BIT_THRESHOLD = _MAX_INT_LIMIT.bit_length()
_MAX_REASON_LEN = 512
_MAX_PEM_HEADER_SCAN = 128
_MAX_URL_DEPTH = 4
_MAX_UNQUOTE_PASSES = 4

_SHA256_RE = re.compile(r'[0-9a-f]{64}')
_COMMIT_RE = re.compile(r'[0-9a-f]{40}|[0-9a-f]{64}')
_TX_ID_RE = re.compile(r'[a-f0-9]{32}')
_JSON_SCAN_RE = re.compile(r'["{}\[\]]|[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|true|false|null')
_CTRL_OR_ESC_RE = re.compile(r'[\x00-\x1f\x7f-\x9f]')
_OSC_END_RE = re.compile(r'\x07|\x1b\\|\x9c')
_ST_END_RE = re.compile(r'\x1b\\|\x9c')
_PEM_LABEL_RE = re.compile(r'[A-Z0-9][A-Z0-9 _-]*')
_AUTH_HEADER_PREFIX_RE = re.compile(
    r'(?i)\b(?:proxy-)?authorization(?:\\?["\'])?\s*[:=]\s*'
)
_BARE_SECRET_KEYS = (
    r'(?:id_token|access_token|refresh_token|security_token|session_token|'
    r'auth_token|token|client_secret|secret|password|passwd|pwd|api_key|apikey|auth|'
    r'sig|signature|code|jwt|bearer|credential|private_key|jsessionid|phpsessid|'
    r'sessionid|session_id|session)'
)
_BARE_SECRET_KV_RE = re.compile(
    rf'(?i)([#?&;]\s*{_BARE_SECRET_KEYS}\s*=)([^&#;\s"\']*)'
)
_BARE_SCHEMEREL_KV_RE = re.compile(
    r'(?i)([a-z0-9_.-]+[ \t]*=[ \t]*)(//[^&#;\s"\']*)'
)
_KV_SPLIT_RE = re.compile(r'([&;])')

_PEM_BEGIN = '-----BEGIN '
_PEM_END = '-----END '
_PEM_DASH = '-----'
_SCHEME_CHARS = frozenset('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-._')
_URL_END_CHARS = frozenset(' \t\r\n"\'<>`')
_SCHEMEREL_PREV_CHARS = frozenset(' \t\r\n"\'<>`=?&;#([{,')
_BARE_AUTH_DELIMS = frozenset(' \t\r\n"\'<>`&?#=')
_BARE_AUTH_OPEN_BRACKETS = '([{'
_TRAILING_PUNCT = frozenset(',;.!?)]}')
_MACOS_ROOT_ALIASES = frozenset({'var', 'tmp', 'etc'})
_SENSITIVE_KEY_WORDS = (
    'token', 'secret', 'pass', 'pwd', 'key', 'auth', 'sig',
    'session', 'cookie', 'jwt', 'bearer', 'cred', 'oauth',
    'signature', 'sas', 'jsessionid', 'phpsessid',
)
_SENSITIVE_KEY_EXACT = frozenset({
    'code', 'auth_code', 'authorization_code', 'access_code',
    'sv', 'se', 'sp', 'sr', 'st', 'sid', 'pw',
    'x-amz-security-token', 'x-amz-signature', 'x-amz-credential',
})
_DIR_OPEN_FLAGS = (
    os.O_RDONLY
    | os.O_DIRECTORY
    | os.O_NOFOLLOW
    | os.O_NONBLOCK
    | getattr(os, 'O_CLOEXEC', 0)
)
_FILE_READ_FLAGS = (
    os.O_RDONLY
    | os.O_NOFOLLOW
    | os.O_NONBLOCK
    | getattr(os, 'O_CLOEXEC', 0)
)
_LOCK_OPEN_FLAGS = (
    os.O_CREAT
    | os.O_RDWR
    | os.O_NOFOLLOW
    | os.O_NONBLOCK
    | getattr(os, 'O_CLOEXEC', 0)
)


def _has_control(value: str) -> bool:
    return _CTRL_OR_ESC_RE.search(value) is not None


def _strip_ansi_and_controls(text: str) -> str:
    """Strip 7-bit/C1 ANSI escape sequences (nF range 0x20..0x2E) and C0/DEL/C1 controls."""
    if _CTRL_OR_ESC_RE.search(text) is None:
        return text
    out: list[str] = []
    n = len(text)
    pos = 0
    search = _CTRL_OR_ESC_RE.search
    while pos < n:
        match = search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        j = match.start()
        if j > pos:
            out.append(text[pos:j])
        ch = text[j]
        code = ord(ch)
        if ch == '\x1b':
            if j + 1 < n:
                nxt = text[j + 1]
                n_ord = ord(nxt)
                if nxt == ']':
                    end_m = _OSC_END_RE.search(text, j + 2)
                    pos = n if end_m is None else end_m.end()
                    continue
                if nxt in 'PX^_':
                    end_m = _ST_END_RE.search(text, j + 2)
                    pos = n if end_m is None else end_m.end()
                    continue
                if nxt == '[':
                    k = j + 2
                    while k < n and 0x30 <= ord(text[k]) <= 0x3F:
                        k += 1
                    while k < n and 0x20 <= ord(text[k]) <= 0x2F:
                        k += 1
                    if k < n and 0x40 <= ord(text[k]) <= 0x7E:
                        pos = k + 1
                    else:
                        pos = k
                    continue
                if 0x20 <= n_ord <= 0x2E:
                    k = j + 2
                    while k < n and 0x20 <= ord(text[k]) <= 0x2E:
                        k += 1
                    if k < n and 0x30 <= ord(text[k]) <= 0x7E:
                        pos = k + 1
                    else:
                        pos = j + 1
                    continue
                if 0x30 <= n_ord <= 0x7E:
                    pos = j + 2
                    continue
            pos = j + 1
        elif ch == '\x9d':
            end_m = _OSC_END_RE.search(text, j + 1)
            pos = n if end_m is None else end_m.end()
        elif ch in '\x90\x98\x9e\x9f':
            end_m = _ST_END_RE.search(text, j + 1)
            pos = n if end_m is None else end_m.end()
        elif ch == '\x9b':
            k = j + 1
            while k < n and 0x30 <= ord(text[k]) <= 0x3F:
                k += 1
            while k < n and 0x20 <= ord(text[k]) <= 0x2F:
                k += 1
            if k < n and 0x40 <= ord(text[k]) <= 0x7E:
                pos = k + 1
            else:
                pos = k
        elif ch == '\r':
            if j + 1 < n and text[j + 1] == '\n':
                out.append('\n')
                pos = j + 2
            else:
                out.append('\n')
                pos = j + 1
        elif ch == '\n' or ch == '\t':
            out.append(ch)
            pos = j + 1
        elif code < 32 or 0x7F <= code <= 0x9F:
            pos = j + 1
        else:
            out.append(ch)
            pos = j + 1
    return ''.join(out)


def _scrub_pem(text: str) -> str:
    """Redact PEM blocks in O(N) with header search bounded to 128 characters."""
    if _PEM_BEGIN not in text:
        return text
    out: list[str] = []
    n = len(text)
    pos = 0
    while pos < n:
        start = text.find(_PEM_BEGIN, pos)
        if start == -1:
            out.append(text[pos:])
            break
        label_start = start + len(_PEM_BEGIN)
        limit = min(n, start + _MAX_PEM_HEADER_SCAN)
        end_hdr = text.find(_PEM_DASH, label_start, limit)
        if end_hdr == -1:
            out.append(text[pos:label_start])
            pos = label_start
            continue
        label = text[label_start:end_hdr]
        if not label or _PEM_LABEL_RE.fullmatch(label) is None:
            out.append(text[pos:label_start])
            pos = label_start
            continue
        hdr_end = end_hdr + len(_PEM_DASH)
        end_marker = f'{_PEM_END}{label}{_PEM_DASH}'
        end_pos = text.find(end_marker, hdr_end)
        out.append(text[pos:start])
        out.append('[REDACTED:pem]')
        if end_pos == -1:
            pos = n
            break
        pos = end_pos + len(end_marker)
    return ''.join(out)


def _consume_quoted_auth(text: str, pos: int) -> tuple[int, str]:
    """Consume a quoted, backslash-escaped-quoted, or unquoted auth value in O(N)."""
    n = len(text)
    if text[pos] in ('"', "'"):
        quote = text[pos]
        i = pos + 1
        while i < n:
            ch = text[i]
            if ch in '\r\n':
                break
            if ch == '\\':
                j = i
                while j < n and text[j] == '\\':
                    j += 1
                if j < n and text[j] == quote:
                    if (j - i) % 2 == 0:
                        return j + 1, f'{quote}[REDACTED]{quote}'
                    i = j + 1
                    continue
                i = j
                continue
            if ch == quote:
                return i + 1, f'{quote}[REDACTED]{quote}'
            i += 1
        return i, f'{quote}[REDACTED]{quote}'
    if pos + 1 < n and text[pos] == '\\' and text[pos + 1] in ('"', "'"):
        quote = text[pos + 1]
        i = pos + 2
        while i < n:
            ch = text[i]
            if ch in '\r\n':
                break
            if ch == '\\':
                j = i
                while j < n and text[j] == '\\':
                    j += 1
                if j < n and text[j] == quote:
                    if (j - i) % 4 == 1:
                        return j + 1, f'\\{quote}[REDACTED]\\{quote}'
                    i = j + 1
                    continue
                i = j
                continue
            i += 1
        return i, f'\\{quote}[REDACTED]\\{quote}'
    end = pos
    while end < n and text[end] not in '\r\n':
        end += 1
    return end, '[REDACTED]'


def _scrub_auth_headers(text: str) -> str:
    """Redact Authorization / Proxy-Authorization header values in O(N)."""
    if 'authorization' not in text.lower():
        return text
    out: list[str] = []
    n = len(text)
    pos = 0
    search = _AUTH_HEADER_PREFIX_RE.search
    while pos < n:
        match = search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        val_start = match.end()
        out.append(text[pos:val_start])
        if val_start >= n or text[val_start] in '\r\n':
            pos = val_start
            continue
        end, replacement = _consume_quoted_auth(text, val_start)
        out.append(replacement)
        pos = end
    return ''.join(out)


def _unquote_multi(text: str) -> tuple[str, bool]:
    """Decode percent-encoding up to _MAX_UNQUOTE_PASSES; flag still-encoded tails."""
    cur = text
    for _ in range(_MAX_UNQUOTE_PASSES):
        if '%' not in cur:
            return cur, False
        nxt = unquote(cur)
        if nxt == cur:
            return cur, False
        cur = nxt
    still_changing = '%' in cur and unquote(cur) != cur
    return cur, still_changing


def _is_sensitive_key(key: str) -> bool:
    decoded, still_changing = _unquote_multi(key)
    low = decoded.lower()
    if still_changing or low in _SENSITIVE_KEY_EXACT:
        return True
    return any(word in low for word in _SENSITIVE_KEY_WORDS)


def _scrub_bare_secrets(text: str) -> str:
    if '=' not in text:
        return text
    out = _BARE_SECRET_KV_RE.sub(r'\1[REDACTED]', text)
    if '//' in out:
        out = _BARE_SCHEMEREL_KV_RE.sub(
            lambda match: (
                match.group(1) + '[REDACTED]'
                if _is_sensitive_key(match.group(1).rstrip('= \t'))
                else match.group(0)
            ),
            out,
        )
    return out


def _scrub_bare_authorities(text: str) -> str:
    """Scrub bare user:secret@host segments (without a scheme) in O(N)."""
    if '@' not in text:
        return text
    out: list[str] = []
    n = len(text)
    pos = 0
    while pos < n:
        at = text.find('@', pos)
        if at == -1:
            out.append(text[pos:])
            break
        start = at
        while start > pos and text[start - 1] not in _BARE_AUTH_DELIMS:
            start -= 1
        end = at + 1
        while end < n and text[end] not in _BARE_AUTH_DELIMS:
            end += 1
        while start < at and text[start] in _BARE_AUTH_OPEN_BRACKETS:
            start += 1
        seg = text[start:end]
        if seg.startswith('//'):
            out.append(text[pos:end])
            pos = end
            continue
        scheme_sep = seg.find('://')
        if scheme_sep != -1:
            if scheme_sep < (at - start):
                out.append(text[pos:end])
                pos = end
                continue
            end = start + scheme_sep
            seg = text[start:end]
        at_pos = seg.rfind('@')
        colon_pos = seg.find(':', 0, at_pos)
        if colon_pos == -1 or (
            seg[:colon_pos].lower() == 'mailto'
            and ':' not in seg[colon_pos + 1:at_pos]
            and seg.find('@') == at_pos
        ):
            out.append(text[pos:end])
            pos = end
            continue
        out.append(text[pos:start])
        out.append('[REDACTED]@')
        out.append(seg[at_pos + 1:])
        pos = end
    return ''.join(out)


def _scrub_payload_once(text: str, depth: int) -> str:
    out = _scrub_pem(text)
    out = _scrub_auth_headers(out)
    out = _scrub_urls_once(out, depth)
    out = _scrub_bare_authorities(out)
    out = _scrub_bare_secrets(out)
    return out


def _scrub_query_value(value: str, depth: int) -> str:
    if not value:
        return value
    if depth >= _MAX_URL_DEPTH:
        if '://' in value or '@' in value or '%' in value or _BARE_SECRET_KV_RE.search(value):
            return '[REDACTED]'
        return value
    cur = _scrub_payload_once(value, depth + 1)
    if '%' in cur:
        decoded, still_changing = _unquote_multi(cur)
        if decoded != cur:
            scrubbed = _scrub_payload_once(decoded, depth + 1)
            if scrubbed != decoded or still_changing:
                return '[REDACTED]' if still_changing else scrubbed
    return cur


def _scrub_kv_string(raw: str, depth: int) -> str:
    if not raw:
        return raw
    parts = _KV_SPLIT_RE.split(raw)
    out: list[str] = []
    for idx, part in enumerate(parts):
        if idx % 2 == 1:
            out.append(part)
            continue
        if '=' in part:
            key, val = part.split('=', 1)
            if _is_sensitive_key(key):
                out.append(f'{key}=[REDACTED]')
            else:
                out.append(f'{key}={_scrub_query_value(val, depth)}')
        else:
            out.append(_scrub_query_value(part, depth))
    return ''.join(out)


def _scrub_url_rest(rest: str, depth: int) -> str:
    q_pos = rest.find('?')
    h_pos = rest.find('#')
    if q_pos == -1 and h_pos == -1:
        qf_pos = len(rest)
    elif q_pos == -1:
        qf_pos = h_pos
    elif h_pos == -1:
        qf_pos = q_pos
    else:
        qf_pos = q_pos if q_pos < h_pos else h_pos
    pre_qf = rest[:qf_pos]
    if '@' in pre_qf:
        at_pos = pre_qf.rfind('@')
        pre_qf = '[REDACTED]@' + pre_qf[at_pos + 1:]
    pre_qf = _scrub_bare_secrets(pre_qf)
    if qf_pos == len(rest):
        return pre_qf
    tail = rest[qf_pos:]
    if tail[0] == '?':
        frag_pos = tail.find('#')
        if frag_pos == -1:
            return pre_qf + '?' + _scrub_kv_string(tail[1:], depth)
        return (
            pre_qf
            + '?'
            + _scrub_kv_string(tail[1:frag_pos], depth)
            + '#'
            + _scrub_kv_string(tail[frag_pos + 1:], depth)
        )
    return pre_qf + '#' + _scrub_kv_string(tail[1:], depth)


def _trim_url_end(text: str, rest_start: int, url_end: int) -> int:
    trim_end = url_end
    if trim_end > rest_start and text[trim_end - 1] in _TRAILING_PUNCT:
        span = text[rest_start:trim_end]
        p_bal = span.count('(') - span.count(')')
        b_bal = span.count('[') - span.count(']')
        c_bal = span.count('{') - span.count('}')
        while trim_end > rest_start and text[trim_end - 1] in _TRAILING_PUNCT:
            ch = text[trim_end - 1]
            if ch == ')':
                if p_bal >= 0:
                    break
                p_bal += 1
            elif ch == ']':
                if b_bal >= 0:
                    break
                b_bal += 1
            elif ch == '}':
                if c_bal >= 0:
                    break
                c_bal += 1
            trim_end -= 1
    return trim_end


def _scrub_urls_once(text: str, depth: int = 0) -> str:
    """Scrub URLs (including non-alpha-prefixed :// and scheme-relative //) in O(N)."""
    if '://' not in text and '//' not in text:
        return text
    if depth >= _MAX_URL_DEPTH:
        return '[REDACTED:url]'
    out: list[str] = []
    n = len(text)
    pos = 0
    sep_scheme = text.find('://', 0)
    sep_rel = text.find('//', 0)
    while pos < n:
        if sep_scheme != -1 and sep_scheme < pos:
            sep_scheme = text.find('://', pos)
        if sep_rel != -1 and sep_rel < pos:
            sep_rel = text.find('//', pos)
        if sep_scheme == -1 and sep_rel == -1:
            out.append(text[pos:])
            break
        if sep_scheme != -1 and (sep_rel == -1 or sep_scheme <= sep_rel):
            rest_start = sep_scheme + 3
            scheme_start = sep_scheme
            while scheme_start > pos and text[scheme_start - 1] in _SCHEME_CHARS:
                scheme_start -= 1
            if scheme_start < sep_scheme and text[scheme_start].isalpha():
                out.append(text[pos:scheme_start])
                out.append(text[scheme_start:rest_start])
            else:
                out.append(text[pos:rest_start])
        else:
            if sep_rel > 0 and text[sep_rel - 1] not in _SCHEMEREL_PREV_CHARS:
                out.append(text[pos:sep_rel + 2])
                pos = sep_rel + 2
                continue
            rest_start = sep_rel + 2
            out.append(text[pos:rest_start])
        url_end = rest_start
        while url_end < n and text[url_end] not in _URL_END_CHARS:
            url_end += 1
        trim_end = _trim_url_end(text, rest_start, url_end)
        out.append(_scrub_url_rest(text[rest_start:trim_end], depth))
        out.append(text[trim_end:url_end])
        pos = url_end
    return ''.join(out)


def _sanitize_text(text: str, *, max_len: int | None = None) -> str:
    """Sanitize untrusted error text in O(N) before surfacing or raising."""
    if type(text) is not str:
        return 'invalid_error_message'
    out = _strip_ansi_and_controls(text)
    out = _scrub_payload_once(out, 0)
    if '%' in out:
        decoded, still_changing = _unquote_multi(out)
        if decoded != out:
            scrubbed = _scrub_payload_once(decoded, 0)
            if scrubbed != decoded or still_changing:
                out = '[REDACTED]' if still_changing else scrubbed
    if '\n' in out or '\r' in out or '\t' in out:
        out = out.replace('\r', ' ').replace('\n', ' ').replace('\t', ' ')
    if _CTRL_OR_ESC_RE.search(out) is not None:
        out = _CTRL_OR_ESC_RE.sub('', out)
    if max_len is not None and len(out) > max_len:
        out = out[:max_len]
    return out


class ContractError(ValueError):
    """Malformed input, invalid evidence, or corrupt journal; no implicit repair."""

    def __init__(self, *args):
        if args and type(args[0]) is str:
            args = (_sanitize_text(args[0], max_len=_MAX_REASON_LEN),) + args[1:]
        super().__init__(*args)


def _check_json_tree(value) -> None:
    """Iteratively validate exact JSON types, depth, nodes, int digits, cycles, and UTF-8."""
    stack: list[tuple[object, int]] = [(value, 0)]
    active: set[int] = set()
    nodes = 0
    while stack:
        item, depth = stack.pop()
        if depth < 0:
            active.discard(-depth)
            continue
        nodes += 1
        if nodes > _MAX_JSON_NODES:
            raise ContractError('JSON too many nodes')
        t = type(item)
        if t is str:
            try:
                item.encode('utf-8')
            except UnicodeEncodeError as e:
                raise ContractError('not finite JSON') from e
        elif t is int:
            abs_v = -item if item < 0 else item
            if abs_v.bit_length() >= _MAX_INT_BIT_THRESHOLD and abs_v >= _MAX_INT_LIMIT:
                raise ContractError('JSON integer too large')
        elif t is bool or item is None:
            continue
        elif t is float:
            if not math.isfinite(item):
                raise ContractError('not finite JSON')
        elif t is list:
            if depth >= _MAX_JSON_DEPTH:
                raise ContractError('JSON nesting too deep')
            oid = id(item)
            if oid in active:
                raise ContractError('cyclic JSON')
            active.add(oid)
            stack.append((None, -oid))
            next_depth = depth + 1
            for child in reversed(item):
                stack.append((child, next_depth))
        elif t is dict:
            if depth >= _MAX_JSON_DEPTH:
                raise ContractError('JSON nesting too deep')
            oid = id(item)
            if oid in active:
                raise ContractError('cyclic JSON')
            active.add(oid)
            stack.append((None, -oid))
            next_depth = depth + 1
            for k, v in item.items():
                if type(k) is not str:
                    raise ContractError('not finite JSON')
                try:
                    k.encode('utf-8')
                except UnicodeEncodeError as e:
                    raise ContractError('not finite JSON') from e
                stack.append((v, next_depth))
        else:
            raise ContractError('not finite JSON')


def canonical(value) -> bytes:
    """Version-1 canonical JSON: exact JSON types, sorted keys, UTF-8, no NaN."""
    try:
        _check_json_tree(value)
        encoded = json.dumps(value, sort_keys=True, separators=(',', ':'),
                             ensure_ascii=False, allow_nan=False).encode('utf-8')
    except ContractError:
        raise
    except (ValueError, TypeError, UnicodeError, RecursionError) as e:
        raise ContractError('not finite JSON') from e
    if len(encoded) > _MAX_JSON_BYTES:
        raise ContractError('JSON exceeds maximum size')
    return encoded


def digest(value) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def _precheck_json(data: str) -> None:
    """Enforce byte, UTF-8/surrogate, depth, node, and integer-digit caps before json.loads."""
    if type(data) is not str:
        raise ContractError('invalid JSON')
    if len(data) > _MAX_JSON_BYTES:
        raise ContractError('JSON exceeds maximum size')
    try:
        raw = data.encode('utf-8')
    except UnicodeEncodeError as e:
        raise ContractError('invalid JSON') from e
    if len(raw) > _MAX_JSON_BYTES:
        raise ContractError('JSON exceeds maximum size')
    n = len(data)
    pos = 0
    depth = 0
    nodes = 0
    scan = _JSON_SCAN_RE.search
    while pos < n:
        match = scan(data, pos)
        if match is None:
            break
        tok = match.group(0)
        ch = tok[0]
        if ch == '"':
            start = match.end()
            j = data.find('"', start)
            while j != -1:
                backslashes = 0
                k = j - 1
                while k >= start and data[k] == '\\':
                    backslashes += 1
                    k -= 1
                if backslashes % 2 == 0:
                    break
                j = data.find('"', j + 1)
            if j == -1:
                raise ContractError('invalid JSON')
            nodes += 1
            pos = j + 1
        elif ch == '{' or ch == '[':
            depth += 1
            if depth > _MAX_JSON_DEPTH:
                raise ContractError('JSON nesting too deep')
            nodes += 1
            pos = match.end()
        elif ch == '}' or ch == ']':
            depth -= 1
            if depth < 0:
                raise ContractError('invalid JSON')
            pos = match.end()
        else:
            if ch <= '9' and len(tok) > _MAX_INT_DIGITS:
                raise ContractError('JSON integer too large')
            nodes += 1
            pos = match.end()
        if nodes > _MAX_JSON_NODES:
            raise ContractError('JSON too many nodes')
    if depth != 0:
        raise ContractError('invalid JSON')


def _reject_constant(_token: str):
    raise ContractError('non-finite JSON')


def _parse_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ContractError('non-finite JSON')
    return val


def _parse_int(token: str) -> int:
    digits = token[1:] if token.startswith('-') else token
    if len(digits) > _MAX_INT_DIGITS:
        raise ContractError('JSON integer too large')
    return int(token)


def parse(data: str) -> object:
    """Strict JSON decoder, including duplicate-key rejection."""
    def pairs(items):
        result = {}
        for key, value in items:
            if type(key) is not str or key in result:
                raise ContractError('duplicate key')
            result[key] = value
        return result
    _precheck_json(data)
    try:
        result = json.loads(
            data,
            object_pairs_hook=pairs,
            parse_constant=_reject_constant,
            parse_float=_parse_float,
            parse_int=_parse_int,
        )
        canonical(result)
        return result
    except ContractError:
        raise
    except (ValueError, TypeError, UnicodeError, RecursionError) as e:
        raise ContractError('invalid JSON') from e


FIELDS = {'schema_version', 'component', 'upstream_commit', 'fork_commit',
          'dependencies', 'patch_manifest_digest', 'applied_patches',
          'recipe_revision', 'platform', 'toolchain', 'artifact_sha256',
          'policy_digest', 'feature_contract_digest', 'authority', 'evaluator'}


def _nonempty_clean_str(value) -> bool:
    if type(value) is not str or not value or not value.strip() or _has_control(value):
        return False
    try:
        value.encode('utf-8')
    except UnicodeEncodeError:
        return False
    return True


def _expected(expected, policy):
    canonical(expected)
    canonical(policy)
    if type(expected) is not dict or set(expected) != FIELDS:
        raise ContractError('expected bindings must be complete')
    if type(expected['schema_version']) is not int or expected['schema_version'] != 1:
        raise ContractError('unsupported schema')
    if type(policy) is not dict:
        raise ContractError('trusted feature contract required')
    features = policy.get('features')
    if type(features) is not dict or not features:
        raise ContractError('trusted feature contract required')
    if any(not _nonempty_clean_str(k) or not v for k, v in features.items()):
        raise ContractError('empty feature contract')
    if 'compatibility_group' in policy and not _identity(policy['compatibility_group']):
        raise ContractError('invalid compatibility group')
    if expected['policy_digest'] != digest(policy) or expected['feature_contract_digest'] != digest(features):
        raise ContractError('trusted policy binding mismatch')
    for key in FIELDS - {'schema_version', 'dependencies', 'applied_patches'}:
        if not _nonempty_clean_str(expected[key]):
            raise ContractError('empty binding: ' + key)
    for key in ('upstream_commit', 'fork_commit'):
        if _COMMIT_RE.fullmatch(expected[key]) is None:
            raise ContractError('invalid commit')
    deps = expected['dependencies']
    if type(deps) is not dict or any(
        not _nonempty_clean_str(k) or type(v) is not str or _COMMIT_RE.fullmatch(v) is None
        for k, v in deps.items()
    ):
        raise ContractError('invalid dependencies')
    patches = expected['applied_patches']
    if (
        type(patches) is not list
        or any(not _nonempty_clean_str(p) for p in patches)
        or len(set(patches)) != len(patches)
    ):
        raise ContractError('invalid patch identities')
    for key in ('artifact_sha256', 'policy_digest', 'patch_manifest_digest', 'feature_contract_digest'):
        if _SHA256_RE.fullmatch(expected[key]) is None:
            raise ContractError('invalid digest')


@dataclass(frozen=True)
class Receipt:
    """Immutable encoded content, not an authentication credential."""
    encoded: bytes

    def __post_init__(self):
        if type(self.encoded) is not bytes:
            raise ContractError('receipt must contain immutable bytes')

    @property
    def sha256(self):
        return hashlib.sha256(self.encoded).hexdigest()


def make_receipt(bindings: dict, policy: dict, results: dict) -> Receipt:
    """Evaluator-side encoding only; does NOT authenticate results."""
    _expected(bindings, policy)
    if type(results) is not dict:
        raise ContractError('results must be a mapping')
    return Receipt(canonical({'bindings': bindings, 'results': results}))


def _same_code(other_code: object, own_code: object) -> bool:
    if type(other_code) is not type(own_code) or type(other_code.co_filename) is not str:
        return False
    same_file = (
        other_code.co_filename == own_code.co_filename
        if own_code.co_filename == '<string>'
        else os.path.realpath(other_code.co_filename) == os.path.realpath(own_code.co_filename)
    )
    return (
        same_file
        and other_code.co_code == own_code.co_code
        and len(other_code.co_consts) == len(own_code.co_consts)
        and all(
            type(a) is type(b) and a == b
            for a, b in zip(other_code.co_consts, own_code.co_consts, strict=True)
        )
        and other_code.co_names == own_code.co_names
        and other_code.co_varnames == own_code.co_varnames
        and other_code.co_freevars == own_code.co_freevars
        and other_code.co_cellvars == own_code.co_cellvars
        and other_code.co_argcount == own_code.co_argcount
        and other_code.co_posonlyargcount == own_code.co_posonlyargcount
        and other_code.co_kwonlyargcount == own_code.co_kwonlyargcount
        and other_code.co_flags == own_code.co_flags
    )


def _same_func_base(other_fn: object, own_fn: object) -> bool:
    return (
        type(other_fn) is type(own_fn)
        and type(other_fn.__module__) is str
        and other_fn.__module__ == own_fn.__module__
        and type(other_fn.__qualname__) is str
        and other_fn.__qualname__ == own_fn.__qualname__
        and other_fn.__defaults__ is own_fn.__defaults__
        and other_fn.__kwdefaults__ is own_fn.__kwdefaults__
        and _same_code(getattr(other_fn, '__code__', None), getattr(own_fn, '__code__', None))
    )


def _same_closure(other_fn: object, own_fn: object, cls: type, own_cls: type) -> bool:
    own_cl = own_fn.__closure__
    other_cl = other_fn.__closure__
    if own_cl is None:
        return other_cl is None
    if type(other_cl) is not tuple or len(other_cl) != len(own_cl):
        return False
    try:
        for o_cell, r_cell in zip(other_cl, own_cl, strict=True):
            expected_cell = cls if r_cell.cell_contents is own_cls else r_cell.cell_contents
            if o_cell.cell_contents is not expected_cell:
                return False
    except ValueError:
        return False
    return True


def _same_receipt_func(other_fn: object, own_fn: object, cls: type) -> bool:
    return _same_func_base(other_fn, own_fn) and _same_closure(other_fn, own_fn, cls, Receipt)


def _same_descriptor(desc: object, own_desc: object, cls: type, own_cls: type) -> bool:
    expected_objclass = cls if own_desc.__objclass__ is own_cls else own_desc.__objclass__
    return (
        type(desc) is type(own_desc)
        and desc.__name__ == own_desc.__name__
        and desc.__objclass__ is expected_objclass
    )


def _valid_contract_error(ce: object, candidate: dict) -> bool:
    if candidate is globals():
        return ce is ContractError
    if (
        type(ce) is not type
        or type(ce.__name__) is not str
        or ce.__name__ != 'ContractError'
        or type(ce.__module__) is not str
        or ce.__module__ != __name__
        or type(getattr(ce, '__qualname__', None)) is not str
        or ce.__qualname__ != 'ContractError'
        or ce.__bases__ != (ValueError,)
    ):
        return False
    own_dict = ContractError.__dict__
    ce_dict = ce.__dict__
    if frozenset(ce_dict) != frozenset(own_dict):
        return False
    if (
        type(ce_dict['__module__']) is not str
        or ce_dict['__module__'] != __name__
        or type(ce_dict['__doc__']) is not str
        or ce_dict['__doc__'] != own_dict['__doc__']
        or not _same_descriptor(ce_dict['__weakref__'], own_dict['__weakref__'], ce, ContractError)
    ):
        return False
    if '__firstlineno__' in own_dict:
        if type(ce_dict['__firstlineno__']) is not int or ce_dict['__firstlineno__'] != own_dict['__firstlineno__']:
            return False
    if '__static_attributes__' in own_dict:
        if (
            type(ce_dict['__static_attributes__']) is not tuple
            or ce_dict['__static_attributes__'] != own_dict['__static_attributes__']
        ):
            return False
    ce_init = ce_dict['__init__']
    own_init = own_dict['__init__']
    return (
        _same_func_base(ce_init, own_init)
        and _same_closure(ce_init, own_init, ce, ContractError)
        and ce_init.__globals__ is candidate
    )


def _valid_sanitize_func(candidate_fn: object, candidate: dict) -> bool:
    own_kw = _sanitize_text.__kwdefaults__
    return (
        type(candidate_fn) is type(_sanitize_text)
        and type(candidate_fn.__module__) is str
        and candidate_fn.__module__ == _sanitize_text.__module__
        and type(candidate_fn.__qualname__) is str
        and candidate_fn.__qualname__ == _sanitize_text.__qualname__
        and candidate_fn.__defaults__ is None
        and type(candidate_fn.__kwdefaults__) is dict
        and type(own_kw) is dict
        and frozenset(candidate_fn.__kwdefaults__) == frozenset(own_kw)
        and all(
            type(candidate_fn.__kwdefaults__[k]) is type(v) and candidate_fn.__kwdefaults__[k] == v
            for k, v in own_kw.items()
        )
        and candidate_fn.__closure__ is None
        and _same_code(getattr(candidate_fn, '__code__', None), _sanitize_text.__code__)
        and candidate_fn.__globals__ is candidate
    )


def _valid_receipt_globals(candidate: object) -> bool:
    return (
        type(candidate) is dict
        and type(candidate.get('__name__')) is str
        and candidate.get('__name__') == __name__
        and type(candidate.get('__file__')) is str
        and os.path.realpath(candidate['__file__']) == os.path.realpath(__file__)
        and candidate.get('hashlib') is hashlib
        and candidate.get('__builtins__') is globals().get('__builtins__')
        and candidate.get('bytes', bytes) is bytes
        and candidate.get('type', type) is type
        and candidate.get('super', super) is super
        and candidate.get('hash', hash) is hash
        and candidate.get('NotImplemented', NotImplemented) is NotImplemented
        and candidate.get('TypeError', TypeError) is TypeError
        and candidate.get('ValueError', ValueError) is ValueError
        and candidate.get('str', str) is str
        and type(candidate.get('_MAX_REASON_LEN')) is int
        and candidate.get('_MAX_REASON_LEN') == _MAX_REASON_LEN
        and _valid_sanitize_func(candidate.get('_sanitize_text'), candidate)
        and _valid_contract_error(candidate.get('ContractError'), candidate)
    )


def _allowed_receipt_globals(fn_globals: object, other_globals: dict) -> bool:
    return (
        fn_globals is other_globals
        or fn_globals is globals()
        or _valid_receipt_globals(fn_globals)
    )


def _same_receipt_repr(other_repr: object, own_repr: object, cls: type, other_globals: dict) -> bool:
    if not _same_func_base(other_repr, own_repr) or other_repr.__globals__ is not own_repr.__globals__:
        return False
    own_cl = own_repr.__closure__
    other_cl = other_repr.__closure__
    if own_cl is None:
        return other_cl is None
    if type(other_cl) is not tuple or len(other_cl) != len(own_cl):
        return False
    try:
        for fv_name, o_cell, r_cell in zip(own_repr.__code__.co_freevars, other_cl, own_cl, strict=True):
            o_val = o_cell.cell_contents
            r_val = r_cell.cell_contents
            if fv_name == 'repr_running':
                if type(o_val) is not set:
                    return False
            elif fv_name == 'user_function':
                if (
                    not _same_receipt_func(o_val, r_val, cls)
                    or not _allowed_receipt_globals(o_val.__globals__, other_globals)
                ):
                    return False
            elif type(r_val) is str:
                if type(o_val) is not str or o_val != r_val:
                    return False
            else:
                expected_cell = cls if r_val is Receipt else r_val
                if o_val is not expected_cell:
                    return False
    except ValueError:
        return False
    return True


def _is_receipt(value: object) -> bool:
    cls = type(value)
    if cls is not Receipt:
        if (
            type(cls) is not type
            or type(cls.__name__) is not str
            or cls.__name__ != 'Receipt'
            or type(cls.__module__) is not str
            or cls.__module__ != __name__
            or type(getattr(cls, '__qualname__', None)) is not str
            or cls.__qualname__ != 'Receipt'
            or cls.__bases__ != (object,)
        ):
            return False
        own_dict = Receipt.__dict__
        cls_dict = cls.__dict__
        if frozenset(cls_dict) != frozenset(own_dict):
            return False
        if (
            type(cls_dict['__module__']) is not str
            or cls_dict['__module__'] != __name__
            or type(cls_dict['__doc__']) is not str
            or cls_dict['__doc__'] != own_dict['__doc__']
            or type(cls_dict['__match_args__']) is not tuple
            or cls_dict['__match_args__'] != own_dict['__match_args__']
            or type(cls_dict['__annotations__']) is not dict
            or cls_dict['__annotations__'] != own_dict['__annotations__']
            or any(type(k) is not str or type(v) is not str for k, v in cls_dict['__annotations__'].items())
        ):
            return False
        for desc_name in ('__dict__', '__weakref__'):
            if not _same_descriptor(cls_dict[desc_name], own_dict[desc_name], cls, Receipt):
                return False
        if '__firstlineno__' in own_dict:
            if type(cls_dict['__firstlineno__']) is not int or cls_dict['__firstlineno__'] != own_dict['__firstlineno__']:
                return False
        if '__static_attributes__' in own_dict:
            if (
                type(cls_dict['__static_attributes__']) is not tuple
                or cls_dict['__static_attributes__'] != own_dict['__static_attributes__']
            ):
                return False
        if '__replace__' in own_dict and cls_dict['__replace__'] is not own_dict['__replace__']:
            return False
        own_params = own_dict['__dataclass_params__']
        params = cls_dict['__dataclass_params__']
        if type(params) is not type(own_params):
            return False
        if any(getattr(params, slot) is not getattr(own_params, slot) for slot in own_params.__slots__):
            return False
        fields = cls_dict['__dataclass_fields__']
        if type(fields) is not dict or tuple(fields) != ('encoded',) or type(next(iter(fields))) is not str:
            return False
        own_field = own_dict['__dataclass_fields__']['encoded']
        field = fields['encoded']
        if type(field) is not type(own_field):
            return False
        for slot in own_field.__slots__:
            got, want = getattr(field, slot), getattr(own_field, slot)
            if slot in ('name', 'type', 'doc', 'metadata'):
                if type(got) is not type(want) or got != want:
                    return False
            elif got is not want:
                return False
        sha_prop = cls_dict['sha256']
        if (
            type(sha_prop) is not property
            or sha_prop.fset is not None
            or sha_prop.fdel is not None
            or not _same_receipt_func(sha_prop.fget, own_dict['sha256'].fget, cls)
        ):
            return False
        other_globals = sha_prop.fget.__globals__
        if not _valid_receipt_globals(other_globals):
            return False
        post_init = cls_dict['__post_init__']
        if (
            not _same_receipt_func(post_init, own_dict['__post_init__'], cls)
            or post_init.__globals__ is not other_globals
        ):
            return False
        for method_name in ('__init__', '__setattr__', '__delattr__', '__eq__', '__hash__'):
            other_fn = cls_dict[method_name]
            if (
                not _same_receipt_func(other_fn, own_dict[method_name], cls)
                or not _allowed_receipt_globals(other_fn.__globals__, other_globals)
            ):
                return False
        if not _same_receipt_repr(cls_dict['__repr__'], own_dict['__repr__'], cls, other_globals):
            return False
    try:
        inst_dict = object.__getattribute__(value, '__dict__')
    except AttributeError:
        return False
    return (
        type(inst_dict) is dict
        and set(inst_dict) == {'encoded'}
        and type(inst_dict['encoded']) is bytes
    )


def validate(receipt: Receipt, expected: dict, policy: dict, *,
             artifact: bytes | None = None, artifact_digest: str | None = None) -> None:
    """Pure exact binding check. Caller must separately authenticate CI evidence."""
    if not _is_receipt(receipt):
        raise ContractError('receipt required')
    encoded = object.__getattribute__(receipt, 'encoded')
    _expected(expected, policy)
    if len(encoded) > _MAX_RECEIPT_BYTES:
        raise ContractError('JSON exceeds maximum size')
    try:
        record = parse(encoded.decode('utf-8'))
    except UnicodeError as e:
        raise ContractError('invalid receipt UTF-8') from e
    if canonical(record) != encoded or type(record) is not dict or set(record) != {'bindings', 'results'}:
        raise ContractError('noncanonical receipt')
    if canonical(record['bindings']) != canonical(expected):
        raise ContractError('binding mismatch')
    wanted = {key: {'contract_digest': digest(contract), 'status': 'passed'}
              for key, contract in policy['features'].items()}
    if canonical(record['results']) != canonical(wanted):
        raise ContractError('feature evidence mismatch')
    if artifact is None and artifact_digest is None:
        raise ContractError('artifact evidence required')
    if artifact is not None and type(artifact) is not bytes:
        raise ContractError('artifact must be immutable bytes')
    if artifact is not None and hashlib.sha256(artifact).hexdigest() != expected['artifact_sha256']:
        raise ContractError('artifact mismatch')
    if artifact_digest is not None and (
        type(artifact_digest) is not str
        or _SHA256_RE.fullmatch(artifact_digest) is None
        or artifact_digest != expected['artifact_sha256']
    ):
        raise ContractError('artifact digest mismatch')


@dataclass(frozen=True)
class Result:
    status: str
    reason: str
    generation: int


@dataclass(frozen=True)
class TransactionContext:
    schema_version: int
    group: str
    kind: str
    cas_generation: int
    generation: int
    transaction_id: str
    verified: str
    baseline: str | None
    target: str
    rule_digest: str


@dataclass(frozen=True)
class ReservationIntent:
    """Nonsecret independent native maintenance and plugin journal counters."""
    native_generation: int
    plugin_generation: int
    server_id: str
    daemon_incarnation: str


@dataclass(frozen=True)
class BeginResult:
    """Trusted adapter classification; busy requires authoritative typed refusal."""
    status: str


@dataclass(frozen=True)
class KnownFailedHeld:
    """Descriptive trusted-adapter observation, never a native execution brand."""
    reason: str
    plugin_generation: int


@dataclass
class Adapters:
    """Trusted orchestration callbacks, never serialized grants/execution brands.

    prepare binds current protected rule/context and reads coherent native counters.
    reserve returns BeginResult only; it must never infer busy from generic errors.
    finish sends END only after durable release intent. released observes independently.
    Tokens remain private to the adapter, never in these objects or the Journal.
    """
    observe: Callable[[], str]
    preflight: Callable[[str], bool]
    stage: Callable[[str, bytes], None]
    activate: Callable[[str], KnownFailedHeld | None]
    verify: Callable[[str], bool]
    recover: Callable[[str], KnownFailedHeld | None]
    retained: Callable[[str], bool]
    authority: Callable[[str, str], bool] = lambda operation, identity: False
    authenticate: Callable[[Receipt], bool] = lambda receipt: False
    policy: Callable[[], dict] = lambda: {}
    reserve: Callable | None = None
    prepare: Callable | None = None
    finish: Callable | None = None
    released: Callable | None = None
    reuse: Callable | None = None


def _identity(value) -> bool:
    return type(value) is str and len(value) <= 1024 and _nonempty_clean_str(value)


def _validate_group(group) -> str:
    if (
        not _identity(group)
        or group in {'.', '..'}
        or '..' in group
        or '/' in group
        or '\\' in group
        or any(ch.isspace() for ch in group)
    ):
        raise ContractError('invalid compatibility group')
    return group


def _validate_directory(directory) -> Path:
    # Require an explicit non-tilde path; never call expanduser or fall back to HOME.
    if directory is None or type(directory) is bytes:
        raise ContractError('invalid journal directory')
    try:
        raw = os.fspath(directory)
    except (TypeError, ValueError) as e:
        raise ContractError('invalid journal directory') from e
    if not _nonempty_clean_str(raw):
        raise ContractError('invalid journal directory')
    if raw.startswith('~'):
        raise ContractError('unexpanded tilde in journal directory')
    path = Path(raw)
    if '..' in path.parts:
        raise ContractError('unsafe journal directory')
    return Path(os.path.abspath(raw))


def _check_root_alias_dir(fd: int) -> None:
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or (
        (st.st_mode & 0o022) and not (st.st_mode & stat.S_ISVTX)
    ):
        raise ContractError('unsafe journal path')


def _open_macos_root_alias(root_fd: int, part: str, flags: int) -> int:
    link_st = os.stat(part, dir_fd=root_fd, follow_symlinks=False)
    if not stat.S_ISLNK(link_st.st_mode) or link_st.st_uid != 0:
        raise ContractError('unsafe journal path')
    target = os.readlink(part, dir_fd=root_fd)
    if target not in (f'private/{part}', f'/private/{part}'):
        raise ContractError('unsafe journal path')
    priv_fd = os.open('private', flags, dir_fd=root_fd)
    try:
        _check_root_alias_dir(priv_fd)
        next_fd = os.open(part, flags, dir_fd=priv_fd)
    finally:
        os.close(priv_fd)
    try:
        _check_root_alias_dir(next_fd)
    except Exception:
        os.close(next_fd)
        raise
    return next_fd


def _open_dir_nofollow(directory: Path, *, create: bool = False) -> int:
    if not directory.is_absolute() or '..' in directory.parts:
        raise ContractError('unsafe journal path')
    parts = [p for p in directory.parts[1:] if p and p != '.']
    cur_fd = os.open('/', _DIR_OPEN_FLAGS)
    try:
        for idx, part in enumerate(parts):
            try:
                next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o700, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                else:
                    try:
                        os.fsync(cur_fd)
                    except OSError as exc:
                        if exc.errno not in (errno.EINVAL, errno.EROFS, errno.ENOTSUP):
                            raise
                next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except OSError as exc:
                if (
                    sys.platform == 'darwin'
                    and idx == 0
                    and exc.errno == errno.ELOOP
                    and part in _MACOS_ROOT_ALIASES
                ):
                    next_fd = _open_macos_root_alias(cur_fd, part, _DIR_OPEN_FLAGS)
                else:
                    raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def _context(value):
    if type(value) is not dict:
        raise ContractError('invalid transaction context')
    try:
        c = TransactionContext(**value)
    except (TypeError, ValueError) as error:
        raise ContractError('invalid transaction context') from error
    if (type(c.schema_version) is not int or c.schema_version != 1 or
            type(c.kind) is not str or c.kind not in {'deploy', 'reconcile', 'verified-rollback', 'resume', 'reconcile-release'} or
            any(not _identity(v) for v in (c.group, c.verified, c.target)) or
            (c.baseline is not None and not _identity(c.baseline)) or
            type(c.cas_generation) is not int or c.cas_generation < 0 or
            type(c.generation) is not int or c.generation != c.cas_generation + 1 or
            type(c.transaction_id) is not str or _TX_ID_RE.fullmatch(c.transaction_id) is None or
            type(c.rule_digest) is not str or _SHA256_RE.fullmatch(c.rule_digest) is None):
        raise ContractError('invalid transaction context')
    _validate_group(c.group)
    return c


def _reservation(value):
    if type(value) is not dict:
        raise ContractError('invalid reservation intent')
    try:
        r = ReservationIntent(**value)
    except (TypeError, ValueError) as error:
        raise ContractError('invalid reservation intent') from error
    if (type(r.native_generation) is not int or r.native_generation <= 0 or
            type(r.plugin_generation) is not int or r.plugin_generation < 0 or
            not _identity(r.server_id) or not _identity(r.daemon_incarnation)):
        raise ContractError('invalid reservation intent')
    return r


class Journal:
    """One versioned atomic record per compatibility group; never a token ledger."""
    RELEASE_STATES = {'verified_held', 'release_intent', 'release_uncertain'}
    STATES = RELEASE_STATES | {'runtime_verified', 'reservation_intent', 'reservation_unknown',
                              'preflight', 'stage', 'activate', 'verify', 'recover', 'recovery_required', 'known_failed_held'}

    def __init__(self, directory: Path, group: str):
        self.directory = _validate_directory(directory)
        self.group = _validate_group(group)
        self.path = self.directory / (digest(group) + '.json')

    def _entry_parts(self, suffix: str | None = None) -> tuple[Path, str]:
        path = self.path if suffix is None else self.path.with_suffix(suffix)
        name = path.name
        if not name or name in {'.', '..'} or '/' in name or '\\' in name or _has_control(name):
            raise ContractError('unsafe journal path')
        return _validate_directory(path.parent), name

    @contextmanager
    def locked(self):
        directory, lock_name = self._entry_parts('.lock')
        try:
            dir_fd = _open_dir_nofollow(directory, create=True)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise ContractError('unsafe journal path') from exc
            raise
        lock_fd = -1
        try:
            try:
                lock_fd = os.open(lock_name, _LOCK_OPEN_FLAGS, 0o600, dir_fd=dir_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise ContractError('unsafe journal lock') from exc
                raise
            st = os.fstat(lock_fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise ContractError('unsafe journal lock')
            if (st.st_mode & 0o777) != 0o600 and st.st_uid == os.geteuid():
                os.fchmod(lock_fd, 0o600)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                except OSError:
                    pass
        finally:
            if lock_fd >= 0:
                try:
                    os.close(lock_fd)
                except OSError:
                    pass
            os.close(dir_fd)

    def _exists_nofollow(self) -> bool:
        directory, file_name = self._entry_parts()
        try:
            dir_fd = _open_dir_nofollow(directory, create=False)
        except FileNotFoundError:
            return False
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise ContractError('unsafe journal path') from exc
            raise
        try:
            os.stat(file_name, dir_fd=dir_fd, follow_symlinks=False)
            return True
        except FileNotFoundError:
            return False
        finally:
            os.close(dir_fd)

    def read(self):
        directory, file_name = self._entry_parts()
        try:
            dir_fd = _open_dir_nofollow(directory, create=False)
        except FileNotFoundError as exc:
            raise ContractError('journal not enrolled') from exc
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise ContractError('unsafe journal path') from exc
            raise
        try:
            try:
                fd = os.open(file_name, _FILE_READ_FLAGS, dir_fd=dir_fd)
            except FileNotFoundError as exc:
                raise ContractError('journal not enrolled') from exc
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise ContractError('unsafe journal file') from exc
                raise
            try:
                before = os.fstat(fd)
                if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                    raise ContractError('unsafe journal file')
                if before.st_size > _MAX_JOURNAL_BYTES:
                    raise ContractError('journal exceeds maximum size')
                chunks = bytearray()
                remaining = _MAX_JOURNAL_BYTES + 1
                while remaining > 0:
                    chunk = os.read(fd, min(65536, remaining))
                    if not chunk:
                        break
                    chunks.extend(chunk)
                    remaining -= len(chunk)
                if len(chunks) > _MAX_JOURNAL_BYTES:
                    raise ContractError('journal exceeds maximum size')
                raw = bytes(chunks)
            finally:
                os.close(fd)
        finally:
            os.close(dir_fd)
        try:
            text = raw.decode('utf-8')
        except UnicodeError as exc:
            raise ContractError('invalid journal UTF-8') from exc
        row = parse(text)
        if type(row) is not dict or type(row.get('group')) is not str or row.get('group') != self.group:
            raise ContractError('incompatible group')
        if set(row) != {'schema_version', 'group', 'generation', 'verified', 'baseline',
                        'state', 'candidate', 'transaction', 'promotion_hold'} or type(row['schema_version']) is not int or row['schema_version'] != 2:
            raise ContractError('unsupported journal schema; explicit enrollment/migration required')
        if type(row['generation']) is not int or row['generation'] < 0:
            raise ContractError('invalid generation')
        if not _identity(row['verified']):
            raise ContractError('missing verified identity')
        if row['baseline'] is not None and (not _identity(row['baseline']) or row['baseline'] == row['verified']):
            raise ContractError('invalid baseline')
        if type(row['promotion_hold']) is not bool:
            raise ContractError('invalid promotion hold')
        if type(row['state']) is not str or row['state'] not in self.STATES:
            raise ContractError('invalid journal state')
        if row['candidate'] is not None and not _identity(row['candidate']):
            raise ContractError('invalid candidate')
        tx = row['transaction']
        if row['state'] == 'runtime_verified':
            if tx is not None or row['candidate'] is not None:
                raise ContractError('unexpected settled transaction')
        else:
            if type(tx) is not dict or set(tx) not in ({'context', 'reservation'}, {'context', 'reservation', 'origin'}):
                raise ContractError('missing transaction intent')
            c, r = _context(tx['context']), _reservation(tx['reservation'])
            if 'origin' in tx:
                origin = tx['origin']
                if type(origin) is not dict or set(origin) != {'context', 'reservation'}:
                    raise ContractError('invalid reservation origin')
                oc, ore = _context(origin['context']), _reservation(origin['reservation'])
                if (oc.group != c.group or oc.generation > c.generation or
                        oc.kind not in {'deploy', 'reconcile', 'verified-rollback'} or
                        oc.verified != c.verified or oc.baseline != c.baseline or
                        ore.native_generation != r.native_generation or ore.server_id != r.server_id or
                        ore.daemon_incarnation != r.daemon_incarnation or ore.plugin_generation > r.plugin_generation):
                    raise ContractError('inconsistent reservation origin')
                if oc.generation == c.generation:
                    if oc != c:
                        raise ContractError('changed original transaction')
                elif c.kind != ('reconcile' if oc.kind == 'deploy' else oc.kind) or c.target != (oc.verified if oc.kind == 'deploy' else oc.target):
                    raise ContractError('changed original recovery direction')
            elif row['state'] == 'known_failed_held':
                raise ContractError('missing confirmed reservation origin')
            if c.group != self.group or c.generation != row['generation'] or row['candidate'] != c.target:
                raise ContractError('inconsistent transaction intent')
            if type(c.kind) is not str or c.kind not in {'deploy', 'reconcile', 'verified-rollback'}:
                raise ContractError('invalid persisted transaction kind')
            if c.kind == 'verified-rollback' and (c.baseline is None or c.target != c.baseline):
                raise ContractError('invalid rollback intent')
            if c.kind == 'reconcile' and c.target != c.verified:
                raise ContractError('invalid reconciliation intent')
            if row['state'] in self.RELEASE_STATES:
                baseline = c.verified if c.kind == 'deploy' else None if c.kind == 'verified-rollback' else c.baseline
                if row['verified'] != c.target or row['baseline'] != baseline:
                    raise ContractError('inconsistent committed identity')
            elif row['verified'] != c.verified or row['baseline'] != c.baseline:
                raise ContractError('inconsistent previous identity')
        return row

    def write(self, row):
        data = canonical(row)
        if len(data) > _MAX_JOURNAL_BYTES:
            raise ContractError('journal exceeds maximum size')
        directory, file_name = self._entry_parts()
        try:
            dir_fd = _open_dir_nofollow(directory, create=False)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise ContractError('unsafe journal path') from exc
            raise
        name = None
        tmp_name = None
        verified_tmp = False
        replaced = False
        try:
            fd, name = tempfile.mkstemp(dir=directory, prefix='.transaction-')
            tmp_name = os.path.basename(name)
            try:
                tmp_st = os.fstat(fd)
                created = os.stat(tmp_name, dir_fd=dir_fd, follow_symlinks=False)
                if (
                    not stat.S_ISREG(created.st_mode)
                    or created.st_dev != tmp_st.st_dev
                    or created.st_ino != tmp_st.st_ino
                ):
                    raise ContractError('unsafe journal temp file')
                verified_tmp = True
                os.fchmod(fd, 0o600)
                view = memoryview(data)
                written = 0
                while written < len(view):
                    count = os.write(fd, view[written:])
                    if count <= 0:
                        raise OSError(errno.EIO, 'short journal write')
                    written += count
                os.fsync(fd)
            finally:
                os.close(fd)
            if os.replace in os.supports_dir_fd:
                os.replace(tmp_name, file_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            else:
                os.replace(name, directory / file_name)
            replaced = True
            os.fsync(dir_fd)
        finally:
            if verified_tmp and not replaced and tmp_name is not None:
                try:
                    if os.unlink in os.supports_dir_fd:
                        os.unlink(tmp_name, dir_fd=dir_fd)
                    elif name is not None:
                        os.unlink(name)
                except OSError:
                    pass
            os.close(dir_fd)

    def enroll(self, verified: str, adapters: Adapters):
        with self.locked():
            if self._exists_nofollow():
                raise ContractError('already enrolled')
            observed = adapters.observe()
            if (
                not _identity(verified)
                or adapters.authority('enroll', verified) is not True
                or type(observed) is not str
                or observed != verified
                or adapters.retained(verified) is not True
            ):
                raise ContractError('enrollment evidence missing')
            self.write({'schema_version': 2, 'group': self.group, 'generation': 0,
                        'verified': verified, 'baseline': None, 'state': 'runtime_verified',
                        'candidate': None, 'transaction': None, 'promotion_hold': False})

    def _new_context(self, row, kind, target, rule_digest):
        return _context(dict(schema_version=1, group=self.group, kind=kind,
                             cas_generation=row['generation'], generation=row['generation'] + 1,
                             transaction_id=uuid.uuid4().hex, verified=row['verified'],
                             baseline=row['baseline'], target=target, rule_digest=rule_digest))

    @staticmethod
    def _hooks(adapters, rule_digest):
        return (all(callable(f) for f in (adapters.prepare, adapters.reserve, adapters.finish)) and
                type(rule_digest) is str and _SHA256_RE.fullmatch(rule_digest) is not None)

    def _begin(self, row, adapters, context, policy=None):
        """Plan is read-only. No BEGIN until its exact nonsecret intent is durable."""
        intent = adapters.prepare(context)
        if type(intent) is not ReservationIntent:
            raise ContractError('reservation plan required')
        _reservation(asdict(intent))
        operations = ('preflight', 'stage', 'activate', 'verify') if context.kind == 'deploy' else ('recover', 'verify')
        for operation in operations:
            if adapters.authority(operation, context.target) is not True:
                raise ContractError('permission_' + operation)
        retained = context.verified if context.kind == 'deploy' else context.target
        if adapters.retained(retained) is not True:
            raise ContractError('recovery_artifact_missing')
        if policy is not None and canonical(adapters.policy()) != canonical(policy):
            raise ContractError('policy_changed')
        close_on_busy = row['state'] == 'runtime_verified'
        row.update(generation=context.generation, candidate=context.target,
                   transaction={'context': asdict(context), 'reservation': asdict(intent)},
                   state='reservation_intent')
        self.write(row)
        try:
            result = adapters.reserve(context, intent)
            if type(result) is not BeginResult or result.status not in {'held', 'busy'}:
                raise ContractError('native begin uncertain')
        except Exception:  # noqa: BLE001 - adapter callbacks are untrusted: any failure journals reservation_unknown (fails closed)
            row['state'] = 'reservation_unknown'
            self.write(row)
            return None
        if result.status == 'busy':
            # Only typed no-transition refusal can close an unstarted attempt.
            if close_on_busy:
                row.update(state='runtime_verified', candidate=None, transaction=None)
            else:
                row['state'] = 'recovery_required'
            self.write(row)
            return False
        return True

    def _known_failed(self, row, observation):
        """Only a normal exact typed adapter return can describe confirmed failure."""
        if (type(observation) is not KnownFailedHeld or type(observation.reason) is not str or
                observation.reason not in {'compiler_error', 'initialization_rejected'} or
                type(observation.plugin_generation) is not int or
                not 0 <= observation.plugin_generation <= 2**53 - 1):
            raise ContractError('unconfirmed native outcome')
        tx = row['transaction']
        original = tx.get('origin', {'context': tx['context'], 'reservation': tx['reservation']})
        current = _reservation(tx['reservation'])
        if observation.plugin_generation < current.plugin_generation:
            raise ContractError('stale known failure CAS')
        # Preserve the BEGIN context/intent before rotating only the plugin CAS.
        row['transaction'] = dict(tx, origin=original, reservation=asdict(ReservationIntent(
            current.native_generation, observation.plugin_generation, current.server_id, current.daemon_incarnation)))
        row['state'] = 'known_failed_held'
        self.write(row)
        return Result('known_failed_held', observation.reason, row['generation'])

    def _reuse(self, row, adapters, context):
        """No BEGIN, token reconstruction or fallback on any same-held failure."""
        if not callable(adapters.reuse):
            raise ContractError('same_held_reuse_required')
        origin = row['transaction']['origin']
        original_context = _context(origin['context'])
        original_intent = _reservation(origin['reservation'])
        current = _reservation(row['transaction']['reservation'])
        intent = adapters.prepare(context)
        if type(intent) is not ReservationIntent:
            raise ContractError('reservation plan required')
        _reservation(asdict(intent))
        if (intent != current or intent.native_generation != original_intent.native_generation or
                intent.server_id != original_intent.server_id or intent.daemon_incarnation != original_intent.daemon_incarnation):
            raise ContractError('same_held_identity_or_CAS_changed')
        if any(adapters.authority(op, context.target) is not True for op in ('recover', 'verify')) or adapters.retained(context.target) is not True:
            raise ContractError('same_held_recovery_not_authorized')
        row.update(generation=context.generation, candidate=context.target, state='reservation_intent',
                   transaction={'context': asdict(context), 'reservation': asdict(intent), 'origin': origin})
        self.write(row)
        try:
            outcome = adapters.reuse(context, intent, original_context, original_intent)
            if type(outcome) is not BeginResult or outcome.status != 'held':
                raise ContractError('same held owner unconfirmed')
        except Exception:  # noqa: BLE001 - adapter callbacks are untrusted: any failure journals reservation_unknown (fails closed)
            row['state'] = 'reservation_unknown'
            self.write(row)
            return None
        return True

    def _release(self, row, adapters, context):
        intent = _reservation(row['transaction']['reservation'])
        # No unauthorized release after verification waits; this state never rolls back.
        observed = adapters.observe()
        if (adapters.authority('verify', context.target) is not True or
                adapters.retained(context.target) is not True or
                type(observed) is not str or observed != context.target or
                adapters.verify(context.target) is not True or
                adapters.authority('verify', context.target) is not True):
            return Result('hold', 'verified_release_not_authorized', row['generation'])
        # A crash/write failure from here is release reconciliation, never rollback.
        row['state'] = 'release_intent'
        self.write(row)
        try:
            if adapters.finish(context, intent) is not True:
                raise ContractError('release acknowledgement uncertain')
            settled = dict(row, state='runtime_verified', candidate=None, transaction=None)
            self.write(settled)
        except Exception:  # noqa: BLE001 - adapter callbacks are untrusted: any failure journals release_uncertain (fails closed)
            row['state'] = 'release_uncertain'
            self.write(row)
            return Result('release_uncertain', 'release_not_acknowledged', row['generation'])
        return Result('runtime_verified', 'verified' if context.kind == 'deploy' else 'recovered', row['generation'])

    def deploy(self, receipt: Receipt, expected: dict, policy: dict, artifact: bytes,
               adapters: Adapters, *, previous: str, generation: int,
               migration: str = 'unsupported', dry_run: bool = False,
               rule_digest: str | None = None) -> Result:
        if type(artifact) is not bytes:
            raise ContractError('artifact must be immutable bytes')
        if type(dry_run) is not bool:
            raise ContractError('invalid dry_run flag')
        policy = parse(canonical(policy).decode('utf-8'))
        expected = parse(canonical(expected).decode('utf-8'))
        validate(receipt, expected, policy, artifact=artifact)
        if type(policy.get('compatibility_group')) is not str or policy.get('compatibility_group') != self.group:
            raise ContractError('incompatible candidate group')
        target = hashlib.sha256(object.__getattribute__(receipt, 'encoded')).hexdigest()
        if dry_run:
            if type(generation) is not int or generation < 0:
                raise ContractError('invalid generation')
            return Result('dry_run', 'no callbacks or filesystem changes', generation)
        with self.locked():
            row = self.read()
            def result(status, reason): return Result(status, reason, row['generation'])
            if (
                type(generation) is not int
                or generation < 0
                or row['generation'] != generation
                or type(previous) is not str
                or row['verified'] != previous
            ):
                return result('hold', 'stale_job')
            if row['state'] != 'runtime_verified':
                adapters.observe()
                return result('recovery_required', 'unfinished_transaction')
            if row['promotion_hold']:
                return result('hold', 'promotion_hold')
            if target == previous:
                return result('hold', 'already_verified')
            observed = adapters.observe()
            if type(observed) is not str or observed != previous:
                return result('recovery_required', 'runtime_drift')
            if type(migration) is not str or migration != 'binary_only':
                return result('hold', 'unsafe_migration')
            if adapters.authenticate(receipt) is not True:
                return result('hold', 'unauthenticated_evidence')
            if not self._hooks(adapters, rule_digest):
                return result('hold', 'reservation_required')
            if adapters.retained(previous) is not True:
                return result('hold', 'recovery_artifact_missing')
            context = self._new_context(row, 'deploy', target, rule_digest)
            # prepare binds callbacks to the actual locked context, before authority checks.
            try:
                # Initial authority checks happen inside _begin's read-only prepare binding.
                started = self._begin(row, adapters, context, policy)
            except Exception as error:  # noqa: BLE001 - adapter or journal failure holds with a bounded reason (fails closed)
                return result(
                    'hold' if row['state'] == 'runtime_verified' else 'recovery_required',
                    _sanitize_text(str(error), max_len=_MAX_REASON_LEN) if isinstance(error, ContractError) else 'reservation_prepare_failed',
                )
            if started is None:
                return result('recovery_required', 'reservation_unknown')
            if started is False:
                return result('hold', 'busy')
            native_started = False
            try:
                for operation in ('preflight', 'stage', 'activate', 'verify'):
                    if adapters.authority(operation, target) is not True:
                        raise ContractError('authority_revoked')
                    if canonical(adapters.policy()) != canonical(policy):
                        raise ContractError('policy_changed')
                    if operation == 'activate':
                        pre_obs = adapters.observe()
                        if type(pre_obs) is not str or pre_obs != previous or adapters.retained(previous) is not True:
                            raise ContractError('activation_precondition_changed')
                    row['state'] = operation
                    self.write(row)
                    if operation == 'stage':
                        adapters.stage(target, artifact)
                    elif operation == 'activate':
                        native_started = True
                        outcome = adapters.activate(target)
                        if type(outcome) is KnownFailedHeld:
                            return self._known_failed(row, outcome)
                        if outcome is not None:
                            raise ContractError('unconfirmed native outcome')
                    elif getattr(adapters, operation)(target) is not True:
                        raise ContractError(operation + ' refused')
                post_obs = adapters.observe()
                if adapters.authority('verify', target) is not True or type(post_obs) is not str or post_obs != target or adapters.retained(target) is not True:
                    raise ContractError('runtime or retained artifact mismatch')
                committed = dict(row, state='verified_held', verified=target, baseline=previous)
                self.write(committed)
            except Exception as error:  # noqa: BLE001 - adapter or journal failure journals recovery_required with a bounded reason (fails closed)
                row['state'] = 'reservation_unknown' if native_started else 'recovery_required'
                self.write(row)
                return result(
                    'recovery_required',
                    _sanitize_text(str(error), max_len=_MAX_REASON_LEN) if isinstance(error, ContractError) else 'callback_or_journal_failure',
                )
            return self._release(committed, adapters, context)

    def recover(self, adapters: Adapters, *, generation: int, rollback_target: str | None = None,
                rule_digest: str | None = None) -> Result:
        with self.locked():
            row = self.read()
            def result(status, reason): return Result(status, reason, row['generation'])
            if type(generation) is not int or generation < 0 or row['generation'] != generation:
                return result('hold', 'stale_job')
            if row['state'] in self.RELEASE_STATES:
                return result('hold', 'release_reconciliation_required')
            if row['state'] in {'reservation_intent', 'reservation_unknown', 'activate', 'verify', 'recover'}:
                return result('hold', 'reservation_unknown')
            if row['state'] == 'runtime_verified':
                if rollback_target is None:
                    return result('hold', 'no_unfinished_transaction')
                if type(rollback_target) is not str or row['baseline'] is None or rollback_target != row['baseline']:
                    return result('hold', 'rollback_target_not_baseline')
                kind, target = 'verified-rollback', rollback_target
            else:
                old = _context(row['transaction']['context'])
                kind = old.kind if old.kind != 'deploy' else 'reconcile'
                target = old.target if old.kind != 'deploy' else old.verified
                if rollback_target is not None and (type(rollback_target) is not str or rollback_target != target):
                    return result('hold', 'recovery_direction_conflict')
            if not self._hooks(adapters, rule_digest):
                return result('hold', 'recovery_not_authorized_or_available')
            context = self._new_context(row, kind, target, rule_digest)
            same_held = row['state'] == 'known_failed_held'
            if 'origin' in (row['transaction'] or {}) and not same_held:
                return result('hold', 'same_held_outcome_not_confirmed')
            try:
                started = self._reuse(row, adapters, context) if same_held else self._begin(row, adapters, context)
            except Exception as error:  # noqa: BLE001 - adapter or journal failure holds with a bounded reason (fails closed)
                return result(
                    'hold',
                    _sanitize_text(str(error), max_len=_MAX_REASON_LEN) if isinstance(error, ContractError) else 'reservation_prepare_failed',
                )
            if started is None:
                return result('recovery_required', 'reservation_unknown')
            if started is False:
                return result('hold', 'busy')
            try:
                adapters.observe()
                if any(adapters.authority(op, target) is not True for op in ('recover', 'verify')) or adapters.retained(target) is not True:
                    raise ContractError('recovery_not_authorized_or_available')
                row['state'] = 'recover'
                self.write(row)
                outcome = adapters.recover(target)
                if type(outcome) is KnownFailedHeld:
                    return self._known_failed(row, outcome)
                if outcome is not None:
                    raise ContractError('unconfirmed native outcome')
                observed = adapters.observe()
                if (
                    adapters.authority('verify', target) is not True
                    or adapters.authority('recover', target) is not True
                    or type(observed) is not str
                    or observed != target
                    or adapters.retained(target) is not True
                    or adapters.verify(target) is not True
                ):
                    raise ContractError('recovery verification failed')
                committed = dict(row, state='verified_held', verified=target,
                                 baseline=None if kind == 'verified-rollback' else row['baseline'],
                                 promotion_hold=row['promotion_hold'] or kind == 'verified-rollback')
                self.write(committed)
            except Exception:  # noqa: BLE001 - adapter or journal failure journals reservation_unknown (fails closed)
                row['state'] = 'reservation_unknown'
                self.write(row)
                return result('recovery_required', 'recovery_failed')
            return self._release(committed, adapters, context)

    def resume(self, adapters: Adapters, *, generation: int, rule_digest: str | None = None) -> Result:
        """Clear rollback promotion hold only under a distinct current explicit grant."""
        with self.locked():
            row = self.read()
            if type(generation) is not int or generation < 0 or row['generation'] != generation:
                return Result('hold', 'stale_job', row['generation'])
            if row['state'] != 'runtime_verified' or not row['promotion_hold']:
                return Result('hold', 'resume_not_available', row['generation'])
            try:
                c = self._new_context(row, 'resume', row['verified'], rule_digest)
                if not callable(adapters.prepare):
                    raise ContractError('context binding required')
                adapters.prepare(c)  # read-only, never reserve/END
                obs1 = adapters.observe()
                if (
                    any(adapters.authority(op, c.target) is not True for op in ('resume', 'verify'))
                    or adapters.retained(c.target) is not True
                    or type(obs1) is not str
                    or obs1 != c.target
                    or adapters.verify(c.target) is not True
                ):
                    raise ContractError('resume not authorized')
                obs2 = adapters.observe()
                if (
                    any(adapters.authority(op, c.target) is not True for op in ('resume', 'verify'))
                    or adapters.retained(c.target) is not True
                    or type(obs2) is not str
                    or obs2 != c.target
                ):
                    raise ContractError('resume revoked')
            except Exception:  # noqa: BLE001 - adapter callbacks are untrusted: any failure denies the resume (fails closed)
                return Result('hold', 'resume_not_authorized', row['generation'])
            row.update(generation=c.generation, promotion_hold=False)
            self.write(row)
            return Result('runtime_verified', 'resumed', row['generation'])

    def reconcile_release(self, adapters: Adapters, *, generation: int,
                          rule_digest: str | None = None) -> Result:
        """Observe a matched authorized idle commit; never retry END or binary work."""
        with self.locked():
            row = self.read()
            def result(status, reason): return Result(status, reason, row['generation'])
            if type(generation) is not int or generation < 0 or row['generation'] != generation:
                return result('hold', 'stale_job')
            if row['state'] not in self.RELEASE_STATES:
                return result('hold', 'no_release_intent')
            original = _context(row['transaction']['context'])
            intent = _reservation(row['transaction']['reservation'])
            try:
                c = self._new_context(row, 'reconcile-release', original.target, rule_digest)
                if not callable(adapters.prepare) or not callable(adapters.released):
                    raise ContractError('release observation required')
                adapters.prepare(c)
                if any(adapters.authority(op, c.target) is not True for op in ('reconcile-release', 'verify')):
                    raise ContractError('release reconciliation not authorized')
                obs1 = adapters.observe()
                if (
                    adapters.retained(c.target) is not True
                    or type(obs1) is not str
                    or obs1 != c.target
                    or adapters.verify(c.target) is not True
                ):
                    raise ContractError('release target not verified')
                if adapters.released(original, intent) is not True:
                    raise ContractError('matched authorized idle not proven')
                obs2 = adapters.observe()
                if (
                    any(adapters.authority(op, c.target) is not True for op in ('reconcile-release', 'verify'))
                    or adapters.retained(c.target) is not True
                    or type(obs2) is not str
                    or obs2 != c.target
                    or adapters.verify(c.target) is not True
                ):
                    raise ContractError('release reconciliation revoked')
            except Exception:  # noqa: BLE001 - adapter callbacks are untrusted: any failure keeps release reconciliation required (fails closed)
                return result('hold', 'release_reconciliation_required')
            row.update(state='runtime_verified', candidate=None, transaction=None, generation=c.generation)
            self.write(row)
            return result('runtime_verified', 'release_reconciled')
