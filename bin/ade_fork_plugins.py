"""Trusted, offline master-source snapshot recipe. No activation or authority."""
from __future__ import annotations

import base64
from collections.abc import Mapping
import ctypes
import errno
import hashlib
import ipaddress
import math
import os
from pathlib import Path, PurePath, PurePosixPath
import re
import secrets
import selectors
import signal
import stat
import subprocess
import sys
import time
import unicodedata
from urllib.parse import unquote, unquote_plus

from ade_fork_release import ContractError, canonical, parse, validate

MAX_BYTES = 64 * 1024 * 1024
MAX_FILES = 20000
MAX_STDERR_BYTES = 65_536
MAX_SANITIZE_CHARS = 65_536
MAX_TREE_DEPTH = 128
MAX_PATH_LEN = 4096
MAX_COMPONENT_LEN = 255
GIT_TIMEOUT = 30.0
MAX_GIT_TIMEOUT = 3600.0
_CLEANUP_WAIT_TIMEOUT = 5.0
_JSON_MAX_DEPTH = 16
_JSON_MAX_CONTAINERS = 25_000
_JSON_MAX_CONTAINER_ITEMS = 25_000
_JSON_MAX_INT_DIGITS = 4300
_JSON_MAX_EXPONENT = 4300

PLUGINS = ('ade-yolo', 'ade-window-name', 'ade-claim')
# Protected recipe, NEVER taken from candidate metadata.
LINKS = {'CLAUDE.md': 'AGENTS.md', 'libexec/agent-bin/git': 'bin/ade-git-guard'}
HELPERS = {
    'ade-yolo': (),
    'ade-window-name': ('bin/ade_ws_autoname.py', 'bin/ade_ws_names.py'),
    'ade-claim': ('bin/ade_claims.py', 'bin/paseo_identity.py', 'bin/ade-git-guard',
                  'libexec/agent-bin/git', 'libexec/git-hooks/pre-push',
                  'libexec/git-hooks/reference-transaction'),
}
TOOLS = ('python', 'git', 'node', 'paseo_compiler')

_HEX_OID_RE = re.compile(r'\A(?:[0-9a-f]{40}|[0-9a-f]{64})\Z')
_SHA256_RE = re.compile(r'\A[0-9a-f]{64}\Z')
_ANSI_INTRO_RE = re.compile(r'[\x1b\x90\x98\x9b\x9d\x9e\x9f]')
_URL_END_RE = re.compile(r'[\s<>"\'(){}\x1b\x9b]')
_JSON_OUTSIDE_RE = re.compile(r'["{}\[\],:0-9]')
_BAD_ASCII_CTRL_RE = re.compile(r'[\x00-\x08\x0b-\x1f\x7f]')
_AUTH_HEADER_RE = re.compile(
    r'(?i)\b((?:proxy-)?authorization[ \t]*:[ \t]*)([^\r\n\s][^\r\n]*)'
)
_SCHEME_CHARS = frozenset('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-')
_HOST_CHARS = frozenset('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-')
_CUTBACK_BREAK_CHARS = frozenset(' \t\r\n\v\f<>"\'(){}\x1b\x9b')
_BAD_UNICODE_CATS = frozenset(('Cc', 'Cf', 'Cs', 'Zl', 'Zp'))
_MACOS_OS_ALIAS_NAMES = frozenset(('var', 'tmp', 'etc'))
_REDACTED = '[REDACTED]'
_SENSITIVE_QUERY_KEYS = frozenset((
    'access_token', 'token', 'id_token', 'refresh_token', 'private_token',
    'oauth_token', 'auth_token', 'api_key', 'apikey', 'client_secret',
    'secret', 'password', 'passwd', 'pwd', 'auth', 'authorization',
    'bearer', 'sig', 'signature', 'x_amz_signature', 'x_amz_security_token',
    'x_amz_credential', 'x_goog_signature', 'x_goog_credential', 'jwt',
    'session_id', 'credential',
))
_SENSITIVE_QUERY_SUFFIXES = (
    '_token', '_secret', '_password', '_passwd', '_apikey', '_api_key', '_signature',
)
_STAT_KEYS = (
    'st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid',
    'st_size', 'st_mtime_ns', 'st_ctime_ns', 'st_nlink',
)
_DIR_FLAGS = (
    os.O_RDONLY
    | getattr(os, 'O_DIRECTORY', 0)
    | getattr(os, 'O_NOFOLLOW', 0)
    | getattr(os, 'O_CLOEXEC', 0)
)
_FILE_READ_FLAGS = (
    os.O_RDONLY
    | getattr(os, 'O_NOFOLLOW', 0)
    | getattr(os, 'O_NONBLOCK', 0)
    | getattr(os, 'O_CLOEXEC', 0)
)
_FILE_CREATE_FLAGS = (
    os.O_WRONLY
    | os.O_CREAT
    | os.O_EXCL
    | getattr(os, 'O_NOFOLLOW', 0)
    | getattr(os, 'O_CLOEXEC', 0)
)


def _require_dirfd_flags() -> None:
    if not hasattr(os, 'O_NOFOLLOW') or not hasattr(os, 'O_DIRECTORY'):
        raise ContractError('required O_NOFOLLOW/O_DIRECTORY flags unavailable')


def _is_oid(value: object) -> bool:
    return type(value) is str and _HEX_OID_RE.match(value) is not None


def _is_sha256(value: object) -> bool:
    return type(value) is str and _SHA256_RE.match(value) is not None


def _has_bad_control_chars(value: str) -> bool:
    return '\x00' in value or any(unicodedata.category(ch) in _BAD_UNICODE_CATS for ch in value)


def _validate_positive_int(value: object, label: str, *, maximum: int | None = None) -> int:
    if type(value) is not int or value <= 0 or (maximum is not None and value > maximum):
        raise ContractError(f'invalid {label}')
    return value


def _validate_timeout(value: object) -> float:
    if type(value) not in (int, float):
        raise ContractError('invalid timeout')
    try:
        timeout = float(value)
    except (OverflowError, ValueError, TypeError) as error:
        raise ContractError('invalid timeout') from error
    if not math.isfinite(timeout) or timeout <= 0.0 or timeout > MAX_GIT_TIMEOUT:
        raise ContractError('invalid timeout')
    return timeout


def _validate_home_value(raw: object) -> str:
    if type(raw) is not str or not raw:
        raise ContractError('invalid HOME')
    if raw != raw.strip():
        raise ContractError('invalid HOME')
    if _has_bad_control_chars(raw) or '\\' in raw:
        raise ContractError('invalid HOME')
    if not raw.startswith('/') or raw.startswith('//'):
        raise ContractError('invalid HOME')
    if any(part == '..' for part in raw.split('/')):
        raise ContractError('invalid HOME')
    if not PurePosixPath(raw).is_absolute():
        raise ContractError('invalid HOME')
    return raw


def _resolve_home(env: Mapping[str, object] | None = None) -> str:
    source = os.environ if env is None else env
    if 'HOME' in source:
        return _validate_home_value(source['HOME'])
    try:
        home = str(Path.home())
    except (RuntimeError, OSError, ValueError, TypeError) as error:
        raise ContractError('unable to resolve HOME') from error
    return _validate_home_value(home)


def _cap_for_sanitize(text: str, limit: int = MAX_SANITIZE_CHARS) -> str:
    if len(text) <= limit:
        return text
    window_end = min(len(text), limit + 3)
    token_start = limit
    while token_start > 0 and text[token_start - 1] not in _CUTBACK_BREAK_CHARS:
        token_start -= 1
    scheme_pos = text.find('://', token_start, window_end)
    if scheme_pos == -1:
        return text[:limit]
    url_start = scheme_pos
    while url_start > token_start and text[url_start - 1] in _SCHEME_CHARS:
        url_start -= 1
    if url_start == 0:
        return '[truncated]'
    return text[:url_start]


def _strip_ansi(text: str) -> str:
    match = _ANSI_INTRO_RE.search(text)
    if match is None:
        return text
    n = len(text)
    out: list[str] = []
    plain = 0
    i = match.start()
    while True:
        if i > plain:
            out.append(text[plain:i])
        ch = text[i]
        if ch == '\x1b':
            if i + 1 >= n:
                i = n
            else:
                nxt = text[i + 1]
                nxt_code = ord(nxt)
                if nxt == '[':
                    i = _consume_csi(text, i + 2, n)
                elif nxt in (']', 'P', 'X', '^', '_'):
                    i = _consume_str_seq(text, i + 2, n, allow_bel=(nxt == ']'))
                elif 0x20 <= nxt_code <= 0x2e:
                    j = i + 2
                    while j < n and 0x20 <= ord(text[j]) <= 0x2f:
                        j += 1
                    if j < n and 0x30 <= ord(text[j]) <= 0x7e:
                        j += 1
                    i = j
                elif 0x30 <= nxt_code <= 0x7e:
                    i += 2
                else:
                    i += 1
        elif ch == '\x9b':
            i = _consume_csi(text, i + 1, n)
        else:
            i = _consume_str_seq(text, i + 1, n, allow_bel=(ch == '\x9d'))
        plain = i
        if i >= n:
            break
        match = _ANSI_INTRO_RE.search(text, i)
        if match is None:
            break
        i = match.start()
    if plain < n:
        out.append(text[plain:])
    return ''.join(out)


def _consume_csi(text: str, j: int, n: int) -> int:
    seen_inter = False
    while j < n:
        code = ord(text[j])
        if 0x30 <= code <= 0x3f and not seen_inter:
            j += 1
        elif 0x20 <= code <= 0x2f:
            seen_inter = True
            j += 1
        elif 0x40 <= code <= 0x7e:
            return j + 1
        else:
            return j
    return n


def _consume_str_seq(text: str, j: int, n: int, *, allow_bel: bool) -> int:
    while j < n:
        ch = text[j]
        if ch == '\x1b':
            if j + 1 < n and text[j + 1] == '\\':
                return j + 2
            j += 1
        elif ch == '\x9c' or (allow_bel and ch == '\x07'):
            return j + 1
        else:
            j += 1
    return n


def _is_valid_canonical_port(port: str) -> bool:
    if not port or len(port) > 5:
        return False
    if port[0] == '0' or not port.isascii() or not port.isdigit():
        return False
    return 1 <= int(port) <= 65535


def _is_valid_host_and_optional_port(cand: str) -> bool:
    if not cand:
        return False
    if cand[0] == '[':
        close = cand.find(']')
        if close == -1:
            return False
        literal = cand[1:close]
        if not literal or any(ch.isspace() or ord(ch) < 32 for ch in literal):
            return False
        try:
            ipaddress.IPv6Address(literal)
        except ValueError:
            return False
        rest = cand[close + 1:]
        if not rest:
            return True
        if not rest.startswith(':'):
            return False
        return _is_valid_canonical_port(rest[1:])
    if cand.count(':') > 1:
        return False
    if ':' in cand:
        host, port = cand.split(':', 1)
        if not _is_valid_canonical_port(port):
            return False
    else:
        host = cand
    if not host or len(host) > 253 or host.startswith(('.', '-')) or host.endswith(('.', '-')) or '..' in host:
        return False
    if not all(ch in _HOST_CHARS for ch in host):
        return False
    for label in host.split('.'):
        if not label or len(label) > 63 or label.startswith('-') or label.endswith('-'):
            return False
    if all(ch.isdigit() or ch == '.' for ch in host):
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            return False
    return True


def _decode_query_key(raw_key: str) -> str:
    cur = raw_key
    for _ in range(3):
        nxt = unquote_plus(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur.strip().lower().replace('-', '_')


def _is_sensitive_query_key(raw_key: str) -> bool:
    key = _decode_query_key(raw_key)
    if key in _SENSITIVE_QUERY_KEYS:
        return True
    return key.endswith(_SENSITIVE_QUERY_SUFFIXES)


def _find_first_any(text: str, chars: str, start: int, end: int) -> int:
    best = end
    for ch in chars:
        idx = text.find(ch, start, best)
        if idx != -1 and idx < best:
            best = idx
    return best


def _walk_scheme_start(text: str, scheme_pos: int, floor: int) -> int:
    start = scheme_pos
    while start > floor and text[start - 1] in _SCHEME_CHARS:
        start -= 1
    return start


def _redact_query_span(
    text: str,
    start: int,
    end: int,
    span_end: int,
    *,
    allow_percent_decode: bool,
) -> tuple[list[str], int, bool]:
    """Redact sensitive query/fragment parameters in text[start:end].

    Returns (output_parts, next_cursor, handoff_nested_query).
    """
    out: list[str] = []
    pos = start
    while pos < end:
        delim = text[pos]
        if delim in ('&', ';', '?', '#'):
            out.append(delim)
            pos += 1
            continue
        seg_end = _find_first_any(text, '&;#', pos, end)
        part = text[pos:seg_end]
        eq = part.find('=')
        if eq == -1:
            scheme_idx = part.find('://')
            if scheme_idx != -1:
                nested_start = _walk_scheme_start(part, scheme_idx, 0)
                out.append(part[:nested_start])
                return out, pos + nested_start, True
            out.append(part)
            pos = seg_end
            continue
        key = part[:eq]
        val = part[eq + 1:]
        if _is_sensitive_query_key(key):
            if not val and seg_end == end and end < span_end:
                # Sensitive value starts with a nested URL at `bound`; consume until next query delimiter.
                val_end = _find_first_any(text, '&;#', end, span_end)
                s0 = text.find('://', end, val_end)
                if s0 != -1:
                    scan = text.find('://', s0 + 3, val_end)
                    while scan != -1:
                        sib_start = _walk_scheme_start(text, scan, end)
                        if sib_start > end and text[sib_start - 1] == ',':
                            val_end = sib_start - 1
                            break
                        scan = text.find('://', scan + 3, val_end)
                out.append(key + '=' + _REDACTED)
                return out, val_end, True
            if seg_end == end and end < span_end and val.endswith(','):
                body = val[:-1]
                out.append(key + '=' + (_REDACTED if body else '') + ',')
                return out, end, True
            comma = val.find(',')
            if comma != -1 and '://' in val[comma + 1:]:
                out.append(key + '=' + (_REDACTED if comma > 0 else ''))
                out.append(',')
                return out, pos + eq + 1 + comma + 1, True
            out.append(key + '=' + (_REDACTED if val else ''))
            pos = seg_end
            continue
        scheme_idx = val.find('://')
        if scheme_idx != -1:
            nested_start = _walk_scheme_start(val, scheme_idx, 0)
            out.append(key + '=' + val[:nested_start])
            return out, pos + eq + 1 + nested_start, True
        if allow_percent_decode and '%' in val:
            vlow = val.lower()
            if '%3a' in vlow or '%2f' in vlow:
                unq = val
                for _ in range(3):
                    nxt = unquote(unq)
                    if nxt == unq:
                        break
                    unq = nxt
                if '://' in unq:
                    redacted_unq = _redact_urls(unq, allow_percent_decode=False)
                    if redacted_unq != unq:
                        out.append(key + '=' + redacted_unq)
                        pos = seg_end
                        continue
        out.append(part)
        pos = seg_end
    return out, end, False


def _find_slash_pw_at(seg: str, start: int, end: int, *, exclude_prev: str) -> int:
    hi = end
    while hi > start:
        at = seg.rfind('@', start, hi)
        if at == -1:
            return -1
        if seg[at - 1] not in exclude_prev and at + 1 < end and seg[at + 1] not in '/?#,;':
            return at
        hi = at
    return -1


def _redact_urls(text: str, *, allow_percent_decode: bool = True) -> str:
    pos = text.find('://')
    if pos == -1:
        return text
    n = len(text)
    out: list[str] = []
    cursor = 0
    span_end = -1
    in_query = False
    while pos != -1:
        if pos >= span_end:
            match = _URL_END_RE.search(text, pos + 3)
            span_end = match.start() if match is not None else n
            in_query = False
        auth_start = pos + 3
        out.append(text[cursor:auth_start])

        next_pos = text.find('://', auth_start)
        bound = span_end
        if next_pos != -1 and next_pos < span_end:
            next_url_start = _walk_scheme_start(text, next_pos, auth_start)
            is_slash_password_scheme = (
                next_pos + 3 < span_end
                and text[next_pos + 3] == '@'
                and '/' not in text[auth_start:next_url_start]
                and (
                    next_url_start == auth_start
                    or text[next_url_start - 1] == ':'
                )
            )
            if is_slash_password_scheme:
                next_pos = text.find('://', next_pos + 3)
            else:
                bound = next_url_start

        seg = text[auth_start:bound]
        first_qh = _find_first_any(seg, '?#', 0, len(seg))
        after_auth_rel = 0
        if seg.find('@', 0, first_qh) != -1:
            sep = _find_first_any(seg, '/?#,;', 0, first_qh)
            cand = seg[:sep]
            if '@' in cand:
                at = cand.rfind('@')
                if sep < first_qh and seg[sep] in '/,;':
                    later_at = _find_slash_pw_at(seg, sep + 1, first_qh, exclude_prev='/,;')
                    if later_at != -1:
                        at = later_at
                out.append(_REDACTED + '@')
                after_auth_rel = at + 1
            elif cand:
                if not _is_valid_host_and_optional_port(cand):
                    at = seg.rfind('@', 0, first_qh)
                    if at != -1:
                        out.append(_REDACTED + '@')
                        after_auth_rel = at + 1
                elif sep < first_qh and seg[sep] == '/':
                    later_at = _find_slash_pw_at(seg, sep + 1, first_qh, exclude_prev='/')
                    if later_at != -1:
                        out.append(_REDACTED + '@')
                        after_auth_rel = later_at + 1

        tail_start = auth_start + after_auth_rel
        # Preserve path/host up to the first query/fragment (or '&'/';' when inside an outer query).
        q_chars = '?#&;' if in_query else '?#'
        q_pos = _find_first_any(text, q_chars, tail_start, bound)
        if q_pos == bound:
            out.append(text[tail_start:bound])
            cursor = bound
            pos = next_pos if (next_pos != -1 and next_pos >= cursor) else text.find('://', cursor)
            continue

        out.append(text[tail_start:q_pos])
        q_parts, q_cursor, handoff = _redact_query_span(
            text,
            q_pos,
            bound,
            span_end,
            allow_percent_decode=allow_percent_decode,
        )
        out.extend(q_parts)
        cursor = q_cursor
        if handoff:
            in_query = True
        elif cursor >= span_end:
            in_query = False
        else:
            in_query = True
        pos = next_pos if (next_pos != -1 and next_pos >= cursor) else text.find('://', cursor)

    if cursor < n:
        out.append(text[cursor:])
    return ''.join(out)


def _redact_bare_fragments(text: str) -> str:
    if '#' not in text or '=' not in text:
        return text
    n = len(text)
    out: list[str] = []
    cursor = 0
    hash_pos = text.find('#', cursor)
    while hash_pos != -1:
        out.append(text[cursor:hash_pos + 1])
        end_match = _URL_END_RE.search(text, hash_pos + 1)
        frag_end = end_match.start() if end_match is not None else n
        pos = hash_pos + 1
        while pos < frag_end:
            if text[pos] in ('&', ';', '#'):
                out.append(text[pos])
                pos += 1
                continue
            seg_end = _find_first_any(text, '&;#', pos, frag_end)
            part = text[pos:seg_end]
            eq = part.find('=')
            if eq == -1:
                out.append(part)
                pos = seg_end
                continue
            key = part[:eq]
            val = part[eq + 1:]
            if _is_sensitive_query_key(key):
                comma = val.find(',')
                if comma != -1 and '://' in val[comma + 1:]:
                    out.append(key + '=' + (_REDACTED if comma > 0 else '') + ',')
                    pos += eq + 1 + comma + 1
                    continue
                out.append(key + '=' + (_REDACTED if val else ''))
                pos = seg_end
                continue
            if '%' in val:
                vlow = val.lower()
                if '%3a' in vlow or '%2f' in vlow:
                    unq = val
                    for _ in range(3):
                        nxt = unquote(unq)
                        if nxt == unq:
                            break
                        unq = nxt
                    if '://' in unq:
                        redacted_unq = _redact_urls(unq, allow_percent_decode=False)
                        if redacted_unq != unq:
                            out.append(key + '=' + redacted_unq)
                            pos = seg_end
                            continue
            out.append(part)
            pos = seg_end
        cursor = frag_end
        hash_pos = text.find('#', cursor)
    if cursor < n:
        out.append(text[cursor:])
    return ''.join(out)


def _redact_auth_headers(text: str) -> str:
    if ':' not in text or 'authorization' not in text.lower():
        return text
    return _AUTH_HEADER_RE.sub(lambda match: match.group(1) + _REDACTED, text)


def _strip_residual_controls(text: str) -> str:
    if text.isascii():
        if _BAD_ASCII_CTRL_RE.search(text) is None:
            return text
        return _BAD_ASCII_CTRL_RE.sub('', text)
    if not any(unicodedata.category(ch) in _BAD_UNICODE_CATS and ch not in ('\t', '\n') for ch in text):
        return text
    return ''.join(
        ch for ch in text
        if ch in ('\t', '\n') or unicodedata.category(ch) not in _BAD_UNICODE_CATS
    )


def sanitize_text(text: object) -> str:
    """Linear-time O(N) capping, ANSI stripping, URL/fragment/header redaction, and control stripping."""
    if type(text) is not str:
        raw = str(text)
    else:
        raw = text
    capped = _cap_for_sanitize(raw, MAX_SANITIZE_CHARS)
    stripped = _strip_ansi(capped)
    redacted = _redact_urls(stripped)
    redacted = _redact_bare_fragments(redacted)
    redacted = _redact_auth_headers(redacted)
    return _strip_residual_controls(redacted)


def _prescan_json(text: str) -> None:
    """Single-pass O(N) structural and numeric pre-scanner run before json.loads()."""
    if type(text) is not str:
        raise ContractError('invalid JSON')
    n = len(text)
    i = 0
    depth = 0
    containers = 0
    counts: list[int] = []
    while i < n:
        match = _JSON_OUTSIDE_RE.search(text, i)
        if match is None:
            break
        i = match.start()
        ch = text[i]
        if ch == '"':
            j = i + 1
            while True:
                q = text.find('"', j)
                if q == -1:
                    raise ContractError('unterminated JSON string')
                bs = 0
                k = q - 1
                while k >= j and text[k] == '\\':
                    bs += 1
                    k -= 1
                if (bs & 1) == 0:
                    i = q + 1
                    break
                j = q + 1
        elif ch in ('{', '['):
            depth += 1
            if depth > _JSON_MAX_DEPTH:
                raise ContractError('JSON nesting depth exceeds bound')
            containers += 1
            if containers > _JSON_MAX_CONTAINERS:
                raise ContractError('JSON container count exceeds bound')
            counts.append(0)
            i += 1
        elif ch in ('}', ']'):
            if depth == 0:
                raise ContractError('unbalanced JSON container')
            counts.pop()
            depth -= 1
            i += 1
        elif ch == ',':
            if depth == 0:
                raise ContractError('invalid JSON separator')
            counts[-1] += 1
            if counts[-1] >= _JSON_MAX_CONTAINER_ITEMS:
                raise ContractError('JSON container item count exceeds bound')
            i += 1
        elif ch == ':':
            i += 1
        else:
            # Digit run: enforce max digits before json.loads() parses arbitrary-precision ints.
            j = i
            digits = 0
            while j < n and '0' <= text[j] <= '9':
                digits += 1
                if digits > _JSON_MAX_INT_DIGITS:
                    raise ContractError('JSON integer exceeds digit bound')
                j += 1
            if j < n and text[j] == '.':
                j += 1
                while j < n and '0' <= text[j] <= '9':
                    digits += 1
                    if digits > _JSON_MAX_INT_DIGITS:
                        raise ContractError('JSON number exceeds digit bound')
                    j += 1
            if j < n and text[j] in ('e', 'E'):
                j += 1
                if j < n and text[j] in ('+', '-'):
                    j += 1
                exp_start = j
                while j < n and '0' <= text[j] <= '9':
                    if j - exp_start >= 4:
                        raise ContractError('JSON exponent exceeds bound')
                    j += 1
                if j > exp_start and int(text[exp_start:j]) > _JSON_MAX_EXPONENT:
                    raise ContractError('JSON exponent exceeds bound')
            i = j
    if depth != 0:
        raise ContractError('unbalanced JSON container')


def _same_stat(left: os.stat_result, right: os.stat_result) -> bool:
    return all(getattr(left, key) == getattr(right, key) for key in _STAT_KEYS)


def _safe_component(name: str) -> str:
    if (type(name) is not str or not name or len(name) > MAX_COMPONENT_LEN or
            '/' in name or '\\' in name or name in ('.', '..') or
            any(ord(c) < 32 or ord(c) > 126 for c in name)):
        raise ContractError('unsafe snapshot path')
    return name


def _sync_dir_fd(fd: int) -> None:
    os.fsync(fd)


def _open_dir_chain(
    path: Path | str,
    *,
    create: bool = False,
    mode: int = 0o700,
    check_owner_perms: bool = False,
    require_private_leaf: bool = False,
) -> tuple[int, Path]:
    """Walk directory path from '/' via O_NOFOLLOW|O_DIRECTORY|O_CLOEXEC."""
    _require_dirfd_flags()
    if type(path) is str:
        raw = path
    elif isinstance(path, PurePath):
        raw = os.fspath(path)
        if type(raw) is not str:
            raise ContractError('unsafe directory path')
    else:
        raise ContractError('unsafe directory path')
    if not raw or _has_bad_control_chars(raw) or '\\' in raw:
        raise ContractError('unsafe directory path')
    # Reject '..' on raw components BEFORE any normalization.
    if any(part == '..' for part in raw.split('/')):
        raise ContractError('directory path contains parent traversal')
    if raw.startswith('/'):
        abs_raw = raw
    else:
        cwd = os.getcwd()
        if any(part == '..' for part in cwd.split('/')) or _has_bad_control_chars(cwd):
            raise ContractError('unsafe working directory')
        abs_raw = cwd.rstrip('/') + '/' + raw
    parts = [part for part in abs_raw.split('/') if part]
    if any(part in ('.', '..') for part in parts):
        raise ContractError('unsafe directory path component')
    canonical_abs = '/' + '/'.join(parts) if parts else '/'

    euid = os.geteuid()
    cur_fd = os.open('/', _DIR_FLAGS)
    try:
        for idx, part in enumerate(parts):
            try:
                nxt = os.open(part, _DIR_FLAGS, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise ContractError('directory missing') from None
                created = False
                try:
                    os.mkdir(part, mode, dir_fd=cur_fd)
                    created = True
                except FileExistsError:
                    pass
                except OSError as exc:
                    raise ContractError(f'cannot create directory: {sanitize_text(exc.strerror or str(exc))}') from exc
                if created:
                    _sync_dir_fd(cur_fd)
                try:
                    nxt = os.open(part, _DIR_FLAGS, dir_fd=cur_fd)
                except OSError as exc:
                    raise ContractError(f'unsafe directory component: {sanitize_text(exc.strerror or str(exc))}') from exc
            except OSError as exc:
                if (
                    exc.errno == errno.ELOOP
                    and sys.platform == 'darwin'
                    and idx == 0
                    and part in _MACOS_OS_ALIAS_NAMES
                ):
                    nxt = _open_macos_root_alias(cur_fd, part, exc)
                else:
                    raise ContractError(f'unsafe directory component: {sanitize_text(exc.strerror or str(exc))}') from exc
            try:
                st = os.fstat(nxt)
                if not stat.S_ISDIR(st.st_mode):
                    raise ContractError('directory component is not a directory')
                if check_owner_perms:
                    if st.st_uid not in (0, euid):
                        raise ContractError('untrusted directory owner')
                    smode = stat.S_IMODE(st.st_mode)
                    if (smode & 0o022) != 0 and not (bool(smode & stat.S_ISVTX) and st.st_uid == 0):
                        raise ContractError('unsafe directory permissions')
            except BaseException:
                os.close(nxt)
                raise
            old_fd, cur_fd = cur_fd, nxt
            os.close(old_fd)
        if require_private_leaf:
            leaf = os.fstat(cur_fd)
            if not stat.S_ISDIR(leaf.st_mode) or leaf.st_uid != euid or (stat.S_IMODE(leaf.st_mode) & 0o077) != 0:
                raise ContractError('store must be private and owned')
        return cur_fd, Path(canonical_abs)
    except BaseException:
        os.close(cur_fd)
        raise


def _open_macos_root_alias(root_fd: int, part: str, original_exc: OSError) -> int:
    try:
        lst = os.lstat(part, dir_fd=root_fd)
        if not stat.S_ISLNK(lst.st_mode) or lst.st_uid != 0:
            raise ContractError('refusing symlinked root alias') from original_exc
        target = os.readlink(part, dir_fd=root_fd)
    except OSError as exc:
        raise ContractError('refusing symlinked root alias') from exc
    if target not in (f'private/{part}', f'/private/{part}'):
        raise ContractError('refusing symlinked root alias') from original_exc
    priv_fd = os.open('private', _DIR_FLAGS, dir_fd=root_fd)
    try:
        pst = os.fstat(priv_fd)
        pmode = stat.S_IMODE(pst.st_mode)
        if (
            not stat.S_ISDIR(pst.st_mode)
            or pst.st_uid != 0
            or ((pmode & 0o022) != 0 and not bool(pmode & stat.S_ISVTX))
        ):
            raise ContractError('untrusted private directory')
        nxt = os.open(part, _DIR_FLAGS, dir_fd=priv_fd)
        try:
            tst = os.fstat(nxt)
            tmode = stat.S_IMODE(tst.st_mode)
            if (
                not stat.S_ISDIR(tst.st_mode)
                or tst.st_uid != 0
                or ((tmode & 0o022) != 0 and not bool(tmode & stat.S_ISVTX))
            ):
                raise ContractError('untrusted private target directory')
            return nxt
        except BaseException:
            os.close(nxt)
            raise
    finally:
        os.close(priv_fd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        count = os.write(fd, view[written:])
        if count <= 0:
            raise ContractError('short write failed')
        written += count


def _rmtree_at(parent_fd: int, name: str) -> None:
    """Remove a newly created staging directory strictly relative to parent_fd."""
    _safe_component(name)
    try:
        root_st = os.lstat(name, dir_fd=parent_fd)
    except OSError:
        return
    if not stat.S_ISDIR(root_st.st_mode) or root_st.st_uid != os.geteuid():
        return
    try:
        top_fd = os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
    except OSError:
        return
    stack: list[tuple[int, int, str, list[str], int]] = []
    try:
        try:
            os.fchmod(top_fd, 0o700)
            with os.scandir(top_fd) as it:
                entries = list(entry.name for entry in it)
        except OSError:
            os.close(top_fd)
            return
        stack.append((parent_fd, top_fd, name, entries, 0))
        while stack:
            pfd, dfd, dname, entries, idx = stack[-1]
            if idx >= len(entries):
                stack.pop()
                try:
                    os.close(dfd)
                finally:
                    try:
                        os.rmdir(dname, dir_fd=pfd)
                    except OSError:
                        pass
                continue
            entry_name = entries[idx]
            stack[-1] = (pfd, dfd, dname, entries, idx + 1)
            if entry_name in ('.', '..'):
                continue
            try:
                est = os.lstat(entry_name, dir_fd=dfd)
            except OSError:
                continue
            if stat.S_ISDIR(est.st_mode) and est.st_uid == os.geteuid() and len(stack) < MAX_TREE_DEPTH + 16:
                try:
                    child_fd = os.open(entry_name, _DIR_FLAGS, dir_fd=dfd)
                except OSError:
                    continue
                try:
                    cst = os.fstat(child_fd)
                    if not stat.S_ISDIR(cst.st_mode) or cst.st_uid != os.geteuid():
                        os.close(child_fd)
                        continue
                    os.fchmod(child_fd, 0o700)
                    with os.scandir(child_fd) as it:
                        child_entries = list(entry.name for entry in it)
                except OSError:
                    try:
                        os.close(child_fd)
                    except OSError:
                        pass
                    continue
                stack.append((dfd, child_fd, entry_name, child_entries, 0))
            else:
                try:
                    os.unlink(entry_name, dir_fd=dfd)
                except OSError:
                    pass
    finally:
        while stack:
            _, dfd, _, _, _ = stack.pop()
            try:
                os.close(dfd)
            except OSError:
                pass


def _resolve_link_target(link_path: str, target: str) -> str:
    if (type(target) is not str or not target or len(target) > MAX_PATH_LEN or
            '\\' in target or target.startswith('/') or
            any(ord(c) < 32 or ord(c) > 126 for c in target)):
        raise ContractError('unreviewed source symlink')
    target_parts = target.split('/')
    if any(part == '' for part in target_parts):
        raise ContractError('unreviewed source symlink')
    resolved_parts = list(PurePosixPath(link_path).parent.parts)
    if resolved_parts == ['.']:
        resolved_parts = []
    for part in target_parts:
        if part == '.':
            continue
        if part == '..':
            if not resolved_parts:
                raise ContractError('unreviewed source symlink')
            resolved_parts.pop()
        else:
            resolved_parts.append(part)
    if not resolved_parts:
        raise ContractError('unreviewed source symlink')
    return '/'.join(resolved_parts)


def _validate_git_args(args: tuple[object, ...]) -> list[str]:
    if not args or any(type(arg) is not str or not arg or _has_bad_control_chars(arg) for arg in args):
        raise ContractError('disallowed git arguments')
    checked = [str(arg) for arg in args]
    sub = checked[0]
    if sub == 'rev-parse':
        if len(checked) == 2:
            rev = checked[1]
        elif len(checked) == 3 and checked[1] == '--verify':
            rev = checked[2]
        else:
            raise ContractError('disallowed git arguments')
        if not rev.endswith('^{tree}') or not _is_oid(rev[:-7]):
            raise ContractError('disallowed git arguments')
        return checked
    if sub == 'ls-tree':
        if len(checked) == 4 and checked[1] == '-rz' and checked[2] == '--full-tree' and _is_oid(checked[3]):
            return checked
        if (len(checked) == 5 and checked[1] == '-rz' and checked[2] == '--full-tree' and
                checked[3] == '--' and _is_oid(checked[4])):
            return checked
        raise ContractError('disallowed git arguments')
    if sub == 'cat-file':
        if len(checked) == 3 and checked[1] == 'blob' and _is_oid(checked[2]):
            return checked
        raise ContractError('disallowed git arguments')
    raise ContractError('disallowed git arguments')


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass


def _close_stream(stream: object) -> None:
    if stream is not None:
        close = getattr(stream, 'close', None)
        if callable(close):
            try:
                close()
            except OSError:
                pass


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_path(value: str) -> str:
    if (type(value) is not str or not value or len(value) > MAX_PATH_LEN or '\\' in value or
            any(ord(c) < 32 or ord(c) > 126 for c in value) or
            value.startswith('/') or
            any(p in ('', '.', '..') or len(p) > MAX_COMPONENT_LEN for p in value.split('/')) or
            PurePosixPath(value).as_posix() != value):
        raise ContractError('unsafe snapshot path')
    return value


def git(repo: Path, *args: str) -> bytes:
    # Stream with a finite deadline AND byte caps. Never block in buffered read before wait.
    timeout = _validate_timeout(GIT_TIMEOUT)
    max_bytes = _validate_positive_int(MAX_BYTES, 'MAX_BYTES')
    max_stderr = _validate_positive_int(MAX_STDERR_BYTES, 'MAX_STDERR_BYTES')
    checked_args = _validate_git_args(args)
    home = _resolve_home(os.environ)
    repo_fd, repo_path = _open_dir_chain(repo, create=False)
    os.close(repo_fd)
    env = dict(os.environ, GIT_NO_LAZY_FETCH='1', GIT_TERMINAL_PROMPT='0', HOME=home)
    argv = ['git', '--no-replace-objects', '-C', str(repo_path), *checked_args]
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            close_fds=True,
            start_new_session=True,
            env=env,
        )
    except OSError as error:
        raise ContractError(f'git object read failed: {sanitize_text(str(error))}') from error

    deadline = time.monotonic() + timeout
    data = bytearray()
    err_data = bytearray()
    try:
        stdout = proc.stdout
        stderr = proc.stderr
        streams: dict[int, tuple[object, bytearray, int, str]] = {}
        with selectors.DefaultSelector() as selector:
            if stdout is not None:
                os.set_blocking(stdout.fileno(), False)
                selector.register(stdout, selectors.EVENT_READ, data='stdout')
                streams[stdout.fileno()] = (stdout, data, max_bytes, 'git object exceeds bound')
            if stderr is not None:
                os.set_blocking(stderr.fileno(), False)
                selector.register(stderr, selectors.EVENT_READ, data='stderr')
                streams[stderr.fileno()] = (stderr, err_data, max_stderr, 'git stderr exceeds bound')
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ContractError('git object read timed out')
                events = selector.select(remaining)
                if not events:
                    raise ContractError('git object read timed out')
                for key, _ in events:
                    fd = key.fd
                    stream_obj, buf, cap, err_msg = streams[fd]
                    try:
                        chunk = os.read(fd, min(65536, cap + 1 - len(buf)))
                    except BlockingIOError:
                        continue
                    except OSError as error:
                        raise ContractError(
                            f'git object read failed: {sanitize_text(str(error))}'
                        ) from error
                    if not chunk:
                        selector.unregister(stream_obj)
                        continue
                    buf.extend(chunk)
                    if len(buf) > cap:
                        raise ContractError(err_msg)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ContractError('git object read timed out')
        try:
            status = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired as error:
            raise ContractError('git object read timed out') from error
        if type(status) is not int or status != 0:
            detail = sanitize_text(err_data.decode('utf-8', errors='replace')).strip()
            if detail:
                raise ContractError(f'git object read failed: {detail}')
            raise ContractError('git object read failed')
        return bytes(data)
    finally:
        if proc.poll() is None:
            _kill_process_group(proc)
        try:
            proc.wait(timeout=_CLEANUP_WAIT_TIMEOUT)
        except subprocess.TimeoutExpired:
            pass
        _close_stream(proc.stdout)
        _close_stream(proc.stderr)


def produce(repo: Path, master_commit: str) -> bytes:
    """Exact object input. Caller must independently authenticate current qualified master."""
    if not _is_oid(master_commit):
        raise ContractError('full commit required')
    max_bytes = _validate_positive_int(MAX_BYTES, 'MAX_BYTES')
    max_files = _validate_positive_int(MAX_FILES, 'MAX_FILES')
    try:
        tree = git(repo, 'rev-parse', '--verify', master_commit + '^{tree}').decode('utf-8').strip()
    except UnicodeDecodeError as error:
        raise ContractError('invalid tree identity encoding') from error
    if not _is_oid(tree):
        raise ContractError('invalid tree identity')
    entries: dict[str, tuple[str, str]] = {}
    for line in git(repo, 'ls-tree', '-rz', '--full-tree', '--', tree).split(b'\0'):
        if not line:
            continue
        if b'\t' not in line:
            raise ContractError('malformed source tree entry')
        meta, raw = line.split(b'\t', 1)
        try:
            fields = meta.decode('ascii').split()
            raw_path = raw.decode('utf-8')
        except UnicodeDecodeError as error:
            raise ContractError('invalid source tree encoding') from error
        if len(fields) != 3:
            raise ContractError('malformed source tree metadata')
        mode, kind, oid = fields
        path = safe_path(raw_path)
        if path in entries or kind != 'blob' or mode not in ('100644', '100755', '120000') or not _is_oid(oid):
            raise ContractError('unsupported or duplicate source entry')
        entries[path] = (mode, oid)
        if len(entries) > max_files:
            raise ContractError('too many source files')
    if not entries:
        raise ContractError('empty source tree')
    files = []
    total = 0
    for path, (mode, oid) in sorted(entries.items()):
        resolved = path
        if mode == '120000':
            raw_target = git(repo, 'cat-file', 'blob', oid)
            if len(raw_target) > MAX_PATH_LEN:
                raise ContractError('unreviewed source symlink')
            try:
                target = raw_target.decode('utf-8')
            except UnicodeDecodeError as error:
                raise ContractError('unreviewed source symlink') from error
            resolved = LINKS.get(path)
            if resolved is None or _resolve_link_target(path, target) != resolved:
                raise ContractError('unreviewed source symlink')
            if resolved not in entries or entries[resolved][0] == '120000':
                raise ContractError('missing or linked target')
        target_mode, target_oid = entries[resolved]
        content = git(repo, 'cat-file', 'blob', target_oid)
        total += len(content)
        if total > max_bytes:
            raise ContractError('source exceeds bound')
        files.append(dict(path=path, source_mode=mode, object=oid, target=resolved,
                          target_object=target_oid, mode=0o555 if target_mode == '100755' else 0o444,
                          sha256=sha(content), content=base64.b64encode(content).decode('ascii')))
    payload = canonical(dict(version=1, commit=master_commit, tree=tree, files=files))
    if len(payload) > max_bytes:
        raise ContractError('payload exceeds bound')
    inspect(payload)
    return payload


def inspect(payload: bytes) -> dict:
    """Validate EVERY entry before any filesystem mutation; JSON avoids tar/zip link semantics."""
    max_bytes = _validate_positive_int(MAX_BYTES, 'MAX_BYTES')
    max_files = _validate_positive_int(MAX_FILES, 'MAX_FILES')
    if type(payload) is not bytes:
        raise ContractError('payload must be bytes')
    if len(payload) > max_bytes:
        raise ContractError('payload exceeds bound')
    try:
        text = payload.decode('utf-8')
    except UnicodeDecodeError as error:
        raise ContractError('invalid payload encoding') from error
    _prescan_json(text)
    data = parse(text)
    if (type(data) is not dict or set(data) != {'version', 'commit', 'tree', 'files'} or
            type(data['version']) is not int or data['version'] != 1):
        raise ContractError('invalid snapshot schema')
    for key in ('commit', 'tree'):
        if not _is_oid(data[key]):
            raise ContractError('invalid object identity')
    files = data['files']
    if type(files) is not list or not files or len(files) > max_files:
        raise ContractError('invalid file count')
    seen: set[str] = set()
    total_decoded = 0
    for row in files:
        if type(row) is not dict or set(row) != {
            'path', 'source_mode', 'object', 'target', 'target_object', 'mode', 'sha256', 'content',
        }:
            raise ContractError('invalid file schema')
        path = safe_path(row['path'])
        safe_path(row['target'])
        parts = path.split('/')
        if len(parts) > MAX_TREE_DEPTH:
            raise ContractError('snapshot directory depth exceeds bound')
        if path in seen or any('/'.join(parts[:i]) in seen for i in range(1, len(parts))):
            raise ContractError('duplicate or overlapping path')
        seen.add(path)
        if (type(row['source_mode']) is not str or
                row['source_mode'] not in ('100644', '100755', '120000') or
                type(row['mode']) is not int or
                row['mode'] not in (0o444, 0o555)):
            raise ContractError('invalid mode')
        if row['source_mode'] == '120000':
            if LINKS.get(path) != row['target']:
                raise ContractError('unreviewed link')
        elif row['target'] != path or row['target_object'] != row['object']:
            raise ContractError('invalid source mapping')
        for key in ('object', 'target_object'):
            if not _is_oid(row[key]):
                raise ContractError('invalid blob identity')
        if not _is_sha256(row['sha256']) or type(row['content']) is not str:
            raise ContractError('invalid content encoding')
        try:
            content = base64.b64decode(row['content'].encode('ascii'), validate=True)
        except (ValueError, TypeError, UnicodeEncodeError) as error:
            raise ContractError('invalid content encoding') from error
        total_decoded += len(content)
        if total_decoded > max_bytes:
            raise ContractError('source exceeds bound')
        algo = hashlib.sha1 if len(row['target_object']) == 40 else hashlib.sha256
        blob = algo(b'blob ' + str(len(content)).encode('ascii') + b'\0' + content).hexdigest()
        if sha(content) != row['sha256'] or blob != row['target_object']:
            raise ContractError('content identity mismatch')
    if [r['path'] for r in files] != sorted(seen):
        raise ContractError('noncanonical path order')
    bypath = {r['path']: r for r in files}
    for row in files:
        if row['target'] not in bypath or bypath[row['target']]['sha256'] != row['sha256']:
            raise ContractError('missing materialized target')
    return data


def payload_tree_hash(payload: bytes) -> str:
    rows = inspect(payload)['files']
    graph: dict[str, object] = {}
    for row in rows:
        node = graph
        parts = row['path'].split('/')
        for part in parts[:-1]:
            nxt = node.setdefault(part, {})
            if type(nxt) is not dict:
                raise ContractError('duplicate or overlapping path')
            node = nxt
        node[parts[-1]] = (row,)
    h = hashlib.sha256()
    stack: list[tuple[dict[str, object], str, list[str], int]] = [(graph, '', sorted(graph), 0)]
    while stack:
        node, prefix, names, idx = stack[-1]
        if idx >= len(names):
            stack.pop()
            continue
        name = names[idx]
        stack[-1] = (node, prefix, names, idx + 1)
        value = node[name]
        path = prefix + name
        if type(value) is tuple:
            row = value[0]
            content = base64.b64decode(row['content'].encode('ascii'), validate=True)
            h.update(canonical(['file', path, row['mode'], len(content)]) + b'\n')
            h.update(content)
            h.update(b'\n')
        elif type(value) is dict:
            h.update(canonical(['directory', path]) + b'\n')
            stack.append((value, path + '/', sorted(value), 0))
    return h.hexdigest()


def _tree_hash_fd(root_fd: int) -> str:
    """Paseo hashPluginSnapshot JSONL v1 from an open directory fd."""
    max_bytes = _validate_positive_int(MAX_BYTES, 'MAX_BYTES')
    max_files = _validate_positive_int(MAX_FILES, 'MAX_FILES')
    h = hashlib.sha256()
    total_bytes = 0
    file_count = 0
    with os.scandir(root_fd) as it:
        root_names = sorted(entry.name for entry in it)
    stack: list[tuple[int, str, list[str], int, bool]] = [(root_fd, '', root_names, 0, False)]
    try:
        while stack:
            dfd, prefix, names, idx, owns_fd = stack[-1]
            if idx >= len(names):
                stack.pop()
                if owns_fd:
                    os.close(dfd)
                continue
            name = names[idx]
            stack[-1] = (dfd, prefix, names, idx + 1, owns_fd)
            _safe_component(name)
            rel = f'{prefix}{name}'
            safe_path(rel)
            st = os.lstat(name, dir_fd=dfd)
            if stat.S_ISDIR(st.st_mode):
                if len(stack) >= MAX_TREE_DEPTH:
                    raise ContractError('snapshot directory depth exceeds bound')
                h.update(canonical(['directory', rel]) + b'\n')
                child_fd = os.open(name, _DIR_FLAGS, dir_fd=dfd)
                try:
                    cst = os.fstat(child_fd)
                    if not stat.S_ISDIR(cst.st_mode) or cst.st_dev != st.st_dev or cst.st_ino != st.st_ino:
                        raise ContractError('unsafe retained tree entry')
                    with os.scandir(child_fd) as it:
                        child_names = sorted(entry.name for entry in it)
                except BaseException:
                    os.close(child_fd)
                    raise
                stack.append((child_fd, f'{rel}/', child_names, 0, True))
            elif stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
                file_count += 1
                if file_count > max_files:
                    raise ContractError('too many snapshot files')
                if st.st_size < 0 or total_bytes + st.st_size > max_bytes:
                    raise ContractError('snapshot exceeds bound')
                file_fd = os.open(name, _FILE_READ_FLAGS, dir_fd=dfd)
                try:
                    before = os.fstat(file_fd)
                    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or
                            before.st_size != st.st_size or
                            before.st_dev != st.st_dev or before.st_ino != st.st_ino):
                        raise ContractError('unsafe retained tree entry')
                    chunks = bytearray()
                    while True:
                        remaining = max_bytes + 1 - total_bytes - len(chunks)
                        if remaining <= 0:
                            raise ContractError('snapshot exceeds bound')
                        chunk = os.read(file_fd, min(65536, remaining))
                        if not chunk:
                            break
                        chunks.extend(chunk)
                    after = os.fstat(file_fd)
                    current = os.lstat(name, dir_fd=dfd)
                    if (len(chunks) != before.st_size or
                            not _same_stat(before, after) or
                            not _same_stat(before, current)):
                        raise ContractError('unstable retained tree entry')
                    total_bytes += len(chunks)
                finally:
                    os.close(file_fd)
                h.update(canonical(['file', rel, before.st_mode & 0o777, before.st_size]) + b'\n')
                h.update(chunks)
                h.update(b'\n')
            else:
                raise ContractError('unsafe retained tree entry')
    finally:
        while stack:
            dfd, _, _, _, owns_fd = stack.pop()
            if owns_fd:
                try:
                    os.close(dfd)
                except OSError:
                    pass
    return h.hexdigest()


def tree_hash(root: Path) -> str:
    """Paseo hashPluginSnapshot JSONL v1, ASCII paths, sealed file modes."""
    try:
        root_fd, _ = _open_dir_chain(root, create=False)
    except ContractError as error:
        raise ContractError('unsafe snapshot root') from error
    try:
        return _tree_hash_fd(root_fd)
    finally:
        os.close(root_fd)


def sync_dir(path: Path) -> None:
    fd, _ = _open_dir_chain(path, create=False)
    try:
        _sync_dir_fd(fd)
    finally:
        os.close(fd)


def _open_or_create_subdir_fd(root_fd: int, parts: list[str]) -> int:
    """Walk/create relative directory parts under root_fd with 0o700 and O_NOFOLLOW."""
    cur_fd = os.dup(root_fd)
    try:
        for part in parts:
            _safe_component(part)
            try:
                nxt = os.open(part, _DIR_FLAGS, dir_fd=cur_fd)
            except FileNotFoundError:
                try:
                    os.mkdir(part, 0o700, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                _sync_dir_fd(cur_fd)
                nxt = os.open(part, _DIR_FLAGS, dir_fd=cur_fd)
            try:
                st = os.fstat(nxt)
                if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
                    raise ContractError('unsafe staging directory')
            except BaseException:
                os.close(nxt)
                raise
            old_fd, cur_fd = cur_fd, nxt
            os.close(old_fd)
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _open_existing_subdir_fd(root_fd: int, parts: list[str]) -> int:
    cur_fd = os.dup(root_fd)
    try:
        for part in parts:
            _safe_component(part)
            nxt = os.open(part, _DIR_FLAGS, dir_fd=cur_fd)
            try:
                st = os.fstat(nxt)
                if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
                    raise ContractError('unsafe staging directory')
            except BaseException:
                os.close(nxt)
                raise
            old_fd, cur_fd = cur_fd, nxt
            os.close(old_fd)
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _publish_noreplace(store_fd: int, store_path: Path, temp_name: str, dest_name: str) -> None:
    _safe_component(temp_name)
    _safe_component(dest_name)
    libc = ctypes.CDLL(None, use_errno=True)
    if hasattr(libc, 'renameat2'):
        func = libc.renameat2
        func.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        func.restype = ctypes.c_int
        ctypes.set_errno(0)
        rc = func(store_fd, os.fsencode(temp_name), store_fd, os.fsencode(dest_name), 1)
    elif hasattr(libc, 'renameatx_np'):
        func = libc.renameatx_np
        func.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        func.restype = ctypes.c_int
        ctypes.set_errno(0)
        rc = func(store_fd, os.fsencode(temp_name), store_fd, os.fsencode(dest_name), 4)
    elif hasattr(libc, 'renamex_np'):
        func = libc.renamex_np
        func.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
        func.restype = ctypes.c_int
        ctypes.set_errno(0)
        rc = func(os.fsencode(store_path / temp_name), os.fsencode(store_path / dest_name), 4)
    else:
        raise ContractError('atomic no-replace directory publication unavailable')
    if rc != 0:
        err = ctypes.get_errno()
        detail = sanitize_text(os.strerror(err)) if err else 'unknown error'
        raise ContractError(f'snapshot publication refused: {detail}')


def stage(payload: bytes, store: Path, expected_tree: str) -> Path:
    """Private administrator-owned store. Never activate, rewrite config or overwrite."""
    data = inspect(payload)
    if not _is_sha256(expected_tree) or payload_tree_hash(payload) != expected_tree:
        raise ContractError('payload/tree substitution')
    store_fd, store_path = _open_dir_chain(
        store,
        create=True,
        mode=0o700,
        check_owner_perms=True,
        require_private_leaf=True,
    )
    try:
        dest_name = sha(payload)
        destination = store_path / dest_name
        try:
            dst_st = os.lstat(dest_name, dir_fd=store_fd)
        except FileNotFoundError:
            dst_st = None
        if dst_st is not None:
            if not stat.S_ISDIR(dst_st.st_mode):
                raise ContractError('unsafe snapshot root')
            dest_fd = os.open(dest_name, _DIR_FLAGS, dir_fd=store_fd)
            try:
                f_st = os.fstat(dest_fd)
                if not stat.S_ISDIR(f_st.st_mode) or f_st.st_dev != dst_st.st_dev or f_st.st_ino != dst_st.st_ino:
                    raise ContractError('unsafe snapshot root')
                if _tree_hash_fd(dest_fd) != expected_tree:
                    raise ContractError('corrupt retained snapshot')
            finally:
                os.close(dest_fd)
            return destination

        temp_name = ''
        for _ in range(16):
            candidate = '.stage-' + secrets.token_hex(16)
            try:
                os.mkdir(candidate, 0o700, dir_fd=store_fd)
                temp_name = candidate
                break
            except FileExistsError:
                continue
        if not temp_name:
            raise ContractError('unable to allocate private staging directory')
        _sync_dir_fd(store_fd)

        published = False
        temp_fd: int | None = None
        subdirs: set[str] = set()
        try:
            temp_fd = os.open(temp_name, _DIR_FLAGS, dir_fd=store_fd)
            tst = os.fstat(temp_fd)
            if (not stat.S_ISDIR(tst.st_mode) or tst.st_uid != os.geteuid() or
                    (stat.S_IMODE(tst.st_mode) & 0o077) != 0):
                raise ContractError('unsafe staging directory')

            for row in data['files']:
                parts = row['path'].split('/')
                for i in range(1, len(parts)):
                    subdirs.add('/'.join(parts[:i]))
                parent_fd = _open_or_create_subdir_fd(temp_fd, parts[:-1]) if len(parts) > 1 else temp_fd
                owns_parent = parent_fd != temp_fd
                try:
                    file_fd = os.open(parts[-1], _FILE_CREATE_FLAGS, 0o600, dir_fd=parent_fd)
                    try:
                        content = base64.b64decode(row['content'].encode('ascii'), validate=True)
                        _write_all(file_fd, content)
                        os.fchmod(file_fd, row['mode'])
                        os.fsync(file_fd)
                    finally:
                        os.close(file_fd)
                finally:
                    if owns_parent:
                        os.close(parent_fd)

            for rel in sorted(subdirs, key=lambda item: item.count('/'), reverse=True):
                dfd = _open_existing_subdir_fd(temp_fd, rel.split('/'))
                try:
                    os.fchmod(dfd, 0o555)
                    _sync_dir_fd(dfd)
                finally:
                    os.close(dfd)
            os.fchmod(temp_fd, 0o555)
            _sync_dir_fd(temp_fd)
            if _tree_hash_fd(temp_fd) != expected_tree:
                raise ContractError('actual sealed tree hash mismatch')
            _publish_noreplace(store_fd, store_path, temp_name, dest_name)
            published = True
            _sync_dir_fd(store_fd)
            return destination
        finally:
            if temp_fd is not None:
                try:
                    os.close(temp_fd)
                except OSError:
                    pass
            if not published:
                _rmtree_at(store_fd, temp_name)
                try:
                    _sync_dir_fd(store_fd)
                except OSError:
                    pass
    finally:
        os.close(store_fd)


def qualify(payload, plugin, receipt, expected, policy, authenticated, evidence, trusted_evidence):
    """Consistency + separately authenticated CI; no authority and no live probes."""
    data = inspect(payload)
    if (type(plugin) is not str or plugin not in PLUGINS or
            type(expected) is not dict or expected.get('fork_commit') != data['commit']):
        raise ContractError('plugin/source mismatch')
    paths = {r['path'] for r in data['files']}
    required = (*HELPERS[plugin], f'plugins/{plugin}/index.server.ts', f'plugins/{plugin}/paseo-plugin.json')
    if any(p not in paths for p in required):
        return 'HOLD'
    # Protected evaluator must prove complete transitive helper bindings and cold compilation.
    keys = {*TOOLS, 'helper_bindings', 'cold_compatibility', 'native_tree_sha256', 'server_bundle_sha256', 'master_commit'}
    if (type(trusted_evidence) is not dict or set(trusted_evidence) != keys or
            type(evidence) is not dict or set(evidence) != keys or
            type(trusted_evidence['master_commit']) is not str or
            trusted_evidence['master_commit'] != data['commit'] or
            any(not trusted_evidence[k] for k in keys)):
        return 'HOLD'
    try:
        evidence_canonical = canonical(evidence)
        trusted_canonical = canonical(trusted_evidence)
    except ContractError:
        return 'HOLD'
    if evidence_canonical != trusted_canonical:
        return 'HOLD'
    expected_toolchain = canonical({'plugin_snapshot_evidence': sha(trusted_canonical)}).decode('utf-8')
    if (type(expected.get('toolchain')) is not str or
            expected['toolchain'] != expected_toolchain or
            trusted_evidence['native_tree_sha256'] != payload_tree_hash(payload)):
        return 'HOLD'
    validate(receipt, expected, policy, artifact=payload)
    if authenticated is None or not callable(getattr(authenticated, 'authenticates', None)):
        return 'HOLD'
    if authenticated.authenticates(receipt) is not True:
        return 'HOLD'
    return 'QUALIFIED'
