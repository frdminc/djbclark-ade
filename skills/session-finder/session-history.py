#!/usr/bin/env python3
"""Search retained session history without launching a client or pruning data.

Normal searches use SQLite read-only. Explicit --update-only refreshes restored
data adapters; absence of a client, adapter or log never deletes indexed history.
"""
from __future__ import annotations

import argparse
import errno
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import time
import unicodedata

HERE = Path(__file__).resolve().parent
DEFAULT_READERS = ("omp", "opencode", "crush", "pi")
READERS = (*DEFAULT_READERS, "claude")
SCHEMA = """
CREATE TABLE IF NOT EXISTS files(key TEXT PRIMARY KEY, agent TEXT, sid TEXT, fp TEXT, cwd TEXT, title TEXT, mtime REAL);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v REAL);
CREATE VIRTUAL TABLE IF NOT EXISTS msgs USING fts5(key UNINDEXED, role UNINDEXED, text, tokenize='porter unicode61');
"""

_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_FILE_CREATE_FLAGS = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
_IGNORED_FSYNC_ERRNOS = frozenset((
    errno.EINVAL,
    errno.EROFS,
    errno.EBADF,
    errno.ENOTSUP,
    errno.EOPNOTSUPP,
))
_SIDECAR_SUFFIXES = ("", "-wal", "-shm", "-journal")
_UNSAFE_CATEGORIES = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))

_MAX_MODULE_BYTES = 1024 * 1024
_MAX_PATH_LEN = 4096
_MAX_KEY_LEN = 4096
_MAX_SID_LEN = 256
_MAX_FP_LEN = 512
_MAX_TITLE_LEN = 65536
_MAX_WORDS = 64
_MAX_WORD_LEN = 1024
_MAX_AGENTS = 64
_MAX_AGENT_LEN = 128
_MAX_TERMINAL_CHARS = 1024 * 1024
_MAX_PARAM_NAME_LEN = 64
_MAX_HEADER_NAME_LEN = 64
_REDACTED = "[REDACTED]"

_HEADER_FIRST_WORDS = frozenset((
    "authorization",
    "proxy",
    "cookie",
    "set",
    "x",
    "api",
    "auth",
    "access",
    "private",
))
_SECRET_HEADERS = frozenset((
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "auth-token",
    "x-access-token",
    "access-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-session-token",
    "x-secret-key",
    "x-goog-api-key",
    "x-goog-signature",
    "x-goog-credential",
    "x-goog-security-token",
    "x-amz-signature",
    "x-amz-security-token",
    "x-amz-credential",
    "x-gitlab-token",
    "x-github-token",
    "x-slack-signature",
    "x-hub-signature",
    "x-hub-signature-256",
    "x-webhook-secret",
    "x-signature",
    "private-token",
    "api-token",
    "x-api-token",
    "private-mac",
    "private-hash",
))
_STRONG_SECRET_KEYS = frozenset((
    "otp",
    "totp",
    "auth_code",
    "authorization_code",
    "hmac",
    "x_goog_sig",
    "x_goog_signature",
    "x_goog_api_key",
    "x_goog_credential",
    "x_goog_security_token",
    "x_amz_signature",
    "x_amz_security_token",
    "x_amz_credential",
    "api_key",
    "apikey",
    "x_api_key",
    "api_token",
    "apitoken",
    "x_api_token",
    "private_token",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "auth_token",
    "session_token",
    "csrf_token",
    "xsrf_token",
    "oauth_token",
    "oauth_token_secret",
    "oauth_verifier",
    "oauth_signature",
    "bearer",
    "bearer_token",
    "secret",
    "secret_token",
    "client_secret",
    "api_secret",
    "webhook_secret",
    "webhook_token",
    "signing_secret",
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "private_key",
    "access_key",
    "secret_key",
    "aws_secret_access_key",
    "aws_access_key_id",
    "aws_session_token",
    "authorization",
    "proxy_authorization",
    "signature",
    "sig",
    "cookie",
    "set_cookie",
    "jwt",
    "credential",
    "credentials",
    "jsessionid",
    "phpsessid",
))
_URL_ONLY_SECRET_KEYS = frozenset((
    "code",
    "key",
    "pass",
    "state",
    "nonce",
    "session",
    "sessionid",
    "session_id",
    "jsessionid",
    "phpsessid",
    "sid",
    "auth",
))
_PARAM_ONLY_SECRET_KEYS = frozenset(("next",))
_YAML_SECRET_KEYS = _STRONG_SECRET_KEYS | frozenset((
    "x_gitlab_token",
    "x_github_token",
    "x_slack_signature",
    "x_hub_signature",
    "x_hub_signature_256",
    "x_webhook_secret",
    "x_signature",
    "x_auth_token",
    "x_access_token",
    "x_csrf_token",
    "x_xsrf_token",
    "x_session_token",
    "x_secret_key",
    "private_mac",
    "private_hash",
))
_AUTH_SCHEMES = ("aws4-hmac-sha256", "bearer", "digest", "basic", "hawk")
_KV_AUTH_SCHEMES = frozenset(("aws4-hmac-sha256", "digest", "hawk"))
_CLI_SECRET_FLAGS = frozenset((
    "--token",
    "--bearer",
    "--oauth2-bearer",
    "--oauth2_bearer",
    "--oauth-bearer",
    "--api-key",
    "--apikey",
    "--api_key",
    "--api-token",
    "--api_token",
    "--access-token",
    "--auth-token",
    "--refresh-token",
    "--id-token",
    "--session-token",
    "--private-token",
    "--client-secret",
    "--secret",
    "--secret-key",
    "--access-key",
    "--password",
    "--passwd",
    "--passphrase",
    "--proxy-pass",
    "--proxy-password",
))
_CLI_USER_FLAGS = frozenset(("--user", "--proxy-user"))
_PEM_MARKERS = ("-----BEGIN ", "-----begin ")
_PPK_HEADER_PREFIXES = (
    "encryption:",
    "comment:",
    "public-lines:",
    "private-lines:",
    "key-derivation:",
    "argon2-",
)
_PPK_END_PREFIXES = ("private-mac:", "private-hash:")
_DER_B64_MARKERS = ("LS0tLS1CRUdJTi", "MHcCAQEE", "MIIE", "MIIJ", "MIIB")
_DER_HEX_MARKERS = ("3082", "3081")
_TOKEN_PREFIXES = (
    ("github_pat_", 20, True),
    ("sk-proj-", 16, True),
    ("sk-ant-", 16, True),
    ("sk_live_", 16, False),
    ("rk_live_", 16, False),
    ("sk_test_", 16, False),
    ("rk_test_", 16, False),
    ("lin_api_", 20, False),
    ("dop_v1_", 20, False),
    ("doo_v1_", 20, False),
    ("dor_v1_", 20, False),
    ("glpat-", 16, True),
    ("pypi-", 20, True),
    ("xoxb-", 12, True),
    ("xoxp-", 12, True),
    ("xoxa-", 12, True),
    ("xoxr-", 12, True),
    ("xoxs-", 12, True),
    ("xapp-", 12, True),
    ("ya29.", 16, True),
    ("mfa.", 20, True),
    ("ghp_", 20, True),
    ("gho_", 20, True),
    ("ghu_", 20, True),
    ("ghs_", 20, True),
    ("ghr_", 20, True),
    ("npm_", 20, False),
    ("AIza", 30, True),
    ("AKIA", 16, False),
    ("ASIA", 16, False),
    ("hf_", 20, False),
    ("sk-", 20, True),
    ("SG.", 16, True),
)
_SSH_SCHEMES = frozenset(("ssh", "git+ssh", "scp"))
_URI_HARD_DELIMS = frozenset(" \t\n\"'<>()[]{},;&?#=")
_PARAM_DELIMS = frozenset(" \t\n\"'<>()[]{},&;#")
_AUTH_TERM_CHARS = frozenset("/?# \t\n\"'<>()[]{},;&")
_B64_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=-_")
_B64_LEFT_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_-")
_TOKEN_ID_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_TOKEN_DOT_CHARS = _TOKEN_ID_CHARS | frozenset(".")
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_ALNUM_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
_UPPER_ALNUM = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789+.-")
_HEADER_NAME_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 \t_-")
_PARAM_NAME_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_PEM_LABEL_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 -")
_PEM_BODY_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/= \t:-")
_ESC_SEQ_INTERMEDIATES = range(0x20, 0x30)
_ESC_SEQ_PARAMS = range(0x30, 0x40)
_ESC_SEQ_FINAL = range(0x40, 0x7F)
_CLI_STOP_RE = re.compile(r"[ \t\n\"'<>(),;]")
_YAML_VAL_STOP_RE = re.compile(r"[\n,}\]\\]")
_PARAM_STOP_RE = re.compile(r"[ \t\n\"'<>()\[\]{},&;#%]")
_MATRIX_PARAM_STOP_RE = re.compile(r"[ \t\n\"'<>()\[\]{},&;#%/?]")
_NON_LBRACKET_RE = re.compile(r"[^\[]")
_NON_EQ_RE = re.compile(r"[^=]")
_NON_COLON_RE = re.compile(r"[^:]")
_HDR_EOL_RE = re.compile(r"[\n\\]")
_SEG_AT_OR_STOP_RE = re.compile(r"[/?# \t\n\"'<>()\[\]{},;&@%\\]")
_DBL_SLASH_RED_STOP_RE = re.compile(r"[ \t\n\"'<>()\[\]{},;&?#=/:@%]")


class _NeedleFinder:
    """Monotonic forward substring cache keeping multi-needle scans O(N)."""

    __slots__ = ("_text", "_needles", "_pos")

    def __init__(self, text: str, needles: tuple[str, ...]) -> None:
        self._text = text
        self._needles = needles
        self._pos = [-1] * len(needles)

    def find_earliest(self, start: int) -> tuple[int, int]:
        best = -1
        best_idx = -1
        text = self._text
        for idx, needle in enumerate(self._needles):
            pos = self._pos[idx]
            if pos == -2:
                continue
            if pos < start:
                pos = text.find(needle, start)
                self._pos[idx] = -2 if pos == -1 else pos
            if pos != -1 and (best == -1 or pos < best):
                best = pos
                best_idx = idx
        return best, best_idx


def _is_unsafe_char(char: str) -> bool:
    code = ord(char)
    return code <= 0x1F or 0x7F <= code <= 0x9F or unicodedata.category(char) in _UNSAFE_CATEGORIES


def _has_unsafe_chars(text: str) -> bool:
    return any(_is_unsafe_char(ch) for ch in text)


def _has_parent_ref(path_text: str) -> bool:
    return any(segment == ".." for segment in path_text.replace("\\", "/").split("/"))


def _validate_exact_str(
    value: object,
    label: str,
    *,
    allow_empty: bool = False,
    max_len: int = _MAX_PATH_LEN,
    reject_unsafe: bool = True,
    require_trimmed: bool = False,
) -> str:
    if type(value) is not str:
        raise ValueError(f"{label} must be an exact str")
    if not allow_empty and not value:
        raise ValueError(f"{label} must not be empty")
    if len(value) > max_len:
        raise ValueError(f"{label} exceeds maximum length")
    if require_trimmed and value != value.strip():
        raise ValueError(f"{label} must not have leading or trailing whitespace")
    if reject_unsafe and _has_unsafe_chars(value):
        raise ValueError(f"{label} contains disallowed control or format characters")
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeError as error:
        raise ValueError(f"{label} must be valid UTF-8") from error
    return value


def _validate_home_path(raw: object) -> str:
    home = _validate_exact_str(raw, "HOME", max_len=_MAX_PATH_LEN, require_trimmed=True)
    if not home.startswith("/") or not os.path.isabs(home):
        raise ValueError("HOME must be an absolute path")
    if _has_parent_ref(home):
        raise ValueError("HOME must not contain parent directory segments")
    return home


def _validate_index_dir_env(raw: object) -> str:
    value = _validate_exact_str(raw, "SESSION_INDEX_DIR", max_len=_MAX_PATH_LEN, require_trimmed=True)
    if _has_parent_ref(value):
        raise ValueError("SESSION_INDEX_DIR must not contain parent directory segments")
    if not (value.startswith("/") or value == "~" or value.startswith("~/")):
        raise ValueError("SESSION_INDEX_DIR must be absolute or start with ~/")
    return value


def _validate_path_obj(path: object, label: str) -> Path:
    if not isinstance(path, Path):
        raise ValueError(f"{label} must be a Path")
    raw = _validate_exact_str(str(path), label, max_len=_MAX_PATH_LEN)
    if not path.is_absolute() or _has_parent_ref(raw):
        raise ValueError(f"{label} must be absolute without parent directory segments")
    if not path.name or path.name in (".", "..") or "/" in path.name or "\\" in path.name:
        raise ValueError(f"{label} has an invalid filename")
    return path


def _validate_filename(name: object, label: str) -> str:
    value = _validate_exact_str(name, label, max_len=_MAX_PATH_LEN)
    if value in (".", "..") or "/" in value or "\\" in value:
        raise ValueError(f"{label} must be a single path segment")
    return value


def _validate_exact_int(
    value: object,
    label: str,
    *,
    min_value: int | None = None,
    max_value: int | None = None,
) -> int:
    if type(value) is not int:
        raise ValueError(f"{label} must be an exact int")
    if min_value is not None and value < min_value:
        raise ValueError(f"{label} is below minimum")
    if max_value is not None and value > max_value:
        raise ValueError(f"{label} exceeds maximum")
    return value


def _validate_finite_number(value: object, label: str) -> int | float:
    if type(value) not in (int, float):
        raise ValueError(f"{label} must be an exact int or float")
    try:
        finite = math.isfinite(value)
    except OverflowError as error:
        raise ValueError(f"{label} is out of float range") from error
    if not finite:
        raise ValueError(f"{label} must be finite")
    return value


_CTRL_FAST_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _strip_controls_and_ansi(text: str) -> str:
    if text.isascii() and _CTRL_FAST_RE.search(text) is None:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    osc_end = -1
    while i < n:
        ch = text[i]
        code = ord(ch)
        if ch == "\r":
            out.append("\n")
            i += 2 if i + 1 < n and text[i + 1] == "\n" else 1
            continue
        if ch == "\x1b":
            if i + 1 >= n:
                i += 1
                continue
            nxt = text[i + 1]
            if nxt == "[":
                j = i + 2
                while j < n and ord(text[j]) in _ESC_SEQ_PARAMS:
                    j += 1
                while j < n and ord(text[j]) in _ESC_SEQ_INTERMEDIATES:
                    j += 1
                if j < n and ord(text[j]) in _ESC_SEQ_FINAL:
                    j += 1
                i = j
                continue
            if nxt in ("]", "P", "X", "^", "_"):
                j = i + 2
                if osc_end < j and osc_end != -2:
                    osc_end = _find_string_terminator(text, j)
                if osc_end == -2 or osc_end == -1:
                    nl = text.find("\n", j)
                    i = n if nl == -1 else nl
                else:
                    stop = osc_end
                    i = stop + (2 if text[stop] == "\x1b" else 1)
                continue
            ncode = ord(nxt)
            if 0x40 <= ncode <= 0x5F:
                i += 2
                continue
            i += 1
            continue
        if code == 0x9B:
            j = i + 1
            while j < n and ord(text[j]) in _ESC_SEQ_PARAMS:
                j += 1
            while j < n and ord(text[j]) in _ESC_SEQ_INTERMEDIATES:
                j += 1
            if j < n and ord(text[j]) in _ESC_SEQ_FINAL:
                j += 1
            i = j
            continue
        if code in (0x90, 0x98, 0x9D, 0x9E, 0x9F):
            j = i + 1
            if osc_end < j and osc_end != -2:
                osc_end = _find_string_terminator(text, j)
            if osc_end == -2 or osc_end == -1:
                nl = text.find("\n", j)
                i = n if nl == -1 else nl
            else:
                stop = osc_end
                i = stop + (2 if text[stop] == "\x1b" else 1)
            continue
        if ch in ("\n", "\t") or not _is_unsafe_char(ch):
            out.append(ch)
        i += 1
    return "".join(out)


def _find_string_terminator(text: str, start: int) -> int:
    n = len(text)
    i = start
    while i < n:
        ch = text[i]
        if ch in ("\x07", "\x9c"):
            return i
        if ch == "\n":
            return -1
        if ch == "\x1b" and i + 1 < n and text[i + 1] == "\\":
            return i
        i += 1
    return -2


def _match_redacted_marker(text: str, pos: int) -> tuple[int, bool]:
    """Return (marker_len, is_canonical_plain) at pos, or (0, False)."""
    n = len(text)
    if pos >= n:
        return 0, False
    ch = text[pos]
    if ch == "[":
        if text.startswith(_REDACTED, pos):
            return len(_REDACTED), True
        m = _NON_LBRACKET_RE.search(text, pos)
        j = n if m is None else m.start()
        open_count = j - pos
        if open_count >= 2 and text.startswith("REDACTED]", j):
            k = j + 8
            closed = 0
            while k < n and text[k] == "]" and closed < open_count:
                k += 1
                closed += 1
            return k - pos, False
        return 0, False
    if ch == "%":
        if (
            pos + 14 <= n
            and text[pos:pos + 3].lower() == "%5b"
            and text[pos + 3:pos + 11] == "REDACTED"
            and text[pos + 11:pos + 14].lower() == "%5d"
        ):
            return 14, False
        if (
            pos + 18 <= n
            and text[pos:pos + 5].lower() == "%255b"
            and text[pos + 5:pos + 13] == "REDACTED"
            and text[pos + 13:pos + 18].lower() == "%255d"
        ):
            return 18, False
    return 0, False


def _redacted_marker_len(text: str, pos: int) -> int:
    mlen, _ = _match_redacted_marker(text, pos)
    return mlen


def _skip_hws(text: str, pos: int) -> int:
    n = len(text)
    while pos < n and text[pos] in (" ", "\t"):
        pos += 1
    return pos


def _is_uri_like_token(tok: str) -> bool:
    """Return True if tok starts with a URI scheme (e.g. https://, mailto:)."""
    head = tok[:40].lower()
    if head.startswith("mailto:"):
        return True
    for sep_str in ("://", ":\\/\\/", "%3a%2f%2f", "%253a%252f%252f"):
        sep = head.find(sep_str)
        if 0 < sep <= 24:
            scheme = head[:sep]
            if "a" <= scheme[0] <= "z" and all(ch in _SCHEME_CHARS for ch in scheme):
                return True
    return False


def _is_noncanonical_smuggled_tail(tok: str, next_char: str = "") -> bool:
    """Return True if tok after a non-canonical redacted marker should be consumed."""
    if not tok or tok == _REDACTED:
        return False
    if tok[0] == "-" or tok[-1] == ":":
        return False
    if _is_uri_like_token(tok):
        return False
    if tok.endswith("="):
        if next_char in ("[", '"', "'", "{", "("):
            return False
        if len(tok) < 4 or len(tok) % 4 != 0 or "_" in tok or not all(ch in _B64_CHARS for ch in tok):
            return False
    core = tok.rstrip("=")
    if not core or "=" in core:
        return False
    return True


def _is_smuggled_secret_tail(tok: str, next_char: str = "") -> bool:
    """Return True if tok after '[REDACTED] ' looks like a smuggled secret, not benign prose."""
    if not _is_noncanonical_smuggled_tail(tok, next_char):
        return False
    core = tok.rstrip("=")
    has_digit = False
    has_upper = False
    has_lower = False
    has_tok_sym = False
    for ch in core:
        if "0" <= ch <= "9":
            has_digit = True
        elif "A" <= ch <= "Z":
            has_upper = True
        elif "a" <= ch <= "z":
            has_lower = True
        elif ch in ("_", "/", "+"):
            has_tok_sym = True
    if has_digit:
        return has_upper or has_lower or has_tok_sym or len(core) >= 6
    if has_tok_sym or len(tok) > len(core):
        return True
    if has_upper and has_lower:
        return not (core[0].isupper() and core[1:].islower())
    if has_upper and not has_lower:
        return len(core) >= 6
    if core.count(".") >= 2 or core.count("-") >= 2:
        return True
    return len(core) >= 20 and core.isalpha()


def _scan_to_stop(text: str, pos: int, stop_chars: frozenset[str], stop_re: re.Pattern[str] | None) -> int:
    if stop_re is not None:
        m = stop_re.search(text, pos)
        return len(text) if m is None else m.start()
    n = len(text)
    j = pos
    while j < n and text[j] not in stop_chars:
        j += 1
    return j


def _consume_redacted_or_token(
    text: str,
    pos: int,
    stop_chars: frozenset[str],
    *,
    stop_re: re.Pattern[str] | None = None,
) -> int:
    n = len(text)
    j = pos
    has_dbl_slash = False
    k = j
    if text.startswith("//", j):
        k = _skip_hws(text, j + 2)
        has_dbl_slash = True
    mlen, is_canonical = _match_redacted_marker(text, k)
    if mlen:
        end_m = k + mlen
        j = _scan_to_stop(text, end_m, stop_chars, stop_re)
        attached = j > end_m
        if " " in stop_chars and j < n:
            sp_end = _skip_hws(text, j)
            if sp_end > j and sp_end < n:
                tok_end = _scan_to_stop(text, sp_end, stop_chars, stop_re)
                nxt = text[sp_end:tok_end]
                nxt_ch = text[tok_end] if tok_end < n else ""
                if has_dbl_slash or not is_canonical or attached:
                    if _is_noncanonical_smuggled_tail(nxt, nxt_ch):
                        j = tok_end
                elif _is_smuggled_secret_tail(nxt, nxt_ch):
                    j = tok_end
        return j
    return _scan_to_stop(text, j, stop_chars, stop_re)


def _is_ppk_body_line(stripped: str) -> bool:
    return bool(stripped) and all(ch in _B64_CHARS for ch in stripped)


def _consume_ppk_escaped_lines(text: str, start: int) -> int:
    """Consume a single-line JSON-escaped PuTTY PPK sequence starting at start."""
    n = len(text)
    j = start
    first = True
    while j < n:
        nl_pos = -1
        nl_len = 0
        k = j
        while k < n:
            ch = text[k]
            if ch in ("\n", '"', "'"):
                break
            if ch == "\\":
                if text.startswith("\\r\\n", k):
                    nl_pos, nl_len = k, 4
                    break
                if text.startswith("\\n", k):
                    nl_pos, nl_len = k, 2
                    break
                if k + 1 < n and text[k + 1] in ('"', "'", "\\"):
                    break
            k += 1
        seg = text[j:nl_pos if nl_pos != -1 else k]
        stripped = seg.strip()
        low_seg = stripped.lower()
        if not first:
            if low_seg.startswith(_PPK_END_PREFIXES):
                j = nl_pos if nl_pos != -1 else k
                break
            if not (low_seg.startswith(_PPK_HEADER_PREFIXES) or _is_ppk_body_line(stripped)):
                break
        first = False
        if nl_pos == -1:
            j = k
            break
        j = nl_pos + nl_len
    return j


def _consume_ppk_block(text: str, pos: int) -> int:
    """Consume a PuTTY PPK block starting at pos (multiline or literal-\\n escaped)."""
    n = len(text)
    line_end = text.find("\n", pos)
    if line_end == -1:
        line_end = n
    first_line = text[pos:line_end]
    if "\\n" in first_line:
        return _consume_ppk_escaped_lines(text, pos)
    j = line_end
    while j < n and text[j] == "\n":
        next_start = j + 1
        next_end = text.find("\n", next_start)
        if next_end == -1:
            next_end = n
        stripped = text[next_start:next_end].strip()
        low_line = stripped.lower()
        if low_line.startswith(_PPK_END_PREFIXES):
            j = next_end
            break
        if low_line.startswith(_PPK_HEADER_PREFIXES) or _is_ppk_body_line(stripped):
            j = next_end
            continue
        break
    return j


def _redact_putty_ppk(text: str) -> str:
    lower = text.lower()
    has_ppk = "putty-user-key-file-" in lower
    has_priv = "private-lines:" in lower
    if not has_ppk and not has_priv:
        return text
    n = len(text)
    if has_ppk:
        out: list[str] = []
        i = 0
        while i < n:
            pos = lower.find("putty-user-key-file-", i)
            if pos == -1:
                out.append(text[i:])
                break
            ver_pos = pos + 20
            ver_end = ver_pos
            while ver_end < n and ver_end - ver_pos < 4 and "0" <= text[ver_end] <= "9":
                ver_end += 1
            if ver_end == ver_pos or ver_end >= n or text[ver_end] != ":":
                out.append(text[i:ver_pos])
                i = ver_pos
                continue
            out.append(text[i:pos])
            block_end = _consume_ppk_block(text, pos)
            out.append(_REDACTED)
            i = block_end
        text = "".join(out)
        lower = text.lower()
    if "private-lines:" not in lower:
        return text
    n = len(text)
    out = []
    i = 0
    while i < n:
        pos = lower.find("private-lines:", i)
        if pos == -1:
            out.append(text[i:])
            break
        if pos > 0 and text[pos - 1] not in ("\n", "\t", " ", '"', "'", ",", "{", "(", "[", "\\"):
            out.append(text[i:pos + 14])
            i = pos + 14
            continue
        k = _skip_hws(text, pos + 14)
        d_end = k
        while d_end < n and d_end - k < 6 and "0" <= text[d_end] <= "9":
            d_end += 1
        if d_end == k:
            out.append(text[i:pos + 14])
            i = pos + 14
            continue
        out.append(text[i:pos])
        block_end = _consume_ppk_block(text, pos)
        out.append(_REDACTED)
        i = block_end
    return "".join(out)


def _redact_pem_and_der(text: str) -> str:
    text = _redact_putty_ppk(text)
    has_pem = "-----BEGIN " in text or "-----begin " in text
    has_der = any(m in text for m in _DER_B64_MARKERS) or "3082" in text or "3081" in text
    if not has_pem and not has_der:
        return text
    out: list[str] = []
    n = len(text)
    if has_pem:
        begin_finder = _NeedleFinder(text, _PEM_MARKERS)
        end_finder = _NeedleFinder(text, ("-----END ", "-----end "))
        i = 0
        while i < n:
            pos, _ = begin_finder.find_earliest(i)
            if pos == -1:
                out.append(text[i:])
                break
            out.append(text[i:pos])
            lbl_start = pos + 11
            lbl_end = lbl_start
            while (
                lbl_end < n
                and lbl_end - lbl_start <= 64
                and not text.startswith("-----", lbl_end)
                and text[lbl_end] in _PEM_LABEL_CHARS
            ):
                lbl_end += 1
            if lbl_end == lbl_start or not text.startswith("-----", lbl_end):
                out.append(text[pos:pos + 11])
                i = pos + 11
                continue
            body_start = lbl_end + 5
            end_pos, _ = end_finder.find_earliest(body_start)
            if end_pos != -1:
                elbl_start = end_pos + 9
                elbl_end = elbl_start
                while (
                    elbl_end < n
                    and elbl_end - elbl_start <= 64
                    and not text.startswith("-----", elbl_end)
                    and text[elbl_end] in _PEM_LABEL_CHARS
                ):
                    elbl_end += 1
                if elbl_end > elbl_start and text.startswith("-----", elbl_end):
                    out.append(_REDACTED)
                    i = elbl_end + 5
                    continue
            j = body_start
            seen_armor_hdr = False
            while j < n:
                if text[j] == "\n":
                    line_start = j + 1
                    line_end = text.find("\n", line_start)
                    if line_end == -1:
                        line_end = n
                    line = text[line_start:line_end]
                    stripped = line.strip()
                    if not stripped:
                        if seen_armor_hdr:
                            seen_armor_hdr = False
                            j = line_end
                            continue
                        break
                    if not all(ch in _PEM_BODY_CHARS for ch in stripped):
                        break
                    if ":" in stripped:
                        seen_armor_hdr = True
                    j = line_end
                    continue
                if text[j] in _PEM_BODY_CHARS:
                    j += 1
                    continue
                break
            out.append(_REDACTED)
            i = j
        text = "".join(out)
    if not any(m in text for m in _DER_B64_MARKERS) and "3082" not in text and "3081" not in text:
        return text
    out = []
    n = len(text)
    der_finder = _NeedleFinder(text, _DER_B64_MARKERS + _DER_HEX_MARKERS)
    i = 0
    while i < n:
        pos, idx = der_finder.find_earliest(i)
        if pos == -1:
            out.append(text[i:])
            break
        marker = (_DER_B64_MARKERS + _DER_HEX_MARKERS)[idx]
        if pos > 0 and text[pos - 1] in _B64_LEFT_CHARS:
            out.append(text[i:pos + len(marker)])
            i = pos + len(marker)
            continue
        if marker in _DER_HEX_MARKERS:
            if pos + 10 <= n and text[pos + 4:pos + 10] in ("020100", "020101"):
                j = pos
                while j < n and text[j] in _HEX_CHARS:
                    j += 1
                if j - pos >= 32:
                    out.append(text[i:pos])
                    out.append(_REDACTED)
                    i = j
                    continue
            out.append(text[i:pos + len(marker)])
            i = pos + len(marker)
            continue
        j = pos
        while j < n and text[j] in _B64_CHARS:
            j += 1
        min_len = 14 if marker == "LS0tLS1CRUdJTi" else 24
        if j - pos >= min_len:
            out.append(text[i:pos])
            out.append(_REDACTED)
            i = j
            continue
        out.append(text[i:pos + len(marker)])
        i = pos + len(marker)
    return "".join(out)


def _count_leading_backslashes(text: str, pos: int) -> int:
    count = 0
    k = pos - 1
    limit = max(0, pos - 8)
    while k >= limit and text[k] == "\\":
        count += 1
        k -= 1
    return count


def _scan_quoted_value(text: str, start: int, quote: str, open_bs: int) -> tuple[int, int]:
    """Return (content_end, after_close_quote) for a quoted or JSON-escaped string."""
    n = len(text)
    i = start
    while i < n:
        ch = text[i]
        if ch == "\\":
            if open_bs > 0 and i + open_bs < n and text[i + open_bs] == quote:
                run = 1
                while i + run < n and text[i + run] == "\\":
                    run += 1
                if run == open_bs and i + run < n and text[i + run] == quote:
                    return i, i + run + 1
                i += run + (1 if i + run < n else 0)
                continue
            i += 2 if i + 1 < n else 1
            continue
        if ch == quote and open_bs == 0:
            return i, i + 1
        i += 1
    return n, n


def _is_header_boundary(text: str, pos: int) -> bool:
    if pos == 0:
        return True
    prev = text[pos - 1]
    if prev in ("\n", "\t", " ", "{", ",", ";", '"', "'", "\\", "(", "["):
        return True
    return False


def _normalize_header_name(raw: str) -> tuple[str, bool]:
    parts: list[str] = []
    cur: list[str] = []
    for ch in raw.lower():
        if ch in (" ", "\t", "-", "_"):
            if cur:
                parts.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur))
    if not parts or parts[0] not in _HEADER_FIRST_WORDS:
        return "", False
    return "-".join(parts), True


def _literal_eol_at(text: str, pos: int) -> int:
    if text.startswith("\\r\\n", pos):
        return 4
    if text.startswith("\\n", pos) or text.startswith("\\r", pos):
        return 2
    return 0


def _consume_header_line_value(text: str, val_start: int, *, allow_obs_fold: bool) -> int:
    n = len(text)
    j = val_start
    search = _HDR_EOL_RE.search
    while j < n:
        m = search(text, j)
        if m is None:
            return n
        j = m.start()
        if text[j] == "\n":
            if not allow_obs_fold:
                break
            nxt = j + 1
            if nxt < n and text[nxt] in (" ", "\t"):
                j = nxt
                continue
            break
        if _literal_eol_at(text, j):
            break
        j += 1
    return j


def _is_yaml_block_scalar(text: str, pos: int) -> tuple[bool, int]:
    """Return (is_block_scalar, line_end_index)."""
    n = len(text)
    if pos >= n or text[pos] not in ("|", ">"):
        return False, pos
    j = pos + 1
    digits = 0
    chomp = 0
    while j < n and j - (pos + 1) < 3:
        ch = text[j]
        if ch in ("+", "-") and chomp == 0:
            chomp = 1
            j += 1
        elif "0" <= ch <= "9" and digits < 2:
            digits += 1
            j += 1
        else:
            break
    j = _skip_hws(text, j)
    if j < n and text[j] == "#":
        nl = text.find("\n", j)
        return True, n if nl == -1 else nl
    if j == n or text[j] == "\n":
        return True, j
    return False, pos


def _consume_yaml_block(text: str, line_end: int, base_indent: int) -> int:
    n = len(text)
    j = line_end
    body_end = line_end
    while j < n and text[j] == "\n":
        next_start = j + 1
        next_end = text.find("\n", next_start)
        if next_end == -1:
            next_end = n
        k = next_start
        while k < next_end and text[k] in (" ", "\t"):
            k += 1
        if k == next_end:
            j = next_end
            continue
        indent = k - next_start
        if indent <= base_indent:
            break
        body_end = next_end
        j = next_end
    return body_end


def _scan_yaml_inline_end(text: str, start: int) -> int:
    n = len(text)
    val_end = start
    search = _YAML_VAL_STOP_RE.search
    while val_end < n:
        m = search(text, val_end)
        if m is None:
            return n
        val_end = m.start()
        if text[val_end] == "\\":
            if _literal_eol_at(text, val_end):
                break
            val_end += 1
            continue
        break
    return val_end


def _redact_headers_and_yaml(text: str) -> str:
    if ":" not in text:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        next_colon = text.find(":", i)
        if next_colon == -1:
            out.append(text[i:])
            break
        if next_colon == i:
            m = _NON_COLON_RE.search(text, i)
            run_end = n if m is None else m.start()
            out.append(text[i:run_end])
            i = run_end
            continue
        end_key = next_colon
        while end_key > i and text[end_key - 1] in (" ", "\t"):
            end_key -= 1
        win_start = max(i, end_key - _MAX_HEADER_NAME_LEN - 10)
        if win_start > i:
            out.append(text[i:win_start])
            i = win_start
        matched_colon = False
        while i < next_colon:
            ch = text[i]
            if not (ch.isalpha() and _is_header_boundary(text, i)):
                out.append(ch)
                i += 1
                continue
            quote = ""
            open_bs = 0
            wrapper_quote = ""
            wrapper_bs = 0
            if i > 0 and text[i - 1] in ('"', "'"):
                quote = text[i - 1]
                open_bs = _count_leading_backslashes(text, i - 1)
            j = i
            while j < n and j - i <= _MAX_HEADER_NAME_LEN and text[j] in _HEADER_NAME_CHARS:
                j += 1
            if j == i or j >= n:
                out.append(text[i:j if j > i else i + 1])
                i = j if j > i else i + 1
                continue
            raw_name = text[i:j]
            after_name = j
            if quote:
                if open_bs > 0:
                    if after_name + open_bs < n and text[after_name:after_name + open_bs] == "\\" * open_bs and text[after_name + open_bs] == quote:
                        after_name += open_bs + 1
                    elif text[after_name] == ":":
                        wrapper_quote, wrapper_bs = quote, open_bs
                        quote, open_bs = "", 0
                    else:
                        out.append(raw_name)
                        i = j
                        continue
                elif text[after_name] == quote:
                    after_name += 1
                elif text[after_name] == ":":
                    wrapper_quote, wrapper_bs = quote, open_bs
                    quote, open_bs = "", 0
                else:
                    out.append(raw_name)
                    i = j
                    continue
            colon_pos = _skip_hws(text, after_name)
            if colon_pos >= n or text[colon_pos] != ":":
                out.append(raw_name)
                i = j
                continue
            stripped_name = raw_name.strip()
            if not stripped_name:
                out.append(raw_name)
                i = j
                continue
            norm_hdr, hdr_ok = _normalize_header_name(stripped_name)
            is_secret_hdr = hdr_ok and norm_hdr in _SECRET_HEADERS
            yaml_key = stripped_name.lower().replace("-", "_") if (" " not in stripped_name and "\t" not in stripped_name) else ""
            is_yaml_secret = yaml_key in _YAML_SECRET_KEYS
            if not is_secret_hdr and not is_yaml_secret:
                out.append(raw_name)
                i = j
                continue
            if not is_secret_hdr and not quote:
                prev_ch = text[i - 1] if i > 0 else "\n"
                if prev_ch not in ("\n", "\t", " ", "{", ",", ";", '"', "'"):
                    out.append(raw_name)
                    i = j
                    continue
            matched_colon = True
            out.append(text[i:colon_pos + 1])
            val_pos = _skip_hws(text, colon_pos + 1)
            if val_pos >= n:
                i = val_pos
                break
            out.append(text[colon_pos + 1:val_pos])
            if not wrapper_quote and text[val_pos] in ('"', "'"):
                vq = text[val_pos]
                vbs = _count_leading_backslashes(text, val_pos) if quote else 0
                content_start = val_pos + 1
                content_end, after_q = _scan_quoted_value(text, content_start, vq, vbs)
                inner = text[content_start:content_end]
                if inner == _REDACTED:
                    out.append(text[val_pos:after_q])
                else:
                    out.append(vq + _REDACTED + text[content_end:after_q])
                i = after_q
                break
            if not wrapper_quote and quote and open_bs > 0 and text[val_pos] == "\\" and val_pos + open_bs < n:
                if text[val_pos:val_pos + open_bs] == "\\" * open_bs and text[val_pos + open_bs] in ('"', "'"):
                    vq = text[val_pos + open_bs]
                    content_start = val_pos + open_bs + 1
                    content_end, after_q = _scan_quoted_value(text, content_start, vq, open_bs)
                    inner = text[content_start:content_end]
                    if inner == _REDACTED:
                        out.append(text[val_pos:after_q])
                    else:
                        out.append(text[val_pos:content_start] + _REDACTED + text[content_end:after_q])
                    i = after_q
                    break
            if not quote and not wrapper_quote and is_yaml_secret:
                is_block, block_line_end = _is_yaml_block_scalar(text, val_pos)
                if is_block:
                    line_start = text.rfind("\n", 0, i) + 1
                    prefix_ws = text[line_start:i]
                    base_indent = len(prefix_ws) if all(c in (" ", "\t") for c in prefix_ws) else 0
                    block_end = _consume_yaml_block(text, block_line_end, base_indent)
                    out.append(_REDACTED)
                    i = block_end
                    break
            if text[val_pos] == "\n":
                if is_secret_hdr and not wrapper_quote and val_pos + 1 < n and text[val_pos + 1] in (" ", "\t"):
                    fold_end = _consume_header_line_value(text, val_pos, allow_obs_fold=True)
                    out.append(" " + _REDACTED)
                    i = fold_end
                    break
                i = val_pos
                break
            if _literal_eol_at(text, val_pos):
                i = val_pos
                break
            if wrapper_quote:
                val_end = val_pos
                while val_end < n and text[val_end] != "\n" and not _literal_eol_at(text, val_end):
                    if wrapper_bs > 0 and text[val_end] == "\\" and val_end + wrapper_bs < n:
                        if text[val_end:val_end + wrapper_bs] == "\\" * wrapper_bs and text[val_end + wrapper_bs] == wrapper_quote:
                            break
                        val_end += 2 if val_end + 1 < n else 1
                        continue
                    if wrapper_bs == 0 and text[val_end] == "\\":
                        val_end += 2 if val_end + 1 < n else 1
                        continue
                    if wrapper_bs == 0 and text[val_end] == wrapper_quote:
                        break
                    val_end += 1
                raw_val = text[val_pos:val_end].strip()
                out.append(raw_val if raw_val == _REDACTED else _REDACTED)
                i = val_end
                break
            if is_secret_hdr:
                val_end = _consume_header_line_value(text, val_pos, allow_obs_fold=True)
                if quote:
                    while val_end > val_pos and text[val_end - 1] in (" ", "\t"):
                        val_end -= 1
                out.append(_REDACTED)
                i = val_end
                break
            # Unquoted YAML / inline secret value.
            val_end = val_pos
            if text.startswith("//", val_pos):
                val_end = _consume_redacted_or_token(text, val_pos, frozenset("\n,}]"))
                if val_end == val_pos + 2:
                    val_end = _consume_header_line_value(text, val_pos, allow_obs_fold=False)
            else:
                if text[val_end] == "[":
                    m = _NON_LBRACKET_RE.search(text, val_end)
                    val_end = n if m is None else m.start()
                    open_count = val_end - val_pos
                    if text.startswith("REDACTED]", val_end):
                        k = val_end + 8
                        closed = 0
                        while k < n and text[k] == "]" and closed < open_count:
                            k += 1
                            closed += 1
                        val_end = k
                val_end = _scan_yaml_inline_end(text, val_end)
            trimmed_end = val_end
            while trimmed_end > val_pos and text[trimmed_end - 1] in (" ", "\t"):
                trimmed_end -= 1
            if trimmed_end > val_pos:
                raw_val = text[val_pos:trimmed_end]
                if raw_val == _REDACTED:
                    out.append(text[val_pos:val_end])
                else:
                    out.append(_REDACTED + text[trimmed_end:val_end])
            else:
                out.append(text[val_pos:val_end])
            i = val_end
            break
        if not matched_colon:
            out.append(text[i:next_colon + 1])
            i = next_colon + 1
    return "".join(out)


def _redact_auth_schemes(text: str) -> str:
    lower = text.lower()
    if not any(scheme in lower for scheme in _AUTH_SCHEMES):
        return text
    out: list[str] = []
    finder = _NeedleFinder(lower, _AUTH_SCHEMES)
    n = len(text)
    i = 0
    stop = frozenset(" \t\n\"'<>(),;")
    while i < n:
        pos, idx = finder.find_earliest(i)
        if pos == -1:
            out.append(text[i:])
            break
        scheme = _AUTH_SCHEMES[idx]
        end_scheme = pos + len(scheme)
        if pos > 0 and (lower[pos - 1] in _ALNUM_CHARS or lower[pos - 1] == "_"):
            out.append(text[i:end_scheme])
            i = end_scheme
            continue
        if end_scheme >= n or text[end_scheme] not in (" ", "\t"):
            out.append(text[i:end_scheme])
            i = end_scheme
            continue
        val_pos = _skip_hws(text, end_scheme)
        if val_pos >= n or text[val_pos] == "\n":
            out.append(text[i:val_pos])
            i = val_pos
            continue
        out.append(text[i:val_pos])
        if scheme in _KV_AUTH_SCHEMES:
            val_end = _consume_header_line_value(text, val_pos, allow_obs_fold=True)
            raw_val = text[val_pos:val_end].strip()
            out.append(raw_val if raw_val == _REDACTED else _REDACTED)
            i = val_end
            continue
        if text[val_pos] in ('"', "'"):
            vq = text[val_pos]
            vbs = _count_leading_backslashes(text, val_pos)
            c_end, after_q = _scan_quoted_value(text, val_pos + 1, vq, vbs)
            inner = text[val_pos + 1:c_end]
            out.append(text[val_pos:after_q] if inner == _REDACTED else vq + _REDACTED + text[c_end:after_q])
            i = after_q
            continue
        val_end = _consume_redacted_or_token(text, val_pos, stop, stop_re=_CLI_STOP_RE)
        if val_end == val_pos:
            i = val_pos
            continue
        raw_val = text[val_pos:val_end]
        out.append(raw_val if raw_val == _REDACTED else _REDACTED)
        i = val_end
    return "".join(out)


def _match_scheme_sep(text: str, lower: str, pos: int) -> tuple[int, int]:
    """If pos starts a scheme separator (://, :\\//, %3a%2f%2f, %253a%252f%252f), return (sep_len, kind)."""
    if text.startswith("://", pos):
        return 3, 1
    if text.startswith(":\\/\\/", pos):
        return 5, 2
    if lower.startswith("%3a%2f%2f", pos):
        return 9, 3
    if lower.startswith("%253a%252f%252f", pos):
        return 15, 4
    return 0, 0


def _match_slash_pair(text: str, lower: str, pos: int) -> int:
    if text.startswith("//", pos):
        return 2
    if text.startswith("\\/\\/", pos):
        return 4
    if lower.startswith("%2f%2f", pos):
        return 6
    if lower.startswith("%252f%252f", pos):
        return 10
    return 0


def _at_len(text: str, lower: str, pos: int) -> int:
    if text[pos] == "@":
        return 1
    if text[pos] == "%":
        if lower.startswith("%40", pos):
            return 3
        if lower.startswith("%2540", pos):
            return 5
    return 0


def _colon_len(text: str, lower: str, pos: int) -> int:
    if text[pos] == ":":
        return 1
    if text[pos] == "%":
        if lower.startswith("%3a", pos):
            return 3
        if lower.startswith("%253a", pos):
            return 5
    return 0


def _single_slash_len(text: str, lower: str, pos: int) -> int:
    n = len(text)
    if pos >= n:
        return 0
    ch = text[pos]
    if ch == "/":
        return 1
    if ch == "\\" and pos + 1 < n and text[pos + 1] == "/":
        return 2
    if ch == "%":
        if lower.startswith("%252f", pos):
            return 5
        if lower.startswith("%2f", pos):
            return 3
    return 0


def _skip_uri_hws(text: str, lower: str, pos: int) -> int:
    n = len(text)
    k = pos
    while k < n:
        ch = text[k]
        if ch in (" ", "\t"):
            k += 1
            continue
        if ch == "%":
            if lower.startswith(("%20", "%09"), k):
                k += 3
                continue
            if lower.startswith(("%2520", "%2509"), k):
                k += 5
                continue
        break
    return k


def _segment_has_at(
    text: str,
    lower: str,
    start: int,
    *,
    require_nonempty_before_at: bool = False,
) -> bool:
    """Return True if the single non-slash segment at start contains @ (or %40/%2540)."""
    n = len(text)
    k = start
    search = _SEG_AT_OR_STOP_RE.search
    while k < n:
        match = search(text, k)
        if match is None:
            return False
        k = match.start()
        ch = text[k]
        if ch == "@":
            return (k > start) if require_nonempty_before_at else True
        if ch == "%":
            if lower.startswith(("%40", "%2540"), k):
                return (k > start) if require_nonempty_before_at else True
            if lower.startswith(("%2f", "%3f", "%23", "%20", "%09", "%0a", "%0d"), k):
                return False
            if lower.startswith(("%252f", "%253f", "%2523", "%2520", "%2509", "%250a", "%250d"), k):
                return False
            mlen, _ = _match_redacted_marker(text, k)
            if mlen:
                k += mlen
                continue
            k += 1
            continue
        if ch == "\\":
            if k + 1 < n and text[k + 1] == "/":
                return False
            k += 1
            continue
        if ch == "[":
            mlen, _ = _match_redacted_marker(text, k)
            if mlen:
                k += mlen
                continue
            return False
        return False
    return False


_AUTH_SPECIAL_RE = re.compile(r"[/?# \t\n\"'<>()\[\]{},;&@:%\\]")
_BARE_TOKEN_SPECIAL_RE = re.compile(r"[/?# \t\n\"'<>()\[\]{},;&=@:%\\]")


def _scan_uri_authority(text: str, lower: str, auth_start: int, scheme: str) -> tuple[str, int]:
    """Scan a single URI authority starting at auth_start and redact userinfo linearly."""
    n = len(text)
    j = auth_start
    last_at = -1
    last_at_len = 0
    has_colon_before_at = False
    seen_colon = False
    last_colon_end = -1
    last_redacted_end = -1
    redacted_colon_end = -1
    if j < n:
        # Handle leading slash(es) immediately after :// (e.g., https:///<secret>@host/a).
        lead_slen = _single_slash_len(text, lower, j)
        if lead_slen:
            k = j
            while k < n:
                sl = _single_slash_len(text, lower, k)
                if not sl:
                    break
                k += sl
            if _segment_has_at(text, lower, k, require_nonempty_before_at=True):
                j = k
            else:
                return text[auth_start:k], k
        else:
            # Handle leading whitespace before [REDACTED] (e.g., // [REDACTED] <secret>@host/a).
            k = _skip_uri_hws(text, lower, j)
            if k > j:
                mlen, _ = _match_redacted_marker(text, k)
                if mlen:
                    j = k + mlen
                    last_redacted_end = j
    search = _AUTH_SPECIAL_RE.search
    while j < n:
        match = search(text, j)
        if match is None:
            j = n
            break
        j = match.start()
        ch = text[j]
        if ch == "@":
            last_at = j
            last_at_len = 1
            if seen_colon:
                has_colon_before_at = True
            j += 1
            continue
        if ch == ":":
            seen_colon = True
            if j == last_redacted_end:
                redacted_colon_end = j + 1
            last_colon_end = j + 1
            j += 1
            continue
        if ch == "[":
            mlen, _ = _match_redacted_marker(text, j)
            if mlen:
                j += mlen
                last_redacted_end = j
                continue
            break
        if ch in (" ", "\t"):
            if j == last_redacted_end or j == redacted_colon_end:
                k = _skip_uri_hws(text, lower, j)
                if _segment_has_at(text, lower, k, require_nonempty_before_at=False):
                    j = k
                    continue
            break
        if ch == "/":
            if last_colon_end == j and not _match_slash_pair(text, lower, j):
                if _segment_has_at(text, lower, j + 1, require_nonempty_before_at=False):
                    j += 1
                    continue
            if (last_at != -1 and last_at + last_at_len == j) or last_redacted_end == j:
                k = j + 2 if (j + 1 < n and text[j + 1] == "/") else j + 1
                if _segment_has_at(text, lower, k, require_nonempty_before_at=True):
                    j = k
                    continue
            break
        if ch in _AUTH_TERM_CHARS:
            break
        if ch == "\\":
            if j + 1 < n and text[j + 1] == "/":
                if not _match_slash_pair(text, lower, j):
                    if last_colon_end == j and _segment_has_at(text, lower, j + 2, require_nonempty_before_at=False):
                        j += 2
                        continue
                    if last_at != -1 and last_at + last_at_len == j and _segment_has_at(text, lower, j + 2, require_nonempty_before_at=True):
                        j += 2
                        continue
                    if last_redacted_end == j and _segment_has_at(text, lower, j + 2, require_nonempty_before_at=True):
                        j += 2
                        continue
                break
            j += 1
            continue
        # ch == "%"
        mlen, _ = _match_redacted_marker(text, j)
        if mlen:
            j += mlen
            last_redacted_end = j
            continue
        if lower.startswith(("%20", "%09", "%2520", "%2509"), j):
            if j == last_redacted_end or j == redacted_colon_end:
                k = _skip_uri_hws(text, lower, j)
                if _segment_has_at(text, lower, k, require_nonempty_before_at=False):
                    j = k
                    continue
            break
        if lower.startswith(("%2f", "%252f"), j):
            slen = 5 if lower.startswith("%252f", j) else 3
            if not _match_slash_pair(text, lower, j):
                if last_colon_end == j and _segment_has_at(text, lower, j + slen, require_nonempty_before_at=False):
                    j += slen
                    continue
                if last_at != -1 and last_at + last_at_len == j and _segment_has_at(text, lower, j + slen, require_nonempty_before_at=True):
                    j += slen
                    continue
                if last_redacted_end == j and _segment_has_at(text, lower, j + slen, require_nonempty_before_at=True):
                    j += slen
                    continue
            break
        if lower.startswith(("%3f", "%23", "%0a", "%0d"), j):
            break
        if lower.startswith(("%253f", "%2523", "%250a", "%250d"), j):
            break
        if lower.startswith("%40", j):
            last_at = j
            last_at_len = 3
            if seen_colon:
                has_colon_before_at = True
            j += 3
            continue
        if lower.startswith("%2540", j):
            last_at = j
            last_at_len = 5
            if seen_colon:
                has_colon_before_at = True
            j += 5
            continue
        if lower.startswith("%3a", j):
            seen_colon = True
            if j == last_redacted_end:
                redacted_colon_end = j + 3
            last_colon_end = j + 3
            j += 3
            continue
        if lower.startswith("%253a", j):
            seen_colon = True
            if j == last_redacted_end:
                redacted_colon_end = j + 5
            last_colon_end = j + 5
            j += 5
            continue
        j += 1
    if last_at == -1:
        return text[auth_start:j], j
    userinfo = text[auth_start:last_at]
    if not userinfo and last_at == auth_start:
        return text[auth_start:j], j
    if scheme in _SSH_SCHEMES and not has_colon_before_at and userinfo == "git":
        return text[auth_start:j], j
    if userinfo == _REDACTED:
        return text[auth_start:j], j
    return _REDACTED + text[last_at:last_at + last_at_len] + text[last_at + last_at_len:j], j


def _extract_preceding_scheme(lower: str, slash_pos: int) -> str:
    if slash_pos <= 0:
        return ""
    clen = 0
    if lower[slash_pos - 1] == ":":
        clen = 1
    elif slash_pos >= 3 and lower[slash_pos - 3:slash_pos] == "%3a":
        clen = 3
    elif slash_pos >= 5 and lower[slash_pos - 5:slash_pos] == "%253a":
        clen = 5
    if clen == 0:
        return ""
    end = slash_pos - clen
    start = end
    while start > 0 and start > end - 24 and lower[start - 1] in _SCHEME_CHARS:
        start -= 1
    return lower[start:end]


def _redact_uris_and_bare_creds(text: str) -> str:
    lower = text.lower()
    if "@" not in text and "%40" not in lower and "%2540" not in lower:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    search = _BARE_TOKEN_SPECIAL_RE.search
    while i < n:
        ch = text[i]
        allow_redacted_token = False
        if ch == "[":
            mlen, _ = _match_redacted_marker(text, i)
            if mlen and i + mlen < n:
                nxt_pos = i + mlen
                if text[nxt_pos] in (":", "@", "/", "\\") or lower.startswith(("%3a", "%40", "%2f", "%253a", "%2540", "%252f"), nxt_pos):
                    allow_redacted_token = True
        if ch in _URI_HARD_DELIMS and not allow_redacted_token:
            out.append(ch)
            i += 1
            continue
        # Protocol-relative //, \/\//, %2f%2f, %252f%252f at delimiter or right after nested "<scheme>:"
        sp_len = _match_slash_pair(text, lower, i)
        if sp_len:
            prev_scheme = _extract_preceding_scheme(lower, i)
            prev = text[i - 1] if i > 0 else " "
            if prev_scheme or prev in _URI_HARD_DELIMS or prev == "/":
                if prev_scheme or prev != "/":
                    out.append(text[i:i + sp_len])
                    replacement, new_i = _scan_uri_authority(text, lower, i + sp_len, prev_scheme)
                    out.append(replacement)
                    i = new_i
                    continue
        if ch == "/":
            out.append(ch)
            i += 1
            continue
        # Scan one token up to hard delimiter or single '/'
        tok_start = i
        j = i
        found_uri = False
        last_at = -1
        last_at_len = 0
        seen_colon = False
        colon_before_at = False
        last_colon_end = -1
        last_redacted_end = -1
        at_slash_smuggle = False
        while j < n:
            match = search(text, j)
            if match is None:
                j = n
                break
            j = match.start()
            c = text[j]
            if c == "[":
                mlen, _ = _match_redacted_marker(text, j)
                if mlen:
                    j += mlen
                    last_redacted_end = j
                    continue
                break
            if c == "/":
                if last_colon_end == j and not _match_slash_pair(text, lower, j):
                    if _segment_has_at(text, lower, j + 1, require_nonempty_before_at=False):
                        j += 1
                        continue
                if (last_at != -1 and last_at + last_at_len == j) or last_redacted_end == j:
                    k = j + 2 if (j + 1 < n and text[j + 1] == "/") else j + 1
                    if _segment_has_at(text, lower, k, require_nonempty_before_at=True):
                        at_slash_smuggle = True
                        j = k
                        continue
                break
            if c in _URI_HARD_DELIMS:
                break
            if c == "@":
                last_at = j
                last_at_len = 1
                if seen_colon:
                    colon_before_at = True
                j += 1
                continue
            if c == ":":
                sep_len, _ = _match_scheme_sep(text, lower, j)
                if sep_len:
                    scheme_start = j
                    while scheme_start > tok_start and lower[scheme_start - 1] in _SCHEME_CHARS:
                        scheme_start -= 1
                    scheme = lower[scheme_start:j]
                    out.append(text[tok_start:j + sep_len])
                    replacement, new_i = _scan_uri_authority(text, lower, j + sep_len, scheme)
                    out.append(replacement)
                    i = new_i
                    found_uri = True
                    break
                seen_colon = True
                last_colon_end = j + 1
                j += 1
                continue
            if c == "\\":
                if j + 1 < n and text[j + 1] == "/":
                    if not _match_slash_pair(text, lower, j):
                        if last_colon_end == j and _segment_has_at(text, lower, j + 2, require_nonempty_before_at=False):
                            j += 2
                            continue
                        if last_at != -1 and last_at + last_at_len == j and _segment_has_at(text, lower, j + 2, require_nonempty_before_at=True):
                            at_slash_smuggle = True
                            j += 2
                            continue
                        if last_redacted_end == j and _segment_has_at(text, lower, j + 2, require_nonempty_before_at=True):
                            at_slash_smuggle = True
                            j += 2
                            continue
                    break
                j += 1
                continue
            # c == "%"
            sep_len, _ = _match_scheme_sep(text, lower, j)
            if sep_len:
                scheme_start = j
                while scheme_start > tok_start and lower[scheme_start - 1] in _SCHEME_CHARS:
                    scheme_start -= 1
                scheme = lower[scheme_start:j]
                out.append(text[tok_start:j + sep_len])
                replacement, new_i = _scan_uri_authority(text, lower, j + sep_len, scheme)
                out.append(replacement)
                i = new_i
                found_uri = True
                break
            mlen, _ = _match_redacted_marker(text, j)
            if mlen:
                j += mlen
                last_redacted_end = j
                continue
            if lower.startswith(("%2f", "%252f"), j):
                slen = 5 if lower.startswith("%252f", j) else 3
                if not _match_slash_pair(text, lower, j):
                    if last_colon_end == j and _segment_has_at(text, lower, j + slen, require_nonempty_before_at=False):
                        j += slen
                        continue
                    if last_at != -1 and last_at + last_at_len == j and _segment_has_at(text, lower, j + slen, require_nonempty_before_at=True):
                        at_slash_smuggle = True
                        j += slen
                        continue
                    if last_redacted_end == j and _segment_has_at(text, lower, j + slen, require_nonempty_before_at=True):
                        at_slash_smuggle = True
                        j += slen
                        continue
                break
            if lower.startswith(("%3f", "%23", "%253f", "%2523"), j):
                break
            alen = _at_len(text, lower, j)
            if alen:
                last_at = j
                last_at_len = alen
                if seen_colon:
                    colon_before_at = True
                j += alen
                continue
            clen = _colon_len(text, lower, j)
            if clen:
                seen_colon = True
                last_colon_end = j + clen
                j += clen
                continue
            j += 1
        if found_uri:
            continue
        if j == tok_start:
            dlen = 1
            if text[j] == "\\" and j + 1 < n and text[j + 1] == "/":
                dlen = 2
            elif text[j] == "%":
                if lower.startswith(("%252f", "%253f", "%2523"), j):
                    dlen = 5
                elif lower.startswith(("%2f", "%3f", "%23"), j):
                    dlen = 3
            out.append(text[j:j + dlen])
            i = j + dlen
            continue
        tok = text[tok_start:j]
        tok_lower = lower[tok_start:j]
        if last_at != -1 and (colon_before_at or at_slash_smuggle) and not tok_lower.startswith("mailto:"):
            host_part = lower[last_at + last_at_len:j]
            user_part = text[tok_start:last_at]
            if (
                host_part
                and not host_part.startswith(("sha256:", "sha512:", "sha384:"))
                and user_part != _REDACTED
            ):
                out.append(_REDACTED + text[last_at:j])
                i = j
                continue
        out.append(tok)
        i = j
    return "".join(out)


def _match_encoded_eq(lower: str, pos: int) -> int:
    if lower[pos] == "=":
        return 1
    if lower[pos] == "%":
        if lower.startswith("%253d", pos):
            return 5
        if lower.startswith("%3d", pos):
            return 3
    return 0


def _delim_kind_before(lower: str, name_start: int) -> str:
    if name_start == 0:
        return "bare"
    prev = lower[name_start - 1]
    if prev in ("?", "&", "#"):
        return "url"
    if prev == ";":
        return "matrix"
    if name_start >= 3:
        tail3 = lower[name_start - 3:name_start]
        if tail3 in ("%3f", "%26", "%23"):
            return "url"
        if tail3 == "%3b":
            return "matrix"
    if name_start >= 5:
        tail5 = lower[name_start - 5:name_start]
        if tail5 in ("%253f", "%2526", "%2523"):
            return "url"
        if tail5 == "%253b":
            return "matrix"
    if prev in (" ", "\t", "\n", '"', "'", "(", "[", "{", ",", "|"):
        return "bare"
    return "other"


def _scan_param_token(text: str, lower: str, start: int, *, is_matrix_stop: bool) -> int:
    n = len(text)
    j = start
    search = _MATRIX_PARAM_STOP_RE.search if is_matrix_stop else _PARAM_STOP_RE.search
    while j < n:
        m = search(text, j)
        if m is None:
            return n
        j = m.start()
        if text[j] == "%":
            if lower.startswith(("%26", "%23", "%3b", "%2526", "%2523", "%253b"), j):
                break
            if is_matrix_stop and lower.startswith(("%2f", "%252f", "%3f", "%253f"), j):
                break
            j += 1
            continue
        break
    return j


def _consume_param_value(text: str, lower: str, val_pos: int, *, is_matrix: bool, is_next: bool) -> int:
    n = len(text)
    if val_pos >= n:
        return val_pos
    if text[val_pos] in ('"', "'"):
        vq = text[val_pos]
        vbs = _count_leading_backslashes(text, val_pos)
        c_end, after_q = _scan_quoted_value(text, val_pos + 1, vq, vbs)
        return c_end if c_end > val_pos + 1 else after_q
    is_matrix_stop = is_matrix and not is_next
    j = val_pos
    if text.startswith("//", j):
        k = _skip_hws(text, j + 2)
        mlen, _ = _match_redacted_marker(text, k)
        if mlen:
            j = _scan_param_token(text, lower, k + mlen, is_matrix_stop=is_matrix_stop)
            sp_end = _skip_hws(text, j)
            if sp_end > j and sp_end < n and not _is_uri_like_token(text[sp_end:sp_end + 40]):
                tok_end = _scan_param_token(text, lower, sp_end, is_matrix_stop=is_matrix_stop)
                nxt_ch = text[tok_end] if tok_end < n else ""
                if _is_noncanonical_smuggled_tail(text[sp_end:tok_end], nxt_ch):
                    j = tok_end
            return j
    mlen, is_canonical = _match_redacted_marker(text, j)
    if mlen:
        end_m = j + mlen
        j = _scan_param_token(text, lower, end_m, is_matrix_stop=is_matrix_stop)
        attached = j > end_m
        sp_end = _skip_hws(text, j)
        if sp_end > j and sp_end < n and not _is_uri_like_token(text[sp_end:sp_end + 40]):
            tok_end = _scan_param_token(text, lower, sp_end, is_matrix_stop=is_matrix_stop)
            nxt = text[sp_end:tok_end]
            nxt_ch = text[tok_end] if tok_end < n else ""
            if not is_canonical or attached:
                if _is_noncanonical_smuggled_tail(nxt, nxt_ch):
                    j = tok_end
            elif _is_smuggled_secret_tail(nxt, nxt_ch):
                j = tok_end
        return j
    if text[j] == "[":
        m = _NON_LBRACKET_RE.search(text, j)
        j = n if m is None else m.start()
        return _scan_param_token(text, lower, j, is_matrix_stop=is_matrix_stop)
    return _scan_param_token(text, lower, j, is_matrix_stop=is_matrix_stop)


def _redact_params(text: str) -> str:
    lower = text.lower()
    has_enc_eq = "%3d" in lower or "%253d" in lower
    if "=" not in text and not has_enc_eq:
        return text
    has_pct = "%" in text
    out: list[str] = []
    finder = _NeedleFinder(lower, ("=", "%253d", "%3d")) if has_enc_eq else None
    n = len(text)
    i = 0
    while i < n:
        if finder is not None:
            pos, _ = finder.find_earliest(i)
            if pos == -1:
                out.append(text[i:])
                break
            eq_len = _match_encoded_eq(lower, pos)
            if eq_len == 0:
                out.append(text[i:pos + 1])
                i = pos + 1
                continue
        else:
            pos = text.find("=", i)
            if pos == -1:
                out.append(text[i:])
                break
            eq_len = 1
        name_start = pos
        if has_pct:
            while name_start > i and pos - name_start < _MAX_PARAM_NAME_LEN and text[name_start - 1] in _PARAM_NAME_CHARS:
                if name_start >= 3 and lower[name_start - 3:name_start] in ("%3f", "%26", "%23", "%3b"):
                    break
                if name_start >= 5 and lower[name_start - 5:name_start] in ("%253f", "%2526", "%2523", "%253b"):
                    break
                name_start -= 1
        else:
            while name_start > i and pos - name_start < _MAX_PARAM_NAME_LEN and text[name_start - 1] in _PARAM_NAME_CHARS:
                name_start -= 1
        if name_start == pos:
            if eq_len == 1:
                m = _NON_EQ_RE.search(text, pos)
                run_end = n if m is None else m.start()
                out.append(text[i:run_end])
                i = run_end
            else:
                out.append(text[i:pos + eq_len])
                i = pos + eq_len
            continue
        key = lower[name_start:pos].replace("-", "_")
        ctx = _delim_kind_before(lower, name_start)
        should_redact = False
        if ctx in ("url", "matrix"):
            should_redact = (
                key in _STRONG_SECRET_KEYS
                or key in _URL_ONLY_SECRET_KEYS
                or key in _PARAM_ONLY_SECRET_KEYS
            )
        elif ctx == "bare":
            should_redact = key in _STRONG_SECRET_KEYS or key in _PARAM_ONLY_SECRET_KEYS
        if not should_redact:
            out.append(text[i:pos + eq_len])
            i = pos + eq_len
            continue
        val_pos = pos + eq_len
        out.append(text[i:val_pos])
        if val_pos < n and text[val_pos] in ('"', "'"):
            vq = text[val_pos]
            vbs = _count_leading_backslashes(text, val_pos)
            c_end, after_q = _scan_quoted_value(text, val_pos + 1, vq, vbs)
            inner = text[val_pos + 1:c_end]
            out.append(text[val_pos:after_q] if inner == _REDACTED else vq + _REDACTED + text[c_end:after_q])
            i = after_q
            continue
        val_end = _consume_param_value(
            text,
            lower,
            val_pos,
            is_matrix=(ctx == "matrix"),
            is_next=(key == "next"),
        )
        if val_end == val_pos:
            i = val_pos
            continue
        raw_val = text[val_pos:val_end]
        out.append(raw_val if raw_val == _REDACTED else _REDACTED)
        i = val_end
    return "".join(out)


def _is_flag_boundary(text: str, pos: int) -> bool:
    if pos == 0:
        return True
    return text[pos - 1] in (" ", "\t", "\n", '"', "'", "(", "[", ";", "&", "|")


def _has_cli_user_secret(val: str) -> bool:
    if ":" in val:
        return True
    if val != _REDACTED and ("REDACTED]" in val or "%5BREDACTED%5D" in val.upper() or "%255BREDACTED%255D" in val.upper()):
        return True
    return False


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    stop = frozenset(" \t\n\"'<>(),;")
    while i < n:
        pos = text.find("-", i)
        if pos == -1:
            out.append(text[i:])
            break
        if pos > i:
            out.append(text[i:pos])
            i = pos
        if not _is_flag_boundary(text, i):
            out.append("-")
            i += 1
            continue
        if i + 1 < n and text[i + 1] == "-":
            j = i + 2
            while j < n and j - i <= 32 and (text[j] in _ALNUM_CHARS or text[j] in ("-", "_")):
                j += 1
            flag = text[i:j].lower()
            is_secret = flag in _CLI_SECRET_FLAGS
            is_user = flag in _CLI_USER_FLAGS
            if not is_secret and not is_user:
                out.append(text[i:j])
                i = j
                continue
            sep_end = j
            if j < n and text[j] == "=":
                sep_end = j + 1
            elif j < n and text[j] in (" ", "\t"):
                sep_end = _skip_hws(text, j)
            else:
                out.append(text[i:j])
                i = j
                continue
            if sep_end >= n:
                out.append(text[i:sep_end])
                i = sep_end
                continue
            out.append(text[i:sep_end])
            if text[sep_end] in ('"', "'"):
                vq = text[sep_end]
                vbs = _count_leading_backslashes(text, sep_end)
                c_end, after_q = _scan_quoted_value(text, sep_end + 1, vq, vbs)
                inner = text[sep_end + 1:c_end]
                if is_user and not _has_cli_user_secret(inner):
                    out.append(text[sep_end:after_q])
                elif inner == _REDACTED:
                    out.append(text[sep_end:after_q])
                else:
                    out.append(vq + _REDACTED + text[c_end:after_q])
                i = after_q
                continue
            val_end = _consume_redacted_or_token(text, sep_end, stop, stop_re=_CLI_STOP_RE)
            raw_val = text[sep_end:val_end]
            if is_user and not _has_cli_user_secret(raw_val):
                out.append(raw_val)
            elif raw_val == _REDACTED:
                out.append(raw_val)
            else:
                out.append(_REDACTED)
            i = val_end
            continue
        if i + 1 < n and text[i + 1] in ("u", "U"):
            j = i + 2
            if j >= n:
                out.append(text[i:j])
                i = j
                continue
            if text[j] in (" ", "\t"):
                val_pos = _skip_hws(text, j)
                if val_pos >= n:
                    out.append(text[i:val_pos])
                    i = val_pos
                    continue
                if text[val_pos] in ('"', "'"):
                    vq = text[val_pos]
                    vbs = _count_leading_backslashes(text, val_pos)
                    c_end, after_q = _scan_quoted_value(text, val_pos + 1, vq, vbs)
                    inner = text[val_pos + 1:c_end]
                    out.append(text[i:val_pos])
                    if _has_cli_user_secret(inner):
                        out.append(vq + _REDACTED + text[c_end:after_q])
                    else:
                        out.append(text[val_pos:after_q])
                    i = after_q
                    continue
                val_end = _consume_redacted_or_token(text, val_pos, stop, stop_re=_CLI_STOP_RE)
                raw_val = text[val_pos:val_end]
                out.append(text[i:val_pos])
                if _has_cli_user_secret(raw_val):
                    out.append(_REDACTED)
                else:
                    out.append(raw_val)
                i = val_end
                continue
            if text[j] in ('"', "'"):
                vq = text[j]
                vbs = _count_leading_backslashes(text, j)
                c_end, after_q = _scan_quoted_value(text, j + 1, vq, vbs)
                inner = text[j + 1:c_end]
                out.append(text[i:j])
                if _has_cli_user_secret(inner):
                    out.append(vq + _REDACTED + text[c_end:after_q])
                else:
                    out.append(text[j:after_q])
                i = after_q
                continue
            val_end = _consume_redacted_or_token(text, j, stop, stop_re=_CLI_STOP_RE)
            raw_val = text[j:val_end]
            if _has_cli_user_secret(raw_val):
                out.append(text[i:j] + _REDACTED)
                i = val_end
                continue
            out.append(text[i:j])
            i = j
            continue
        out.append("-")
        i += 1
    return "".join(out)


def _match_discord_token(text: str, pos: int) -> int:
    if pos >= len(text) or text[pos] not in ("M", "N", "O"):
        return 0
    n = len(text)
    j = pos + 1
    while j < n and text[j] in _TOKEN_ID_CHARS:
        j += 1
    p1 = j - (pos + 1)
    if not (18 <= p1 <= 32) or j >= n or text[j] != ".":
        return 0
    k = j + 1
    while k < n and text[k] in _TOKEN_ID_CHARS:
        k += 1
    p2 = k - (j + 1)
    if not (4 <= p2 <= 10) or k >= n or text[k] != ".":
        return 0
    m = k + 1
    while m < n and text[m] in _TOKEN_ID_CHARS:
        m += 1
    p3 = m - (k + 1)
    if p3 >= 20:
        return m - pos
    return 0


def _match_jwt(text: str, pos: int) -> int:
    if not text.startswith("eyJ", pos):
        return 0
    n = len(text)
    j = pos + 3
    while j < n and text[j] in _TOKEN_ID_CHARS:
        j += 1
    if j - (pos + 3) < 5 or j >= n or text[j] != "." or not text.startswith("eyJ", j + 1):
        return 0
    k = j + 4
    while k < n and text[k] in _TOKEN_ID_CHARS:
        k += 1
    if k - (j + 4) < 5 or k >= n or text[k] != ".":
        return 0
    m = k + 1
    while m < n and text[m] in _TOKEN_ID_CHARS:
        m += 1
    if m - (k + 1) >= 8:
        return m - pos
    return 0


_TOKEN_FAST_MARKERS = (
    "hooks.slack.com/services/",
    "api.telegram.org/bot",
    "eyJ",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "sk-",
    "sk_live_",
    "rk_live_",
    "sk_test_",
    "rk_test_",
    "AIza",
    "ya29.",
    "AKIA",
    "ASIA",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "xapp-",
    "mfa.",
    "glpat-",
    "hf_",
    "SG.",
    "npm_",
    "pypi-",
    "dop_v1_",
    "doo_v1_",
    "dor_v1_",
    "lin_api_",
)


def _match_discord_webhook_prefix(lower: str, pos: int) -> int:
    for host in ("discord.com/api/", "discordapp.com/api/"):
        if lower.startswith(host, pos):
            k = pos + len(host)
            if lower.startswith("webhooks/", k):
                return (k + 9) - pos
            if k < len(lower) and lower[k] == "v":
                d = k + 1
                while d < len(lower) and d - k <= 4 and "0" <= lower[d] <= "9":
                    d += 1
                if d > k + 1 and lower.startswith("/webhooks/", d):
                    return (d + 10) - pos
    return 0


def _consume_webhook_tail(text: str, pos: int, extra_stops: frozenset[str]) -> int:
    n = len(text)
    j = pos
    while j < n:
        ch = text[j]
        if ch == "[" and j + 1 < n and text[j + 1] in ("[", "R"):
            mlen, _ = _match_redacted_marker(text, j)
            if mlen:
                j += mlen
                continue
        if ch in _PARAM_DELIMS or ch in extra_stops:
            break
        j += 1
    return j


def _redact_tokens_and_webhooks(text: str) -> str:
    has_red_smug = "REDACTED]" in text and ("[[" in text or "//" in text)
    lower = text.lower()
    has_discord_wh = "discord.com/api/" in lower or "discordapp.com/api/" in lower
    has_tok = any(m in text for m in _TOKEN_FAST_MARKERS)
    has_discord_tok = "." in text and ("M" in text or "N" in text or "O" in text)
    if not (has_red_smug or has_discord_wh or has_tok or has_discord_tok):
        return text
    out: list[str] = []
    n = len(text)
    red_only_finder = (
        _NeedleFinder(text, ("[[", "//"))
        if (has_red_smug and not (has_discord_wh or has_tok or has_discord_tok))
        else None
    )
    i = 0
    while i < n:
        if red_only_finder is not None:
            pos, _ = red_only_finder.find_earliest(i)
            if pos == -1:
                out.append(text[i:])
                break
            if pos > i:
                out.append(text[i:pos])
                i = pos
        ch = text[i]
        # Collapse [[REDACTED]] / [[[REDACTED]]] idempotently in O(N) without nested backtracking.
        if ch == "[" and i + 1 < n and text[i + 1] == "[":
            m = _NON_LBRACKET_RE.search(text, i)
            j = n if m is None else m.start()
            if text.startswith("REDACTED]", j):
                k = j + 8
                while k < n and text[k] == "]":
                    k += 1
                if k - (j + 8) >= 2:
                    out.append(_REDACTED)
                    i = k
                    continue
            out.append(text[i:j])
            i = j
            continue
        # Catch standalone //[hws][REDACTED] smuggled tails (e.g. // [REDACTED] <secret>, //[REDACTED] <secret>).
        if ch == "/" and has_red_smug and text.startswith("//", i):
            k = _skip_hws(text, i + 2)
            mlen, is_canonical = _match_redacted_marker(text, k)
            if mlen:
                end_m = k + mlen
                j = _scan_to_stop(text, end_m, frozenset(), _DBL_SLASH_RED_STOP_RE)
                attached = j > end_m
                if j < n:
                    sp_end = _skip_hws(text, j)
                    if sp_end > j and sp_end < n and not _is_uri_like_token(text[sp_end:sp_end + 40]):
                        tok_end = _scan_to_stop(text, sp_end, frozenset(), _DBL_SLASH_RED_STOP_RE)
                        nxt = text[sp_end:tok_end]
                        nxt_ch = text[tok_end] if tok_end < n else ""
                        if (not is_canonical or attached) and _is_noncanonical_smuggled_tail(nxt, nxt_ch):
                            j = tok_end
                        elif _is_smuggled_secret_tail(nxt, nxt_ch):
                            j = tok_end
                if j > end_m or not is_canonical:
                    out.append("//" + _REDACTED)
                    i = j
                    continue
            if red_only_finder is not None:
                out.append("//")
                i += 2
                continue
        # Webhook and Telegram bot paths.
        if ch == "h" and text.startswith("hooks.slack.com/services/", i):
            prefix_end = i + len("hooks.slack.com/services/")
            j = _consume_webhook_tail(text, prefix_end, frozenset("?"))
            out.append(text[i:prefix_end] + _REDACTED)
            i = j
            continue
        if has_discord_wh and ch in ("d", "D"):
            wh_len = _match_discord_webhook_prefix(lower, i)
            if wh_len:
                prefix_end = i + wh_len
                j = _consume_webhook_tail(text, prefix_end, frozenset("?"))
                out.append(text[i:prefix_end] + _REDACTED)
                i = j
                continue
        if ch == "a" and text.startswith("api.telegram.org/bot", i):
            prefix_end = i + len("api.telegram.org/bot")
            j = _consume_webhook_tail(text, prefix_end, frozenset("/?"))
            out.append(text[i:prefix_end] + _REDACTED)
            i = j
            continue
        if i == 0 or text[i - 1] not in _ALNUM_CHARS:
            if ch == "e":
                jlen = _match_jwt(text, i)
                if jlen:
                    out.append(_REDACTED)
                    i += jlen
                    continue
            if ch in ("M", "N", "O"):
                dlen = _match_discord_token(text, i)
                if dlen:
                    out.append(_REDACTED)
                    i += dlen
                    continue
            matched = False
            for prefix, min_tail, allow_dot_or_dash in _TOKEN_PREFIXES:
                if ch == prefix[0] and text.startswith(prefix, i):
                    start_tail = i + len(prefix)
                    j = start_tail
                    if prefix in ("AKIA", "ASIA"):
                        while j < n and text[j] in _UPPER_ALNUM:
                            j += 1
                    elif allow_dot_or_dash:
                        charset = _TOKEN_DOT_CHARS if prefix in ("ya29.", "SG.") else _TOKEN_ID_CHARS
                        while j < n and text[j] in charset:
                            j += 1
                    else:
                        while j < n and text[j] in _ALNUM_CHARS:
                            j += 1
                    if j - start_tail >= min_tail:
                        out.append(_REDACTED)
                        i = j
                        matched = True
                        break
            if matched:
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _sanitize_diagnostic(text: str) -> str:
    """Linear O(N), idempotent sanitizer for diagnostics and terminal display."""
    if type(text) is not str or not text:
        return ""
    cleaned = _strip_controls_and_ansi(text)
    cleaned = _redact_pem_and_der(cleaned)
    cleaned = _redact_headers_and_yaml(cleaned)
    cleaned = _redact_auth_schemes(cleaned)
    cleaned = _redact_uris_and_bare_creds(cleaned)
    cleaned = _redact_params(cleaned)
    cleaned = _redact_cli_flags(cleaned)
    cleaned = _redact_tokens_and_webhooks(cleaned)
    return cleaned


def _fsync_fd(fd: int) -> None:
    try:
        os.fsync(fd)
    except OSError as error:
        if error.errno not in _IGNORED_FSYNC_ERRNOS:
            raise


def _resolve_validated_home() -> str:
    if "HOME" in os.environ:
        return _validate_home_path(os.environ["HOME"])
    return _validate_home_path(str(Path.home()))


def database_path() -> Path:
    raw_dir = os.environ.get("SESSION_INDEX_DIR")
    if raw_dir is not None and raw_dir != "":
        validated = _validate_index_dir_env(raw_dir)
        if validated == "~" or validated.startswith("~/"):
            home = _resolve_validated_home()
            root = Path(home) if validated == "~" else Path(home) / validated[2:]
        else:
            root = Path(validated)
    else:
        home = _resolve_validated_home()
        root = Path(home) / ".local/state/session-index"
    if os.path.islink(root):
        raise ValueError("SESSION_INDEX_DIR must not be a symlink")
    resolved = root.resolve()
    _validate_path_obj(resolved, "index directory")
    return resolved / "history.v2.sqlite"


def _ensure_directory_nofollow(path: Path) -> None:
    _validate_path_obj(path, "index directory")
    fd = os.open("/", _DIR_OPEN_FLAGS)
    try:
        for name in path.parts[1:]:
            try:
                child = os.open(name, _DIR_OPEN_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                try:
                    os.mkdir(name, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                else:
                    _fsync_fd(fd)
                child = os.open(name, _DIR_OPEN_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
    finally:
        os.close(fd)


def _create_private_db_file(path: Path) -> None:
    _validate_path_obj(path, "index database")
    dir_fd = os.open(path.parent, _DIR_OPEN_FLAGS)
    try:
        try:
            fd = os.open(path.name, _FILE_CREATE_FLAGS, 0o600, dir_fd=dir_fd)
        except FileExistsError:
            pass
        else:
            try:
                os.fchmod(fd, 0o600)
                _fsync_fd(fd)
            finally:
                os.close(fd)
            _fsync_fd(dir_fd)
    finally:
        os.close(dir_fd)


def _verify_index_files(path: Path, *, require_db: bool) -> None:
    _validate_path_obj(path, "index database")
    dir_fd = os.open(path.parent, _DIR_OPEN_FLAGS)
    try:
        for suffix in _SIDECAR_SUFFIXES:
            target = path.name + suffix
            try:
                fd = os.open(target, _FILE_READ_FLAGS, dir_fd=dir_fd)
            except FileNotFoundError:
                if suffix == "" and require_db:
                    raise
                continue
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise OSError("index target must be a single-link regular file")
            finally:
                os.close(fd)
    finally:
        os.close(dir_fd)


def connect(path: Path, *, writable: bool = False) -> sqlite3.Connection:
    if type(writable) is not bool:
        raise ValueError("writable must be an exact bool")
    _verify_index_files(path, require_db=True)
    mode = "rw" if writable else "ro"
    return sqlite3.connect(path.as_uri() + f"?mode={mode}", uri=True, timeout=30)


def darwin_acl_grants_access(fd: int) -> bool:
    _validate_exact_int(fd, "fd", min_value=0)
    import ctypes as c

    libc = c.CDLL(None, use_errno=True)
    pointer = c.c_void_p
    libc.acl_get_fd_np.argtypes = [c.c_int, c.c_int]
    libc.acl_get_fd_np.restype = pointer
    libc.acl_get_entry.argtypes = [pointer, c.c_int, c.POINTER(pointer)]
    libc.acl_get_tag_type.argtypes = [pointer, c.POINTER(c.c_int)]
    libc.acl_free.argtypes = [pointer]
    # Darwin sys/acl.h. A deny entry cannot grant access.
    acl_type_extended = 0x100
    acl_first_entry, acl_next_entry = 0, -1
    acl_extended_deny = 2
    acl = libc.acl_get_fd_np(fd, acl_type_extended)
    if not acl:
        if c.get_errno() == errno.ENOENT:
            return False
        raise PermissionError("could not inspect macOS index ACL")
    try:
        entry = pointer()
        selector = acl_first_entry
        while libc.acl_get_entry(acl, selector, c.byref(entry)) == 0:
            tag = c.c_int()
            if libc.acl_get_tag_type(entry, c.byref(tag)) != 0 or tag.value != acl_extended_deny:
                return True
            selector = acl_next_entry
        if c.get_errno() != errno.EINVAL:  # no more entries
            raise PermissionError("could not iterate macOS index ACL")
        return False
    finally:
        libc.acl_free(acl)


def require_no_acl_grant(fd: int) -> None:
    _validate_exact_int(fd, "fd", min_value=0)
    if sys.platform == "darwin":
        if darwin_acl_grants_access(fd):
            raise PermissionError("macOS index ACL grants access")
    elif sys.platform.startswith("linux"):
        for attribute in ("system.posix_acl_access", "system.posix_acl_default"):
            try:
                os.getxattr(fd, attribute)
            except OSError as error:
                if error.errno not in (errno.ENODATA, errno.ENOTSUP):
                    raise
            else:
                raise PermissionError("index has a POSIX ACL")
    else:
        raise PermissionError("Claude index ACL checks require macOS or Linux")


def require_private_index(path: Path) -> None:
    """Establish a stable pathname for SQLite and check its existing files."""
    _validate_path_obj(path, "Claude index database")
    uid = os.geteuid()
    fd = os.open("/", _DIR_OPEN_FLAGS)
    try:
        for name in (*path.parent.parts[1:], None):
            info = os.fstat(fd)
            if (not stat.S_ISDIR(info.st_mode)
                    or info.st_uid not in (0, uid)
                    or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX)):
                raise PermissionError("Claude index has an untrusted ancestor")
            require_no_acl_grant(fd)
            if name is None:
                if info.st_uid != uid or info.st_mode & 0o077:
                    raise PermissionError("Claude index directory must be private and owned by the caller")
                break
            try:
                child = os.open(name, _DIR_OPEN_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                try:
                    os.mkdir(name, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                else:
                    _fsync_fd(fd)
                child = os.open(name, _DIR_OPEN_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        require_private_index_files(fd, path.name, uid)
    finally:
        os.close(fd)


def require_private_index_files(directory: int, filename: str, uid: int) -> None:
    _validate_exact_int(directory, "directory fd", min_value=0)
    _validate_filename(filename, "index filename")
    _validate_exact_int(uid, "uid", min_value=0)
    for suffix in _SIDECAR_SUFFIXES:
        try:
            fd = os.open(filename + suffix, _FILE_READ_FLAGS, dir_fd=directory)
        except FileNotFoundError:
            continue
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != uid or info.st_mode & 0o077:
                raise PermissionError("Claude index files must be single-link, private, and owned by the caller")
            require_no_acl_grant(fd)
        finally:
            os.close(fd)


def terminal_text(value: str) -> str:
    _validate_exact_str(
        value,
        "terminal text",
        allow_empty=True,
        max_len=_MAX_TERMINAL_CHARS,
        reject_unsafe=False,
    )
    cleaned = _sanitize_diagnostic(value)
    return "".join(ascii(char)[1:-1] if _is_unsafe_char(char) else char for char in cleaned)


def status(db: sqlite3.Connection) -> dict:
    return {
        "sessions": dict(db.execute("SELECT agent,count(*) FROM files GROUP BY agent ORDER BY agent")),
        "messages": db.execute("SELECT count(*) FROM msgs").fetchone()[0],
        "refresh": dict(db.execute("SELECT k,v FROM meta WHERE k LIKE 'updated:%'")),
        "legacy_refresh": next(iter(db.execute("SELECT v FROM meta WHERE k='updated'")), (None,))[0],
    }


def _validate_word_list(words: object) -> list[str]:
    if type(words) not in (list, tuple):
        raise ValueError("words must be a list or tuple")
    if len(words) > _MAX_WORDS:
        raise ValueError("too many query words")
    return [_validate_exact_str(word, "query word", max_len=_MAX_WORD_LEN) for word in words]


def _validate_agent_list(agents: object) -> list[str]:
    if type(agents) not in (list, tuple):
        raise ValueError("agents must be a list or tuple")
    if len(agents) > _MAX_AGENTS:
        raise ValueError("too many agent filters")
    return [_validate_exact_str(agent, "agent", max_len=_MAX_AGENT_LEN) for agent in agents]


def search(db: sqlite3.Connection, words: list[str], agents: list[str], limit: int,
           *, literal: bool = False) -> list[dict]:
    clean_words = _validate_word_list(words)
    if not clean_words:
        raise ValueError("supply at least one query word")
    clean_agents = _validate_agent_list(agents)
    _validate_exact_int(limit, "limit", min_value=1, max_value=200)
    if type(literal) is not bool:
        raise ValueError("literal must be an exact bool")
    params: list[str] = []
    where: list[str] = []
    if clean_agents:
        where.append("f.agent IN (" + ",".join("?" for _ in clean_agents) + ")")
        params.extend(clean_agents)
    if literal:
        where.append("instr(lower(m.text),lower(?)) > 0")
        params.append(" ".join(clean_words))
        text = "substr(m.text,1,500)"
        order = "f.mtime DESC"
    else:
        where.append("msgs MATCH ?")
        params.append(" AND ".join('"' + w.replace('"', '""') + '"' for w in clean_words))
        text = "snippet(msgs,2,'[',']',' … ',30)"
        order = "bm25(msgs),f.mtime DESC"
    sql = ("SELECT f.key,f.agent,f.sid,f.cwd,f.title,f.mtime," + text +
           " FROM msgs m JOIN files f ON f.key=m.key WHERE " + " AND ".join(where) +
           " ORDER BY " + order)
    # Stream until enough distinct sessions have matched. An arbitrary message
    # cutoff can hide every other session behind one long conversation.
    results, seen = [], set()
    for key, agent, sid, cwd, title, mtime, excerpt in db.execute(sql, params):
        if key in seen:
            continue
        seen.add(key)
        row = dict(key=key, agent=agent, sid=sid, cwd=cwd, title=title,
                   mtime=mtime, excerpt=excerpt)
        if agent == "claude" and type(key) is str and key.startswith("claude:/"):
            row["log_path"] = key[len("claude:"):]
            try:
                source = db.execute("SELECT paseo_id FROM session_sources WHERE key=?", (key,)).fetchone()
                if source and source[0]:
                    row["paseo_agent_id"] = source[0]
            except sqlite3.OperationalError:
                pass  # legacy database before its first explicit refresh
        results.append(row)
        if len(results) == limit:
            break
    return results


def _read_regular_utf8_bounded(directory: Path, filename: str, *, max_bytes: int = _MAX_MODULE_BYTES) -> str:
    _validate_path_obj(directory, "module directory")
    _validate_filename(filename, "module filename")
    _validate_exact_int(max_bytes, "max_bytes", min_value=1)
    dir_fd = os.open(directory, _DIR_OPEN_FLAGS)
    try:
        fd = os.open(filename, _FILE_READ_FLAGS, dir_fd=dir_fd)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise OSError("module target must be a single-link regular file")
            if info.st_size > max_bytes:
                raise ValueError("module exceeds size limit")
            chunks: list[bytes] = []
            total = 0
            while total <= max_bytes:
                chunk = os.read(fd, min(65536, max_bytes + 1 - total))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError("module exceeds size limit")
                chunks.append(chunk)
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)
    try:
        source = b"".join(chunks).decode("utf-8", errors="strict")
    except UnicodeError as error:
        raise ValueError("module is not valid UTF-8") from error
    if "\x00" in source:
        raise ValueError("module contains NUL byte")
    return source


def _exec_local_module(module_name: str, directory: Path, filename: str, *, cache: bool = False):
    file_path = directory / filename
    source = _read_regular_utf8_bounded(directory, filename, max_bytes=_MAX_MODULE_BYTES)
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load module specification for {module_name}")
    module = importlib.util.module_from_spec(spec)
    module.__file__ = str(file_path)
    if cache:
        sys.modules[module_name] = module
    try:
        code = compile(source, str(file_path), "exec")
        exec(code, module.__dict__)
    except BaseException:
        if cache:
            sys.modules.pop(module_name, None)
        raise
    return module


def load_reader(name: str):
    # Isolated Python omits the script directory from sys.path. Load the owned
    # helper explicitly, then the selected fixed-name reader; never import a CLI.
    if type(name) is not str or name not in READERS:
        label = _sanitize_diagnostic(name) if type(name) is str else type(name).__name__
        raise ValueError("No refresh reader for " + label)
    if "jsonl_session" not in sys.modules:
        _exec_local_module("jsonl_session", HERE, "jsonl_session.py", cache=True)
    return _exec_local_module("archive_reader_" + name, HERE / "adapters", name + ".py")


def refresh(db: sqlite3.Connection, readers) -> dict:
    """Upsert successfully parsed sources; never prune an absent agent/source."""
    stats = {}
    for reader in readers:
        reader_agent = _validate_exact_str(reader.AGENT, "reader.AGENT", max_len=_MAX_AGENT_LEN)
        seen = updated = skipped = 0
        if reader_agent == "claude":
            with db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("CREATE TABLE IF NOT EXISTS session_sources("
                           "key TEXT PRIMARY KEY, paseo_id TEXT, paseo_updated TEXT)")
                if "paseo_updated" not in {column[1] for column in
                                           db.execute("PRAGMA table_info(session_sources)")}:
                    db.execute("ALTER TABLE session_sources ADD COLUMN paseo_updated TEXT")
        if reader_agent == "crush":
            retained = []
            for key, cwd in db.execute("SELECT key,cwd FROM files WHERE agent='crush'"):
                if type(key) is str and key.startswith("crush:/") and ".db#" in key:
                    retained.append((cwd, Path(key[len("crush:"):].rsplit("#", 1)[0])))
            enumerate_entries = lambda reader=reader, retained=retained: reader.sessions(retained_databases=retained)
        else:
            enumerate_entries = reader.sessions
        try:
            entries = iter(enumerate_entries())
        except Exception:  # noqa: BLE001 - reader boundary: a reader that cannot enumerate is counted skipped and the others continue
            stats[reader_agent] = dict(seen=0, updated=0, skipped=1)
            continue
        while True:
            try:
                entry = next(entries)
            except StopIteration:
                break
            except Exception:  # noqa: BLE001 - a malformed source can end a reader's generator: keep existing records and continue
                # A malformed source can end a reader's generator. Keep every
                # existing record and continue with the other client readers.
                skipped += 1
                break
            seen += 1
            if type(entry) is not dict:
                skipped += 1
                continue
            try:
                entry_key = _validate_exact_str(entry["key"], "entry key", max_len=_MAX_KEY_LEN, reject_unsafe=False)
                entry_fp = _validate_exact_str(entry["fp"], "entry fingerprint", max_len=_MAX_FP_LEN, reject_unsafe=False)
            except (KeyError, ValueError):
                skipped += 1
                continue
            old = db.execute("SELECT fp FROM files WHERE key=?", (entry_key,)).fetchone()
            if old and old[0] == entry_fp:
                continue
            try:
                entry_sid = _validate_exact_str(entry["sid"], "entry sid", max_len=_MAX_SID_LEN, reject_unsafe=False)
                entry_mtime = _validate_finite_number(entry["mtime"], "entry mtime")
                entry_load = entry["load"]
                if not callable(entry_load):
                    raise ValueError("entry load must be callable")
            except (KeyError, ValueError):
                skipped += 1
                continue
            try:
                cwd, title, raw_messages = entry_load()
                cwd = "" if cwd is None else _validate_exact_str(
                    cwd, "cwd", allow_empty=True, max_len=_MAX_PATH_LEN * 4, reject_unsafe=False
                )
                title = "" if title is None else _validate_exact_str(
                    title, "title", allow_empty=True, max_len=_MAX_TITLE_LEN, reject_unsafe=False
                )
                messages = []
                for role, text in raw_messages:
                    if type(role) is str and role in ("user", "assistant") and type(text) is str and len(text) > 3:
                        sliced = text if reader_agent == "claude" else text[:4000 if role == "user" else 2000]
                        sliced.encode("utf-8", errors="strict")
                        messages.append((role, sliced))
                if reader_agent == "claude":
                    paseo_id_val = _validate_exact_str(
                        entry.get("paseo_id", ""), "paseo_id",
                        allow_empty=True, max_len=_MAX_SID_LEN, reject_unsafe=False,
                    )
                    paseo_updated_val = _validate_exact_str(
                        entry.get("paseo_updated", ""), "paseo_updated",
                        allow_empty=True, max_len=_MAX_SID_LEN, reject_unsafe=False,
                    )
            except Exception:  # noqa: BLE001 - a session that fails to load or encode is counted skipped
                skipped += 1
                continue
            if not messages:
                skipped += 1
                continue
            with db:
                if reader_agent == "claude":
                    db.execute("BEGIN IMMEDIATE")
                    old = db.execute(
                        "SELECT f.fp,f.cwd,f.title,s.paseo_id,s.paseo_updated FROM files f "
                        "LEFT JOIN session_sources s ON s.key=f.key WHERE f.key=?",
                        (entry_key,)).fetchone()
                    if old and old[0] == entry_fp:
                        continue
                    paseo_id, paseo_updated = paseo_id_val, paseo_updated_val
                    if old and old[3]:
                        saved_id, saved_updated = old[3:]
                        # The writer lock protects both the rank and its display
                        # fields against a concurrent refresh while parsing.
                        if ((saved_updated is None and paseo_id != saved_id)
                                or (paseo_updated, paseo_id) < (saved_updated or "", saved_id)):
                            paseo_id, paseo_updated = saved_id, saved_updated
                            cwd, title = old[1:3]
                db.execute("DELETE FROM msgs WHERE key=?", (entry_key,))
                db.executemany("INSERT INTO msgs(key,role,text) VALUES(?,?,?)",
                               [(entry_key, role, text) for role, text in messages])
                db.execute("INSERT OR REPLACE INTO files(key,agent,sid,fp,cwd,title,mtime) VALUES(?,?,?,?,?,?,?)",
                           (entry_key, reader_agent, entry_sid, entry_fp,
                            cwd, title, entry_mtime))
                if reader_agent == "claude":
                    db.execute("INSERT OR REPLACE INTO session_sources VALUES(?,?,?)",
                               (entry_key, paseo_id, paseo_updated))
            updated += 1
        with db:
            db.execute("INSERT OR REPLACE INTO meta(k,v) VALUES(?,?)",
                       ("updated:" + reader_agent, time.time()))
        stats[reader_agent] = dict(seen=seen, updated=updated, skipped=skipped)
    return stats


def _parse_limit(raw: str) -> int:
    if type(raw) is not str or not raw or len(raw) > 10 or not all("0" <= ch <= "9" for ch in raw):
        raise argparse.ArgumentTypeError("--limit must be between 1 and 200")
    value = int(raw, 10)
    if not 1 <= value <= 200:
        raise argparse.ArgumentTypeError("--limit must be between 1 and 200")
    return value


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("words", nargs="*")
    parser.add_argument("--agent", action="append", default=[])
    parser.add_argument("--limit", type=_parse_limit, default=10)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--literal", action="store_true")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--status", action="store_true")
    modes.add_argument("--check", action="store_true")
    modes.add_argument("--update-only", action="store_true")
    args = parser.parse_args(argv)
    if type(args.limit) is not int or not 1 <= args.limit <= 200:
        parser.error("--limit must be between 1 and 200")
    if not args.words and not (args.status or args.check or args.update_only):
        parser.error("supply query words or --status/--check/--update-only")
    try:
        clean_agents = _validate_agent_list(args.agent)
        if not (args.status or args.check or args.update_only):
            clean_words = _validate_word_list(args.words)
        else:
            clean_words = []
        path = database_path()
        if args.update_only:
            # Resolve all readers BEFORE any DB mutation; a missing reader is an
            # error, never a reason to delete the histories belonging to it.
            readers = [load_reader(n) for n in (clean_agents or DEFAULT_READERS)]
            if any(reader.AGENT == "claude" for reader in readers):
                require_private_index(path)
            else:
                _ensure_directory_nofollow(path.parent)
            _create_private_db_file(path)
            with connect(path, writable=True) as db:
                db.executescript(SCHEMA)
                result = refresh(db, readers)
        else:
            with connect(path) as db:
                if args.status:
                    result = status(db)
                elif args.check:
                    check = db.execute("PRAGMA quick_check").fetchone()[0]
                    db.execute("SELECT rowid FROM msgs WHERE msgs MATCH ? LIMIT 1", ("agent",)).fetchone()
                    result = {"integrity": check, "fts": "ok"}
                    if check != "ok":
                        print(json.dumps(result, allow_nan=False))
                        return 2
                else:
                    result = search(db, clean_words, clean_agents, args.limit, literal=args.literal)
                    if not result:
                        print("[]" if args.json else "No indexed session matched.")
                        return 1
        if args.json or not isinstance(result, list):
            print(json.dumps(result, indent=2, allow_nan=False))
        else:
            for row in result:
                print(terminal_text(f"{row['agent']} {row['sid']} — {row['title']}"))
                if row.get("paseo_agent_id"):
                    print(terminal_text(f"Paseo agent: {row['paseo_agent_id']}"))
                if row.get("log_path"):
                    print(terminal_text(f"Log: {row['log_path']}"))
                print(terminal_text(row["excerpt"] or "") + "\n")
        return 0
    except (OSError, ValueError, sqlite3.Error, ImportError) as error:
        err_name = _sanitize_diagnostic(type(error).__name__).replace("\n", " ").replace("\t", " ")
        print("session-history: " + err_name +
              "; retained index unchanged except completed explicit refreshes", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
