"""Registry of desired future cherry-picks into our patched fork builds.

An operator-driven local build aid (docs/fork-picks.md), not a publication path:
it reads `config/fork-picks.toml`, cherry-picks queued and carried entries onto a
branch in a linked worktree or claimed CoW pasture, edits an entry's status line, and reports entries the
upstream already carries. It never pushes and never touches a remote beyond
`git fetch`. Every subprocess gets an argv list (no shell).

Fail closed on `landed:N` (2026-12-18): "landed in fork build N" is build history, not "no longer needs
carrying", yet apply skips landed entries, so a fork-only pick marked that way silently dropped out of the
fork at the next rebase. Build history now lives in `landed_in`, a still-wanted pick stays `carried`, and
a `landed:N` / `landed:main` status is an error (list, apply, check-upstream, check; exit 2) unless the
entry carries `audited_base`, the upstream tag or sha it was checked against.

Exit codes: 0 ok, 1 refused (a precondition failed, nothing changed), 2 error
(bad registry/usage/fetch/tool failure, or an unaudited landed entry), 3 apply stopped (a conflict, aborted and
tree clean, or an entry's head moved), 4 check-upstream found drop candidates.
"""
from __future__ import annotations

import argparse
import errno
import hashlib
import json
import math
import os
import pwd
import re
import secrets
import selectors
import signal
import stat
import string
import subprocess
import sys
import time
import tomllib
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

HERE = Path(__file__).resolve().parent
REGISTRY_PATH = HERE.parent / "config" / "fork-picks.toml"
FORKS_PATH = HERE.parent / "config" / "forks.toml"
SCHEMA_VERSION = 1
NETWORK_TIMEOUT = 600
LOCAL_TIMEOUT = 120
_MAX_TIMEOUT_SECONDS = 3600.0
_MAX_SUBPROCESS_OUTPUT_BYTES = 16 * 1024 * 1024
_MAX_STDIN_BYTES = 16 * 1024 * 1024
_MAX_FILE_BYTES = 4 * 1024 * 1024
_MAX_URL_LENGTH = 2048

_JSON_MAX_BYTES = 1 * 1024 * 1024
_JSON_MAX_DEPTH = 64
_JSON_MAX_NODES = 10_000
_JSON_MAX_DIGITS = 4300
_JSON_MAX_ESCAPES = 4096

_O_DIR_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_O_FILE_READ_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_O_FILE_CREATE_FLAGS = (
    os.O_WRONLY
    | os.O_CREAT
    | os.O_EXCL
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_FSYNC_IGNORED_ERRNOS = frozenset({
    getattr(errno, name)
    for name in ("EINVAL", "EROFS", "ENOTSUP", "EOPNOTSUPP")
    if hasattr(errno, name)
})
_MACOS_ROOT_ALIASES = frozenset({"var", "tmp", "etc"})
_ASCII_LOWER_TRANS = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_SCHEME_CHARS = frozenset(string.ascii_letters + string.digits + "+._-")
_PEM_LABEL_CHARS = frozenset(string.ascii_letters + string.digits + " _.-")
_ESC_3BYTE_INTRODUCERS = frozenset("()*+- .#%".replace(" ", ""))
_SENSITIVE_EXACT_KEYS = frozenset({
    "access_token", "accesstoken", "refresh_token", "refreshtoken", "id_token", "idtoken",
    "auth_token", "authtoken", "token", "bearer", "jwt", "auth", "authorization",
    "proxy_authorization", "password", "passwd", "pass", "pwd", "pw", "secret",
    "client_secret", "api_key", "apikey", "key", "private_key", "privkey", "credential",
    "credentials", "sig", "signature", "signedheaders", "x_amz_signature",
    "x_amz_credential", "x_amz_security_token", "x_goog_signature", "x_goog_credential",
    "oauth_token", "oauth_token_secret", "oauth_signature", "session", "sessionid",
    "session_id", "sessid", "sid", "jsessionid", "phpsessid", "aspsessionid",
    "connect_sid", "csrftoken", "csrf_token", "xsrf_token", "cookie", "set_cookie",
    "code", "code_verifier", "sas", "sp", "sr", "se", "skoid", "sktid", "skt", "ske",
    "sks", "skv", "shared_access_signature", "hmac", "nonce", "response", "mac", "hawk",
    "private_token", "gh_token", "github_token", "pat", "x_api_key", "x_auth_token",
    "accesskeyid", "access_key", "aws_access_key_id", "aws_secret_access_key",
    "secret_key", "secret_access_key", "client_token", "webhook_secret", "signing_secret",
})
_SENSITIVE_KEY_SUFFIXES = (
    "_token", "_secret", "_password", "_passwd", "_api_key", "_apikey",
    "_signature", "_credential", "_credentials", "_sessionid", "_sessid", "_private_key",
)
_SENSITIVE_KEY_PREFIXES = (
    "aspsessionid", "phpsessid", "jsessionid", "x_amz_sig", "x_amz_cred",
    "x_amz_sec", "x_goog_sig",
)
_REDIRECT_KEYS = frozenset({
    "next", "redirect", "redirect_uri", "redirect_url", "return", "return_to",
    "return_url", "callback", "continue", "goto", "dest", "destination", "target", "url",
})
_COMPONENT_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*\Z")
_NON_SAFE_CHAR_RE = re.compile(r"[^\x20-\x7e\t\n]")
_QF_SPLIT_RE = re.compile(r"([?#&;])")
_URL_STOP_RE = re.compile(r"[\x00- \"'`<>}\[\]()]")
_BARE_STOP_RE = re.compile(r"[\x00- \"'`<>(){},]")

ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]*\Z")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}\Z")  # \Z: `$` also accepts a trailing newline, which never matches a commit
OWNER_NAME_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)/([A-Za-z0-9._-]+)\Z")
BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*\Z")
TARGET_RE = re.compile(r"^[a-z][a-z0-9]*-build-[1-9][0-9]*\Z")
STATUS_RE = re.compile(r"^(queued|carried|landed:([1-9][0-9]*|main)|upstreamed|dropped)\Z")
MARK_RE = re.compile(r"^(carried|upstreamed|dropped)\Z")  # landed:N is refused by mark (see do_mark)
LANDED_RE = re.compile(r"^landed:([1-9][0-9]*|main)\Z")
LANDED_IN_ARG_RE = re.compile(r"^([1-9][0-9]*|main)\Z")
AUDITED_BASE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/+@-]{0,99}\Z")  # an upstream tag or sha
ACTIVE = ("queued", "carried")
OWN_ORGS = {"frdminc", "djbclark"}  # branches of these owners may be unpinned; every other source must pin
# Unicode categories never allowed in notes and replaced in third-party text: control, format (bidi
# overrides, zero-width, BOM), line and paragraph separators (U+2028/9) and surrogates.
BAD_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp", "Cs"})
PR_RE = re.compile(r"^https://github\.com/[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9._-]+/pull/[0-9]+/?\Z")
FIELDS = {"id", "component", "repo", "commit", "branch", "pr", "local_path", "expected_head", "intent",
          "target", "targets", "status", "upstream", "order", "notes", "trial_required", "hold", "exclude",
          "landed_in", "audited_base"}
REQUIRED = {"id", "component", "intent", "status"}
STRING_FIELDS = ("id", "component", "repo", "intent", "target", "status", "commit", "branch", "upstream",
                 "notes", "local_path", "expected_head", "hold", "audited_base")

TRAILER_RE = re.compile(r"^\(cherry picked from commit ([0-9a-f]{40})\)[ \t]*$", re.M)
LARGE_PLAN = 20  # picks per entry above which the text output warns (a stacked or mis-based source)
EXIT_OK, EXIT_REFUSED, EXIT_ERROR, EXIT_STOPPED, EXIT_CANDIDATES = 0, 1, 2, 3, 4


class RegistryError(ValueError):
    """The registry or its inputs are unreadable or invalid (exit 2)."""


class Refused(RuntimeError):
    """A precondition failed; nothing was changed (exit 1)."""


class ToolError(RuntimeError):
    """A git/gh command failed or timed out (exit 2)."""


# --------------------------------------------------------------------------- sanitizer

def _ascii_lower(text: str) -> str:
    return text.translate(_ASCII_LOWER_TRANS)


def _strip_ansi_and_controls(text: str) -> str:
    """Manual O(N) ECMA-48 ANSI/control stripper (7-bit/C1 CSI, multiline string controls, C0/DEL/C1/bad categories)."""
    if type(text) is not str:
        return ""
    n = len(text)
    if n == 0:
        return ""
    out: list[str] = []
    span_start = 0
    i = 0

    def _flush(end: int) -> None:
        if end > span_start:
            out.append(text[span_start:end])

    def _skip_csi(j: int) -> int:
        # ECMA-48 CSI: params 0x30-0x3F, intermediates 0x20-0x2F, final 0x40-0x7E.
        seen_intermediate = False
        while j < n:
            code = ord(text[j])
            if 0x30 <= code <= 0x3F:
                if seen_intermediate:
                    return j
                j += 1
            elif 0x20 <= code <= 0x2F:
                seen_intermediate = True
                j += 1
            elif 0x40 <= code <= 0x7E:
                return j + 1
            else:
                return j
        return n

    def _skip_str_seq(j: int, *, allow_bel: bool) -> int:
        # Multiline OSC/DCS/SOS/PM/APC terminated by ST (ESC \ or C1 0x9C), CAN/SUB, or BEL (OSC only).
        while j < n:
            code = ord(text[j])
            if code == 0x07 and allow_bel:
                return j + 1
            if code in (0x18, 0x1A, 0x9C):
                return j + 1
            if code == 0x1B and j + 1 < n and text[j + 1] == "\\":
                return j + 2
            j += 1
        return n

    while i < n:
        match = _NON_SAFE_CHAR_RE.search(text, i)
        if match is None:
            break
        i = match.start()
        ch = text[i]
        code = ord(ch)
        _flush(i)
        if code == 0x1B:
            if i + 1 >= n:
                i += 1
            else:
                nxt = text[i + 1]
                ncode = ord(nxt)
                if nxt == "[":
                    i = _skip_csi(i + 2)
                elif nxt == "]":
                    i = _skip_str_seq(i + 2, allow_bel=True)
                elif nxt in ("P", "X", "^", "_"):
                    i = _skip_str_seq(i + 2, allow_bel=False)
                elif nxt in _ESC_3BYTE_INTRODUCERS and i + 2 < n and 0x30 <= ord(text[i + 2]) <= 0x7E:
                    i += 3
                elif nxt == "/":
                    # Preserve "/def" on "\x1b/def" rather than swallowing "/" as an intermediate byte.
                    i += 1
                elif 0x30 <= ncode <= 0x7E:
                    i += 2
                else:
                    i += 1
        elif 0x80 <= code <= 0x9F:
            if code == 0x9B:
                i = _skip_csi(i + 1)
            elif code == 0x9D:
                i = _skip_str_seq(i + 1, allow_bel=True)
            elif code in (0x90, 0x98, 0x9E, 0x9F):
                i = _skip_str_seq(i + 1, allow_bel=False)
            else:
                i += 1
        elif code < 0x20 or code == 0x7F or unicodedata.category(ch) in BAD_CATEGORIES:
            i += 1
        else:
            out.append(ch)
            i += 1
        span_start = i
    _flush(n)
    return "".join(out)


def _pct_unquote_bounded(value: str, rounds: int = 4) -> str:
    cur = value
    for _ in range(rounds):
        if "%" not in cur:
            break
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _classify_param_key(raw_key: str) -> int:
    """Return 1 for sensitive keys, 2 for redirect keys, 0 otherwise."""
    if not raw_key:
        return 0
    if "%" not in raw_key and "-" not in raw_key and raw_key.islower() and raw_key.strip() == raw_key:
        norm = raw_key
    else:
        decoded = _pct_unquote_bounded(raw_key, 4) if "%" in raw_key else raw_key
        norm = _ascii_lower(decoded).strip().replace("-", "_")
    if not norm:
        return 0
    if (
        norm in _SENSITIVE_EXACT_KEYS
        or norm.endswith(_SENSITIVE_KEY_SUFFIXES)
        or norm.startswith(_SENSITIVE_KEY_PREFIXES)
    ):
        return 1
    if norm in _REDIRECT_KEYS:
        return 2
    return 0


def _is_sensitive_key(raw_key: str) -> bool:
    return _classify_param_key(raw_key) == 1


def _is_redirect_key(raw_key: str) -> bool:
    return _classify_param_key(raw_key) == 2


def _is_benign_host_port(auth_part: str) -> bool:
    if not auth_part or auth_part.startswith(":") or auth_part.endswith(":"):
        return False
    if auth_part.startswith("["):
        close = auth_part.find("]")
        if close == -1:
            return False
        rest = auth_part[close + 1:]
        if not rest:
            return True
        if not rest.startswith(":"):
            return False
        port_s = rest[1:]
        return bool(port_s) and port_s.isascii() and port_s.isdigit() and 1 <= int(port_s) <= 65535
    colon = auth_part.find(":")
    if colon == -1:
        return True
    if auth_part.find(":", colon + 1) != -1:
        return False
    port_s = auth_part[colon + 1:]
    return bool(port_s) and port_s.isascii() and port_s.isdigit() and 1 <= int(port_s) <= 65535


def _is_already_redacted(value: str) -> bool:
    return value == "[REDACTED]"


def _scrub_pem(text: str) -> str:
    if "-----" not in text:
        return text
    lower = _ascii_lower(text)
    marker = "-----begin "
    end_marker = "-----end "
    if marker not in lower:
        return text
    n = len(text)
    pos = 0
    out: list[str] = []
    no_end_marker = False
    while pos < n:
        idx = lower.find(marker, pos)
        if idx == -1:
            out.append(text[pos:])
            break
        out.append(text[pos:idx])
        out.append("[REDACTED]")
        label_start = idx + len(marker)
        header_close = text.find("-----", label_start)
        nl_pos = text.find("\n", label_start)
        valid_header = (
            header_close != -1
            and header_close > label_start
            and (nl_pos == -1 or header_close < nl_pos)
            and all(ch in _PEM_LABEL_CHARS for ch in text[label_start:header_close])
        )
        if not valid_header:
            pos = n if nl_pos == -1 else nl_pos
            continue
        if no_end_marker:
            pos = n
            break
        end_idx = lower.find(end_marker, header_close + 5)
        if end_idx == -1:
            no_end_marker = True
            pos = n
            break
        end_label_start = end_idx + len(end_marker)
        end_close = text.find("-----", end_label_start)
        end_nl = text.find("\n", end_label_start)
        if end_close != -1 and (end_nl == -1 or end_close < end_nl):
            pos = end_close + 5
        else:
            pos = n if end_nl == -1 else end_nl
    return "".join(out)


def _scan_auth_header_value(text: str, start: int) -> int:
    n = len(text)
    k = start
    in_quote: str | None = None
    paren_depth = 0
    bracket_depth = 0
    while k < n:
        ch = text[k]
        if ch in ("\r", "\n"):
            break
        if in_quote is not None:
            if ch == "\\" and k + 1 < n and text[k + 1] not in ("\r", "\n"):
                k += 2
                continue
            if ch == in_quote:
                in_quote = None
            k += 1
            continue
        if ch == "\\" and k + 1 < n and text[k + 1] not in ("\r", "\n"):
            k += 2
            continue
        if ch in ('"', "'"):
            prev = text[k - 1] if k > start else ""
            if k == start or prev in ("=", " ", "\t", ","):
                in_quote = ch
                k += 1
                continue
            break
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            if paren_depth == 0:
                break
            paren_depth -= 1
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]":
            if bracket_depth == 0:
                break
            bracket_depth -= 1
        elif ch == "}":
            break
        k += 1
    return k


def _scrub_auth_headers(text: str) -> str:
    if ":" not in text:
        return text
    lower = _ascii_lower(text)
    needle = "authorization"
    if needle not in lower:
        return text
    n = len(text)
    pos = 0
    out: list[str] = []
    while pos < n:
        idx = lower.find(needle, pos)
        if idx == -1:
            out.append(text[pos:])
            break
        if idx >= 6 and lower[idx - 6:idx] == "proxy-":
            prev_proxy = text[idx - 7] if idx >= 7 else ""
            if idx > 6 and (prev_proxy.isalnum() or prev_proxy == "_"):
                out.append(text[pos:idx + len(needle)])
                pos = idx + len(needle)
                continue
        elif idx > 0 and (text[idx - 1].isalnum() or text[idx - 1] == "_"):
            out.append(text[pos:idx + len(needle)])
            pos = idx + len(needle)
            continue
        colon = idx + len(needle)
        while colon < n and text[colon] in (" ", "\t"):
            colon += 1
        if colon + 1 < n and text[colon] == "\\" and text[colon + 1] in ('"', "'"):
            colon += 2
        elif colon < n and text[colon] in ('"', "'"):
            colon += 1
        while colon < n and text[colon] in (" ", "\t"):
            colon += 1
        if colon >= n or text[colon] != ":":
            out.append(text[pos:idx + len(needle)])
            pos = idx + len(needle)
            continue
        val_start = colon + 1
        while val_start < n and text[val_start] in (" ", "\t"):
            val_start += 1
        val_end = _scan_auth_header_value(text, val_start)
        if val_end == val_start:
            out.append(text[pos:val_end])
            pos = val_end
            continue
        out.append(text[pos:val_start])
        out.append("[REDACTED]")
        pos = val_end
    return "".join(out)


def _scrub_authority_part(auth_and_path: str) -> tuple[str, bool]:
    """Scrub userinfo (including slash-spanning @ and non-benign /@ prefixes) in O(N)."""
    if "@" not in auth_and_path:
        return auth_and_path, False
    last_non_slash_at = -1
    pos = auth_and_path.rfind("@")
    while pos != -1:
        if pos > 0 and auth_and_path[pos - 1] != "/":
            last_non_slash_at = pos
            break
        pos = auth_and_path.rfind("@", 0, pos) if pos > 0 else -1
    if last_non_slash_at != -1:
        prefix = auth_and_path[:last_non_slash_at]
        if _is_already_redacted(prefix):
            return auth_and_path, False
        return "[REDACTED]" + auth_and_path[last_non_slash_at:], True
    slash_at = auth_and_path.rfind("/@")
    if slash_at != -1:
        first_slash = auth_and_path.find("/")
        if first_slash > 0:
            auth_part = auth_and_path[:first_slash]
            if not _is_benign_host_port(auth_part):
                if _is_already_redacted(auth_part):
                    return auth_and_path, False
                return "[REDACTED]" + auth_and_path[slash_at + 1:], True
    return auth_and_path, False


def _scrub_matrix_params(path: str) -> tuple[str, bool]:
    if ";" not in path or "=" not in path:
        return path, False
    out: list[str] = []
    pos = 0
    n = len(path)
    changed = False
    while pos < n:
        semi = path.find(";", pos)
        if semi == -1:
            out.append(path[pos:])
            break
        out.append(path[pos:semi + 1])
        seg_start = semi + 1
        eq = path.find("=", seg_start)
        next_semi = path.find(";", seg_start)
        next_slash = path.find("/", seg_start)
        delim = n
        if next_semi != -1 and next_semi < delim:
            delim = next_semi
        if next_slash != -1 and next_slash < delim:
            delim = next_slash
        if eq == -1 or eq >= delim:
            out.append(path[seg_start:delim])
            pos = delim
            continue
        key = path[seg_start:eq]
        val = path[eq + 1:delim]
        if _is_sensitive_key(key) and val and not _is_already_redacted(val):
            out.append(key)
            out.append("=[REDACTED]")
            changed = True
        else:
            out.append(path[seg_start:delim])
        pos = delim
    return ("".join(out), True) if changed else (path, False)


def _has_secret_in_plain_decoded(decoded: str, *, allow_redirect_url: bool = False) -> bool:
    if not decoded:
        return False
    if "-----" in decoded and "-----begin " in _ascii_lower(decoded):
        return True
    if ":" in decoded and _scrub_auth_headers(decoded) != decoded:
        return True
    has_scheme = "://" in decoded
    if allow_redirect_url and has_scheme and any(ch in decoded for ch in ("?", "#", "@", ";")):
        return True
    if has_scheme:
        schemes = _find_scheme_starts(decoded)
        for idx, (_s_start, s_sep) in enumerate(schemes):
            s_end = len(decoded)
            if idx + 1 < len(schemes):
                nxt = schemes[idx + 1][0]
                s_end = nxt - 1 if nxt > 0 and decoded[nxt - 1] in (",", ";") else nxt
            seg = decoded[s_sep + 3:s_end]
            q_i = seg.find("?")
            h_i = seg.find("#")
            split_i = len(seg)
            if q_i != -1 and q_i < split_i:
                split_i = q_i
            if h_i != -1 and h_i < split_i:
                split_i = h_i
            ap = seg[:split_i]
            if ap.startswith("@"):
                return True
            if "@" in ap:
                _, ap_changed = _scrub_authority_part(ap)
                if ap_changed:
                    return True
            if ";" in ap and "=" in ap:
                _, m_changed = _scrub_matrix_params(ap)
                if m_changed:
                    return True
            if split_i < len(seg):
                _, qf_changed = _scrub_qf_pairs(seg[split_i:], check_pct_nested=False)
                if qf_changed:
                    return True
    else:
        if "@" in decoded:
            ap_check = decoded[2:] if decoded.startswith("//") else decoded
            _, ap_changed = _scrub_authority_part(ap_check)
            if ap_changed:
                return True
        if ";" in decoded and "=" in decoded:
            _, m_changed = _scrub_matrix_params(decoded)
            if m_changed:
                return True
    if "=" in decoded:
        _, qf_changed = _scrub_qf_pairs(decoded, check_pct_nested=False)
        if qf_changed:
            return True
    return False


def _scrub_qf_pairs(segment: str, *, check_pct_nested: bool = True) -> tuple[str, bool]:
    if not segment or ("=" not in segment and (not check_pct_nested or "%" not in segment)):
        return segment, False
    parts = _QF_SPLIT_RE.split(segment)
    changed = False
    for idx in range(0, len(parts), 2):
        pair = parts[idx]
        if not pair:
            continue
        eq = pair.find("=")
        if eq == -1:
            if check_pct_nested and "%" in pair:
                decoded = _pct_unquote_bounded(pair, 4)
                if decoded != pair and _has_secret_in_plain_decoded(decoded):
                    pct_i = pair.find("%")
                    parts[idx] = pair[:pct_i] + "[REDACTED]"
                    changed = True
            continue
        val = pair[eq + 1:]
        if not val or _is_already_redacted(val):
            continue
        key = pair[:eq]
        kind = _classify_param_key(key)
        if kind == 1:
            parts[idx] = key + "=[REDACTED]"
            changed = True
        else:
            nested_secret = False
            if val.startswith("//") and "@" in val:
                _, nested_secret = _scrub_authority_part(val[2:])
            if not nested_secret and check_pct_nested:
                is_redir = kind == 2
                if "%" in val:
                    decoded_val = _pct_unquote_bounded(val, 4)
                    if decoded_val != val:
                        nested_secret = _has_secret_in_plain_decoded(
                            decoded_val, allow_redirect_url=is_redir
                        )
                if not nested_secret and is_redir:
                    nested_secret = _has_secret_in_plain_decoded(val, allow_redirect_url=True)
            if nested_secret:
                parts[idx] = key + "=[REDACTED]"
                changed = True
    return ("".join(parts), True) if changed else (segment, False)


def _find_scheme_starts(text: str) -> list[tuple[int, int]]:
    starts: list[tuple[int, int]] = []
    pos = 0
    min_back = 0
    while True:
        sep = text.find("://", pos)
        if sep == -1:
            break
        s = sep
        while s > min_back and text[s - 1] in _SCHEME_CHARS:
            s -= 1
        while s < sep and not (text[s].isascii() and text[s].isalpha()):
            s += 1
        if s < sep:
            starts.append((s, sep))
        pos = sep + 3
        min_back = pos
    return starts


def _find_url_end(text: str, start: int, hard_limit: int) -> int:
    bracket_depth = 0
    paren_depth = 0
    pos = start
    while pos < hard_limit:
        match = _URL_STOP_RE.search(text, pos, hard_limit)
        if match is None:
            return hard_limit
        k = match.start()
        ch = text[k]
        if ch == "[":
            bracket_depth += 1
        elif ch == "]":
            if bracket_depth == 0:
                return k
            bracket_depth -= 1
        elif ch == "(":
            paren_depth += 1
        elif ch == ")":
            if paren_depth == 0:
                return k
            paren_depth -= 1
        else:
            return k
        pos = k + 1
    return hard_limit


def _scrub_url(text: str, start: int, sep: int, end: int) -> str:
    body = text[sep + 3:end]
    if not body or ("@" not in body and "?" not in body and "#" not in body and ";" not in body and "%" not in body):
        return text[start:end]
    prefix = text[start:sep + 3]
    q_i = body.find("?")
    h_i = body.find("#")
    split_i = len(body)
    if q_i != -1 and q_i < split_i:
        split_i = q_i
    if h_i != -1 and h_i < split_i:
        split_i = h_i
    auth_and_path = body[:split_i]
    qf = body[split_i:]
    if auth_and_path.startswith("@"):
        # Handles usr://@example.test without leaking the malformed username before "://@".
        prefix = "[REDACTED]"
    elif "@" in auth_and_path:
        auth_and_path, _ = _scrub_authority_part(auth_and_path)
    if ";" in auth_and_path and "=" in auth_and_path:
        auth_and_path, _ = _scrub_matrix_params(auth_and_path)
    if "%" in auth_and_path:
        decoded_ap = _pct_unquote_bounded(auth_and_path, 4)
        if decoded_ap != auth_and_path and _has_secret_in_plain_decoded(decoded_ap):
            pct_i = auth_and_path.find("%")
            auth_and_path = auth_and_path[:pct_i] + "[REDACTED]"
    if qf:
        qf, _ = _scrub_qf_pairs(qf, check_pct_nested=True)
    return prefix + auth_and_path + qf


def _scrub_bare_token(token: str) -> str:
    if not token or token == "[REDACTED]":
        return token
    if "@" in token:
        token, _ = _scrub_authority_part(token)
    if ";" in token and "=" in token:
        token, _ = _scrub_matrix_params(token)
    if "=" in token or "?" in token or "#" in token:
        q_i = token.find("?")
        h_i = token.find("#")
        split_i = len(token)
        if q_i != -1 and q_i < split_i:
            split_i = q_i
        if h_i != -1 and h_i < split_i:
            split_i = h_i
        if split_i < len(token):
            head = token[:split_i]
            tail, _ = _scrub_qf_pairs(token[split_i:], check_pct_nested=True)
            token = head + tail
        else:
            token, _ = _scrub_qf_pairs(token, check_pct_nested=True)
    elif "%" in token:
        decoded = _pct_unquote_bounded(token, 4)
        if decoded != token and _has_secret_in_plain_decoded(decoded):
            pct_i = token.find("%")
            token = token[:pct_i] + "[REDACTED]"
    return token


def _scrub_bare_gap(text: str) -> str:
    if not text or ("@" not in text and "=" not in text and ";" not in text and "%" not in text):
        return text
    if text == ";" or text == ",":
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        match = _BARE_STOP_RE.search(text, pos)
        end = n if match is None else match.start()
        if end > pos:
            out.append(_scrub_bare_token(text[pos:end]))
        if match is None:
            break
        out.append(text[end])
        pos = end + 1
    return "".join(out)


def _scrub_secrets(text: str) -> str:
    """O(N) idempotent scrubber for PEM blocks, auth headers, URLs, matrix params, and encoded QF secrets."""
    if type(text) is not str or not text:
        return ""
    cur = _scrub_pem(text)
    cur = _scrub_auth_headers(cur)
    if "://" not in cur:
        return _scrub_bare_gap(cur)
    schemes = _find_scheme_starts(cur)
    if not schemes:
        return _scrub_bare_gap(cur)
    out: list[str] = []
    pos = 0
    count = len(schemes)
    for idx in range(count):
        s_start, s_sep = schemes[idx]
        if s_start < pos:
            continue
        if s_start > pos:
            if s_start - pos == 1 and cur[pos] in (",", ";"):
                out.append(cur[pos])
            else:
                out.append(_scrub_bare_gap(cur[pos:s_start]))
        hard_limit = len(cur)
        if idx + 1 < count:
            nxt_start = schemes[idx + 1][0]
            if nxt_start > s_sep + 3:
                hard_limit = nxt_start - 1 if cur[nxt_start - 1] in (",", ";") else nxt_start
        u_end = _find_url_end(cur, s_sep + 3, hard_limit)
        out.append(_scrub_url(cur, s_start, s_sep, u_end))
        pos = u_end
    if pos < len(cur):
        out.append(_scrub_bare_gap(cur[pos:]))
    return "".join(out)


def _sanitize_diagnostic(text: str) -> str:
    """Strip ECMA-48 ANSI/control sequences and redact embedded secrets."""
    return _scrub_secrets(_strip_ansi_and_controls(text))


# --------------------------------------------------------------------------- JSON gate

def _json_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if type(key) is not str:
            raise ValueError("JSON object key must be a string")
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = val
    return obj


def _json_parse_constant(token: str) -> Any:
    raise ValueError(f"disallowed JSON constant: {token!r}")


def _json_parse_float(token: str) -> float:
    if len(token) > _JSON_MAX_DIGITS + 8:
        raise ValueError("JSON float literal too long")
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("non-finite JSON float")
    return value


def _json_parse_int(token: str) -> int:
    digits = token[1:] if token.startswith("-") else token
    if len(digits) > _JSON_MAX_DIGITS:
        raise ValueError("JSON integer exceeds digit limit")
    return int(token)


def _validate_json_text(text: str) -> None:
    """Non-recursive O(N) JSON pre-parse gate enforcing size, depth, nodes, digits, escapes, and surrogates."""
    if type(text) is not str:
        raise ValueError("JSON payload must be a string")
    n = len(text)
    if n > _JSON_MAX_BYTES:
        raise ValueError("JSON payload exceeds size limit")
    containers: list[str] = []
    expect = "value"
    done = False
    nodes = 0
    escapes = 0
    i = 0

    def _scan_string(start: int) -> int:
        nonlocal escapes
        j = start + 1
        while j < n:
            ch = text[j]
            code = ord(ch)
            if ch == '"':
                return j + 1
            if code < 0x20 or 0xD800 <= code <= 0xDFFF:
                raise ValueError("invalid character or lone surrogate in JSON string")
            if ch == "\\":
                escapes += 1
                if escapes > _JSON_MAX_ESCAPES:
                    raise ValueError("JSON escape limit exceeded")
                if j + 1 >= n:
                    raise ValueError("truncated JSON escape")
                esc = text[j + 1]
                if esc in ('"', "\\", "/", "b", "f", "n", "r", "t"):
                    j += 2
                    continue
                if esc != "u" or j + 6 > n:
                    raise ValueError("invalid JSON escape")
                hex_part = text[j + 2:j + 6]
                if any(hc not in _HEX_CHARS for hc in hex_part):
                    raise ValueError("invalid JSON unicode escape")
                cp = int(hex_part, 16)
                j += 6
                if 0xDC00 <= cp <= 0xDFFF:
                    raise ValueError("unpaired low surrogate in JSON string")
                if 0xD800 <= cp <= 0xDBFF:
                    escapes += 1
                    if escapes > _JSON_MAX_ESCAPES:
                        raise ValueError("JSON escape limit exceeded")
                    if j + 6 > n or text[j:j + 2] != "\\u":
                        raise ValueError("unpaired high surrogate in JSON string")
                    low_hex = text[j + 2:j + 6]
                    if any(hc not in _HEX_CHARS for hc in low_hex):
                        raise ValueError("invalid JSON low surrogate escape")
                    low = int(low_hex, 16)
                    if not (0xDC00 <= low <= 0xDFFF):
                        raise ValueError("unpaired high surrogate in JSON string")
                    j += 6
                continue
            j += 1
        raise ValueError("unterminated JSON string")

    def _scan_number(start: int) -> int:
        j = start
        digits = 0
        if text[j] == "-":
            j += 1
            if j >= n:
                raise ValueError("invalid JSON number")
        if text[j] == "0":
            digits += 1
            j += 1
        elif "1" <= text[j] <= "9":
            while j < n and "0" <= text[j] <= "9":
                digits += 1
                if digits > _JSON_MAX_DIGITS:
                    raise ValueError("JSON number digit limit exceeded")
                j += 1
        else:
            raise ValueError("invalid JSON number")
        if j < n and text[j] == ".":
            j += 1
            frac_digits = 0
            while j < n and "0" <= text[j] <= "9":
                frac_digits += 1
                digits += 1
                if digits > _JSON_MAX_DIGITS:
                    raise ValueError("JSON number digit limit exceeded")
                j += 1
            if frac_digits == 0:
                raise ValueError("invalid JSON fraction")
        if j < n and text[j] in ("e", "E"):
            j += 1
            if j < n and text[j] in ("+", "-"):
                j += 1
            exp_digits = 0
            while j < n and "0" <= text[j] <= "9":
                exp_digits += 1
                digits += 1
                if digits > _JSON_MAX_DIGITS:
                    raise ValueError("JSON number digit limit exceeded")
                j += 1
            if exp_digits == 0:
                raise ValueError("invalid JSON exponent")
        return j

    while i < n:
        ch = text[i]
        if ch in (" ", "\t", "\n", "\r"):
            i += 1
            continue
        if done:
            raise ValueError("trailing JSON data")
        if expect == "key_or_end":
            if ch == "}":
                if not containers or containers[-1] != "{":
                    raise ValueError("mismatched JSON brace")
                containers.pop()
                i += 1
                if containers:
                    expect = "comma_or_end"
                else:
                    done = True
                continue
            if ch != '"':
                raise ValueError("expected JSON object key")
            nodes += 1
            if nodes > _JSON_MAX_NODES:
                raise ValueError("JSON node limit exceeded")
            i = _scan_string(i)
            expect = "colon"
            continue
        if expect == "key":
            if ch != '"':
                raise ValueError("expected JSON object key")
            nodes += 1
            if nodes > _JSON_MAX_NODES:
                raise ValueError("JSON node limit exceeded")
            i = _scan_string(i)
            expect = "colon"
            continue
        if expect == "colon":
            if ch != ":":
                raise ValueError("expected ':' in JSON object")
            i += 1
            expect = "value"
            continue
        if expect == "comma_or_end":
            if ch == ",":
                i += 1
                expect = "key" if containers[-1] == "{" else "value"
                continue
            if (ch == "}" and containers[-1] == "{") or (ch == "]" and containers[-1] == "["):
                containers.pop()
                i += 1
                if not containers:
                    done = True
                continue
            raise ValueError("expected ',' or container close in JSON")
        if expect == "val_or_end" and ch == "]":
            if not containers or containers[-1] != "[":
                raise ValueError("mismatched JSON bracket")
            containers.pop()
            i += 1
            if containers:
                expect = "comma_or_end"
            else:
                done = True
            continue
        nodes += 1
        if nodes > _JSON_MAX_NODES:
            raise ValueError("JSON node limit exceeded")
        if ch == "{":
            containers.append("{")
            if len(containers) > _JSON_MAX_DEPTH:
                raise ValueError("JSON nesting depth exceeded")
            i += 1
            expect = "key_or_end"
            continue
        if ch == "[":
            containers.append("[")
            if len(containers) > _JSON_MAX_DEPTH:
                raise ValueError("JSON nesting depth exceeded")
            i += 1
            expect = "val_or_end"
            continue
        if ch == '"':
            i = _scan_string(i)
        elif ch == "t" and text[i:i + 4] == "true":
            i += 4
        elif ch == "f" and text[i:i + 5] == "false":
            i += 5
        elif ch == "n" and text[i:i + 4] == "null":
            i += 4
        elif ch == "-" or ("0" <= ch <= "9"):
            i = _scan_number(i)
        else:
            raise ValueError("unexpected JSON token")
        if containers:
            expect = "comma_or_end"
        else:
            done = True
    if not done or containers:
        raise ValueError("truncated JSON payload")
    if len(text.encode("utf-8")) > _JSON_MAX_BYTES:
        raise ValueError("JSON payload exceeds byte limit")


def _safe_json_loads(text: str) -> Any:
    _validate_json_text(text)
    return json.loads(
        text,
        strict=True,
        object_pairs_hook=_json_object_pairs_hook,
        parse_constant=_json_parse_constant,
        parse_float=_json_parse_float,
        parse_int=_json_parse_int,
    )


# --------------------------------------------------------------------------- file I/O & env

def _validate_env_abs_path(name: str, raw: object) -> Path:
    if type(raw) is not str or not raw or not raw.startswith("/") or not os.path.isabs(raw):
        raise RegistryError(f"invalid {name} environment variable")
    if ".." in raw.split("/") or has_bad_chars(raw):
        raise RegistryError(f"invalid {name} environment variable")
    return Path(raw)


def _validated_home() -> Path:
    if "HOME" in os.environ:
        return _validate_env_abs_path("HOME", os.environ["HOME"])
    try:
        pw_dir = pwd.getpwuid(os.getuid()).pw_dir
    except KeyError as error:
        raise RegistryError("HOME is unset and user passwd entry is unavailable") from error
    return _validate_env_abs_path("HOME", pw_dir)


def _fsync_dir(dir_fd: int) -> None:
    try:
        os.fsync(dir_fd)
    except OSError as error:
        if error.errno not in _FSYNC_IGNORED_ERRNOS:
            raise


def _open_macos_root_alias(root_fd: int, part: str) -> int:
    if sys.platform != "darwin" or part not in _MACOS_ROOT_ALIASES:
        raise OSError(errno.ELOOP, f"disallowed root symlink: /{part}")
    lst = os.lstat(part, dir_fd=root_fd)
    if not stat.S_ISLNK(lst.st_mode) or lst.st_uid != 0:
        raise OSError(errno.ELOOP, f"unexpected root alias metadata: /{part}")
    target = os.readlink(part, dir_fd=root_fd)
    if target not in (f"private/{part}", f"/private/{part}"):
        raise OSError(errno.ELOOP, f"disallowed root alias target: /{part}")
    private_fd = os.open("private", _O_DIR_FLAGS, dir_fd=root_fd)
    try:
        pst = os.fstat(private_fd)
        if not stat.S_ISDIR(pst.st_mode) or pst.st_uid != 0 or (pst.st_mode & 0o022) != 0:
            raise OSError(errno.EPERM, "unsafe /private directory metadata")
        part_fd = os.open(part, _O_DIR_FLAGS, dir_fd=private_fd)
    finally:
        os.close(private_fd)
    try:
        cst = os.fstat(part_fd)
        if not stat.S_ISDIR(cst.st_mode) or cst.st_uid != 0:
            raise OSError(errno.EPERM, f"unsafe /private/{part} directory metadata")
        mode_bits = stat.S_IMODE(cst.st_mode)
        if part == "tmp":
            if (mode_bits & 0o022) != 0 and mode_bits != 0o1777:
                raise OSError(errno.EPERM, "unsafe /private/tmp directory mode")
        elif (mode_bits & 0o022) != 0:
            raise OSError(errno.EPERM, f"unsafe /private/{part} directory mode")
    except BaseException:
        os.close(part_fd)
        raise
    return part_fd


def _open_dir_fd(path: Path, *, create: bool = False, create_mode: int = 0o700) -> int:
    raw = os.fspath(path)
    if type(raw) is not str or not raw or has_bad_chars(raw):
        raise OSError(errno.EINVAL, "invalid directory path")
    if not raw.startswith("/"):
        raw = os.path.join(os.getcwd(), raw)
    parts = [p for p in raw.split("/") if p and p != "."]
    if ".." in parts:
        raise OSError(errno.EINVAL, "directory path must not contain '..'")
    cur_fd = os.open("/", _O_DIR_FLAGS)
    try:
        if not stat.S_ISDIR(os.fstat(cur_fd).st_mode):
            raise OSError(errno.ENOTDIR, "root is not a directory")
        for idx, part in enumerate(parts):
            try:
                next_fd = os.open(part, _O_DIR_FLAGS, dir_fd=cur_fd)
            except OSError as error:
                if error.errno == errno.ELOOP and idx == 0 and sys.platform == "darwin" and part in _MACOS_ROOT_ALIASES:
                    next_fd = _open_macos_root_alias(cur_fd, part)
                elif error.errno == errno.ENOENT and create:
                    os.mkdir(part, create_mode, dir_fd=cur_fd)
                    _fsync_dir(cur_fd)
                    next_fd = os.open(part, _O_DIR_FLAGS, dir_fd=cur_fd)
                else:
                    raise
            if not stat.S_ISDIR(os.fstat(next_fd).st_mode):
                os.close(next_fd)
                raise OSError(errno.ENOTDIR, f"not a directory: {part}")
            os.close(cur_fd)
            cur_fd = next_fd
    except BaseException:
        os.close(cur_fd)
        raise
    return cur_fd


def _split_parent_name(path: Path) -> tuple[Path, str]:
    raw = os.fspath(path)
    if type(raw) is not str or not raw or has_bad_chars(raw):
        raise OSError(errno.EINVAL, "invalid file path")
    if not raw.startswith("/"):
        raw = os.path.join(os.getcwd(), raw)
    parts = [p for p in raw.split("/") if p and p != "."]
    if not parts or ".." in parts:
        raise OSError(errno.EINVAL, "invalid file path")
    name = parts[-1]
    if name in ("", ".", "..") or "/" in name:
        raise OSError(errno.EINVAL, "invalid file name")
    parent = Path("/" + "/".join(parts[:-1])) if len(parts) > 1 else Path("/")
    return parent, name


def _read_text_nofollow(path: Path, *, max_bytes: int = _MAX_FILE_BYTES) -> str:
    parent, name = _split_parent_name(path)
    dir_fd = _open_dir_fd(parent, create=False)
    try:
        fd = os.open(name, _O_FILE_READ_FLAGS, dir_fd=dir_fd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError(errno.EINVAL, "not a regular file")
            if st.st_size > max_bytes:
                raise OSError(errno.EFBIG, "file exceeds size limit")
            chunks: list[bytes] = []
            total = 0
            while True:
                remaining = max_bytes - total
                try:
                    chunk = os.read(fd, min(65536, remaining + 1))
                except InterruptedError:
                    continue
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise OSError(errno.EFBIG, "file exceeds size limit")
                chunks.append(chunk)
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)
    return b"".join(chunks).decode("utf-8")


def _unlink_nofollow(dir_fd: int, name: str, *, expected_dev: int | None = None,
                     expected_ino: int | None = None) -> None:
    if type(name) is not str or name in ("", ".", "..") or "/" in name or has_bad_chars(name):
        raise OSError(errno.EINVAL, "invalid unlink target")
    lst = os.lstat(name, dir_fd=dir_fd)
    if not stat.S_ISREG(lst.st_mode):
        raise OSError(errno.EPERM, "refusing to unlink non-regular file")
    if expected_dev is not None and lst.st_dev != expected_dev:
        raise OSError(errno.EPERM, "unlink target device mismatch")
    if expected_ino is not None and lst.st_ino != expected_ino:
        raise OSError(errno.EPERM, "unlink target inode mismatch")
    os.unlink(name, dir_fd=dir_fd)


def _is_real_dir_nofollow(path: Path) -> bool:
    parent, name = _split_parent_name(path)
    try:
        dir_fd = _open_dir_fd(parent, create=False)
    except FileNotFoundError:
        return False
    try:
        try:
            lst = os.lstat(name, dir_fd=dir_fd)
        except FileNotFoundError:
            return False
        if stat.S_ISLNK(lst.st_mode):
            raise OSError(errno.ELOOP, f"refusing symlink directory: {name}")
        return stat.S_ISDIR(lst.st_mode)
    finally:
        os.close(dir_fd)


# --------------------------------------------------------------------------- parsing

def _credential_free_https(value: str, what: str, *, allow_non_default_port: bool = True) -> Any:
    if type(value) is not str or not value or len(value) > _MAX_URL_LENGTH:
        raise RegistryError(f"{what}: must be a credential-free https URL")
    if has_bad_chars(value) or any(c.isspace() for c in value) or "\\" in value:
        raise RegistryError(f"{what}: must be a credential-free https URL")
    if "?" in value or "#" in value:
        raise RegistryError(f"{what}: must be a credential-free https URL")
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError as error:
        raise RegistryError(f"{what}: must be a credential-free https URL") from error
    if parts.scheme != "https" or not parts.hostname or parts.username is not None \
            or parts.password is not None or "@" in parts.netloc or "%" in parts.netloc \
            or parts.netloc.endswith(":") or parts.query or parts.fragment:
        raise RegistryError(f"{what}: must be a credential-free https URL")
    if port is not None:
        if port < 1 or port > 65535 or (not allow_non_default_port and port != 443):
            raise RegistryError(f"{what}: must be a credential-free https URL")
    return parts


def normalize_repo(value: str) -> str:
    """OWNER/NAME or a credential-free GitHub https URL -> https://github.com/O/N.git."""
    if type(value) is not str:
        raise RegistryError("repo: must be a string")
    match = OWNER_NAME_RE.match(value)
    if match:
        owner, name = match.groups()
    else:
        parts = _credential_free_https(value, "repo", allow_non_default_port=False)
        if parts.hostname.lower() != "github.com":
            raise RegistryError("repo: only github.com URLs are supported")
        trimmed = parts.path.strip("/")
        segments = trimmed.split("/") if trimmed else []
        if len(segments) != 2 or any(not s for s in segments):
            raise RegistryError("repo: URL must be https://github.com/OWNER/NAME")
        owner, name = segments
        if not OWNER_NAME_RE.match(f"{owner}/{name}"):
            raise RegistryError("repo: invalid owner or name")
    if name.endswith(".git"):
        name = name[:-4]
    if not name or name in {".", ".."} or owner in {".", ".."}:
        raise RegistryError("repo: invalid owner or name")
    return f"https://github.com/{owner}/{name}.git"


def _validate_one(raw: dict[str, Any]) -> list[str]:
    """Field checks for one entry (id and component are checked by the caller); returns targets."""
    if "local_path" in raw:
        if "commit" not in raw or {"branch", "pr"} & set(raw):
            raise RegistryError("local_path requires a commit source (and no branch or pr)")
        if not os.path.isabs(raw["local_path"]) or raw["local_path"].startswith("-") \
                or has_bad_chars(raw["local_path"]):
            raise RegistryError("local_path must be an absolute path")
    sources = sum(k in raw for k in ("commit", "branch", "pr"))
    if sources == 0:  # placeholder: a reserved slot with no source yet; it must say why
        if "hold" not in raw:
            raise RegistryError("an entry with no source (commit, branch or pr) is a placeholder and requires hold")
        if "expected_head" in raw:
            raise RegistryError("expected_head needs a branch or pr source")
    elif sources != 1:
        raise RegistryError("exactly one of commit, branch or pr is required")
    if "repo" in raw:
        normalize_repo(raw["repo"])
    elif sources and "local_path" not in raw:
        raise RegistryError("repo is required (omit it only with local_path)")
    if "commit" in raw and not COMMIT_RE.match(raw["commit"]):
        raise RegistryError("commit must be a full 40-hex id (lowercase)")
    if "branch" in raw and (not BRANCH_RE.match(raw["branch"]) or ".." in raw["branch"]
                            or raw["branch"].endswith(("/", ".lock"))):
        raise RegistryError("branch has unsupported characters")
    if "pr" in raw and (type(raw["pr"]) is not int or raw["pr"] < 1):
        raise RegistryError("pr must be a positive integer")
    if "exclude" in raw:
        ex = raw["exclude"]
        if "branch" not in raw and "pr" not in raw:
            raise RegistryError("exclude applies to branch or pr sources only")
        if type(ex) is not list or not ex or not all(type(x) is str and COMMIT_RE.match(x) for x in ex) \
                or len(set(ex)) != len(ex):
            raise RegistryError("exclude must be a non-empty list of unique full 40-hex commit ids")
    if "expected_head" in raw:
        if "commit" in raw:
            raise RegistryError("expected_head applies to branch or pr sources only")
        if not COMMIT_RE.match(raw["expected_head"]):
            raise RegistryError("expected_head must be a full 40-hex id (lowercase)")
    if raw["status"] in ACTIVE and "expected_head" not in raw and (
            "pr" in raw or ("branch" in raw and normalize_repo(raw["repo"]).split("/")[3].lower() not in OWN_ORGS)):
        raise RegistryError("an active pr entry, or a branch of a repo outside our orgs, requires expected_head "
                            "(pin the head you reviewed; `apply --dry-run` prints the current tip)")
    if not raw["intent"].strip() or "\n" in raw["intent"]:
        raise RegistryError("intent must be one non-empty line")
    if ("target" in raw) == ("targets" in raw):
        raise RegistryError("exactly one of target or targets is required")
    targets = [raw["target"]] if "target" in raw else raw["targets"]
    if type(targets) is not list or not targets \
            or not all(type(x) is str and TARGET_RE.match(x) for x in targets) \
            or len(set(targets)) != len(targets):
        raise RegistryError("target(s) must be unique PLATFORM-build-N strings (e.g. desktop-build-2)")
    if not STATUS_RE.match(raw["status"]):
        raise RegistryError("status must be queued, carried, landed:N, landed:main, upstreamed or dropped")
    if "upstream" in raw:
        _credential_free_https(raw["upstream"], "upstream")
    if "order" in raw and type(raw["order"]) is not int:
        raise RegistryError("order must be an integer")
    if "trial_required" in raw and type(raw["trial_required"]) is not bool:
        raise RegistryError("trial_required must be a boolean")
    if "hold" in raw and not raw["hold"].strip():
        raise RegistryError("hold must be a non-empty reason")
    if "landed_in" in raw:
        built = raw["landed_in"]
        if type(built) is not list or not built \
                or not all((type(x) is str and x == "main") or (type(x) is int and x >= 1) for x in built) \
                or len({(type(x), x) for x in built}) != len(built):
            raise RegistryError('landed_in must be a non-empty list of unique build numbers (ints from 1) and/or "main"')
    if "audited_base" in raw and not AUDITED_BASE_RE.match(raw["audited_base"]):
        raise RegistryError("audited_base must be an upstream tag or sha (letters, digits and ._/+@- only)")
    return list(targets)



def landed_problems(entries: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Every `landed:N` / `landed:main` entry without `audited_base`, as {id, status, error} rows.

    The status used to mean "built into fork build N", and apply skips it like history, so a fork-only pick
    that was marked this way lapsed at the next rebase onto a new upstream base (seven picks by 2026-12-10,
    three more found 2026-12-18). It is accepted only when an `audited_base` records that someone checked
    it against the current base."""
    return [{"id": e["id"], "status": e["status"],
             "error": f"status {e['status']!r} has no audited_base: apply skips it, so a pick that is still wanted "
                      f"is silently dropped at the next rebase; keep it status = \"carried\" and record the build in "
                      f"landed_in, or mark it upstreamed/dropped, or add audited_base = \"<upstream tag or sha>\" "
                      f"after checking it against the current base"}
            for e in entries if LANDED_RE.match(e["status"]) and "audited_base" not in e]


def require_no_landed_problems(entries: list[dict[str, Any]], what: str) -> None:
    problems = landed_problems(entries)
    if problems:
        raise RegistryError(f"{what} refused: " + "; ".join(f"{p['id']}: {p['error']}" for p in problems))


def validate_entries(data: dict[str, Any], component_ids: set[str]) -> list[dict[str, Any]]:
    if type(data) is not dict or set(data) - {"schema_version", "pick"} \
            or type(data.get("schema_version")) is not int or data["schema_version"] != 1:
        raise RegistryError("registry requires schema_version=1 and [[pick]] entries only")
    picks = data.get("pick", [])
    if type(picks) is not list:
        raise RegistryError("pick must be an array of tables")
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for index, raw in enumerate(picks):
        if type(raw) is not dict or not all(type(k) is str for k in raw):
            raise RegistryError(f"pick #{index + 1}: not a table")
        label = f"pick #{index + 1}" + (f" ({raw['id']})" if type(raw.get("id")) is str else "")
        unknown = set(raw) - FIELDS
        if unknown:
            raise RegistryError(f"{label}: unknown field(s) {sorted(unknown)}")
        missing = REQUIRED - set(raw)
        if missing:
            raise RegistryError(f"{label}: missing field(s) {sorted(missing)}")
        for key in STRING_FIELDS:
            if key in raw and type(raw[key]) is not str:
                raise RegistryError(f"{label}: {key} must be a string")
        if not ID_RE.match(raw["id"]):
            raise RegistryError(f"{label}: id must be kebab-case")
        if raw["id"] in seen:
            raise RegistryError(f"{label}: duplicate id")
        seen.add(raw["id"])
        if raw["component"] not in component_ids:
            raise RegistryError(f"{label}: component {raw['component']!r} is not in config/forks.toml")
        try:
            targets = _validate_one(raw)
        except RegistryError as error:
            raise RegistryError(f"{label}: {error}") from None
        entry = dict(raw)
        entry.pop("target", None)
        entry["targets"] = targets
        entry.setdefault("trial_required", False)
        entry["_index"] = index
        out.append(entry)
    return out


def _forks_rows(forks_path: Path) -> list[dict[str, Any]]:
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    from ade_forks import PolicyError, load_policy
    try:
        return load_policy(forks_path)
    except PolicyError as error:
        raise RegistryError(_sanitize_diagnostic(str(error))) from error


def component_ids(forks_path: Path) -> set[str]:
    return {row["id"] for row in _forks_rows(forks_path)}


def load_registry(path: Path = REGISTRY_PATH, forks_path: Path = FORKS_PATH) -> list[dict[str, Any]]:
    try:
        data = tomllib.loads(_read_text_nofollow(path))
    except (OSError, UnicodeError, ValueError) as error:
        raise RegistryError(
            f"cannot read {_sanitize_diagnostic(str(path))}: {type(error).__name__}: {_sanitize_diagnostic(str(error))}"
        ) from error
    return validate_entries(data, component_ids(forks_path))


def is_placeholder(entry: dict[str, Any]) -> bool:
    """No commit, branch or pr: a reserved slot (validation requires a hold)."""
    return not any(k in entry for k in ("commit", "branch", "pr"))


def public(entry: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in entry.items() if not k.startswith("_")}


def status_matches(status: str, wanted: str | None) -> bool:
    """None = active (queued and carried); all; an exact status; or a status family (landed)."""
    if type(status) is not str:
        return False
    if wanted is None:
        return status in ACTIVE
    if type(wanted) is not str:
        return False
    return wanted == "all" or status == wanted or status.split(":", 1)[0] == wanted


def target_matches(entry: dict[str, Any], target: str) -> bool:
    """Carried picks persist from each platform's earliest listed build onward."""
    if type(target) is not str:
        return False
    if target in entry["targets"]:
        return True
    if entry["status"] != "carried" or not TARGET_RE.fullmatch(target):
        return False
    platform, number = target.rsplit("-build-", 1)
    return any(platform == listed.rsplit("-build-", 1)[0]
               and int(number) >= int(listed.rsplit("-build-", 1)[1])
               for listed in entry["targets"])


def apply_order(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(entries, key=lambda e: (("order" not in e), e.get("order", 0), e["_index"]))


# --------------------------------------------------------------------------- subprocess

def _validate_timeout(timeout: object) -> float:
    if type(timeout) is int:
        if timeout <= 0 or timeout > _MAX_TIMEOUT_SECONDS:
            raise ToolError(f"invalid timeout: {timeout!r}")
        return float(timeout)
    if type(timeout) is float:
        if not math.isfinite(timeout) or timeout <= 0.0 or timeout > _MAX_TIMEOUT_SECONDS:
            raise ToolError(f"invalid timeout: {timeout!r}")
        return timeout
    raise ToolError(f"invalid timeout type: {type(timeout).__name__}")


def _format_timeout(timeout_s: float) -> str:
    return f"{int(timeout_s)}s" if timeout_s.is_integer() else f"{timeout_s:g}s"


def _env() -> dict[str, str]:
    env: dict[str, str] = {}
    for k, v in os.environ.items():
        if k in {"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR"}:
            continue
        if type(k) is not str or type(v) is not str or "\x00" in k or "\x00" in v:
            raise ToolError("invalid environment variable entry")
        env[k] = v
    if "HOME" in env:
        try:
            _validate_env_abs_path("HOME", env["HOME"])
        except RegistryError as error:
            raise ToolError(str(error)) from error
    if "ADE_FORK_PICKS_CACHE" in env:
        try:
            _validate_env_abs_path("ADE_FORK_PICKS_CACHE", env["ADE_FORK_PICKS_CACHE"])
        except RegistryError as error:
            raise ToolError(str(error)) from error
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=2.0)
    except (subprocess.TimeoutExpired, OSError):
        try:
            proc.kill()
            proc.wait(timeout=2.0)
        except (subprocess.TimeoutExpired, OSError):
            pass


def _close_pipes(proc: subprocess.Popen[bytes]) -> None:
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def run(argv: list[str], *, cwd: Path | None = None, timeout: int | float = LOCAL_TIMEOUT,
        stdin: str | None = None,
        max_output_bytes: int = _MAX_SUBPROCESS_OUTPUT_BYTES) -> subprocess.CompletedProcess[str]:
    if type(argv) not in (list, tuple) or not argv \
            or not all(type(arg) is str and "\x00" not in arg for arg in argv) \
            or not argv[0] or has_bad_chars(argv[0]):
        raise ToolError("invalid subprocess command arguments")
    timeout_s = _validate_timeout(timeout)
    if type(max_output_bytes) is not int or max_output_bytes <= 0 or max_output_bytes > _MAX_SUBPROCESS_OUTPUT_BYTES:
        raise ToolError("invalid subprocess output byte limit")
    if stdin is not None and type(stdin) is not str:
        raise ToolError("subprocess stdin must be a string or None")
    stdin_bytes: bytes | None = None
    if stdin is not None:
        stdin_bytes = stdin.encode("utf-8")
        if len(stdin_bytes) > _MAX_STDIN_BYTES:
            raise ToolError("subprocess stdin exceeds size limit")
    cwd_arg: str | None = None
    if cwd is not None:
        try:
            raw_cwd = os.fspath(cwd)
        except TypeError as error:
            raise ToolError("invalid subprocess working directory") from error
        if type(raw_cwd) is not str or not raw_cwd or "\x00" in raw_cwd or has_bad_chars(raw_cwd):
            raise ToolError("invalid subprocess working directory")
        cwd_arg = raw_cwd
    cmd_label = _sanitize_diagnostic(" ".join(argv[:4]))
    child_env = _env()
    try:
        proc = subprocess.Popen(
            list(argv),
            cwd=cwd_arg,
            stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=child_env,
            start_new_session=True,
            close_fds=True,
        )
    except (OSError, ValueError) as error:
        raise ToolError(f"cannot run {_sanitize_diagnostic(argv[0])}: {_sanitize_diagnostic(str(error))}") from error
    if proc.stdout is None or proc.stderr is None or (stdin_bytes is not None and proc.stdin is None):
        _kill_process_group(proc)
        _close_pipes(proc)
        raise ToolError(f"cannot capture pipes for {_sanitize_diagnostic(argv[0])}")

    deadline = time.monotonic() + timeout_s
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    total_bytes = 0
    stdin_view = memoryview(stdin_bytes) if stdin_bytes is not None else None
    stdin_offset = 0
    sel = selectors.DefaultSelector()
    try:
        os.set_blocking(proc.stdout.fileno(), False)
        os.set_blocking(proc.stderr.fileno(), False)
        sel.register(proc.stdout, selectors.EVENT_READ, ("stdout", proc.stdout))
        sel.register(proc.stderr, selectors.EVENT_READ, ("stderr", proc.stderr))
        if stdin_view is not None and proc.stdin is not None:
            if len(stdin_view) == 0:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
            else:
                os.set_blocking(proc.stdin.fileno(), False)
                sel.register(proc.stdin, selectors.EVENT_WRITE, ("stdin", proc.stdin))
        while sel.get_map():
            remaining_t = deadline - time.monotonic()
            if remaining_t <= 0.0:
                _kill_process_group(proc)
                raise ToolError(f"timed out after {_format_timeout(timeout_s)}: {cmd_label}")
            events = sel.select(timeout=remaining_t)
            if not events:
                if time.monotonic() >= deadline:
                    _kill_process_group(proc)
                    raise ToolError(f"timed out after {_format_timeout(timeout_s)}: {cmd_label}")
                continue
            for key, _mask in events:
                tag, stream = key.data
                fd = key.fd
                if tag == "stdin":
                    if stdin_view is None:
                        sel.unregister(stream)
                        continue
                    try:
                        written = os.write(fd, stdin_view[stdin_offset:stdin_offset + 65536])
                        stdin_offset += written
                        if stdin_offset >= len(stdin_view):
                            sel.unregister(stream)
                            try:
                                stream.close()
                            except OSError:
                                pass
                    except (BlockingIOError, InterruptedError):
                        continue
                    except (BrokenPipeError, OSError):
                        sel.unregister(stream)
                        try:
                            stream.close()
                        except OSError:
                            pass
                else:
                    remaining_b = max_output_bytes - total_bytes
                    try:
                        chunk = os.read(fd, min(65536, remaining_b + 1))
                    except (BlockingIOError, InterruptedError):
                        continue
                    except OSError:
                        sel.unregister(stream)
                        try:
                            stream.close()
                        except OSError:
                            pass
                        continue
                    if not chunk:
                        sel.unregister(stream)
                        try:
                            stream.close()
                        except OSError:
                            pass
                        continue
                    total_bytes += len(chunk)
                    if total_bytes > max_output_bytes:
                        _kill_process_group(proc)
                        raise ToolError(f"output exceeded {max_output_bytes} bytes: {cmd_label}")
                    if tag == "stdout":
                        out_chunks.append(chunk)
                    else:
                        err_chunks.append(chunk)
        remaining_t = deadline - time.monotonic()
        if remaining_t <= 0.0:
            _kill_process_group(proc)
            raise ToolError(f"timed out after {_format_timeout(timeout_s)}: {cmd_label}")
        try:
            rc = proc.wait(timeout=remaining_t)
        except subprocess.TimeoutExpired as error:
            _kill_process_group(proc)
            raise ToolError(f"timed out after {_format_timeout(timeout_s)}: {cmd_label}") from error
    except BaseException:
        if proc.poll() is None:
            _kill_process_group(proc)
        raise
    finally:
        sel.close()
        _close_pipes(proc)

    stdout_text = b"".join(out_chunks).decode("utf-8", errors="replace")
    stderr_text = b"".join(err_chunks).decode("utf-8", errors="replace")
    return subprocess.CompletedProcess(list(argv), rc, stdout_text, stderr_text)


def git(wt: Path, *args: str, timeout: int | float = LOCAL_TIMEOUT,
        stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    return run(["git", "-C", str(wt), *args], timeout=timeout, stdin=stdin)


def git_ok(wt: Path, *args: str, timeout: int | float = LOCAL_TIMEOUT,
           stdin: str | None = None) -> str:
    result = git(wt, *args, timeout=timeout, stdin=stdin)
    if result.returncode != 0:
        err = _sanitize_diagnostic(result.stderr.strip())[:300]
        raise ToolError(f"git {_sanitize_diagnostic(' '.join(args[:3]))} failed (rc={result.returncode}): {err}")
    return result.stdout


def is_primary_checkout(path: Path) -> bool | None:
    """True for a primary checkout, False for a linked worktree, None if not a work tree."""
    result = git(path, "rev-parse", "--path-format=absolute", "--git-dir", "--git-common-dir")
    lines = result.stdout.split("\n")
    if result.returncode != 0 or len(lines) < 2:
        return None
    return os.path.realpath(lines[0]) == os.path.realpath(lines[1])


# --------------------------------------------------------------------------- apply

IN_PROGRESS = ("MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "rebase-merge", "rebase-apply",
               "sequencer", "BISECT_LOG")


def _workspace_write_allowed(path: Path, *, primary: bool) -> bool:
    """Allow linked worktrees subject to their claim, or a registered CoW pasture owned by the caller."""
    try:
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        import ade_claims  # noqa: PLC0415

        ws = ade_claims.find_workspace(path)
        if ws is None:
            return False
        claim = ade_claims.find_claim(ws, active_only=True)
        if claim is None:
            return not primary
        caller = ade_claims.caller_ident()
        if not ade_claims.is_mine(claim, caller):
            return False
        if not primary:
            return True
        # A primary checkout needs an affirmative claim. The sanitized deny-guard
        # record intentionally treats unknown state and expiry as active.
        raw = _safe_json_loads(_read_text_nofollow(ade_claims.claim_file(claim["id"]), max_bytes=_JSON_MAX_BYTES))
        if (
            type(raw) is not dict
            or raw.get("state") != "active"
            or not ade_claims.same_path(raw.get("path"), ws.root)
            or not ade_claims.is_mine({**raw, "id": claim["id"]}, caller)
            or "expires_at" not in raw
        ):
            return False
        expires = raw["expires_at"]
        if expires is not None:
            if type(expires) is not str:
                return False
            exp_dt = datetime.fromisoformat(expires)
            if exp_dt.tzinfo is None or exp_dt <= datetime.now(timezone.utc):
                return False

        # Cow stores the clone-to-source mapping in its local state, separately
        # from ADE claims. A general claim on a shared checkout is insufficient.
        cow_data = _safe_json_loads(_read_text_nofollow(_validated_home() / ".cow" / "state.json", max_bytes=_JSON_MAX_BYTES))
        if type(cow_data) is not dict:
            return False
        pastures = cow_data.get("pastures")
        return type(pastures) is list and any(
            type(row) is dict
            and row.get("vcs") == "git"
            and row.get("is_worktree") is False
            and type(source := row.get("source")) is str
            and Path(source).is_absolute()
            and not ade_claims.same_path(source, ws.root)
            and ade_claims.same_path(row.get("path"), ws.root)
            for row in pastures
        )
    except Exception:  # noqa: BLE001 - fail closed if claims state is unreadable or malformed
        return False


def check_workspace(wt: Path) -> tuple[str, str]:
    """Refuse unsuitable worktrees; return (branch, head)."""
    try:
        is_dir = _is_real_dir_nofollow(wt)
    except OSError:
        is_dir = False
    if not is_dir:
        raise RegistryError(f"workspace {_sanitize_diagnostic(str(wt))} is not a directory")
    primary = is_primary_checkout(wt)
    if primary is None:
        raise RegistryError(f"workspace {_sanitize_diagnostic(str(wt))} is not a git work tree")
    if not _workspace_write_allowed(wt, primary=primary):
        if primary:
            raise Refused(
                "workspace is a primary checkout; use a linked worktree or a registered CoW pasture claimed by you"
            )
        raise Refused("workspace claim could not be verified for this caller")
    for name in IN_PROGRESS:
        path = git_ok(wt, "rev-parse", "--git-path", name).strip()
        path = Path(path) if os.path.isabs(path) else wt / path
        if os.path.lexists(path):
            raise Refused(f"workspace is in the middle of an operation ({name} present)")
    branch = git(wt, "symbolic-ref", "-q", "--short", "HEAD")
    if branch.returncode != 0:
        raise Refused("workspace HEAD is detached; check out a branch first")
    if git_ok(wt, "status", "--porcelain", "--untracked-files=normal").strip():
        raise Refused("workspace tree is dirty (modified or untracked files)")
    return branch.stdout.strip(), git_ok(wt, "rev-parse", "HEAD").strip()


def source_of(entry: dict[str, Any]) -> str:
    """Where the entry's objects come from: local_path, else its GitHub repo URL."""
    return entry["local_path"] if "local_path" in entry else normalize_repo(entry["repo"])


def fetch_entry(wt: Path, entry: dict[str, Any]) -> str:
    """Fetch the entry's commit, branch or PR head into wt's object store; return the tip sha."""
    url = source_of(entry)
    if "commit" in entry:
        git_ok(wt, "-c", "http.followRedirects=false", "fetch", "--no-tags", "--quiet", "--",
               url, entry["commit"], timeout=NETWORK_TIMEOUT)
        tip = entry["commit"]
    else:
        ref = f"refs/pull/{entry['pr']}/head" if "pr" in entry else f"refs/heads/{entry['branch']}"
        git_ok(wt, "-c", "http.followRedirects=false", "fetch", "--no-tags", "--quiet", "--",
               url, ref, timeout=NETWORK_TIMEOUT)
        tip = git_ok(wt, "rev-parse", "FETCH_HEAD").strip()
    resolved = git_ok(wt, "rev-parse", "--verify", f"{tip}^{{commit}}").strip()
    if "commit" in entry and resolved != entry["commit"]:
        raise ToolError(f"{entry['id']}: fetched commit does not match {entry['commit']}")
    return resolved


def fetch_upstream_tip(wt: Path, url: str) -> str:
    """The component's upstream default-branch tip, fetched into wt's object store (fetch only)."""
    _credential_free_https(url, "upstream")
    git_ok(wt, "-c", "http.followRedirects=false", "fetch", "--no-tags", "--quiet", "--",
           url, "HEAD", timeout=NETWORK_TIMEOUT)
    return git_ok(wt, "rev-parse", "--verify", "FETCH_HEAD^{commit}").strip()


def _split_paragraphs(text: str) -> list[str]:
    """Split strictly on blank lines containing only spaces or tabs (O(N), LF-only)."""
    if not text:
        return []
    out: list[str] = []
    buf: list[str] = []
    for line in text.split("\n"):
        if line and all(ch in (" ", "\t") for ch in line):
            out.append("\n".join(buf))
            buf = []
        elif line == "":
            out.append("\n".join(buf))
            buf = []
        else:
            buf.append(line)
    out.append("\n".join(buf))
    return out


def trailer_sources(wt: Path, tip: str) -> set[str]:
    """Shas named by `(cherry picked from commit X)` trailers (written by `cherry-pick -x`, which
    apply uses) on the commits HEAD has beyond `tip`'s history: the picks an earlier run made, which
    stay recognisable after a rebase changed their context and so their patch-id."""
    log = git_ok(wt, "log", "--format=%B%x00", "--fixed-strings", "--grep=(cherry picked from commit ",
                 "HEAD", "--not", tip)
    found: set[str] = set()
    for message in log.split("\x00"):
        # only the LAST such line of the message's final paragraph counts: `cherry-pick -x` always appends its own
        # line there, so a line copied from a picked commit's body (mid-message) names nothing
        paragraphs = _split_paragraphs(message.strip())
        names = TRAILER_RE.findall(paragraphs[-1]) if paragraphs and paragraphs[-1] else []
        if names:
            found.add(names[-1])
    return found


def plan_commits(wt: Path, entry: dict[str, Any], tip: str, upstream_tip: str | None = None) -> dict[str, Any]:
    """The plan for an entry whose tip is fetched: keys `picks`, `present`, `present_by_trailer`,
    `excluded_upstream`, `excluded_by_entry`, `exclude_unused`.

    Candidates are the non-merge commits on the tip that are not on HEAD (HEAD..tip), oldest
    first. Of those, a commit is already present when HEAD's side holds a patch-equivalent
    (`git rev-list --cherry-pick --right-only`, which compares patch-ids) or a commit whose
    `-x` trailer names it (patch-ids differ once a rebase changed the context); it is not picked
    again. A branch or PR entry's own commits are those not reachable from the component's upstream
    default branch (`upstream_tip`): when the source sits on a newer upstream than the workspace,
    the upstream commits in between are excluded and reported, never picked under the entry's name.
    The entry's own `exclude` list drops named commits that would otherwise be picked (a release
    cut, say); each is reported, and an exclude that matches nothing is reported as unused.
    A commit entry is just its one commit."""
    candidates = git_ok(wt, "rev-list", "--reverse", "--topo-order", "--no-merges",
                        f"HEAD..{tip}").split()
    fresh = git_ok(wt, "rev-list", "--reverse", "--topo-order", "--no-merges", "--cherry-pick",
                   "--right-only", f"HEAD...{tip}").split()
    trailers = trailer_sources(wt, tip) if candidates else set()
    plan: dict[str, Any] = {"picks": [], "present": [], "present_by_trailer": [], "excluded_upstream": [],
                            "excluded_by_entry": [], "exclude_unused": []}
    if "commit" in entry:
        if len(git_ok(wt, "rev-list", "--parents", "-n", "1", tip).split()) > 2:
            raise ToolError(f"{entry['id']}: {tip} is a merge commit; register its commits instead")
        if tip in fresh and tip not in trailers:
            plan["picks"] = [tip]
        else:
            plan["present"] = [tip]
            plan["present_by_trailer"] = [tip] if tip in fresh else []
        return plan
    own = set(git_ok(wt, "rev-list", "--no-merges", tip, "--not", upstream_tip).split())
    fresh_set = set(fresh)
    plan["present"] = [c for c in candidates if c not in fresh_set]
    exclude = entry.get("exclude", [])
    for c in fresh:
        if c not in own:
            plan["excluded_upstream"].append(c)
        elif c in trailers:
            plan["present"].append(c)
            plan["present_by_trailer"].append(c)
        elif c in exclude:
            subject = git_ok(wt, "show", "-s", "--format=%s", c).strip()
            plan["excluded_by_entry"].append({"commit": c, "subject": scrub(subject, 100)})
        else:
            plan["picks"].append(c)
    named = {x["commit"] for x in plan["excluded_by_entry"]}
    plan["exclude_unused"] = [c for c in exclude if c not in named]
    return plan


def has_bad_chars(text: str) -> bool:
    if type(text) is not str:
        return True
    return any(unicodedata.category(ch) in BAD_CATEGORIES for ch in text)


def scrub(text: str, limit: int = 300) -> str:
    """Third-party text (git output, file names) as inert data: control, format and separator
    characters (see BAD_CATEGORIES) become '?', and secrets are redacted."""
    if type(text) is not str:
        return ""
    cleaned = "".join("?" if unicodedata.category(ch) in BAD_CATEGORIES else ch for ch in text.strip())
    return _scrub_secrets(cleaned)[:limit]


def abort_pick(wt: Path) -> dict[str, Any]:
    """Abort an interrupted cherry-pick and report, without assuming, whether the tree is clean."""
    result = git(wt, "cherry-pick", "--abort")
    pending = Path(git_ok(wt, "rev-parse", "--path-format=absolute", "--git-path", "CHERRY_PICK_HEAD").strip())
    lock = Path(git_ok(wt, "rev-parse", "--path-format=absolute", "--git-path", "index.lock").strip())
    clean = (not git_ok(wt, "status", "--porcelain", "--untracked-files=normal").strip()
             and not os.path.lexists(pending) and not os.path.lexists(lock))
    return {"abort_rc": result.returncode, "tree_clean": clean}


def do_apply(registry: Path, forks: Path, target: str, wt: Path, dry_run: bool,
             include_trial: bool = False, include_held: bool = False) -> tuple[int, dict[str, Any]]:
    if type(target) is not str or not TARGET_RE.match(target):
        raise RegistryError("target must look like PLATFORM-build-N (e.g. desktop-build-2)")
    loaded = load_registry(registry, forks)
    require_no_landed_problems(loaded, "apply")
    matching = apply_order([e for e in loaded if e["status"] in ACTIVE and target_matches(e, target)])
    entries: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    for entry in matching:
        if is_placeholder(entry):
            skipped.append({"id": entry["id"], "why": "placeholder", "hold": entry["hold"]})
        elif entry.get("hold") and not include_held:
            skipped.append({"id": entry["id"], "why": "hold", "hold": entry["hold"]})
        elif entry["trial_required"] and not include_trial:
            skipped.append({"id": entry["id"], "why": "trial_required"})
        else:
            entries.append(entry)
    branch, start = check_workspace(wt)
    report: dict[str, Any] = {"schema_version": SCHEMA_VERSION, "target": target, "workspace": str(wt),
                              "branch": branch, "dry_run": dry_run, "start_head": start,
                              "applied": [], "skipped": skipped, "conflict": None, "head": start}
    tips: list[tuple[dict[str, Any], str]] = []
    upstream_urls = {row["id"]: row["upstream"] for row in _forks_rows(forks)}
    upstream_tips: dict[str, str] = {}
    for entry in entries:  # fetch everything (entries and upstream tips) and check heads before changing anything
        tip = fetch_entry(wt, entry)
        if "expected_head" in entry and tip != entry["expected_head"]:
            report["conflict"] = {"id": entry["id"], "reason": "head-moved", "files": [],
                                  "expected_head": entry["expected_head"], "actual_head": tip}
            return EXIT_STOPPED, report
        if "commit" not in entry and entry["component"] not in upstream_tips:
            upstream_tips[entry["component"]] = fetch_upstream_tip(wt, upstream_urls[entry["component"]])
        tips.append((entry, tip))
    for entry, tip in tips:  # an exclude id outside its source's history is a typo: refuse before any pick (dry run too)
        unknown = [x for x in entry.get("exclude", [])
                   if git(wt, "merge-base", "--is-ancestor", x, tip).returncode != 0]
        if unknown:
            report["conflict"] = {"id": entry["id"], "reason": "exclude-unknown", "files": [], "unknown_excludes": unknown}
            return EXIT_STOPPED, report
    for entry, tip in tips:
        upstream_tip = None if "commit" in entry else upstream_tips[entry["component"]]
        plan = plan_commits(wt, entry, tip, upstream_tip)
        picks = plan["picks"]
        row: dict[str, Any] = {"id": entry["id"], "tip": tip, "commits": picks,
                               "already_present": not picks and not plan["excluded_upstream"],
                               "already_present_commits": plan["present"],
                               "already_present_by_trailer": plan["present_by_trailer"],
                               "excluded_upstream_commits": plan["excluded_upstream"],
                               "excluded_by_entry": plan["excluded_by_entry"],
                               "exclude_unused": plan["exclude_unused"]}
        report["applied"].append(row)
        if dry_run:
            continue
        for sha in picks:
            try:
                result = git(wt, "cherry-pick", "-x", sha, timeout=NETWORK_TIMEOUT)
                reason, message = "conflict", result.stderr
                failed = result.returncode != 0
            except ToolError as error:
                failed, reason, message = True, "cherry-pick-timeout", str(error)
            if failed:
                raw_files = git(wt, "diff", "--name-only", "--diff-filter=U").stdout
                files = [f for f in raw_files.split("\n") if f]
                state = abort_pick(wt)
                row["commits"] = picks[:picks.index(sha)]
                report["conflict"] = {"id": entry["id"], "reason": reason, "commit": sha,
                                      "files": sorted(scrub(f, 200) for f in files),
                                      "git_message_untrusted": scrub(message), **state}
                report["head"] = git_ok(wt, "rev-parse", "HEAD").strip()
                return EXIT_STOPPED, report
    report["head"] = git_ok(wt, "rev-parse", "HEAD").strip()
    return EXIT_OK, report


# --------------------------------------------------------------------------- mark

PICK_HEADER = re.compile(r"^[ \t]*\[\[pick\]\][ \t]*(?:#[^\r\n]*)?\r?\n?\Z")
ANY_HEADER = re.compile(r"^[ \t]*\[")


def _split_lines_keepends_lf(text: str) -> list[str]:
    """Split strictly on '\\n' (preserving terminators); U+2028/U+2029/\\r are not line breaks."""
    if not text:
        return []
    parts = text.split("\n")
    lines = [part + "\n" for part in parts[:-1]]
    if parts[-1]:
        lines.append(parts[-1])
    return lines


def _has_toml_key(line: str, key: str) -> bool:
    stripped = line.lstrip(" \t")
    if not stripped.startswith(key):
        return False
    return stripped[len(key):].lstrip(" \t").startswith("=")


def _entry_block(lines: list[str], pick_id: str) -> tuple[int, int]:
    id_re = re.compile(r'^[ \t]*id[ \t]*=[ \t]*"' + re.escape(pick_id) + r'"[ \t]*(?:#[^\r\n]*)?\Z')
    starts = [i for i, line in enumerate(lines) if PICK_HEADER.match(line)]
    for start in starts:
        end = start + 1
        while end < len(lines) and not ANY_HEADER.match(lines[end]):
            end += 1
        if any(id_re.match(line.rstrip("\r\n")) for line in lines[start:end]):
            return start, end
    raise RegistryError(f"no [[pick]] block with id {pick_id!r}")


def edit_status(text: str, pick_id: str, status: str, note: str | None, old_notes: str | None) -> str:
    lines = _split_lines_keepends_lf(text)  # split on \n only (U+2028 is not a line break in TOML)
    start, end = _entry_block(lines, pick_id)
    status_re = re.compile(r'^([ \t]*status[ \t]*=[ \t]*)"[^"\\\n]*"(.*)\Z', re.S)
    notes_re = re.compile(r'^([ \t]*notes[ \t]*=[ \t]*)"(?:[^"\\\n]|\\[^\n])*"(.*)\Z', re.S)
    status_at = next((i for i in range(start, end) if status_re.match(lines[i])), None)
    if status_at is None:
        raise RegistryError(f"{pick_id}: status must be a single-line basic string to be edited in place")
    lines[status_at] = status_re.sub(lambda m: f'{m.group(1)}"{status}"{m.group(2)}', lines[status_at], count=1)
    if note:
        combined = f"{old_notes} | {note}" if old_notes else note
        value = json.dumps(combined, ensure_ascii=False)
        notes_at = next((i for i in range(start, end) if notes_re.match(lines[i])), None)
        if notes_at is not None:
            lines[notes_at] = notes_re.sub(lambda m: f"{m.group(1)}{value}{m.group(2)}", lines[notes_at], count=1)
        else:
            newline = "\r\n" if lines[status_at].endswith("\r\n") else "\n"
            if not lines[status_at].endswith("\n"):
                lines[status_at] += newline
            lines.insert(status_at + 1, f"notes = {value}{newline}")
    return "".join(lines)


def atomic_write(path: Path, text: str) -> None:
    if type(text) is not str:
        raise RegistryError("atomic_write requires a string payload")
    payload = text.encode("utf-8")
    parent, name = _split_parent_name(path)
    dir_fd = _open_dir_fd(parent, create=False)
    tmp_name: str | None = None
    expected_dev: int | None = None
    expected_ino: int | None = None
    fd = -1
    replaced = False
    try:
        try:
            target_st = os.lstat(name, dir_fd=dir_fd)
        except FileNotFoundError:
            target_st = None
        if target_st is not None and not stat.S_ISREG(target_st.st_mode):
            err_no = errno.ELOOP if stat.S_ISLNK(target_st.st_mode) else errno.EINVAL
            raise OSError(err_no, f"refusing to overwrite non-regular file: {name}")
        for _ in range(32):
            candidate = f".{name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
            try:
                fd = os.open(candidate, _O_FILE_CREATE_FLAGS, 0o600, dir_fd=dir_fd)
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if fd < 0 or tmp_name is None:
            raise OSError(errno.EEXIST, "could not create unique temporary file")
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise OSError(errno.EINVAL, "temporary file is not a regular file")
        expected_dev = fst.st_dev
        expected_ino = fst.st_ino
        lst = os.lstat(tmp_name, dir_fd=dir_fd)
        if not stat.S_ISREG(lst.st_mode) or lst.st_dev != expected_dev or lst.st_ino != expected_ino:
            raise OSError(errno.EPERM, "temporary file identity mismatch")
        view = memoryview(payload)
        written = 0
        while written < len(view):
            try:
                count = os.write(fd, view[written:])
            except InterruptedError:
                continue
            written += count
        os.fchmod(fd, 0o600)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        lst_after = os.lstat(tmp_name, dir_fd=dir_fd)
        if not stat.S_ISREG(lst_after.st_mode) or lst_after.st_dev != expected_dev or lst_after.st_ino != expected_ino:
            raise OSError(errno.EPERM, "temporary file changed before replace")
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        _fsync_dir(dir_fd)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if not replaced and tmp_name is not None:
            try:
                _unlink_nofollow(dir_fd, tmp_name, expected_dev=expected_dev, expected_ino=expected_ino)
            except OSError:
                pass
        raise
    finally:
        os.close(dir_fd)


LANDED_IN_LINE = re.compile(r"^([ \t]*landed_in[ \t]*=[ \t]*)(\[[^\]\n]*\])(.*)\Z", re.S)


def edit_landed_in(text: str, pick_id: str, build: int | str) -> tuple[str, list[int | str]]:
    """Append `build` to the entry's single-line `landed_in` array (or add the line after `status`);
    returns the new text and the resulting list."""
    lines = _split_lines_keepends_lf(text)
    start, end = _entry_block(lines, pick_id)
    at = next((i for i in range(start, end) if _has_toml_key(lines[i], "landed_in")), None)
    if at is not None:
        match = LANDED_IN_LINE.match(lines[at])
        if not match:
            raise RegistryError(f"{pick_id}: landed_in must be a single-line array to be edited in place")
        current = tomllib.loads(f"landed_in = {match.group(2)}").get("landed_in")
        if type(current) is not list:
            raise RegistryError(f"{pick_id}: landed_in must be a list")
        build_key = (type(build), build)
        existing_keys = {(type(item), item) for item in current}
        merged = current if build_key in existing_keys else [*current, build]
        lines[at] = LANDED_IN_LINE.sub(lambda m: f"{m.group(1)}{json.dumps(merged)}{m.group(3)}", lines[at], count=1)
        return "".join(lines), merged
    status_at = next((i for i in range(start, end) if _has_toml_key(lines[i], "status")), None)
    if status_at is None:
        raise RegistryError(f"{pick_id}: no status line to add landed_in after")
    newline = "\r\n" if lines[status_at].endswith("\r\n") else "\n"
    if not lines[status_at].endswith("\n"):
        lines[status_at] += newline
    lines.insert(status_at + 1, f"landed_in = {json.dumps([build])}{newline}")
    return "".join(lines), [build]


def do_mark(registry: Path, forks: Path, pick_id: str, status: str, note: str | None,
            landed_in: str | None = None) -> dict[str, Any]:
    if type(pick_id) is not str:
        raise RegistryError("id must be a string")
    if type(status) is not str:
        raise RegistryError("status must be a string")
    if LANDED_RE.match(status):
        raise Refused(f"mark does not set {status!r}: it reads as history, apply skips it, and a pick that is still "
                      "wanted is dropped at the next rebase (2026-12-18). Keep it `--status carried` and record the "
                      "build with `--landed-in N|main`; use `upstreamed` or `dropped` when it no longer needs "
                      "carrying (a hand-edited audited_base is the only way to keep a landed status)")
    if not MARK_RE.match(status):
        raise RegistryError("status must be carried, upstreamed or dropped")
    if landed_in is not None and (type(landed_in) is not str or not LANDED_IN_ARG_RE.match(landed_in)):
        raise RegistryError("--landed-in must be a build number (from 1) or main")
    build: int | str | None = None if landed_in is None else (landed_in if landed_in == "main" else int(landed_in))
    if note is not None and (type(note) is not str or not note.strip() or has_bad_chars(note)):
        raise RegistryError("note must be one non-empty line without control characters")
    registry = Path(os.path.abspath(os.fspath(registry)))
    if os.path.islink(registry):
        raise Refused("refusing to edit a symlinked registry file")
    primary = is_primary_checkout(registry.parent)
    if primary is None:
        raise Refused("the registry is not inside a git work tree; edit it in a linked worktree or claimed CoW pasture")
    if not _workspace_write_allowed(registry.parent, primary=primary):
        if primary:
            raise Refused(
                "refusing to edit the registry in a primary checkout; "
                "use a linked worktree or a registered CoW pasture claimed by you"
            )
        raise Refused("registry workspace claim could not be verified for this caller")
    original = load_registry(registry, forks)
    current = next((e for e in original if e["id"] == pick_id), None)
    if current is None:
        raise RegistryError(f"no pick with id {pick_id!r}")
    try:
        text = _read_text_nofollow(registry)
    except (OSError, UnicodeError) as error:
        raise RegistryError(
            f"cannot read {_sanitize_diagnostic(str(registry))}: {type(error).__name__}: {_sanitize_diagnostic(str(error))}"
        ) from error
    new_text = edit_status(text, pick_id, status, note, current.get("notes"))
    merged: list[int | str] = []
    if build is not None:
        new_text, merged = edit_landed_in(new_text, pick_id, build)
    try:
        updated = validate_entries(tomllib.loads(new_text), component_ids(forks))
    except RegistryError:
        raise
    except ValueError as error:
        raise RegistryError(
            f"edited registry does not parse ({type(error).__name__}: {_sanitize_diagnostic(str(error))}); nothing written"
        ) from error
    expected = [dict(e) for e in original]
    for entry in expected:
        if entry["id"] == pick_id:
            entry["status"] = status
            if note:
                entry["notes"] = f"{entry['notes']} | {note}" if entry.get("notes") else note
            if build is not None:
                entry["landed_in"] = merged
    if updated != expected:
        raise RegistryError("edit would change more than the target entry's status/notes; aborted")
    try:
        atomic_write(registry, new_text)
    except (OSError, UnicodeError) as error:
        raise RegistryError(
            f"cannot write {_sanitize_diagnostic(str(registry))}: {type(error).__name__}: {_sanitize_diagnostic(str(error))}"
        ) from error
    return {"schema_version": SCHEMA_VERSION, "id": pick_id, "previous_status": current["status"],
            "status": status}


# --------------------------------------------------------------------------- check-upstream

def cache_root() -> Path:
    if "ADE_FORK_PICKS_CACHE" in os.environ:
        return _validate_env_abs_path("ADE_FORK_PICKS_CACHE", os.environ["ADE_FORK_PICKS_CACHE"])
    return _validated_home() / ".cache" / "ade-fork-picks"


def cache_clone(component: str, upstream_url: str) -> Path:
    """Bare blobless clone of the component's upstream, fetched to its default branch tip."""
    if type(component) is not str or not _COMPONENT_RE.match(component) or ".." in component:
        raise RegistryError(f"invalid component id: {_sanitize_diagnostic(str(component))}")
    _credential_free_https(upstream_url, "upstream")
    key = hashlib.sha256(upstream_url.encode("utf-8")).hexdigest()[:10]
    clone = cache_root() / f"{component}-{key}.git"
    try:
        exists_dir = _is_real_dir_nofollow(clone)
    except OSError as error:
        raise ToolError(f"invalid cache directory: {_sanitize_diagnostic(str(error))}") from error
    if not exists_dir:
        try:
            parent_fd = _open_dir_fd(clone.parent, create=True, create_mode=0o700)
            os.close(parent_fd)
        except OSError as error:
            raise ToolError(f"cannot create cache directory: {_sanitize_diagnostic(str(error))}") from error
        result = run(
            ["git", "-c", "http.followRedirects=false", "clone", "--bare", "--filter=blob:none",
             "--quiet", "--", upstream_url, str(clone)],
            timeout=NETWORK_TIMEOUT,
        )
        if result.returncode != 0:
            raise ToolError(
                f"clone of {_sanitize_diagnostic(upstream_url)} failed: {_sanitize_diagnostic(result.stderr.strip())[:300]}"
            )
    git_ok(clone, "-c", "http.followRedirects=false", "fetch", "--quiet", "--no-tags", "--",
           "origin", "+HEAD:refs/ade-upstream/head", timeout=NETWORK_TIMEOUT)
    return clone


def patch_ids(clone: Path, shas: list[str]) -> dict[str, str]:
    """Stable git patch-id per commit: sha -> patch-id."""
    if not shas:
        return {}
    diffs = git_ok(clone, "diff-tree", "--stdin", "-p", "--root", timeout=NETWORK_TIMEOUT,
                   stdin="\n".join(shas) + "\n")
    out = git_ok(clone, "patch-id", "--stable", stdin=diffs, timeout=NETWORK_TIMEOUT)
    result: dict[str, str] = {}
    for raw_line in out.split("\n"):
        line = raw_line.rstrip("\r")
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        pid, sha = parts[0], parts[1]
        result[sha] = pid
    return result


def check_pr(entry: dict[str, Any]) -> dict[str, str] | None:
    url = entry.get("upstream", "")
    if type(url) is not str or not PR_RE.match(url):
        return None
    _credential_free_https(url, "upstream")
    result = run(["gh", "pr", "view", url.rstrip("/"), "--json", "state,mergedAt"], timeout=120)
    if result.returncode != 0:
        raise ToolError(f"gh pr view failed: {_sanitize_diagnostic(result.stderr.strip())[:200]}")
    try:
        info = _safe_json_loads(result.stdout)
    except ValueError as error:
        raise ToolError("gh pr view returned non-JSON") from error
    if type(info) is not dict:
        raise ToolError("gh pr view returned non-object JSON")
    state = info.get("state")
    merged_at = info.get("mergedAt")
    if state is not None and type(state) is not str:
        raise ToolError("gh pr view returned invalid state")
    if merged_at is not None and type(merged_at) is not str:
        raise ToolError("gh pr view returned invalid mergedAt")
    if state == "MERGED" or (type(merged_at) is str and merged_at):
        return {
            "code": "upstream-pr-merged",
            "detail": f"{_sanitize_diagnostic(url)} merged at {_sanitize_diagnostic(str(merged_at))}",
        }
    return None


def check_patch(entry: dict[str, Any], upstream: str) -> dict[str, str] | None:
    clone = cache_clone(entry["component"], upstream)
    url = source_of(entry)
    sha = entry["commit"]
    if git(clone, "cat-file", "-e", f"{sha}^{{commit}}").returncode != 0:
        git_ok(clone, "-c", "http.followRedirects=false", "fetch", "--quiet", "--no-tags", "--",
               url, sha, timeout=NETWORK_TIMEOUT)
    head = "refs/ade-upstream/head"
    if git(clone, "merge-base", "--is-ancestor", sha, head).returncode == 0:
        return {"code": "commit-in-upstream", "detail": f"{sha} is reachable from the upstream default branch"}
    if len(git_ok(clone, "rev-list", "--parents", "-n", "1", sha).split()) > 2:
        raise ToolError("pick commit is a merge commit; patch-id comparison unsupported")
    mine = patch_ids(clone, [sha]).get(sha)
    if not mine:
        raise ToolError("pick commit has an empty diff")
    paths = [p for p in git_ok(clone, "diff-tree", "--no-commit-id", "--name-only", "-r", "--root", sha).split("\n") if p]
    if git(clone, "merge-base", sha, head).returncode != 0:
        raise ToolError("pick commit shares no history with the upstream default branch")
    candidates = git_ok(clone, "rev-list", "--no-merges", "--max-count=5000", f"{sha}..{head}", "--", *paths,
                        timeout=NETWORK_TIMEOUT).split()
    for up_sha, pid in patch_ids(clone, candidates).items():
        if pid == mine:
            return {"code": "equivalent-patch-upstream",
                    "detail": f"upstream commit {up_sha} has the same patch-id as {sha}"}
    return None


def do_check_upstream(registry: Path, forks: Path, component: str | None) -> tuple[int, dict[str, Any]]:
    loaded = load_registry(registry, forks)
    entries = [e for e in loaded if e["status"] in ACTIVE and (component is None or e["component"] == component)]
    upstreams = {row["id"]: row["upstream"] for row in _forks_rows(forks)}
    candidates: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = [{"id": p["id"], "check": "registry", "error": p["error"]}
                                    for p in landed_problems(loaded)]
    for entry in entries:
        reasons: list[dict[str, str]] = []
        try:
            reason = check_pr(entry)
            if reason:
                reasons.append(reason)
        except ToolError as error:
            errors.append({"id": entry["id"], "check": "pr", "error": _sanitize_diagnostic(str(error))})
        if "commit" in entry:
            try:
                reason = check_patch(entry, upstreams[entry["component"]])
                if reason:
                    reasons.append(reason)
            except ToolError as error:
                errors.append({"id": entry["id"], "check": "patch", "error": _sanitize_diagnostic(str(error))})
        if reasons:
            candidates.append({"id": entry["id"], "component": entry["component"], "reasons": reasons})
    report = {"schema_version": SCHEMA_VERSION, "checked": [e["id"] for e in entries],
              "candidates": candidates, "errors": errors}
    code = EXIT_ERROR if errors else (EXIT_CANDIDATES if candidates else EXIT_OK)
    return code, report


# --------------------------------------------------------------------------- CLI

def emit(payload: Any, as_json: bool, text: str) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True) if as_json else text)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ade-fork-picks", description=__doc__.split("\n\n")[0])
    parser.add_argument("--registry", type=Path, default=REGISTRY_PATH, help="registry file (tests)")
    parser.add_argument("--forks", type=Path, default=FORKS_PATH, help="forks policy file (tests)")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("list", help="list registry entries (default: queued and carried)")
    p.add_argument("--component")
    p.add_argument("--target")
    p.add_argument("--status", default=None,
                   help="queued, carried, landed, landed:N|main, upstreamed, dropped or all")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("apply", help="cherry-pick queued and carried entries for a target onto a linked worktree or claimed CoW pasture")
    p.add_argument("--target", required=True)
    p.add_argument("--workspace", required=True, type=Path)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--include-trial", action="store_true", help="also apply trial_required entries")
    p.add_argument("--include-held", action="store_true", help="also apply entries with a hold reason")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("mark", help="set an entry's status (edit the registry in a linked worktree or claimed CoW pasture)")
    p.add_argument("id")
    p.add_argument("--status", required=True, help="carried, upstreamed or dropped (landed:N is refused: use --landed-in)")
    p.add_argument("--note")
    p.add_argument("--landed-in", metavar="N|main",
                   help="also record a fork build number (or main) in the entry's landed_in history")
    p = sub.add_parser("check", help="validate the registry; exit 2 on any invalid entry or unaudited landed:N status")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("check-upstream", help="report queued and carried entries upstream already carries")
    p.add_argument("--component")
    p.add_argument("--json", action="store_true")
    return parser


def list_line(row: dict[str, Any]) -> str:
    flags = ("  [placeholder (no source yet)]" if is_placeholder(row) else "") \
        + ("  [trial required]" if row["trial_required"] else "") \
        + (f"  [hold: {_sanitize_diagnostic(row['hold'])}]" if row.get("hold") else "")
    return (
        f"{row['id']}  {row['component']}  {','.join(row['targets'])}  "
        f"{row['status']}{flags}  {_sanitize_diagnostic(row['intent'])}"
    )


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "list":
            loaded = load_registry(args.registry, args.forks)
            rows = [public(e) for e in apply_order(loaded)
                    if (not args.component or e["component"] == args.component)
                    and (not args.target or target_matches(e, args.target))
                    and status_matches(e["status"], args.status)]
            problems = landed_problems(loaded)  # registry-wide, whatever the filters
            emit({"schema_version": SCHEMA_VERSION, "picks": rows, "errors": problems}, args.json,
                 "\n".join(map(list_line, rows)) or "(no matching picks)")
            for problem in problems:
                print(
                    f"ade-fork-picks: ERROR {_sanitize_diagnostic(problem['id'])}: "
                    f"{_sanitize_diagnostic(problem['error'])}",
                    file=sys.stderr,
                )
            return EXIT_ERROR if problems else EXIT_OK
        if args.cmd == "check":
            loaded = load_registry(args.registry, args.forks)
            problems = landed_problems(loaded)
            emit({"schema_version": SCHEMA_VERSION, "checked": len(loaded), "errors": problems}, args.json,
                 f"{len(loaded)} entries ok" if not problems else
                 "\n".join(f"ERROR {_sanitize_diagnostic(p['id'])}: {_sanitize_diagnostic(p['error'])}" for p in problems))
            return EXIT_ERROR if problems else EXIT_OK
        if args.cmd == "apply":
            code, report = do_apply(args.registry, args.forks, args.target, args.workspace.resolve(),
                                    args.dry_run, args.include_trial, args.include_held)
            verb = "would apply" if args.dry_run else "applied"
            lines = [f"{verb} {r['id']}: {len(r['commits'])} commit(s)"
                     + (f" (already-present: {len(r['already_present_commits'])})" if r["already_present_commits"] else "")
                     + (f" (EXCLUDED upstream: {len(r['excluded_upstream_commits'])}; the workspace may need a rebase onto"
                        " newer upstream)" if r["excluded_upstream_commits"] else "")
                     + (" (LARGE plan: check this source's base)" if len(r["commits"]) > LARGE_PLAN else "")
                     + "".join(f"; EXCLUDED by entry {x['commit'][:9]} ({_sanitize_diagnostic(x['subject'])})" for x in r["excluded_by_entry"])
                     + (f"; exclude not needed (already present or excluded upstream): "
                        f"{', '.join(c[:9] for c in r['exclude_unused'])}" if r["exclude_unused"] else "")
                     for r in report["applied"]]
            lines += [f"skipped {s['id']} ({s['why']}{': ' + _sanitize_diagnostic(s['hold']) if s.get('hold') else ''})"
                      for s in report["skipped"]]
            if report["conflict"]:
                c = report["conflict"]
                lines.append(f"STOPPED {c['reason']} in {c['id']}: "
                             + (("not in the source's history: " + ", ".join(c["unknown_excludes"])
                                 + " (fix the entry's exclude list; nothing was applied)") if c.get("unknown_excludes") else "")
                             + ("" if c.get("unknown_excludes") else
                                ", ".join(c["files"]) or (f"git said (untrusted): {c['git_message_untrusted']}" if c.get("git_message_untrusted") else "") or f"head is {c.get('actual_head')}"))
            lines.append(f"HEAD {report['head']}")
            emit(report, args.json, "\n".join(lines))
            return code
        if args.cmd == "mark":
            result = do_mark(args.registry, args.forks, args.id, args.status, args.note, args.landed_in)
            print(f"{result['id']}: {result['previous_status']} -> {result['status']}"
                  + (f" (landed_in +{args.landed_in})" if args.landed_in else ""))
            return EXIT_OK
        code, report = do_check_upstream(args.registry, args.forks, args.component)
        text = "\n".join([f"drop candidate {c['id']}: " + "; ".join(_sanitize_diagnostic(r["detail"]) for r in c["reasons"])
                          for c in report["candidates"]]
                         + [f"error {e['id']} ({e['check']}): {_sanitize_diagnostic(e['error'])}" for e in report["errors"]]) \
            or "no drop candidates"
        emit(report, args.json, text)
        return code
    except Refused as error:
        print(f"ade-fork-picks: refused: {_sanitize_diagnostic(str(error))}", file=sys.stderr)
        return EXIT_REFUSED
    except (RegistryError, ToolError) as error:
        print(f"ade-fork-picks: error: {_sanitize_diagnostic(str(error))}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
