"""Phase 1B remote worker launch & archive orchestration for bin/ade-worker-run.

Implements docs/fleet-load-distribution.md §V.B and §VIII:
- Brief local-path preflight (auto-pins to local when brief references existing local-only
  files/dirs outside the clean repo checkout, unless --force-remote is passed).
- Git clean-tree + remote push verification (`origin` + `branch.<name>.pushRemote` /
  `remote.pushDefault` / `bgoffload.remote`, checked via `git ls-remote`).
- Shared frontier ledger remote claim handshake (`origin_server_id`, `target_server_id`,
  `--remote-frontier-claim-token` verified on target).
- Target-side `load-watch admit --wait 0 --max-agents --json` reservation with `finally` release.
- Target-side `ade-remote-worktree` provisioning + target-side `ade-worker-run --brief-file -`
  (so target owns `Footer values:`, `STATUS: working`, and `NO-REPORT` receipt).
- Local `<localDonePath>.remote.json` sidecar write (mode 0600) + detached `ade-remote-sync`
  watcher for non-enrolled leads.
- Remote `archive-window --target-host` delegation with `shlex.join` SSH quoting.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
import ipaddress
import json
import math
import os
import platform
import re
import shlex
import socket
import stat
import subprocess
import sys
import unicodedata
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import unquote

_PATH_TOKEN_RE = re.compile(r"(?P<p>(?:/|~/|\$HOME/)[\w.@+~/-]+)")
_HOST_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}\Z")
_LOCAL_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_SAFE_REMOTE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,120}\Z")
_SAFE_USER_RE = re.compile(r"^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}\Z")
_SAFE_ZONE_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}\Z")
_SAFE_BIN_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}\Z")
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
_HEX_SHA_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?\Z")
_C1_INTRO_RE = re.compile(r"[\x90\x98\x9b\x9d-\x9f]")
_BEARER_OR_BASIC_RE = re.compile(r"\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
_INLINE_AUTH_HEADER_RE = re.compile(r"(?i)\b(authorization|proxy-authorization)\s*:\s*[^\r\n]+")
_INLINE_SECRET_KV_RE = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token)\s*([=:])\s*[^\s,;\"']+"
)
_HIGH_RISK_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16})(?![A-Za-z0-9_-])"
)
_JSON_WS_RE = re.compile(r"[ \t\r\n]+")
_TOML_HWS_RE = re.compile(r"[ \t\r]+")
_HOST_LABEL_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")

_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_MACOS_OS_ALIAS_NAMES = frozenset({"var", "tmp", "etc"})
_SCHEME_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+.-")
_URL_STOP_CHARS = frozenset(" \t\r\n\f\v,;\"'`<>(){}|\\^")
_URL_TRIM_CHARS = frozenset(".,;:!?)")
_IPV6_HOST_CHARS = frozenset("0123456789abcdefABCDEF:.")
_SENSITIVE_FRAG_WORDS = ("token", "secret", "auth", "code", "pass", "key", "sig")
_SECRET_QUERY_KEYS = frozenset({
    "access_token",
    "api_key",
    "apikey",
    "auth",
    "auth_token",
    "authorization",
    "bearer",
    "client_secret",
    "code",
    "credential",
    "id_token",
    "jwt",
    "key",
    "oauth_token",
    "pass",
    "passwd",
    "password",
    "private_token",
    "refresh_token",
    "secret",
    "session",
    "session_id",
    "sig",
    "signature",
    "token",
})

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_DIR_OPEN_FLAGS = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC

_MAX_SCRUB_INPUT_CHARS = 65_536
_MAX_JSON_BYTES = 256 * 1024
_MAX_JSON_WRITE_BYTES = 1 * 1024 * 1024
_MAX_TOML_BYTES = 2 * 1024 * 1024
_MAX_JSON_DEPTH = 32
_MAX_JSON_NODES = 10_000
_MAX_INT_DIGITS = 4300
_MAX_FLOAT_TOKEN_LEN = _MAX_INT_DIGITS + 64
_MAX_SPAWNED_MS = 9_999_999_999_999

# Standard system / toolchain prefixes that are NOT local-only user inputs.
_SYSTEM_PREFIXES = (
    "/usr/",
    "/bin/",
    "/sbin/",
    "/opt/homebrew/",
    "/nix/",
    "/etc/",
    "/dev/",
    "/System/",
    "/Library/",
)


def _has_forbidden_chars(text: str, *, allow_c0_newlines: bool = False) -> bool:
    """Return True if `text` contains NUL or Unicode Cc/Cf/Cs/Zl/Zp characters."""
    for ch in text:
        if ch == "\x00":
            return True
        if allow_c0_newlines and ch in ("\n", "\t"):
            continue
        if unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            return True
    return False


def _has_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _strip_ansi_linear(text: str) -> str:
    """Strip 7-bit ESC/CSI/OSC/DCS/SOS/PM/APC and 8-bit C1 sequences in guaranteed O(N) time."""
    if "\x1b" not in text and not _C1_INTRO_RE.search(text):
        return text

    out: list[str] = []
    n = len(text)
    i = 0
    # Cached forward search positions prevent O(N^2) rescanning on repeated terminators.
    next_st = -2
    next_bel = -2
    next_c1_st = -2

    while i < n:
        esc = text.find("\x1b", i)
        if esc == -1:
            out.append(text[i:])
            break
        if esc > i:
            out.append(text[i:esc])
        if esc + 1 >= n:
            break
        nxt = text[esc + 1]
        nxt_ord = ord(nxt)
        if nxt == "[":
            # CSI: parameter/intermediate bytes 0x20..0x3F followed by final byte 0x40..0x7E.
            j = esc + 2
            while j < n and 0x20 <= ord(text[j]) <= 0x3F:
                j += 1
            if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                j += 1
            i = j
        elif nxt in ("]", "P", "X", "^", "_"):
            # Multiline OSC/DCS/SOS/PM/APC terminated by ST (\x1b\\ or \x9c), or BEL (\x07) for OSC.
            j = esc + 2
            if next_st != -1 and next_st < j:
                next_st = text.find("\x1b\\", j)
            if next_c1_st != -1 and next_c1_st < j:
                next_c1_st = text.find("\x9c", j)
            cands: list[tuple[int, int]] = []
            if next_st >= 0:
                cands.append((next_st, 2))
            if next_c1_st >= 0:
                cands.append((next_c1_st, 1))
            if nxt == "]":
                if next_bel != -1 and next_bel < j:
                    next_bel = text.find("\x07", j)
                if next_bel >= 0:
                    cands.append((next_bel, 1))
            if not cands:
                i = n
            else:
                end_pos, end_len = min(cands)
                i = end_pos + end_len
        elif 0x20 <= nxt_ord <= 0x2E:
            # ECMA-48 nF escape sequence (intermediates 0x20..0x2F, optional final 0x30..0x7E).
            # Exclude leading '/' (0x2F) so bare ESC before a Unix path preserves '/path'.
            j = esc + 2
            while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                j += 1
            if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                j += 1
            i = j
        elif 0x30 <= nxt_ord <= 0x7E:
            i = esc + 2
        else:
            i = esc + 1

    cleaned = "".join(out)
    if not _C1_INTRO_RE.search(cleaned):
        return cleaned

    out2: list[str] = []
    n2 = len(cleaned)
    i = 0
    next_st = -2
    next_c1_st = -2
    next_bel = -2
    while i < n2:
        m = _C1_INTRO_RE.search(cleaned, i)
        if m is None:
            out2.append(cleaned[i:])
            break
        pos = m.start()
        if pos > i:
            out2.append(cleaned[i:pos])
        intro = cleaned[pos]
        if intro == "\x9b":
            j = pos + 1
            while j < n2 and 0x20 <= ord(cleaned[j]) <= 0x3F:
                j += 1
            if j < n2 and 0x40 <= ord(cleaned[j]) <= 0x7E:
                j += 1
            i = j
        else:
            j = pos + 1
            if next_st != -1 and next_st < j:
                next_st = cleaned.find("\x1b\\", j)
            if next_c1_st != -1 and next_c1_st < j:
                next_c1_st = cleaned.find("\x9c", j)
            cands = []
            if next_st >= 0:
                cands.append((next_st, 2))
            if next_c1_st >= 0:
                cands.append((next_c1_st, 1))
            if intro == "\x9d":
                if next_bel != -1 and next_bel < j:
                    next_bel = cleaned.find("\x07", j)
                if next_bel >= 0:
                    cands.append((next_bel, 1))
            if not cands:
                i = n2
            else:
                end_pos, end_len = min(cands)
                i = end_pos + end_len
    return "".join(out2)


def _is_valid_port(port: str) -> bool:
    return (
        bool(port)
        and port.isascii()
        and port.isdigit()
        and not port.startswith("0")
        and len(port) <= 5
        and 1 <= int(port) <= 65535
    )


def _parse_host_port(seg: str) -> tuple[bool, bool]:
    """Return ``(is_clean_host, has_port)`` for an authority candidate."""
    if not seg:
        return False, False
    if seg.startswith("["):
        close = seg.find("]")
        if close == -1:
            return False, False
        ipv6 = seg[1:close]
        if (
            not ipv6
            or ":" not in ipv6
            or "..." in ipv6
            or not all(ch in _IPV6_HOST_CHARS for ch in ipv6)
        ):
            return False, False
        rest = seg[close + 1 :]
        if not rest:
            return True, False
        if rest.startswith(":") and _is_valid_port(rest[1:]):
            return True, True
        return False, False
    if seg.count(":") > 1:
        return False, False
    if ":" in seg:
        host, port = seg.split(":", 1)
        if not _is_valid_port(port):
            return False, True
        has_port = True
    else:
        host = seg
        has_port = False
    if not host or not host.isascii() or ".." in host:
        return False, has_port
    labels = host.split(".")
    if not all(_HOST_LABEL_RE.fullmatch(label) for label in labels):
        return False, has_port
    if len(labels) > 1 or has_port or host.casefold() == "localhost":
        return True, has_port
    return False, False


def _looks_like_host(seg: str) -> bool:
    return bool(seg) and (
        "." in seg or ":" in seg or seg.startswith("[") or seg.casefold() == "localhost"
    )


def _decode_twice(raw: str) -> str:
    norm = raw
    for _ in range(2):
        decoded = unquote(norm)
        if decoded == norm:
            break
        norm = decoded
    return norm


def _has_secret_query_key(query: str) -> bool:
    if not query or "=" not in query:
        return False
    for part in query.split("&"):
        if "=" not in part:
            continue
        raw_key, _eq, _val = part.partition("=")
        norm = _decode_twice(raw_key).strip().casefold().replace("-", "_")
        if norm in _SECRET_QUERY_KEYS:
            return True
    return False


def _scrub_query_and_fragment(qf_part: str) -> str:
    if not qf_part:
        return qf_part
    segments = qf_part.split("#")
    first = segments[0]
    if first.startswith("?"):
        segments[0] = "?[REDACTED]"
    for idx in range(1, len(segments)):
        frag = segments[idx]
        if not frag:
            continue
        q_idx = frag.find("?")
        if (
            (q_idx != -1 and _has_secret_query_key(frag[q_idx + 1 :]))
            or _has_secret_query_key(frag)
            or "=" in frag
            or any(w in _decode_twice(frag).casefold() for w in _SENSITIVE_FRAG_WORDS)
        ):
            segments[idx] = "[REDACTED]"
    return "#".join(segments)


def _advance_userinfo_at(before_qf: str, cur_at: int) -> int:
    while True:
        next_at = before_qf.find("@", cur_at + 1)
        if next_at == -1:
            return cur_at
        if before_qf[next_at - 1] == "/":
            slash_pos = before_qf.find("/", cur_at + 1)
            cur_host = before_qf[cur_at + 1 :] if slash_pos == -1 else before_qf[cur_at + 1 : slash_pos]
            is_clean, _has_port = _parse_host_port(cur_host)
            after_end = before_qf.find("/", next_at + 1)
            after_seg = before_qf[next_at + 1 :] if after_end == -1 else before_qf[next_at + 1 : after_end]
            if is_clean and not _looks_like_host(after_seg):
                return cur_at
        cur_at = next_at


def _scrub_url_segment(
    scheme: str,
    rest: str,
    *,
    inherit_query: bool = False,
    truncated: bool = False,
) -> str:
    q_idx = rest.find("?")
    h_idx = rest.find("#")
    if q_idx == -1 and h_idx == -1:
        before_qf = rest
        qf_part = ""
    elif q_idx == -1:
        before_qf = rest[:h_idx]
        qf_part = rest[h_idx:]
    elif h_idx == -1:
        before_qf = rest[:q_idx]
        qf_part = rest[q_idx:]
    else:
        cut = q_idx if q_idx < h_idx else h_idx
        before_qf = rest[:cut]
        qf_part = rest[cut:]

    inherited_q = ""
    if inherit_query:
        amp_idx = before_qf.find("&")
        if amp_idx != -1:
            inherited_q = "&[REDACTED]"
            before_qf = before_qf[:amp_idx]

    at_idx = before_qf.find("@")
    if at_idx == -1:
        if truncated and not qf_part and not inherited_q:
            return f"{scheme}://[REDACTED]"
        return f"{scheme}://{before_qf}{inherited_q}{_scrub_query_and_fragment(qf_part)}"

    slash_idx = before_qf.find("/")
    if slash_idx == -1 or at_idx < slash_idx:
        redacted_at = _advance_userinfo_at(before_qf, at_idx)
        cleaned_before = "[REDACTED]" + before_qf[redacted_at:]
    else:
        first_seg = before_qf[:slash_idx]
        is_clean, has_port = _parse_host_port(first_seg)
        after_end = before_qf.find("/", at_idx + 1)
        after_seg = before_qf[at_idx + 1 :] if after_end == -1 else before_qf[at_idx + 1 : after_end]
        host_after_at = _looks_like_host(after_seg)
        if not is_clean:
            redact = True
        elif before_qf[at_idx - 1] != "/":
            redact = host_after_at
        else:
            redact = has_port and host_after_at
        if redact:
            redacted_at = _advance_userinfo_at(before_qf, at_idx)
            cleaned_before = "[REDACTED]" + before_qf[redacted_at:]
        else:
            cleaned_before = before_qf
    return f"{scheme}://{cleaned_before}{inherited_q}{_scrub_query_and_fragment(qf_part)}"


def _find_scheme_start(text: str, sep: int, lower_bound: int) -> int:
    start = sep
    while start > lower_bound and text[start - 1] in _SCHEME_CHARS:
        start -= 1
    while start < sep and not (text[start].isascii() and text[start].isalpha()):
        start += 1
    return start


def _scrub_urls_linear(text: str, *, truncated_at_end: bool = False) -> str:
    """Redact RFC userinfo, slash-bearing passwords, nested URLs, queries, and sensitive fragments in O(N) time."""
    if "://" not in text:
        return text
    out: list[str] = []
    n = len(text)
    pos = 0
    while pos < n:
        sep = text.find("://", pos)
        if sep == -1:
            out.append(text[pos:])
            break
        scheme_start = _find_scheme_start(text, sep, pos)
        if scheme_start >= sep:
            out.append(text[pos : sep + 3])
            pos = sep + 3
            continue
        out.append(text[pos:scheme_start])
        chunk_end = sep + 3
        while chunk_end < n and text[chunk_end] not in _URL_STOP_CHARS and not text[chunk_end].isspace():
            chunk_end += 1
        raw_end = chunk_end
        while raw_end > sep + 3 and text[raw_end - 1] in _URL_TRIM_CHARS:
            raw_end -= 1

        # Collect nested "://" occurrences within this contiguous URL token in one linear pass.
        entries: list[tuple[int, int]] = [(scheme_start, sep)]
        scan = sep + 3
        while scan < raw_end:
            nested_sep = text.find("://", scan, raw_end)
            if nested_sep == -1:
                break
            prev_sep = entries[-1][1]
            nested_start = _find_scheme_start(text, nested_sep, prev_sep + 3)
            if nested_start < nested_sep and nested_start > prev_sep + 3:
                between = text[prev_sep + 3 : nested_start]
                prev_char = text[nested_start - 1]
                if prev_char != ":" or any(ch in between for ch in "/?#&=@"):
                    entries.append((nested_start, nested_sep))
            scan = nested_sep + 3

        inherit_query = False
        last_index = len(entries) - 1
        for idx, (s_start, s_sep) in enumerate(entries):
            scheme = text[s_start:s_sep]
            rest_end = entries[idx + 1][0] if idx < last_index else raw_end
            rest = text[s_sep + 3 : rest_end]
            is_tail_truncated = truncated_at_end and idx == last_index and chunk_end == n
            out.append(
                _scrub_url_segment(
                    scheme,
                    rest,
                    inherit_query=inherit_query,
                    truncated=is_tail_truncated,
                )
            )
            if "?" in rest:
                last_q = rest.rfind("?")
                last_h = rest.rfind("#")
                inherit_query = last_q > last_h
        pos = raw_end
    return "".join(out)


def _scrub_pem_linear(text: str) -> str:
    """Redact PEM private/secret blocks in O(N) time without backtracking."""
    marker = "-----BEGIN "
    if marker not in text:
        return text
    out: list[str] = []
    n = len(text)
    pos = 0
    while pos < n:
        start = text.find(marker, pos)
        if start == -1:
            out.append(text[pos:])
            break
        out.append(text[pos:start])
        end_hdr = text.find("-----END ", start + len(marker))
        if end_hdr == -1:
            out.append("[REDACTED:private-key]")
            break
        end_tail = text.find("-----", end_hdr + 9)
        if end_tail == -1:
            out.append("[REDACTED:private-key]")
            break
        out.append("[REDACTED:private-key]")
        pos = end_tail + 5
    return "".join(out)


def _scrub_text(text: Any, *, limit: int | None = None, keep_newlines: bool = False) -> str:
    """Bounded O(N) sanitizer stripping ANSI/DCS/OSC/controls, URL userinfo/query, PEM, and secret tokens."""
    if limit is not None and type(limit) is not int:
        raise ValueError("invalid limit: expected int or None")
    raw = text if type(text) is str else str(text)
    truncated = len(raw) > _MAX_SCRUB_INPUT_CHARS
    s = raw[:_MAX_SCRUB_INPUT_CHARS] if truncated else raw
    s = _strip_ansi_linear(s)
    s = s.replace("\r\n", "\n").replace("\r", " ")
    s = "".join(
        ch
        for ch in s
        if ch in ("\n", "\t") or unicodedata.category(ch) not in _FORBIDDEN_UNICODE_CATEGORIES
    )
    s = _scrub_pem_linear(s)
    s = _scrub_urls_linear(s, truncated_at_end=truncated)
    s = _INLINE_AUTH_HEADER_RE.sub(lambda m: f"{m.group(1)}: [REDACTED]", s)
    s = _BEARER_OR_BASIC_RE.sub(lambda m: f"{m.group(1)} [REDACTED]", s)
    s = _HIGH_RISK_TOKEN_RE.sub("[REDACTED:token]", s)
    s = _INLINE_SECRET_KV_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", s)
    if not keep_newlines:
        s = s.replace("\n", " ").replace("\t", " ")
    if truncated:
        s = f"{s}...[truncated]"
    if limit is not None and limit >= 0 and len(s) > limit:
        return s[:limit]
    return s


def _validate_timeout(timeout: Any, *, label: str = "timeout") -> float:
    if type(timeout) not in (int, float):
        raise ValueError(f"invalid {label}: expected positive finite number")
    try:
        val = float(timeout)
    except (OverflowError, ValueError, TypeError) as exc:
        raise ValueError(f"invalid {label}: expected positive finite number") from exc
    if not math.isfinite(val) or val <= 0.0:
        raise ValueError(f"invalid {label}: expected positive finite number")
    return val


def _validate_home_str(raw: object, *, label: str = "HOME") -> Path:
    if type(raw) is not str:
        raise ValueError(f"invalid {label}: expected string")
    if not raw or not raw.strip() or raw != raw.strip():
        raise ValueError(f"invalid {label}: empty or leading/trailing whitespace")
    if raw.startswith("~"):
        raise ValueError(f"invalid {label}: unexpanded '~' is not allowed")
    if _has_forbidden_chars(raw):
        raise ValueError(f"invalid {label}: contains forbidden control/format characters")
    if not os.path.isabs(raw):
        raise ValueError(f"invalid {label}: must be an absolute path")
    if ".." in Path(raw).parts:
        raise ValueError(f"invalid {label}: '..' traversal is not allowed")
    return Path(raw)


def _validated_home(env: Mapping[str, Any] | None = None) -> Path:
    """Return validated HOME path; fall back to validated Path.home() strictly when 'HOME' is absent."""
    environ = os.environ if env is None else env
    if "HOME" in environ:
        return _validate_home_str(environ["HOME"], label="HOME")
    try:
        fallback = Path.home()
    except (RuntimeError, OSError, KeyError) as exc:
        raise ValueError(f"cannot determine HOME directory: {_scrub_text(str(exc), limit=200)}") from exc
    return _validate_home_str(str(fallback), label="HOME")


def _validate_cli_value(
    value: Any,
    *,
    label: str,
    allow_spaces: bool = False,
    reject_traversal: bool = False,
) -> str:
    if type(value) is not str or not value:
        raise ValueError(f"invalid {label}: expected non-empty string")
    if value.startswith("-"):
        raise ValueError(f"invalid {label}: must not start with '-'")
    if _has_forbidden_chars(value):
        raise ValueError(f"invalid {label}: contains forbidden control/format characters")
    if allow_spaces:
        if value != value.strip():
            raise ValueError(f"invalid {label}: leading/trailing whitespace is not allowed")
    elif any(ch.isspace() for ch in value):
        raise ValueError(f"invalid {label}: whitespace is not allowed")
    if reject_traversal and ".." in Path(value).parts:
        raise ValueError(f"invalid {label}: '..' traversal is not allowed")
    return value


def _validate_remote_path(value: Any, *, label: str) -> str:
    s = _validate_cli_value(value, label=label, allow_spaces=True, reject_traversal=True)
    if not (s.startswith("/") or s.startswith("~/")):
        raise ValueError(f"invalid {label}: must be absolute or start with '~/'")
    if s == "~/":
        raise ValueError(f"invalid {label}: empty path after '~/'")
    return s


def _validate_safe_remote_name(name: Any) -> bool:
    if type(name) is not str or not _SAFE_REMOTE_NAME_RE.fullmatch(name):
        return False
    if ".." in name or "//" in name or name.startswith("/") or name.endswith("/") or name.endswith(".lock"):
        return False
    return True


def _validate_ssh_target(ssh_target: Any) -> str:
    if type(ssh_target) is not str or not ssh_target or len(ssh_target) > 320:
        raise ValueError(f"invalid ssh_target: {_scrub_text(ssh_target, limit=120)!r}")
    if ssh_target.startswith("-"):
        raise ValueError(f"invalid ssh_target: {_scrub_text(ssh_target, limit=120)!r}")
    if _has_forbidden_chars(ssh_target) or any(ch.isspace() for ch in ssh_target):
        raise ValueError(f"invalid ssh_target: {_scrub_text(ssh_target, limit=120)!r}")
    if ssh_target.count("@") > 1:
        raise ValueError(f"invalid ssh_target: {_scrub_text(ssh_target, limit=120)!r}")

    if "@" in ssh_target:
        user, host = ssh_target.split("@", 1)
        if not user or not host or user.startswith("-") or user in (".", "..") or not _SAFE_USER_RE.fullmatch(user):
            raise ValueError(f"invalid ssh_target user: {_scrub_text(ssh_target, limit=120)!r}")
    else:
        host = ssh_target

    if not host or host.startswith("-"):
        raise ValueError(f"invalid ssh_target host: {_scrub_text(ssh_target, limit=120)!r}")

    if host.startswith("["):
        if not host.endswith("]"):
            raise ValueError(f"invalid bracketed IPv6 ssh_target: {_scrub_text(ssh_target, limit=120)!r}")
        inner = host[1:-1]
        if not inner:
            raise ValueError(f"invalid bracketed IPv6 ssh_target: {_scrub_text(ssh_target, limit=120)!r}")
        if "%" in inner:
            addr, zone = inner.split("%", 1)
            if not zone or zone.startswith("-") or not _SAFE_ZONE_RE.fullmatch(zone):
                raise ValueError(f"invalid IPv6 zone in ssh_target: {_scrub_text(ssh_target, limit=120)!r}")
        else:
            addr = inner
        try:
            ipaddress.IPv6Address(addr)
        except ValueError as exc:
            raise ValueError(f"invalid bracketed IPv6 ssh_target: {_scrub_text(ssh_target, limit=120)!r}") from exc
        return ssh_target

    if ":" in host:
        if "%" in host:
            addr, zone = host.split("%", 1)
            if not zone or zone.startswith("-") or not _SAFE_ZONE_RE.fullmatch(zone):
                raise ValueError(f"invalid IPv6 zone in ssh_target: {_scrub_text(ssh_target, limit=120)!r}")
        else:
            addr = host
        try:
            ipaddress.IPv6Address(addr)
        except ValueError as exc:
            raise ValueError(f"invalid IPv6 ssh_target: {_scrub_text(ssh_target, limit=120)!r}") from exc
        return ssh_target

    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z", host):
        raise ValueError(f"invalid ssh_target host: {_scrub_text(ssh_target, limit=120)!r}")
    return ssh_target


def _close_fd_quietly(fd: int) -> None:
    if fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass


def _open_dir_nofollow(
    path: Path,
    *,
    create: bool = False,
    mode: int = 0o700,
    allow_missing: bool = False,
    label: str = "directory",
) -> int | None:
    """Walk directory components from '/' via dir_fd + O_NOFOLLOW|O_DIRECTORY.

    On macOS (`sys.platform == "darwin"`) and `idx == 0`, allows only root-owned
    `/var`, `/tmp`, `/etc` symlinks pointing to `private/<part>` or `/private/<part>`,
    verifying `S_ISDIR` and `st_uid == 0` on both the opened `/private` and target fds.
    """
    raw = str(path)
    if not raw or _has_forbidden_chars(raw):
        raise RuntimeError(f"invalid {label} path")
    raw_path = Path(raw)
    if ".." in raw_path.parts:
        raise RuntimeError(f"refusing {label} containing '..' traversal")
    abs_p = Path(os.path.abspath(raw))
    if ".." in abs_p.parts:
        raise RuntimeError(f"refusing {label} containing '..' traversal")
    parts = abs_p.parts[1:]
    try:
        cur_fd = os.open("/", _DIR_OPEN_FLAGS)
    except OSError as exc:
        raise RuntimeError(f"cannot open root directory: {_scrub_text(exc.strerror or str(exc))}") from exc

    try:
        for idx, part in enumerate(parts):
            if part in ("", ".", ".."):
                raise RuntimeError(f"unsafe {label} path component: {part!r}")
            nxt = -1
            try:
                nxt = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except FileNotFoundError:
                if create:
                    created = False
                    try:
                        os.mkdir(part, mode, dir_fd=cur_fd)
                        created = True
                    except FileExistsError:
                        pass
                    except OSError as exc:
                        raise RuntimeError(
                            f"cannot create {label} component {part!r}: {_scrub_text(exc.strerror or str(exc))}"
                        ) from exc
                    if created:
                        try:
                            os.fsync(cur_fd)
                        except OSError:
                            pass
                    try:
                        nxt = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
                    except OSError as exc:
                        raise RuntimeError(
                            f"refusing symlink or non-directory {label} component {part!r}: "
                            f"{_scrub_text(exc.strerror or str(exc))}"
                        ) from exc
                    if created:
                        try:
                            os.fchmod(nxt, mode)
                        except OSError:
                            pass
                        except BaseException:
                            _close_fd_quietly(nxt)
                            raise
                elif allow_missing:
                    _close_fd_quietly(cur_fd)
                    cur_fd = -1
                    return None
                else:
                    raise RuntimeError(f"{label} missing: {abs_p}") from None
            except OSError as exc:
                if sys.platform == "darwin" and idx == 0 and part in _MACOS_OS_ALIAS_NAMES:
                    try:
                        lst = os.lstat(part, dir_fd=cur_fd)
                        link_target = os.readlink(part, dir_fd=cur_fd) if stat.S_ISLNK(lst.st_mode) else ""
                    except OSError as exc2:
                        raise RuntimeError(
                            f"refusing unsafe {label} component {part!r}: {_scrub_text(exc2.strerror or str(exc2))}"
                        ) from exc2
                    if (
                        stat.S_ISLNK(lst.st_mode)
                        and lst.st_uid == 0
                        and link_target in (f"private/{part}", f"/private/{part}")
                    ):
                        priv_fd = -1
                        try:
                            priv_fd = os.open("private", _DIR_OPEN_FLAGS, dir_fd=cur_fd)
                            priv_st = os.fstat(priv_fd)
                            if not stat.S_ISDIR(priv_st.st_mode) or priv_st.st_uid != 0:
                                raise RuntimeError(f"refusing untrusted macOS /private directory for /{part}")
                            nxt = os.open(part, _DIR_OPEN_FLAGS, dir_fd=priv_fd)
                            nxt_st = os.fstat(nxt)
                            if not stat.S_ISDIR(nxt_st.st_mode) or nxt_st.st_uid != 0:
                                raise RuntimeError(f"refusing untrusted macOS /private/{part} directory")
                        except OSError as exc3:
                            _close_fd_quietly(nxt)
                            nxt = -1
                            raise RuntimeError(
                                f"refusing invalid macOS alias target /private/{part}: "
                                f"{_scrub_text(exc3.strerror or str(exc3))}"
                            ) from exc3
                        except BaseException:
                            _close_fd_quietly(nxt)
                            nxt = -1
                            raise
                        finally:
                            _close_fd_quietly(priv_fd)
                    else:
                        raise RuntimeError(f"refusing symlinked {label} component: /{part}") from exc
                else:
                    raise RuntimeError(
                        f"refusing symlink or non-directory {label} component {part!r}: "
                        f"{_scrub_text(exc.strerror or str(exc))}"
                    ) from exc

            if nxt < 0:
                raise RuntimeError(f"failed to open {label} component {part!r}")
            try:
                nxt_st_check = os.fstat(nxt)
            except BaseException:
                _close_fd_quietly(nxt)
                raise
            if not stat.S_ISDIR(nxt_st_check.st_mode):
                _close_fd_quietly(nxt)
                raise RuntimeError(f"refusing non-directory {label} component {part!r}")
            old_fd = cur_fd
            cur_fd = nxt
            _close_fd_quietly(old_fd)
        ret = cur_fd
        cur_fd = -1
        return ret
    finally:
        _close_fd_quietly(cur_fd)


def _prescan_json_bounds(
    text: str,
    *,
    max_depth: int,
    max_nodes: int,
    label: str,
    max_int_digits: int = _MAX_INT_DIGITS,
    max_float_len: int = _MAX_FLOAT_TOKEN_LEN,
) -> None:
    """Single-pass O(N) pre-parse guard for JSON depth, node count, and numeric token length."""
    n = len(text)
    i = 0
    depth = 0
    nodes = 0
    # True for object ({), False for array ([).
    containers: list[bool] = []
    expect_key = False
    while i < n:
        ch = text[i]
        if ch in " \t\r\n":
            m = _JSON_WS_RE.match(text, i)
            i = m.end() if m is not None else i + 1
            continue
        if ch == '"':
            if not expect_key:
                nodes += 1
                if nodes > max_nodes:
                    raise ValueError(f"{label}: JSON exceeds {max_nodes} nodes")
            j = i + 1
            while True:
                q = text.find('"', j)
                if q < 0:
                    raise ValueError(f"{label}: unterminated JSON string")
                bs = 0
                k = q - 1
                while k >= j and text[k] == "\\":
                    bs += 1
                    k -= 1
                if bs % 2 == 0:
                    i = q + 1
                    break
                j = q + 1
            continue
        if ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError(f"{label}: JSON nesting depth exceeds {max_depth}")
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"{label}: JSON exceeds {max_nodes} nodes")
            is_obj = ch == "{"
            containers.append(is_obj)
            expect_key = is_obj
            i += 1
            continue
        if ch in "}]":
            depth -= 1
            if depth < 0 or not containers:
                raise ValueError(f"{label}: unbalanced JSON closing delimiter")
            if containers.pop() != (ch == "}"):
                raise ValueError(f"{label}: mismatched JSON closing delimiter")
            expect_key = False
            i += 1
            continue
        if ch == ":":
            expect_key = False
            i += 1
            continue
        if ch == ",":
            expect_key = bool(containers) and containers[-1]
            i += 1
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            j = i + 1
            has_float_char = False
            while j < n and text[j] in "0123456789+-.eE":
                if text[j] in ".eE":
                    has_float_char = True
                j += 1
                if j - i > max_float_len:
                    raise ValueError(f"{label}: JSON float literal exceeds {max_float_len}-char limit")
            if not has_float_char:
                digits = (j - i) - (1 if ch == "-" else 0)
                if digits > max_int_digits:
                    raise ValueError(f"{label}: JSON integer exceeds {max_int_digits}-digit limit")
            if not expect_key:
                nodes += 1
                if nodes > max_nodes:
                    raise ValueError(f"{label}: JSON exceeds {max_nodes} nodes")
            i = j
            continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (text[j].isalpha() or text[j] == "_"):
                j += 1
                if j - i > 5:
                    raise ValueError(f"{label}: invalid non-standard JSON literal")
            tok = text[i:j]
            if tok not in ("true", "false", "null"):
                raise ValueError(f"{label}: invalid non-standard JSON constant: {tok!r}")
            if not expect_key:
                nodes += 1
                if nodes > max_nodes:
                    raise ValueError(f"{label}: JSON exceeds {max_nodes} nodes")
            i = j
            continue
        raise ValueError(f"{label}: unexpected character in JSON")
    if depth != 0:
        raise ValueError(f"{label}: unclosed JSON container")


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"invalid non-standard JSON constant: {token!r}")


def _parse_json_int_guarded(token: str) -> int:
    digits = token[1:] if token.startswith("-") else token
    if len(digits) > _MAX_INT_DIGITS:
        raise ValueError(f"JSON integer exceeds {_MAX_INT_DIGITS}-digit limit")
    try:
        return int(token)
    except (ValueError, OverflowError) as exc:
        raise ValueError(f"invalid JSON integer: {exc}") from exc


def _parse_json_float_guarded(token: str) -> float:
    if len(token) > _MAX_FLOAT_TOKEN_LEN:
        raise ValueError(f"JSON float literal exceeds {_MAX_FLOAT_TOKEN_LEN}-char limit")
    try:
        val = float(token)
    except (ValueError, OverflowError) as exc:
        raise ValueError(f"invalid JSON float: {exc}") from exc
    if not math.isfinite(val):
        raise ValueError("JSON float must be finite")
    return val


def _validate_parsed_tree(
    root: Any,
    *,
    max_depth: int,
    max_nodes: int,
    label: str,
    strict_types: bool = True,
) -> None:
    stack: list[tuple[Any, int]] = [(root, 0)]
    nodes = 0
    while stack:
        item, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes:
            raise ValueError(f"{label}: structured data exceeds {max_nodes} nodes")
        if depth > max_depth:
            raise ValueError(f"{label}: structured data nesting depth exceeds {max_depth}")
        item_type = type(item)
        if item_type is str:
            if _has_surrogate(item):
                raise ValueError(f"{label}: contains unpaired UTF-16 surrogate")
        elif item_type is bool or item is None:
            continue
        elif item_type is int:
            if item.bit_length() > 14285 and len(str(abs(item))) > _MAX_INT_DIGITS:
                raise ValueError(f"{label}: integer exceeds {_MAX_INT_DIGITS}-digit limit")
        elif item_type is float:
            if not math.isfinite(item):
                raise ValueError(f"{label}: non-finite float value")
        elif item_type is list:
            next_depth = depth + 1
            if item and next_depth > max_depth:
                raise ValueError(f"{label}: structured data nesting depth exceeds {max_depth}")
            for elem in item:
                if nodes + len(stack) >= max_nodes:
                    raise ValueError(f"{label}: structured data exceeds {max_nodes} nodes")
                stack.append((elem, next_depth))
        elif item_type is dict:
            next_depth = depth + 1
            if item and next_depth > max_depth:
                raise ValueError(f"{label}: structured data nesting depth exceeds {max_depth}")
            for k, v in item.items():
                if type(k) is not str:
                    raise ValueError(f"{label}: non-string dict key")
                if _has_surrogate(k):
                    raise ValueError(f"{label}: dict key contains unpaired UTF-16 surrogate")
                if nodes + len(stack) >= max_nodes:
                    raise ValueError(f"{label}: structured data exceeds {max_nodes} nodes")
                stack.append((v, next_depth))
        elif strict_types:
            raise ValueError(f"{label}: unsupported value type {item_type.__name__}")


def _parse_json_strict(
    raw: str | bytes,
    *,
    label: str,
    max_bytes: int = _MAX_JSON_BYTES,
    max_depth: int = _MAX_JSON_DEPTH,
    max_nodes: int = _MAX_JSON_NODES,
) -> Any:
    if type(raw) is bytes:
        if len(raw) > max_bytes:
            raise ValueError(f"{label}: JSON payload exceeds {max_bytes} bytes")
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError(f"{label}: invalid UTF-8 JSON payload") from exc
    elif type(raw) is str:
        if len(raw) > max_bytes:
            raise ValueError(f"{label}: JSON payload exceeds {max_bytes} bytes")
        try:
            encoded_len = len(raw.encode("utf-8", errors="strict"))
        except UnicodeEncodeError as exc:
            raise ValueError(f"{label}: JSON payload contains invalid Unicode surrogate") from exc
        if encoded_len > max_bytes:
            raise ValueError(f"{label}: JSON payload exceeds {max_bytes} bytes")
        text = raw
    else:
        raise ValueError(f"{label}: expected JSON str or bytes")

    if _has_surrogate(text):
        raise ValueError(f"{label}: JSON payload contains raw UTF-16 surrogate")
    _prescan_json_bounds(text, max_depth=max_depth, max_nodes=max_nodes, label=label)

    pair_count = 0

    def _pairs_no_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        nonlocal pair_count
        obj: dict[str, Any] = {}
        for k, v in pairs:
            pair_count += 1
            if pair_count > max_nodes:
                raise ValueError(f"{label}: JSON exceeds {max_nodes} nodes")
            if k in obj:
                raise ValueError(f"{label}: duplicate JSON key {k!r}")
            obj[k] = v
        return obj

    try:
        parsed = json.loads(
            text,
            parse_constant=_reject_json_constant,
            parse_int=_parse_json_int_guarded,
            parse_float=_parse_json_float_guarded,
            object_pairs_hook=_pairs_no_dupes,
        )
    except RecursionError as exc:
        raise ValueError(f"{label}: JSON nesting too deep") from exc
    except (ValueError, OverflowError) as exc:
        raise ValueError(f"{label}: {_scrub_text(str(exc), limit=200)}") from exc

    _validate_parsed_tree(parsed, max_depth=max_depth, max_nodes=max_nodes, label=label)
    return parsed


def _ssh_bin() -> str:
    raw = os.environ.get("ADE_FLEET_SSH_BIN")
    if raw is None or raw == "":
        return "ssh"
    if _has_forbidden_chars(raw):
        raise ValueError("invalid ADE_FLEET_SSH_BIN: contains forbidden control/format characters")
    val = raw.strip()
    if not val:
        raise ValueError("invalid ADE_FLEET_SSH_BIN: whitespace-only")
    if val.startswith("-"):
        raise ValueError("invalid ADE_FLEET_SSH_BIN: must not start with '-'")
    if ".." in Path(val).parts:
        raise ValueError("invalid ADE_FLEET_SSH_BIN: '..' traversal is not allowed")
    return val


def _remote_ade_bin() -> str:
    raw = os.environ.get("ADE_FLEET_REMOTE_ADE_BIN")
    if raw is None or raw == "":
        return "~/src/djbclark-ade/bin"
    if _has_forbidden_chars(raw):
        raise ValueError("invalid ADE_FLEET_REMOTE_ADE_BIN: contains forbidden control/format characters")
    val = raw.strip()
    if not val:
        raise ValueError("invalid ADE_FLEET_REMOTE_ADE_BIN: whitespace-only")
    return _validate_remote_path(val, label="ADE_FLEET_REMOTE_ADE_BIN")


def _local_host_name() -> str:
    for env_key in ("ADE_FLEET_LOCAL_HOST", "LW_HOST_NAME"):
        raw = os.environ.get(env_key)
        if raw is None or raw == "":
            continue
        if _has_forbidden_chars(raw):
            raise ValueError(f"invalid {env_key}: contains forbidden control/format characters")
        val = raw.strip()
        if not val or not _LOCAL_HOST_RE.fullmatch(val):
            raise ValueError(f"invalid {env_key}: {_scrub_text(raw, limit=80)!r}")
        return val
    detected = socket.gethostname().split(".", 1)[0].strip()
    if not _LOCAL_HOST_RE.fullmatch(detected):
        raise ValueError(f"invalid local hostname: {_scrub_text(detected, limit=80)!r}")
    return detected


def _local_os() -> str:
    s = platform.system().lower()
    return "macos" if s == "darwin" else s


def _expand_token(raw: str, home: Path) -> str:
    if raw.startswith("$HOME/"):
        return str(home / raw[len("$HOME/"):])
    if raw.startswith("~/"):
        return str(home / raw[2:])
    return raw


def _is_under(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (OSError, ValueError):
        return False


def scan_brief_local_paths(
    brief: str,
    *,
    allowed_roots: list[Path],
    labelled_paths: set[str] | None = None,
    home: Path | None = None,
) -> list[str]:
    """Return existing local-only paths referenced in `brief` outside the clean repo checkout.

    Paths that are:
    - explicitly labelled as the brief's own Report/Done target (those map to local mirror),
    - inside any `allowed_roots` (the repo checkout / worktree / ADE repo bin+docs),
    - under standard system/toolchain prefixes (`/usr/`, `/opt/homebrew/`, etc.), or
    - do NOT exist on the local filesystem (e.g. illustrative paths or remote paths)
    are ignored. Any other existing local file/directory (e.g. sibling `*-wt`, `/tmp/*`,
    `~/.local/state/*` input files) triggers auto-pinning to local.
    """
    hm = _validated_home() if home is None else _validate_home_str(str(home), label="home")
    lbl: set[str] = set()
    for p_str in labelled_paths or set():
        if type(p_str) is not str or not p_str or _has_forbidden_chars(p_str):
            continue
        try:
            lbl.add(os.path.realpath(p_str))
        except (OSError, ValueError):
            continue
    ade_root = Path(__file__).resolve().parents[1]
    safe_roots = [r for r in allowed_roots if r is not None] + [ade_root / "bin", ade_root / "docs", ade_root / "skills"]

    found: list[str] = []
    seen: set[str] = set()
    for m in _PATH_TOKEN_RE.finditer(brief):
        raw = m.group("p").rstrip(".,:;)")
        if not raw or raw in ("/", "~/", "$HOME/"):
            continue
        expanded = _expand_token(raw, hm)
        if _has_forbidden_chars(expanded):
            continue
        if any(expanded.startswith(pref) for pref in _SYSTEM_PREFIXES):
            continue
        if expanded in seen:
            continue
        seen.add(expanded)
        p = Path(expanded)
        try:
            if not p.exists():
                continue
            rp = os.path.realpath(expanded)
        except (OSError, ValueError):
            continue
        if rp in lbl:
            continue
        if any(_is_under(p, root) for root in safe_roots):
            continue
        found.append(expanded)
    return found


def strip_report_and_done_labels(brief: str, report_patterns: list[re.Pattern[str]], done_patterns: list[re.Pattern[str]]) -> str:
    """Remove caller-local Report/Done label lines from `brief` before streaming to target host.

    Ensures target-side `ade-worker-run` generates its own `remoteReportPath` + `STATUS: working`
    + `Footer values:` cleanly without tripping double-label refusal (docs/fleet-load-distribution.md HIGH-2).
    """
    out = brief
    for rx in [*report_patterns, *done_patterns]:
        out = rx.sub("", out)
    # Collapse excessive blank lines left by stripped labels.
    out = re.sub(r"\n{3,}", "\n\n", out).strip()
    return out


def rewrite_brief_for_remote(
    brief: str,
    *,
    local_paths_to_replace: list[str],
    remote_worktree: str,
    caller_os: str,
    target_os: str,
    remote_repo: str | None = None,
) -> str:
    """Rewrite caller-local worktree paths to `remote_worktree` and note cross-OS root if needed."""
    out = brief
    # Longest paths first so a worktree path is replaced before a shorter primary checkout prefix.
    unique = sorted({p.rstrip("/") for p in local_paths_to_replace if p and p != "/"}, key=len, reverse=True)
    for lp in unique:
        if lp and lp in out:
            pat = re.compile(rf"(?<![A-Za-z0-9._/-]){re.escape(lp)}(?=/|\s|$|[`'\"(),:;\]}}])")
            out = pat.sub(lambda _m, rep=remote_worktree: rep, out)
    notes: list[str] = []
    if remote_worktree not in out:
        notes.append(f"Remote worktree on target host: {remote_worktree}")
    if caller_os and target_os and caller_os.lower() != target_os.lower():
        notes.append(
            f"Cross-OS execution note: dispatched from {caller_os} to {target_os}; "
            f"use target paths ({remote_worktree}"
            + (f", primary checkout {remote_repo}" if remote_repo else "")
            + ") rather than caller macOS/Linux paths."
        )
    if notes:
        out = out.rstrip() + "\n\n" + "\n".join(notes)
    return out


def _rc_is(proc: Any, expected: int) -> bool:
    rc = proc.returncode
    return type(rc) is int and rc == expected


def _git(repo_dir: str, args: list[str], *, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    clean_dir = _validate_cli_value(repo_dir, label="repo_dir", allow_spaces=True)
    clean_timeout = _validate_timeout(timeout, label="git timeout")
    clean_args: list[str] = []
    for arg in args:
        if type(arg) is not str or "\x00" in arg or _has_surrogate(arg):
            raise ValueError("invalid git argument")
        clean_args.append(arg)
    return subprocess.run(
        ["git", "-C", clean_dir, *clean_args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=clean_timeout,
        close_fds=True,
        check=False,
    )


def verify_git_remote_ready(repo_dir: str) -> dict[str, Any]:
    """Verify clean tracked tree, resolve origin + push/fork remotes, and verify HEAD is pushed.

    Raises RuntimeError with an actionable message if the working tree has uncommitted tracked
    changes or if `HEAD` is not reachable on `origin` or the configured push remote.
    """
    top_r = _git(repo_dir, ["rev-parse", "--show-toplevel"])
    if not _rc_is(top_r, 0) or not top_r.stdout.strip():
        raise RuntimeError(f"{_scrub_text(repo_dir, limit=240)} is not inside a git repository; pass --host local")
    top_raw = top_r.stdout.strip()
    if _has_forbidden_chars(top_raw):
        raise RuntimeError("git repository root contains forbidden control characters")
    top = os.path.realpath(top_raw)

    # 1. Tracked modifications (staged or unstaged) block remote launch (untracked files alone don't).
    st_r = _git(top, ["status", "--porcelain", "--untracked-files=no"])
    if not _rc_is(st_r, 0):
        raise RuntimeError(f"git status failed in {top}: {_scrub_text((st_r.stderr or st_r.stdout).strip(), limit=300)}")
    if st_r.stdout.strip():
        raise RuntimeError(
            f"uncommitted tracked edits in {top}; commit and push your branch first, or pass --host local"
        )

    head_r = _git(top, ["rev-parse", "HEAD"])
    if not _rc_is(head_r, 0) or not head_r.stdout.strip():
        raise RuntimeError(f"cannot resolve HEAD in {top}")
    head_sha = head_r.stdout.strip()
    if not _HEX_SHA_RE.fullmatch(head_sha):
        raise RuntimeError(f"resolved invalid HEAD commit SHA in {top}")

    br_r = _git(top, ["symbolic-ref", "--short", "HEAD"])
    branch: str | None = None
    if _rc_is(br_r, 0) and br_r.stdout.strip():
        cand_branch = br_r.stdout.strip()
        if not _validate_safe_remote_name(cand_branch):
            raise RuntimeError(f"unsafe git branch name in {top}: {_scrub_text(cand_branch, limit=120)!r}")
        branch = cand_branch

    origin_r = _git(top, ["remote", "get-url", "--", "origin"])
    if not _rc_is(origin_r, 0) or not origin_r.stdout.strip():
        raise RuntimeError(f"no 'origin' remote configured in {top}; pass --host local")
    origin_url = _validate_cli_value(origin_r.stdout.strip(), label="origin_url", allow_spaces=True)

    # 2. Resolve optional push/fork remote: branch.<name>.pushRemote -> remote.pushDefault -> bgoffload.remote.
    push_remote_name: str | None = None
    push_remote_url: str | None = None
    candidates: list[str] = []
    if branch:
        pr_r = _git(top, ["config", "--get", "--", f"branch.{branch}.pushRemote"])
        if _rc_is(pr_r, 0) and pr_r.stdout.strip():
            candidates.append(pr_r.stdout.strip())
    for key in ("remote.pushDefault", "bgoffload.remote"):
        r = _git(top, ["config", "--get", "--", key])
        if _rc_is(r, 0) and r.stdout.strip():
            candidates.append(r.stdout.strip())
    for cname in candidates:
        if cname == "origin" or not _validate_safe_remote_name(cname):
            continue
        url_r = _git(top, ["remote", "get-url", "--", cname])
        if _rc_is(url_r, 0) and url_r.stdout.strip():
            push_remote_name = cname
            push_remote_url = _validate_cli_value(url_r.stdout.strip(), label="push_remote_url", allow_spaces=True)
            break

    # 3. Verify HEAD is reachable on origin or push_remote via `git ls-remote` (fail closed!).
    check_remotes = ["origin"] + ([push_remote_name] if push_remote_name else [])
    reachable_on: str | None = None
    ls_errors: list[str] = []
    for rname in check_remotes:
        lr = _git(top, ["ls-remote", "--heads", "--tags", "--", rname], timeout=30.0)
        if not _rc_is(lr, 0):
            ls_errors.append(f"{rname}: {_scrub_text((lr.stderr or lr.stdout).strip(), limit=240)}")
            continue
        remote_tips: set[str] = set()
        for line in lr.stdout.splitlines():
            parts = line.split()
            if parts and _HEX_SHA_RE.fullmatch(parts[0]):
                remote_tips.add(parts[0])
        if head_sha in remote_tips:
            reachable_on = rname
            break
        # Also accept when HEAD is an ancestor of a remote tip already known locally.
        for tip in remote_tips:
            anc = _git(top, ["merge-base", "--is-ancestor", "--", head_sha, tip], timeout=10.0)
            if _rc_is(anc, 0):
                reachable_on = rname
                break
        if reachable_on:
            break

    if reachable_on is None:
        detail = f" ({'; '.join(ls_errors)})" if ls_errors else ""
        raise RuntimeError(
            f"HEAD {head_sha[:12]} in {top} is not reachable on {check_remotes}{detail}; "
            "push your branch first, or pass --host local"
        )

    return {
        "repo_top": top,
        "head_sha": head_sha,
        "branch": branch,
        "origin_url": origin_url,
        "push_remote_name": push_remote_name,
        "push_remote_url": push_remote_url,
        "reachable_on": reachable_on,
    }


def _format_remote_cmd(remote_argv: list[str]) -> str:
    """Safely shell-quote `remote_argv` for SSH, expanding a leading `~/` on argv[0] via `"$HOME"/`."""
    if type(remote_argv) is not list or not remote_argv:
        raise ValueError("remote_argv must be non-empty")
    for arg in remote_argv:
        if type(arg) is not str or "\x00" in arg or _has_surrogate(arg):
            raise ValueError("remote_argv contains invalid argument")
    exe = remote_argv[0]
    if not exe or exe.startswith("-") or _has_forbidden_chars(exe):
        raise ValueError(f"invalid remote executable path: {_scrub_text(exe, limit=120)!r}")
    if exe == "~" or (exe.startswith("~") and not exe.startswith("~/")):
        raise ValueError(f"invalid remote executable path: {_scrub_text(exe, limit=120)!r}")
    if exe.startswith("~/"):
        rel = exe[2:]
        if not rel or rel.startswith("/") or rel.startswith("-") or ".." in rel.split("/"):
            raise ValueError(f"invalid remote executable path: {_scrub_text(exe, limit=120)!r}")
        head = f'"$HOME"/{shlex.quote(rel)}'
        return head if len(remote_argv) == 1 else f"{head} {shlex.join(remote_argv[1:])}"
    if ".." in Path(exe).parts:
        raise ValueError(f"invalid remote executable path: {_scrub_text(exe, limit=120)!r}")
    return shlex.join(remote_argv)


def _ssh_run(
    ssh_target: str,
    remote_argv: list[str],
    *,
    input_bytes: bytes | None = None,
    timeout: float = 120.0,
) -> subprocess.CompletedProcess[bytes]:
    """Run `remote_argv` over SSH with BatchMode=yes and strict shell quoting."""
    clean_target = _validate_ssh_target(ssh_target)
    clean_timeout = _validate_timeout(timeout, label="ssh timeout")
    ssh_bin = _ssh_bin()
    remote_cmd = _format_remote_cmd(remote_argv)
    cmd = [
        ssh_bin,
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=5",
        "--",
        clean_target,
        remote_cmd,
    ]
    if input_bytes is None:
        return subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=clean_timeout,
            close_fds=True,
            check=False,
        )
    return subprocess.run(
        cmd,
        input=input_bytes,
        capture_output=True,
        timeout=clean_timeout,
        close_fds=True,
        check=False,
    )


def _atomic_write_json(path: Path, data: dict[str, Any], mode: int = 0o600) -> None:
    if type(data) is not dict:
        raise ValueError("data must be a dict")
    if type(mode) is not int or not (0 <= mode <= 0o777):
        raise ValueError(f"invalid file mode: {mode!r}")
    raw_path = str(path)
    if not raw_path or _has_forbidden_chars(raw_path):
        raise RuntimeError("invalid target JSON path")
    if ".." in Path(raw_path).parts:
        raise RuntimeError("refusing JSON path containing '..' traversal")
    abs_p = Path(os.path.abspath(raw_path))
    name = abs_p.name
    if not name or name in (".", ".."):
        raise RuntimeError("invalid target JSON filename")

    try:
        _validate_parsed_tree(data, max_depth=_MAX_JSON_DEPTH, max_nodes=_MAX_JSON_NODES, label="JSON write")
        serialized = json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n"
        payload = serialized.encode("utf-8", errors="strict")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise RuntimeError(f"cannot serialize JSON payload: {_scrub_text(str(exc), limit=200)}") from exc
    if len(payload) > _MAX_JSON_WRITE_BYTES:
        raise RuntimeError(f"JSON payload exceeds {_MAX_JSON_WRITE_BYTES} byte limit")

    dir_fd = _open_dir_nofollow(abs_p.parent, create=True, mode=0o700, label="JSON parent directory")
    if dir_fd is None:
        raise RuntimeError(f"could not open parent directory for {abs_p}")

    tmp_name: str | None = None
    replaced = False
    tmp_fd = -1
    try:
        try:
            existing = os.lstat(name, dir_fd=dir_fd)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            if stat.S_ISLNK(existing.st_mode):
                raise RuntimeError(f"refusing to overwrite symlink: {abs_p}")
            if not stat.S_ISREG(existing.st_mode):
                raise RuntimeError(f"refusing to overwrite non-regular file: {abs_p}")

        create_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
        for _ in range(16):
            cand = f".{name}.{uuid.uuid4().hex}.tmp"
            try:
                tmp_fd = os.open(cand, create_flags, 0o600, dir_fd=dir_fd)
                tmp_name = cand
                break
            except FileExistsError:
                continue
        if tmp_fd < 0 or tmp_name is None:
            raise RuntimeError(f"could not allocate unique temp file in {abs_p.parent}")

        st = os.fstat(tmp_fd)
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"temp file is not a regular file: {tmp_name}")

        fd_to_wrap = tmp_fd
        tmp_fd = -1
        with os.fdopen(fd_to_wrap, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fchmod(fh.fileno(), mode)
            os.fsync(fh.fileno())

        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
    finally:
        _close_fd_quietly(tmp_fd)
        if tmp_name is not None and not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        _close_fd_quietly(dir_fd)


def _skip_toml_quoted(text: str, i: int) -> int:
    n = len(text)
    if text.startswith('"""', i):
        j = i + 3
        while True:
            q = text.find('"', j)
            if q < 0:
                raise ValueError("unterminated TOML multiline basic string")
            bs = 0
            k = q - 1
            while k >= j and text[k] == "\\":
                bs += 1
                k -= 1
            if bs % 2 == 0 and text.startswith('"""', q):
                end = q + 3
                extra = 0
                while extra < 2 and end < n and text[end] == '"':
                    end += 1
                    extra += 1
                return end
            j = q + 1
    if text.startswith("'''", i):
        q = text.find("'''", i + 3)
        if q < 0:
            raise ValueError("unterminated TOML multiline literal string")
        end = q + 3
        extra = 0
        while extra < 2 and end < n and text[end] == "'":
            end += 1
            extra += 1
        return end
    if text[i] == '"':
        j = i + 1
        while True:
            q = text.find('"', j)
            if q < 0:
                raise ValueError("unterminated TOML basic string")
            bs = 0
            k = q - 1
            while k >= j and text[k] == "\\":
                bs += 1
                k -= 1
            if bs % 2 == 0:
                return q + 1
            j = q + 1
    q = text.find("'", i + 1)
    if q < 0:
        raise ValueError("unterminated TOML literal string")
    return q + 1


def _prescan_toml_bounds(
    text: str,
    *,
    max_depth: int,
    max_nodes: int,
    max_int_digits: int = _MAX_INT_DIGITS,
    max_float_len: int = _MAX_FLOAT_TOKEN_LEN,
) -> None:
    """Single-pass O(N) pre-parse guard for TOML nesting depth, node count, and numeric token length."""
    n = len(text)
    i = 0
    containers: list[str] = []
    nodes = 1
    line_start = True
    expect_value = False
    after_eq = False
    key_segments = 1
    while i < n:
        ch = text[i]
        if ch in " \t\r":
            m = _TOML_HWS_RE.match(text, i)
            i = m.end() if m is not None else i + 1
            continue
        if ch == "\n":
            line_start = True
            after_eq = False
            key_segments = 1
            expect_value = bool(containers) and containers[-1] == "["
            i += 1
            continue
        if ch == "#":
            nl = text.find("\n", i + 1)
            if nl < 0:
                break
            i = nl
            continue
        if ch in "\"'":
            i = _skip_toml_quoted(text, i)
            line_start = False
            after_eq = False
            expect_value = False
            continue
        if line_start and not containers and ch == "[":
            is_arr_tbl = i + 1 < n and text[i + 1] == "["
            if is_arr_tbl and i + 2 < n and text[i + 2] == "[":
                raise ValueError("invalid TOML table header")
            j = i + (2 if is_arr_tbl else 1)
            segments = 1
            closed = False
            while j < n:
                hc = text[j]
                if hc == "\n":
                    raise ValueError("unterminated TOML table header")
                if hc in "\"'":
                    j = _skip_toml_quoted(text, j)
                    continue
                if hc == ".":
                    segments += 1
                    if segments > max_depth:
                        raise ValueError("TOML table depth exceeded")
                    j += 1
                    continue
                if hc == "]":
                    if is_arr_tbl:
                        if j + 1 >= n or text[j + 1] != "]":
                            raise ValueError("unterminated TOML array-of-tables header")
                        j += 2
                    else:
                        j += 1
                    closed = True
                    break
                j += 1
            if not closed:
                raise ValueError("unterminated TOML table header")
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML node limit exceeded")
            line_start = False
            after_eq = False
            expect_value = False
            key_segments = 1
            i = j
            continue
        line_start = False
        if ch in "[{":
            containers.append(ch)
            if len(containers) > max_depth:
                raise ValueError("TOML nesting depth exceeded")
            if not after_eq:
                nodes += 1
                if nodes > max_nodes:
                    raise ValueError("TOML node limit exceeded")
            after_eq = False
            key_segments = 1
            expect_value = ch == "["
            i += 1
            continue
        if ch in "]}":
            expected = "[" if ch == "]" else "{"
            if not containers or containers.pop() != expected:
                raise ValueError("mismatched TOML closing delimiter")
            after_eq = False
            expect_value = False
            key_segments = 1
            i += 1
            continue
        if ch == "=":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML node limit exceeded")
            after_eq = True
            expect_value = True
            key_segments = 1
            i += 1
            continue
        if ch == ",":
            after_eq = False
            key_segments = 1
            if containers and containers[-1] == "[":
                nodes += 1
                if nodes > max_nodes:
                    raise ValueError("TOML node limit exceeded")
                expect_value = True
            else:
                expect_value = False
            i += 1
            continue
        if expect_value and (ch in "-+" or ("0" <= ch <= "9")):
            j = i + 1
            while j < n and text[j] not in " \t\r\n#,]}":
                j += 1
                if j - i > max_float_len:
                    raise ValueError("TOML numeric token too long")
            tok = text[i:j]
            if not any(c in tok for c in ".eExXoObB"):
                digits = tok.lstrip("+-").replace("_", "")
                if len(digits) > max_int_digits:
                    raise ValueError("TOML integer exceeds digit limit")
            i = j
            after_eq = False
            expect_value = False
            continue
        if ch == "." and not expect_value and (not containers or containers[-1] == "{"):
            key_segments += 1
            if len(containers) + key_segments - 1 > max_depth:
                raise ValueError("TOML key depth exceeded")
        after_eq = False
        expect_value = False
        i += 1
    if containers:
        raise ValueError("unclosed TOML container")


def _load_fleet_toml_fallback() -> dict[str, Any]:
    """Minimal safe TOML overlay reader when ade_fleet_config is not yet installed."""
    try:
        import tomllib
    except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
        import tomli as tomllib

    raw_env = os.environ.get("ADE_FLEET_OVERLAY")
    if raw_env is not None and raw_env != "":
        if _has_forbidden_chars(raw_env):
            raise ValueError("invalid ADE_FLEET_OVERLAY: contains forbidden control/format characters")
        env_p = raw_env.strip()
        if not env_p:
            raise ValueError("invalid ADE_FLEET_OVERLAY: whitespace-only")
        if env_p == "~" or (env_p.startswith("~") and not env_p.startswith("~/")):
            raise ValueError("invalid ADE_FLEET_OVERLAY: unsupported '~' syntax")
        if env_p.startswith("~/"):
            rel = env_p[2:]
            if not rel or ".." in Path(rel).parts:
                raise ValueError("invalid ADE_FLEET_OVERLAY: unsafe path")
            path = _validated_home() / rel
        else:
            if ".." in Path(env_p).parts:
                raise ValueError("invalid ADE_FLEET_OVERLAY: '..' traversal is not allowed")
            path = Path(env_p)
    else:
        path = _validated_home() / ".config" / "djbclark-ade" / "fleet.toml"

    abs_p = Path(os.path.abspath(str(path)))
    if not abs_p.name or abs_p.name in (".", ".."):
        return {"hosts": {}}
    dir_fd = _open_dir_nofollow(abs_p.parent, create=False, allow_missing=True, label="fleet overlay directory")
    if dir_fd is None:
        return {"hosts": {}}

    file_fd = -1
    try:
        try:
            file_fd = os.open(abs_p.name, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC, dir_fd=dir_fd)
        except OSError:
            return {"hosts": {}}
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or (st.st_mode & 0o022):
            return {"hosts": {}}
        if st.st_size > _MAX_TOML_BYTES:
            return {"hosts": {}}
        fd_to_wrap = file_fd
        file_fd = -1
        with os.fdopen(fd_to_wrap, "rb") as fh:
            raw_bytes = fh.read(_MAX_TOML_BYTES + 1)
    finally:
        _close_fd_quietly(file_fd)
        _close_fd_quietly(dir_fd)

    if len(raw_bytes) > _MAX_TOML_BYTES:
        return {"hosts": {}}
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
        if _has_surrogate(text):
            return {"hosts": {}}
        _prescan_toml_bounds(text, max_depth=_MAX_JSON_DEPTH, max_nodes=_MAX_JSON_NODES)
        raw = tomllib.loads(text)
        _validate_parsed_tree(
            raw,
            max_depth=_MAX_JSON_DEPTH,
            max_nodes=_MAX_JSON_NODES,
            label="fleet.toml",
            strict_types=False,
        )
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, ValueError, OverflowError, RecursionError):
        return {"hosts": {}}

    fleet = raw.get("fleet") if type(raw) is dict else {}
    hosts: dict[str, Any] = {}
    if type(fleet) is dict and type(fleet.get("host")) is list:
        for row in fleet["host"]:
            if type(row) is dict and type(row.get("name")) is str and row["name"] and not _has_forbidden_chars(row["name"]):
                hosts[row["name"]] = dict(row)
    return {"hosts": hosts}


def _normalize_host_ssh_target(d: dict[str, Any]) -> Any:
    if "ssh_alias" in d and d["ssh_alias"] is not None:
        return d["ssh_alias"]
    if "ssh_target" in d and d["ssh_target"] is not None:
        return d["ssh_target"]
    return d.get("name")


def _normalize_fleet_cfg(raw_cfg: Any) -> dict[str, Any]:
    """Normalize either an `ade_fleet_config.FleetConfig` dataclass or a dict fallback into `{"hosts": {name: dict}}`."""
    hosts_out: dict[str, dict[str, Any]] = {}
    if type(raw_cfg) is dict:
        raw_hosts = raw_cfg.get("hosts") or {}
        if type(raw_hosts) is dict:
            for name, row in raw_hosts.items():
                if type(name) is str and type(row) is dict:
                    d = dict(row)
                    d.setdefault("name", name)
                    d["ssh_target"] = _normalize_host_ssh_target(d)
                    hosts_out[name] = d
        elif type(raw_hosts) in (list, tuple):
            for row in raw_hosts:
                d = row.to_dict() if hasattr(row, "to_dict") else (dict(row) if type(row) is dict else None)
                if type(d) is dict and type(d.get("name")) is str:
                    d["ssh_target"] = _normalize_host_ssh_target(d)
                    hosts_out[d["name"]] = d
    elif hasattr(raw_cfg, "hosts"):
        for row in getattr(raw_cfg, "hosts", ()) or ():
            d = row.to_dict() if hasattr(row, "to_dict") else (dict(row) if type(row) is dict else None)
            if type(d) is dict and type(d.get("name")) is str:
                d["ssh_target"] = _normalize_host_ssh_target(d)
                hosts_out[d["name"]] = d
    return {"hosts": hosts_out}


def _resolve_target_host_cfg(target_host: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return `(target_host_cfg, full_fleet_cfg)` or raise ValueError."""
    if type(target_host) is not str or not _HOST_RE.fullmatch(target_host):
        raise ValueError(f"invalid --target-host {_scrub_text(target_host, limit=80)!r}")
    bdir = str(Path(__file__).resolve().parent)
    if bdir not in sys.path:
        sys.path.insert(0, bdir)
    try:
        import ade_fleet_config as afc

        raw_cfg = afc.load_fleet_config()
    except ModuleNotFoundError:
        raw_cfg = _load_fleet_toml_fallback()
    cfg = _normalize_fleet_cfg(raw_cfg)
    hosts = cfg.get("hosts") or {}
    hcfg = hosts.get(target_host)
    if type(hcfg) is not dict:
        raise ValueError(f"unknown --target-host {target_host!r} (not in fleet.toml overlay)")
    if hcfg.get("eligible_workers") is not True:
        raise ValueError(f"host {target_host!r} has eligible_workers=false")
    raw_ssh_target = hcfg.get("ssh_target")
    if type(raw_ssh_target) is not str or not raw_ssh_target:
        raise ValueError(f"host {target_host!r} has no ssh_alias/ssh_target configured")
    hcfg = dict(hcfg)
    hcfg["ssh_target"] = _validate_ssh_target(raw_ssh_target)
    return hcfg, cfg


def _is_valid_server_id(sid: Any) -> bool:
    return type(sid) is str and bool(_SAFE_TOKEN_RE.fullmatch(sid))


def _resolve_local_server_id(
    fleet_cfg: dict[str, Any],
    paseo_json_fn: Callable[[list[str]], Any] | None,
    *,
    prefer_live_paseo: bool = False,
) -> str:
    if prefer_live_paseo and paseo_json_fn is not None:
        try:
            st = paseo_json_fn(["status", "--json"])
            if type(st) is dict and _is_valid_server_id(st.get("serverId")):
                return st["serverId"]
        except Exception:  # noqa: BLE001
            pass
    env_raw = os.environ.get("ADE_FLEET_LOCAL_SERVER_ID")
    if env_raw is not None and env_raw != "":
        if _has_forbidden_chars(env_raw):
            raise ValueError("invalid ADE_FLEET_LOCAL_SERVER_ID: contains forbidden characters")
        env_srv = env_raw.strip()
        if not _is_valid_server_id(env_srv):
            raise ValueError(f"invalid ADE_FLEET_LOCAL_SERVER_ID: {_scrub_text(env_raw, limit=80)!r}")
        return env_srv
    local_h = _local_host_name()
    hcfg = (fleet_cfg.get("hosts") or {}).get(local_h)
    if type(hcfg) is dict and _is_valid_server_id(hcfg.get("server_id")):
        return hcfg["server_id"]
    if not prefer_live_paseo and paseo_json_fn is not None:
        try:
            st = paseo_json_fn(["status", "--json"])
            if type(st) is dict and _is_valid_server_id(st.get("serverId")):
                return st["serverId"]
        except Exception:  # noqa: BLE001
            pass
    return ""


def _remote_bin_path(tool_name: str) -> str:
    if type(tool_name) is not str or not _SAFE_BIN_NAME_RE.fullmatch(tool_name) or ".." in tool_name:
        raise ValueError(f"invalid remote tool name: {_scrub_text(tool_name, limit=80)!r}")
    base = _remote_ade_bin().rstrip("/")
    return f"{base}/{tool_name}"


def _admit_remote(ssh_target: str) -> tuple[int, str | None, str]:
    """Acquire target-side `load-watch admit --wait 0 --max-agents --json`. Returns (rc, reservation_id, err_detail)."""
    r = _ssh_run(ssh_target, [_remote_bin_path("load-watch"), "admit", "--wait", "0", "--max-agents", "--json"], timeout=30.0)
    raw_out = (r.stdout or b"").strip()
    out_disp = _scrub_text((r.stdout or b"").decode("utf-8", errors="replace").strip(), limit=200)
    err_disp = _scrub_text((r.stderr or b"").decode("utf-8", errors="replace").strip(), limit=200)
    rc = r.returncode
    if type(rc) is not int:
        detail = err_disp or out_disp
        return 1, None, (
            f"target load-watch admit returned non-integer rc ({rc!r})"
            + (f": {detail}" if detail else "")
        )
    if rc == 75:
        return 75, None, out_disp or err_disp or "target host load-watch refused admission (rc 75)"
    if rc != 0:
        return rc, None, err_disp or out_disp or f"target load-watch admit failed (rc {rc})"
    try:
        doc = _parse_json_strict(raw_out, label="target load-watch admit")
    except ValueError as exc:
        return 1, None, f"target load-watch admit returned unparseable JSON: {_scrub_text(str(exc), limit=200)}"
    if type(doc) is not dict:
        return 1, None, f"target load-watch admit returned non-object JSON: {out_disp}"
    res_id: str | None = None
    if "reservation" in doc and doc["reservation"] is not None:
        raw_res = doc["reservation"]
    else:
        raw_res = doc.get("reservation_id")
    if raw_res is not None:
        if type(raw_res) is not str or not _SAFE_TOKEN_RE.fullmatch(raw_res):
            return 1, None, "target load-watch admit returned invalid reservation id"
        res_id = raw_res
    return 0, res_id, ""


def _release_remote_admit(ssh_target: str, res_id: str | None) -> None:
    if not res_id:
        return
    if type(res_id) is not str or not _SAFE_TOKEN_RE.fullmatch(res_id):
        return
    try:
        _ssh_run(ssh_target, [_remote_bin_path("load-watch"), "release", res_id], timeout=15.0)
    except Exception:  # noqa: BLE001 - best-effort release in finally
        pass


def launch_remote(
    *,
    target_host: str,
    lead: str,
    slice_name: str,
    repo: str,
    cwd: str,
    primary_checkout: str,
    worktree: str | None,
    placement: str,
    window_middle: str | None,
    no_footer: bool,
    force_remote: bool,
    mcp_list: list[str],
    operator_override: str | None = None,
    reservation_id: str | None,
    frontier_plan: Any,
    paseo_flags: list[str],
    brief: str,
    labelled_paths: set[str],
    local_report_info: dict[str, str] | None,
    report_generated: bool,
    reserve_local_stub_fn: Callable[[dict[str, str]], tuple[int, int]],
    report_patterns: list[re.Pattern[str]],
    done_patterns: list[re.Pattern[str]],
    is_nats_enrolled: bool,
    paseo_json_fn: Callable[[list[str]], Any] | None = None,
    frontier_modules_fn: Callable[[], tuple[Any, Any]] | None = None,
    frontier_recover_hint_fn: Callable[[str, str], str] | None = None,
) -> tuple[int, dict[str, Any] | None]:
    """Execute Phase 1B-3b remote worker launch.

    Returns:
      - `(-1, None)` when auto-pinned to local (caller should continue normal local launch).
      - `(75, None)` when target host load-watch refused admission (rc 75).
      - `(0, result_dict)` on successful remote launch.
    Raises RuntimeError on fail-closed refusal (dirty git, unpushed HEAD, SSH failure, etc.).
    """
    local_host = _local_host_name()
    if target_host in ("local", local_host):
        return -1, None

    lead = _validate_cli_value(lead, label="lead")
    slice_name = _validate_cli_value(slice_name, label="slice")
    repo = _validate_cli_value(repo, label="repo", reject_traversal=True)
    placement = _validate_cli_value(placement, label="placement")
    if window_middle:
        window_middle = _validate_cli_value(window_middle, label="window_middle", allow_spaces=True)
    if reservation_id:
        reservation_id = _validate_cli_value(reservation_id, label="reservation_id")
    if operator_override is not None:
        operator_override = _validate_cli_value(operator_override, label="operator_override", allow_spaces=True)
    clean_mcp_list = [_validate_cli_value(m, label="mcp") for m in mcp_list]

    hcfg, fleet_cfg = _resolve_target_host_cfg(target_host)
    ssh_target = str(hcfg["ssh_target"])
    raw_target_srv = hcfg.get("server_id")
    target_server_id = raw_target_srv if type(raw_target_srv) is str else ""
    if target_server_id and not _is_valid_server_id(target_server_id):
        raise RuntimeError(f"invalid target server_id in fleet config for {target_host!r}")
    raw_target_os = hcfg.get("os")
    target_os = raw_target_os if type(raw_target_os) is str and not _has_forbidden_chars(raw_target_os) else ""
    caller_os = _local_os()

    # 1. Brief local-path preflight (auto-pin to local unless --force-remote).
    allowed_roots = [Path(p) for p in (cwd, primary_checkout, worktree) if p]
    if not force_remote:
        local_only = scan_brief_local_paths(brief, allowed_roots=allowed_roots, labelled_paths=labelled_paths)
        if local_only:
            sys.stderr.write(
                f"ade-worker-run: brief references local-only path {_scrub_text(local_only[0], limit=240)}; running locally\n"
            )
            return -1, None

    # 2. Verify clean git tree & pushed HEAD on origin/push remote.
    git_dir = worktree or cwd
    git_meta = verify_git_remote_ready(git_dir)

    sync_bin = Path(__file__).resolve().with_name("ade-remote-sync")
    need_sync_watcher = (
        bool(local_report_info)
        and os.environ.get("ADE_FLEET_NO_SPAWN_SYNC", "").strip() != "1"
    )
    try:
        sync_exists = sync_bin.exists()
    except OSError:
        sync_exists = False
    if need_sync_watcher and not sync_exists:
        raise RuntimeError(
            f"remote launch requires {sync_bin} to sync report/done back before waking lead; refusing to launch"
        )
    raw_sync_to = os.environ.get("ADE_FLEET_SYNC_TIMEOUT_S", "86400").strip()
    try:
        sync_timeout_s = float(raw_sync_to) if raw_sync_to else 86400.0
    except (ValueError, OverflowError):
        sync_timeout_s = 86400.0
    if not math.isfinite(sync_timeout_s) or not (sync_timeout_s > 0.0):
        sync_timeout_s = 86400.0

    local_server_id = _resolve_local_server_id(fleet_cfg, paseo_json_fn)
    if frontier_plan is not None and (not local_server_id or not target_server_id):
        raise RuntimeError(
            "remote frontier launch requires both local and target server_id in fleet config (failing closed)"
        )

    # 3. Publish two-phase anti-herd `launching` lease onto disjoint ADE_FLEET_LEASES_V1 before provisioning.
    launch_lease: Any = None
    try:
        import ade_fleet_state as _fs

        launch_lease = _fs.ActiveLaunchLease(
            host=target_host,
            caller_host=local_host,
            slice_name=slice_name,
        )
        launch_lease.start()
    except Exception:  # noqa: BLE001 - anti-herd leases are best-effort
        launch_lease = None

    # 3b. For frontier slices: claim launch_claim atomically on shared NATS ledger BEFORE SSHing!
    frontier_claim_token: str | None = None
    frontier_holder = lead
    led = None
    if frontier_plan is not None:
        if frontier_modules_fn is None:
            if launch_lease is not None:
                launch_lease.release_pre_spawn()
            raise RuntimeError("frontier_modules_fn required for remote frontier launch")
        led, _ = frontier_modules_fn()
        if (
            hasattr(led, "is_isolated_ledger")
            and not led.is_isolated_ledger()
            and hasattr(led, "_resolve_nats_backend")
            and led._resolve_nats_backend(None, None) is None
        ):
            if launch_lease is not None:
                launch_lease.release_pre_spawn()
            raise RuntimeError(
                "remote frontier launch requires shared NATS frontier ledger (set ADE_FLEET_FRONTIER_NATS=1); failing closed"
            )
        token = str(uuid.uuid4())
        try:
            claimed = led.claim_launch(
                frontier_plan.reservation_id,
                claim_token=token,
                holder=None,
                allowed_holders=frontier_plan.allowed_holders,
                peers=frontier_plan.peers,
                origin_server_id=local_server_id,
                target_server_id=target_server_id,
            )
        except Exception as exc:  # noqa: BLE001 - turn Refused/LedgerError into clean Refused via RuntimeError
            if launch_lease is not None:
                launch_lease.release_pre_spawn()
            raise RuntimeError(
                f"could not claim frontier reservation {frontier_plan.reservation_id!r}: {_scrub_text(str(exc), limit=300)}"
            ) from exc
        if type(claimed) is not dict or type(claimed.get("holder")) is not str:
            if launch_lease is not None:
                launch_lease.release_pre_spawn()
            raise RuntimeError(f"frontier claim for {frontier_plan.reservation_id!r} returned invalid holder")
        frontier_claim_token = token
        frontier_holder = _validate_cli_value(claimed["holder"], label="frontier_holder")

    def _release_pre_spawn_claim() -> None:
        if launch_lease is not None:
            try:
                launch_lease.release_pre_spawn()
            except Exception:  # noqa: BLE001
                pass
        if frontier_claim_token and frontier_plan is not None and led is not None:
            try:
                led.unclaim_launch(frontier_plan.reservation_id, claim_token=frontier_claim_token)
            except Exception as exc:  # noqa: BLE001
                sys.stderr.write(
                    f"ade-worker-run: warning: could not release frontier launch claim: {_scrub_text(str(exc), limit=240)}\n"
                )

    # 4. Target-side admission + slot reservation (released in finally).
    try:
        admit_rc, admit_res_id, admit_err = _admit_remote(ssh_target)
    except (subprocess.TimeoutExpired, OSError, ValueError) as exc:
        _release_pre_spawn_claim()
        raise RuntimeError(f"target host {target_host} admission SSH error: {_scrub_text(str(exc), limit=300)}") from exc
    if admit_rc != 0:
        _release_pre_spawn_claim()
        safe_admit_err = _scrub_text(admit_err, limit=300)
        if admit_rc == 75:
            sys.stderr.write(f"ade-worker-run: target host {target_host} busy (rc 75): {safe_admit_err}\n")
            return 75, None
        raise RuntimeError(f"target host {target_host} admission failed: {safe_admit_err}")
    if launch_lease is not None and admit_res_id:
        launch_lease.bind_admit_reservation(admit_res_id)

    try:
        # 5. Provision clean repo + collision-free worktree + --ownerless claim on target host.
        wt_argv = [
            _remote_bin_path("ade-remote-worktree"),
            "--repo-name",
            repo,
            "--origin-url",
            git_meta["origin_url"],
            "--slice",
            slice_name,
            "--base-sha",
            git_meta["head_sha"],
            "--json",
        ]
        if git_meta.get("push_remote_name") and git_meta.get("push_remote_url"):
            wt_argv += [
                "--push-remote-name",
                git_meta["push_remote_name"],
                "--push-remote-url",
                git_meta["push_remote_url"],
            ]
        try:
            wt_r = _ssh_run(ssh_target, wt_argv, timeout=120.0)
        except (subprocess.TimeoutExpired, OSError, ValueError) as exc:
            _release_pre_spawn_claim()
            raise RuntimeError(
                f"remote worktree provisioning SSH error on {target_host}: {_scrub_text(str(exc), limit=300)}"
            ) from exc
        wt_out_bytes = (wt_r.stdout or b"").strip()
        wt_out_disp = _scrub_text((wt_r.stdout or b"").decode("utf-8", errors="replace").strip(), limit=200)
        wt_err_disp = _scrub_text((wt_r.stderr or b"").decode("utf-8", errors="replace").strip(), limit=300)
        if not _rc_is(wt_r, 0):
            _release_pre_spawn_claim()
            raise RuntimeError(f"remote worktree provisioning on {target_host} failed: {wt_err_disp or wt_out_disp}")
        try:
            wt_doc = _parse_json_strict(wt_out_bytes, label="remote worktree provisioning")
        except ValueError as exc:
            _release_pre_spawn_claim()
            raise RuntimeError(
                f"remote worktree provisioning returned non-JSON: {_scrub_text(str(exc), limit=200)}"
            ) from exc
        if (
            type(wt_doc) is not dict
            or wt_doc.get("ok") is not True
            or type(wt_doc.get("worktree_path")) is not str
            or type(wt_doc.get("repo_path")) is not str
        ):
            _release_pre_spawn_claim()
            err_msg = wt_doc.get("error") if type(wt_doc) is dict else None
            detail = _scrub_text(err_msg, limit=200) if type(err_msg) is str and err_msg else wt_out_disp
            raise RuntimeError(f"remote worktree provisioning error: {detail}")

        try:
            remote_repo = _validate_remote_path(wt_doc["repo_path"], label="remote repo_path")
            remote_wt = _validate_remote_path(wt_doc["worktree_path"], label="remote worktree_path")
        except ValueError as exc:
            _release_pre_spawn_claim()
            raise RuntimeError(f"remote worktree provisioning returned unsafe path: {_scrub_text(str(exc), limit=200)}") from exc
        raw_wt_branch = wt_doc.get("branch")
        if raw_wt_branch is not None and (type(raw_wt_branch) is not str or _has_forbidden_chars(raw_wt_branch)):
            _release_pre_spawn_claim()
            raise RuntimeError("remote worktree provisioning returned invalid branch name")

        # 6. Strip caller-local Report/Done labels (unless --no-footer) and rewrite local repo/worktree roots -> remote_wt.
        stripped = brief if no_footer else strip_report_and_done_labels(brief, report_patterns, done_patterns)
        rewrite_roots = [p for p in (worktree, primary_checkout, git_meta["repo_top"]) if p]
        if cwd and os.path.realpath(cwd) == os.path.realpath(git_meta["repo_top"]):
            rewrite_roots.append(cwd)
        remote_brief = rewrite_brief_for_remote(
            stripped,
            local_paths_to_replace=rewrite_roots,
            remote_worktree=remote_wt,
            caller_os=caller_os,
            target_os=target_os,
            remote_repo=remote_repo,
        )

        # 7. Invoke target-side ade-worker-run streaming remote_brief over stdin (--brief-file -).
        # Target owns Footer values:, STATUS: working stub, NO-REPORT receipt, and claim bind!
        remote_argv = [
            _remote_bin_path("ade-worker-run"),
            "--lead",
            lead,
            "--on-behalf-of-lead",
            "--lead-host",
            local_host,
            "--slice",
            slice_name,
            "--repo",
            repo,
            "--cwd",
            remote_repo,
            "--worktree",
            remote_wt,
            "--placement",
            placement,
            "--brief-file",
            "-",
        ]
        if local_server_id:
            remote_argv += ["--lead-server-id", local_server_id]
        if window_middle:
            remote_argv += ["--window-middle", window_middle]
        if no_footer:
            remote_argv.append("--no-footer")
        if need_sync_watcher:
            remote_argv.append("--defer-wake-to-sync")
        for m in clean_mcp_list:
            remote_argv += ["--mcp", m]
        if reservation_id:
            remote_argv += ["--reservation", reservation_id]
        if operator_override is not None:
            remote_argv += ["--operator-override", operator_override]
        if frontier_claim_token:
            remote_argv += ["--remote-frontier-claim-token", frontier_claim_token]
        clean_paseo_flags: list[str] = []
        for flag in paseo_flags:
            if type(flag) is not str or "\x00" in flag or _has_surrogate(flag):
                _release_pre_spawn_claim()
                raise RuntimeError("invalid paseo flag argument")
            clean_paseo_flags.append(flag)
        while clean_paseo_flags and clean_paseo_flags[-1] == "--":
            clean_paseo_flags.pop()
        remote_argv += ["--", *clean_paseo_flags]

        # Once target ade-worker-run is invoked, do NOT auto-unclaim on uncertain error (PR #1350 invariant).
        recover_suffix = ""
        if frontier_plan is not None and frontier_recover_hint_fn is not None:
            recover_suffix = f" ({_scrub_text(frontier_recover_hint_fn(frontier_plan.reservation_id, frontier_holder), limit=240)})"
        try:
            run_r = _ssh_run(ssh_target, remote_argv, input_bytes=remote_brief.encode("utf-8"), timeout=330.0)
        except subprocess.TimeoutExpired as exc:
            if launch_lease is not None:
                try:
                    launch_lease.stop_uncertain()
                except Exception:  # noqa: BLE001
                    pass
            partial_out = (exc.output or b"").decode("utf-8", errors="replace").strip() if type(exc.output) is bytes else str(exc.output or "").strip()
            partial_err = (exc.stderr or b"").decode("utf-8", errors="replace").strip() if type(exc.stderr) is bytes else str(exc.stderr or "").strip()
            detail = _scrub_text(partial_out or partial_err, limit=300)
            raise RuntimeError(
                f"remote ade-worker-run on {target_host} timed out after 330s (worker may already have launched; "
                f"check `paseo ls` on {target_host})"
                + (f": {detail}" if detail else "")
                + recover_suffix
            ) from exc
        except (OSError, ValueError) as exc:
            if launch_lease is not None:
                try:
                    launch_lease.stop_uncertain()
                except Exception:  # noqa: BLE001
                    pass
            raise RuntimeError(
                f"remote ade-worker-run SSH error on {target_host} (worker launch state uncertain): "
                f"{_scrub_text(str(exc), limit=300)}{recover_suffix}"
            ) from exc
        run_out_disp = _scrub_text((run_r.stdout or b"").decode("utf-8", errors="replace").strip(), limit=300)
        run_err_raw = (run_r.stderr or b"").decode("utf-8", errors="replace").strip()
        run_err_disp = _scrub_text(run_err_raw, keep_newlines=True) if run_err_raw else ""
        if run_err_disp:
            sys.stderr.write(run_err_disp + ("\n" if not run_err_disp.endswith("\n") else ""))
        if not _rc_is(run_r, 0):
            if launch_lease is not None:
                try:
                    launch_lease.stop_uncertain()
                except Exception:  # noqa: BLE001
                    pass
            err_tail = _scrub_text(run_out_disp or run_err_raw, limit=300)
            raise RuntimeError(
                f"remote ade-worker-run on {target_host} failed (rc {run_r.returncode}): {err_tail}{recover_suffix}"
            )
        try:
            # Target stdout is one JSON line (possibly preceded by harmless ssh banner; take last JSON line).
            raw_lines = [ln for ln in (run_r.stdout or b"").splitlines() if ln.strip()]
            if not raw_lines:
                raise ValueError("empty stdout")
            res = _parse_json_strict(raw_lines[-1], label="remote ade-worker-run")
        except (IndexError, ValueError) as exc:
            if launch_lease is not None:
                try:
                    launch_lease.stop_uncertain()
                except Exception:  # noqa: BLE001
                    pass
            raise RuntimeError(
                f"remote ade-worker-run on {target_host} printed non-JSON: {run_out_disp[:200]} "
                f"({_scrub_text(str(exc), limit=120)})"
            ) from exc
        if type(res) is not dict:
            if launch_lease is not None:
                try:
                    launch_lease.stop_uncertain()
                except Exception:  # noqa: BLE001
                    pass
            raise RuntimeError(
                f"remote ade-worker-run on {target_host} returned non-object JSON: {run_out_disp[:200]}"
            )
        if launch_lease is not None:
            agent_id = res.get("agentId")
            if type(agent_id) is str and agent_id.strip() and not _has_forbidden_chars(agent_id):
                raw_ts = res.get("spawnedAtMs")
                if type(raw_ts) is int and 0 <= raw_ts <= _MAX_SPAWNED_MS:
                    spawned_ms: int | None = raw_ts
                elif type(raw_ts) is float and math.isfinite(raw_ts) and 0.0 <= raw_ts <= float(_MAX_SPAWNED_MS):
                    spawned_ms = int(raw_ts)
                else:
                    spawned_ms = None
                launch_lease.mark_spawned(agent_id.strip(), spawned_at_ms=spawned_ms)
            else:
                launch_lease.stop_uncertain()
    finally:
        if launch_lease is not None:
            try:
                launch_lease.stop_uncertain()
            except Exception:  # noqa: BLE001
                pass
        _release_remote_admit(ssh_target, admit_res_id)

    # 8. Materialize local mirror sidecar `<localDonePath>.remote.json` + local stub + detached sync watcher.
    out: dict[str, Any] = dict(res)
    out["host"] = target_host
    out["serverId"] = target_server_id
    out["remoteWorktree"] = remote_wt
    out["remoteBranch"] = raw_wt_branch
    raw_remote_rep = res.get("reportPath")
    raw_remote_done = res.get("donePath")
    remote_rep = raw_remote_rep if type(raw_remote_rep) is str and raw_remote_rep and not _has_forbidden_chars(raw_remote_rep) else None
    remote_done = raw_remote_done if type(raw_remote_done) is str and raw_remote_done and not _has_forbidden_chars(raw_remote_done) else None
    if remote_rep:
        out["remoteReportPath"] = remote_rep
    if remote_done:
        out["remoteDonePath"] = remote_done

    if local_report_info and remote_rep and remote_done:
        local_rep = local_report_info["report"]
        local_done = local_report_info["done"]
        sidecar_path = Path(f"{local_done}.remote.json")
        sidecar_ok = False
        try:
            if type(local_rep) is not str or type(local_done) is not str:
                raise ValueError("local_report_info paths must be strings")
            if _has_forbidden_chars(local_rep) or _has_forbidden_chars(local_done):
                raise ValueError("local_report_info paths contain forbidden characters")
            if report_generated:
                reserve_local_stub_fn(local_report_info)
            sidecar_data = {
                "host": target_host,
                "ssh_target": ssh_target,
                "server_id": target_server_id,
                "agent_id": res.get("agentId"),
                "workspace_id": res.get("workspaceId"),
                "lead_id": lead,
                "slice": slice_name,
                "remote_worktree": remote_wt,
                "remote_report_path": remote_rep,
                "remote_done_path": remote_done,
                "local_report_path": local_rep,
                "local_done_path": local_done,
            }
            _atomic_write_json(sidecar_path, sidecar_data, mode=0o600)
            sidecar_ok = True
            out["reportPath"] = local_rep
            out["donePath"] = local_done
            out["remoteSidecar"] = str(sidecar_path)
            sys.stderr.write(
                f"ade-worker-run: remote worker on {target_host}; local report mirror {local_rep} "
                f"(sidecar {sidecar_path})\n"
            )
        except Exception as exc:  # noqa: BLE001 - never hide a launched remote worker on local mirror failure
            safe_exc = _scrub_text(str(exc), limit=300)
            out["localMirrorWarning"] = safe_exc
            sys.stderr.write(
                f"ade-worker-run: warning: remote worker {_scrub_text(res.get('agentId'), limit=80)} launched on {target_host}, "
                f"but local mirror/sidecar setup failed: {safe_exc}\n"
            )
        # Always spawn detached ade-remote-sync watcher (for both enrolled and non-enrolled leads) with 24 h timeout
        # so remote report & done marker materialize locally before waking the lead.
        if need_sync_watcher and sidecar_ok:
            watcher_argv = [
                sys.executable,
                str(sync_bin),
                "--sidecar",
                str(sidecar_path),
                "--expect-local-done",
                local_done,
                "--watch",
                "--timeout",
                f"{sync_timeout_s:g}",
                "--notify-lead",
            ]
            try:
                _spawn_sync_watcher(watcher_argv)
            except (OSError, ValueError) as exc:
                safe_exc = _scrub_text(str(exc), limit=300)
                out["syncWatcherError"] = safe_exc
                out["syncWatcherRestartCmd"] = shlex.join(watcher_argv)
                sys.stderr.write(
                    f"ade-worker-run: warning: could not spawn ade-remote-sync watcher ({safe_exc}); "
                    f"restart manually: {shlex.join(watcher_argv)}\n"
                )
    return 0, out


def _spawn_sync_watcher(argv: list[str]) -> Any:
    if type(argv) is not list or not argv:
        raise ValueError("sync watcher argv must be non-empty")
    for arg in argv:
        if type(arg) is not str or "\x00" in arg or _has_surrogate(arg):
            raise ValueError("sync watcher argv contains invalid argument")
    if not argv[0] or argv[0].startswith("-"):
        raise ValueError("sync watcher executable must not be empty or start with '-'")
    return subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
    )


def archive_window_remote(
    *,
    target_host: str,
    lead: str,
    window_middle: str | None,
    repo: str | None,
    placement: str,
    idle_handled: bool,
    dry_run: bool,
) -> tuple[int, str, str]:
    """Delegate `ade-worker-run archive-window` to `target_host` over SSH with shlex quoting."""
    lead = _validate_cli_value(lead, label="lead")
    placement = _validate_cli_value(placement, label="placement")
    if window_middle:
        window_middle = _validate_cli_value(window_middle, label="window_middle", allow_spaces=True)
    if repo:
        repo = _validate_cli_value(repo, label="repo", reject_traversal=True)
    hcfg, _ = _resolve_target_host_cfg(target_host)
    ssh_target = str(hcfg["ssh_target"])
    argv = [
        _remote_bin_path("ade-worker-run"),
        "archive-window",
        "--lead",
        lead,
        "--on-behalf-of-lead",
        "--placement",
        placement,
    ]
    if window_middle:
        argv += ["--window-middle", window_middle]
    if repo:
        argv += ["--repo", repo]
    if idle_handled:
        argv.append("--idle-handled")
    if dry_run:
        argv.append("--dry-run")
    try:
        r = _ssh_run(ssh_target, argv, timeout=60.0)
    except (subprocess.TimeoutExpired, OSError, ValueError) as exc:
        raise RuntimeError(f"remote archive-window SSH error on {target_host}: {_scrub_text(str(exc), limit=300)}") from exc
    rc = r.returncode
    if type(rc) is not int:
        raise RuntimeError(
            f"remote archive-window on {target_host} returned non-integer exit code: {_scrub_text(repr(rc), limit=40)}"
        )
    return (
        rc,
        (r.stdout or b"").decode("utf-8", errors="replace"),
        _scrub_text((r.stderr or b"").decode("utf-8", errors="replace"), keep_newlines=True),
    )
