"""ade_venice_guard: enforce specific operator approval for Venice.ai launches, with Dann-agent exemption.

Solves: block unauthorized Venice.ai prepaid API launches (pi/venice/*) unless explicitly approved by the operator
(ADE_ALLOW_VENICE=1) or invoked by an exempt Dann agent (host/user dann, techno-euphora repo, or Dann role).

Operator ruling (2026-12-07, 342df0b0 incident):
- Never use Venice.ai (`pi/venice/*` or `venice/*`) without **specific** operator approval for Venice.
  A generic "override gates" reply never authorizes Venice.
- Exception: Dann agents may call Venice without operator approval.

Shared by `bin/ade-worker-run`, `bin/ade-paseo-guard` (`libexec/agent-bin/paseo`), `bin/ade_self_session.py`,
and `bin/paseo-set-model`.
Stdlib-only; macOS and Linux compatible; fail closed on unreadable state, symlink traversal, or non-git dirs.
"""
from __future__ import annotations

from collections import deque
from collections.abc import Mapping, Sequence
import errno
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
from typing import Any, NamedTuple
from urllib.parse import unquote

try:
    import pwd
except ImportError:  # pragma: no cover - non-POSIX fallback
    pwd = None

ALLOW_VENICE_ENV = "ADE_ALLOW_VENICE"
FORBIDDEN_CHILD_ENV_KEYS = frozenset({ALLOW_VENICE_ENV, "VENICE_API_KEY"})
DANN_REPOS = frozenset({"techno-euphora"})
DANN_EXACT_ROLES = frozenset({"techno-euphora-lead", "lead_techno-euphora", "dann"})
DANN_ROLE_PREFIXES = ("dann-", "dann_", "techno-euphora-", "lead_dann", "lead_techno-euphora")
DANN_HOSTS = frozenset({"dann"})
DANN_USERS = frozenset({"dann"})
MAX_STATE_FILE_BYTES = 256 * 1024
PASEO_SHIM_MARKER = b"# ade-paseo-shim:"

_MAX_SHIM_READ_BYTES = 1024
_MAX_GIT_FILE_BYTES = 64 * 1024
_MAX_SUBPROC_OUTPUT_BYTES = 64 * 1024
_DEFAULT_SUBPROC_TIMEOUT = 10.0
_MAX_JSON_DEPTH = 128
_MAX_JSON_NODES = 100_000
_MAX_JSON_DIGITS = 4300
_MAX_PEM_HEADER_SCAN = 128
_MAX_UNQUOTE_PASSES = 4
_MAX_SCRUB_DEPTH = 4
_NON_SEQ_BASES = (str, bytes, bytearray, memoryview)

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
UUID_PREFIX_RE = re.compile(r"[0-9a-f][0-9a-f-]{5,35}")

# Single character-class matcher for O(N) scanning of C0/DEL/C1 controls and lone surrogates.
_CTL_OR_SURR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]")
_AUTH_HDR_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(proxy-authorization|authorization)[ \t]*([:=])[ \t]*",
    re.IGNORECASE | re.ASCII,
)
_BARE_PARAM_RE = re.compile(r"([?&#;])([A-Za-z0-9_.-]+)(=)([^&#;\s\"'<>)\]]*)")

_KNOWN_AUTH_SCHEMES = frozenset({
    "bearer", "basic", "token", "digest", "negotiate", "ntlm", "apikey", "api-key",
    "mac", "hawk", "oauth", "aws4-hmac-sha256", "bot", "ssws", "dpop",
})
_AUTH_PROSE_STOPWORDS = frozenset({
    "failed", "error", "required", "missing", "denied", "invalid", "expired",
    "rejected", "refused", "header", "value", "for", "from", "with", "when",
    "while", "and", "or", "is", "was", "not", "at", "in", "on", "by", "to",
    "done", "ok",
})
_SECRET_PARAM_KEYS = frozenset({
    "access_token", "id_token", "refresh_token", "auth_token", "api_key", "apikey",
    "token", "secret", "client_secret", "password", "passwd", "pass", "pwd", "pw",
    "signature", "sig", "x-amz-signature", "x-amz-security-token", "x-amz-credential",
    "x-goog-signature", "x-goog-credential", "x-goog-security-token",
    "private_key", "key", "auth", "authorization", "session", "session_id", "sessionid",
    "jsessionid", "phpsessid",
    "cookie", "bearer", "code", "credential", "credentials", "jwt", "sas", "sv",
    "oauth_token", "oauth_signature", "api_token", "pat", "go_token",
})
_SECRET_PARAM_SUFFIXES = (
    "_token", "_secret", "_password", "_passwd", "_api_key", "_apikey",
    "_signature", "_private_key",
)
_PEM_BEGIN = "-----BEGIN "
_PEM_END = "-----END "
_PEM_DASHES = "-----"
_PEM_LABEL_TOKENS = (
    "KEY", "CERT", "PGP", "PEM", "SSH", "CMS", "PKCS", "REQUEST", "CSR",
    "PARAM", "DSA", "RSA", "EC", "SECRET", "TOKEN", "X509", "CRL", "MESSAGE",
    "SIGNED", "BLOCK",
)
_URL_HARD_DELIMS = frozenset(" \t\r\n\"'<>`\\|")
_URL_TRAILING_PUNCT = ".,;:]}"
_AUTH_VALUE_DELIMS = frozenset(" \t\r\n,;)]}\"'<>&")

# Paseo CLI global options that take a separate value argument before the subcommand.
_PASEO_GLOBAL_VALUE_FLAGS = frozenset({
    "--host", "--home", "--config", "--server", "--url", "--token", "-H", "-o", "--format",
})
_PASEO_GLOBAL_VALUE_SHORTS = frozenset({"H", "o"})

# Paseo CLI subcommand options (run / agent run|create|update / schedule create|update) that take a value.
_PASEO_SUBCMD_VALUE_FLAGS = frozenset({
    "--provider", "--model", "-m", "--mode", "--title", "--name", "--thinking", "--effort",
    "--label", "--image", "--wait-timeout", "--base", "--branch", "--new-branch",
    "--worktree", "--worktree-mode", "--worktree-slug", "--pr-number", "--forge",
    "--env", "-e", "--system-prompt", "--timeout", "--output-schema",
    "--workspace", "--new-workspace", "--cwd", "--dir", "-C", "--host", "--home", "-H",
    "--config", "--server", "--url", "--token",
    "--goal", "--format", "-o", "--cron", "--schedule", "--timezone", "--tz",
    "--prompt", "--prompt-file", "--description", "--max-runs", "--expires-in",
})
_PASEO_SUBCMD_VALUE_SHORTS = frozenset({"m", "e", "C", "H", "o"})


class PaseoVeniceRequest(NamedTuple):
    verb: str | None
    provider_spec: str
    model_spec: str
    cwd: str | None
    target_agent_id: str | None
    paseo_home: str | None
    has_remote_host: bool
    forbidden_env_keys: tuple[str, ...]
    parse_error: str | None


def _is_seq(obj: Any) -> bool:
    if not isinstance(obj, Sequence) or isinstance(obj, Mapping):
        return False
    return not any(base in _NON_SEQ_BASES for base in type(obj).__mro__)


def _has_control_or_surrogate(text: str) -> bool:
    return _CTL_OR_SURR_RE.search(text) is not None


def _has_lone_surrogate(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            return True
    return False


def _fspath_str(raw: Any) -> str | None:
    if raw is None:
        return None
    try:
        resolved = os.fspath(raw)
    except (TypeError, ValueError):
        return None
    if type(resolved) is not str:
        return None
    return resolved


def _is_non_sticky_writable(mode: int) -> bool:
    return (mode & 0o022) != 0 and not (mode & stat.S_ISVTX)


# --- O(N) sanitizer ---------------------------------------------------------------------------------------------------


def _scan_csi_end(text: str, start: int, n: int) -> int:
    j = start
    while j < n and 0x30 <= ord(text[j]) <= 0x3F:
        j += 1
    while j < n and 0x20 <= ord(text[j]) <= 0x2F:
        j += 1
    if j < n and 0x40 <= ord(text[j]) <= 0x7E:
        return j + 1
    return j


def _scan_string_seq_end(text: str, start: int, n: int, *, allow_bel: bool) -> int:
    pos = start
    while pos < n:
        esc_pos = text.find("\x1b", pos)
        st_pos = text.find("\x9c", pos)
        bel_pos = text.find("\x07", pos) if allow_bel else -1
        best = n
        kind = ""
        if esc_pos != -1 and esc_pos < best:
            best = esc_pos
            kind = "esc"
        if st_pos != -1 and st_pos < best:
            best = st_pos
            kind = "st"
        if bel_pos != -1 and bel_pos < best:
            best = bel_pos
            kind = "bel"
        if not kind:
            return n
        if kind == "bel" or kind == "st":
            return best + 1
        if best + 1 < n and text[best + 1] == "\\":
            return best + 2
        return best
    return n


def _strip_ansi_and_controls(text: str) -> str:
    if _CTL_OR_SURR_RE.search(text) is None:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        m = _CTL_OR_SURR_RE.search(text, i)
        if m is None:
            out.append(text[i:])
            break
        start = m.start()
        if start > i:
            out.append(text[i:start])
        ch = text[start]
        code = ord(ch)
        if ch == "\x1b":
            if start + 1 >= n:
                i = n
                break
            nxt = text[start + 1]
            nxt_code = ord(nxt)
            if nxt == "[":
                i = _scan_csi_end(text, start + 2, n)
            elif nxt == "]":
                i = _scan_string_seq_end(text, start + 2, n, allow_bel=True)
            elif nxt in ("P", "X", "^", "_"):
                i = _scan_string_seq_end(text, start + 2, n, allow_bel=False)
            elif 0x20 <= nxt_code <= 0x2E:
                j = start + 2
                while j < n and 0x20 <= ord(text[j]) <= 0x2E:
                    j += 1
                if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                    i = j + 1
                else:
                    i = j
            elif 0x30 <= nxt_code <= 0x7E:
                i = start + 2
            else:
                i = start + 1
        elif ch == "\x9b":
            i = _scan_csi_end(text, start + 1, n)
        elif ch == "\x9d":
            i = _scan_string_seq_end(text, start + 1, n, allow_bel=True)
        elif ch in ("\x90", "\x98", "\x9e", "\x9f"):
            i = _scan_string_seq_end(text, start + 1, n, allow_bel=False)
        elif ch in ("\r", "\n", "\t"):
            out.append(" ")
            i = start + 1
        elif code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F or 0xD800 <= code <= 0xDFFF:
            i = start + 1
        else:
            out.append(ch)
            i = start + 1
    return "".join(out)


def _is_valid_pem_label(label: str) -> bool:
    stripped = label.strip()
    if not stripped:
        return False
    for ch in stripped:
        if not ((ch.isascii() and (ch.isupper() or ch.isdigit())) or ch in " -_."):
            return False
    return any(tok in stripped for tok in _PEM_LABEL_TOKENS) or stripped.replace(" ", "").isupper()


def _redact_pem(text: str) -> str:
    if _PEM_BEGIN not in text:
        return text
    n = len(text)
    # Build end-marker positions in a single O(N) pass so repeated BEGIN headers stay O(N).
    end_map: dict[str, deque[int]] = {}
    epos = 0
    while epos < n:
        e_start = text.find(_PEM_END, epos)
        if e_start == -1:
            break
        e_limit = min(n, e_start + _MAX_PEM_HEADER_SCAN)
        e_close = text.find(_PEM_DASHES, e_start + len(_PEM_END), e_limit)
        if e_close == -1:
            epos = e_start + len(_PEM_END)
            continue
        e_label = text[e_start + len(_PEM_END):e_close]
        if _is_valid_pem_label(e_label):
            end_map.setdefault(e_label, deque()).append(e_start)
            epos = e_close + len(_PEM_DASHES)
        else:
            epos = e_start + len(_PEM_END)

    out: list[str] = []
    pos = 0
    while pos < n:
        start = text.find(_PEM_BEGIN, pos)
        if start == -1:
            out.append(text[pos:])
            break
        out.append(text[pos:start])
        limit = min(n, start + _MAX_PEM_HEADER_SCAN)
        close = text.find(_PEM_DASHES, start + len(_PEM_BEGIN), limit)
        if close == -1:
            out.append(_PEM_BEGIN)
            pos = start + len(_PEM_BEGIN)
            continue
        label = text[start + len(_PEM_BEGIN):close]
        if not _is_valid_pem_label(label):
            out.append(_PEM_BEGIN)
            pos = start + len(_PEM_BEGIN)
            continue
        hdr_end = close + len(_PEM_DASHES)
        q = end_map.get(label)
        while q and q[0] < hdr_end:
            q.popleft()
        out.append("[REDACTED-PEM]")
        if q:
            end_at = q.popleft()
            pos = end_at + len(_PEM_END) + len(label) + len(_PEM_DASHES)
        else:
            pos = n
            break
    return "".join(out)


def _scan_quoted_end(text: str, start: int, n: int) -> int:
    quote = text[start]
    i = start + 1
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == quote:
            return i + 1
        i += 1
    return -1


def _scan_auth_param_end(text: str, start: int, n: int, *, allow_semi: bool = False) -> int:
    k_end = start
    while k_end < n:
        ch = text[k_end]
        if ch.isascii() and (ch.isalnum() or ch in "_-."):
            k_end += 1
        else:
            break
    if k_end == start:
        return -1
    eq = k_end
    while eq < n and text[eq] in (" ", "\t"):
        eq += 1
    if eq >= n or text[eq] != "=":
        return -1
    v_start = eq + 1
    while v_start < n and text[v_start] in (" ", "\t"):
        v_start += 1
    if v_start >= n:
        return eq + 1
    if text[v_start] in ("\"", "'"):
        q_end = _scan_quoted_end(text, v_start, n)
        return n if q_end == -1 else q_end
    v_end = v_start
    while v_end < n:
        ch = text[v_end]
        if ch in (" ", "\t", "\r", "\n", ",", ")", "]", "}", "<", ">"):
            break
        if ch == ";":
            if allow_semi and v_end + 1 < n and text[v_end + 1].isascii() and (
                text[v_end + 1].isalnum() or text[v_end + 1] in "_-"
            ):
                v_end += 1
                continue
            break
        v_end += 1
    return v_end


def _redact_auth_headers(text: str) -> str:
    if "authorization" not in text.lower():
        return text
    out: list[str] = []
    n = len(text)
    pos = 0
    for m in _AUTH_HDR_RE.finditer(text):
        if m.start() < pos:
            continue
        val_start = m.end()
        if text.startswith("[REDACTED]", val_start):
            after = val_start + len("[REDACTED]")
            if after >= n or text[after] in _AUTH_VALUE_DELIMS:
                out.append(text[pos:after])
                pos = after
                continue
            out.append(text[pos:val_start])
            end_pos = after
            while end_pos < n and text[end_pos] not in _AUTH_VALUE_DELIMS:
                end_pos += 1
            out.append("[REDACTED]")
            pos = end_pos
            continue
        out.append(text[pos:val_start])
        if val_start >= n:
            pos = n
            break
        if text[val_start] in ("\"", "'"):
            quote = text[val_start]
            q_end = _scan_quoted_end(text, val_start, n)
            if q_end == -1:
                out.append("[REDACTED]")
                pos = n
                break
            out.append(f"{quote}[REDACTED]{quote}")
            pos = q_end
            continue
        j = val_start
        while j < n and text[j] not in _AUTH_VALUE_DELIMS:
            j += 1
        if j == val_start:
            pos = val_start
            continue
        tok1 = text[val_start:j]
        end_pos = j
        k = j
        while k < n and text[k] in (" ", "\t"):
            k += 1
        if k > j and k < n and (text[k] not in _AUTH_VALUE_DELIMS or text[k] in ("\"", "'")):
            tok1_low = tok1.lower()
            is_param_scheme = tok1_low in ("digest", "hawk", "aws4-hmac-sha256")
            allow_semi = tok1_low == "aws4-hmac-sha256"
            if is_param_scheme:
                p_end = _scan_auth_param_end(text, k, n, allow_semi=allow_semi)
                if p_end != -1:
                    t2 = p_end
                elif text[k] in ("\"", "'"):
                    q_end = _scan_quoted_end(text, k, n)
                    t2 = n if q_end == -1 else q_end
                else:
                    t2 = k
                    while t2 < n and text[t2] not in _AUTH_VALUE_DELIMS:
                        t2 += 1
            elif text[k] in ("\"", "'"):
                q_end = _scan_quoted_end(text, k, n)
                t2 = n if q_end == -1 else q_end
            else:
                t2 = k
                while t2 < n and text[t2] not in _AUTH_VALUE_DELIMS:
                    t2 += 1
            tok2 = text[k:t2]
            if tok1_low in _KNOWN_AUTH_SCHEMES:
                end_pos = t2
                if is_param_scheme:
                    scan = t2
                    while scan < n:
                        ws = scan
                        while ws < n and text[ws] in (" ", "\t"):
                            ws += 1
                        if ws < n and text[ws] == ",":
                            p = ws + 1
                            while p < n and text[p] in (" ", "\t", ","):
                                p += 1
                            p_end = _scan_auth_param_end(text, p, n, allow_semi=allow_semi)
                            if p_end != -1:
                                end_pos = p_end
                                scan = p_end
                                continue
                        break
            elif tok2.lower() not in _AUTH_PROSE_STOPWORDS:
                end_pos = t2
        out.append("[REDACTED]")
        pos = end_pos
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _bounded_unquote(text: str, *, max_passes: int = _MAX_UNQUOTE_PASSES) -> str:
    cur = text
    for _ in range(max_passes):
        if "%" not in cur:
            break
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _is_secret_key(raw_key: str) -> bool:
    decoded = (_bounded_unquote(raw_key) if "%" in raw_key else raw_key).strip().lower()
    if not decoded:
        return False
    norm = decoded.replace("-", "_")
    return decoded in _SECRET_PARAM_KEYS or norm in _SECRET_PARAM_KEYS or norm.endswith(_SECRET_PARAM_SUFFIXES)


def _is_valid_port(port_str: str) -> bool:
    if not port_str or not port_str.isascii() or not port_str.isdigit():
        return False
    if port_str.startswith("0"):
        return False
    return 1 <= int(port_str) <= 65535


def _is_valid_authority_no_creds(auth: str) -> bool:
    if not auth or "@" in auth or "%" in auth:
        return False
    if any(ch.isspace() for ch in auth):
        return False
    if auth.startswith("["):
        close = auth.find("]")
        if close == -1:
            return False
        inner = auth[1:close]
        try:
            ipaddress.IPv6Address(inner)
        except ValueError:
            return False
        rest = auth[close + 1:]
        if not rest:
            return True
        if not rest.startswith(":"):
            return False
        return _is_valid_port(rest[1:])
    if auth.count(":") > 1:
        return False
    if ":" in auth:
        host, port_str = auth.split(":", 1)
        if not _is_valid_port(port_str):
            return False
    else:
        host = auth
    if not host or host.startswith(".") or host.endswith(".") or ".." in host:
        return False
    for label in host.split("."):
        if not label or label.startswith("-") or label.endswith("-"):
            return False
        for ch in label:
            if not (ch.isascii() and (ch.isalnum() or ch == "-")):
                return False
    return True


def _scheme_start_before(text: str, sep: int, floor: int) -> int:
    s_start = sep
    while s_start > floor:
        ch = text[s_start - 1]
        if ch.isascii() and (ch.isalnum() or ch in "+-."):
            s_start -= 1
        else:
            break
    while s_start < sep and not (text[s_start].isascii() and text[s_start].isalpha()):
        s_start += 1
    return s_start


def _scrub_kv_segment(segment: str, *, depth: int) -> str:
    if not segment:
        return segment
    if "://" not in segment and "%" not in segment and "=" not in segment:
        return segment
    seg_can_decode_secret = False
    if depth < _MAX_SCRUB_DEPTH and "%" in segment:
        dec_seg = _bounded_unquote(segment)
        if dec_seg != segment:
            seg_can_decode_secret = (
                "://" in dec_seg
                or dec_seg.count("=") > segment.count("=")
            )
    out: list[str] = []
    n = len(segment)
    pos = 0
    amp = segment.find("&", 0)
    semi = segment.find(";", 0)
    while pos <= n:
        if amp != -1 and amp < pos:
            amp = segment.find("&", pos)
        if semi != -1 and semi < pos:
            semi = segment.find(";", pos)
        if amp == -1 and semi == -1:
            end = n
            delim = ""
        elif amp == -1:
            end = semi
            delim = ";"
        elif semi == -1:
            end = amp
            delim = "&"
        elif amp < semi:
            end = amp
            delim = "&"
        else:
            end = semi
            delim = ";"
        pair = segment[pos:end]
        if "=" in pair:
            key, val = pair.split("=", 1)
            if "://" in key and depth < _MAX_SCRUB_DEPTH:
                scrubbed_pair = _scrub_urls_and_params(pair, depth=depth + 1)
                if _is_secret_key(key.rsplit("?", 1)[-1].rsplit("#", 1)[-1]):
                    s_key, sep_eq, _ = scrubbed_pair.partition("=")
                    out.append(f"{s_key}{sep_eq}[REDACTED]" if sep_eq else s_key)
                else:
                    out.append(scrubbed_pair)
            elif _is_secret_key(key):
                out.append(f"{key}=[REDACTED]")
            elif depth < _MAX_SCRUB_DEPTH and val and ("://" in val or (seg_can_decode_secret and "%" in val)):
                new_val = _scrub_urls_and_params(val, depth=depth + 1) if "://" in val else val
                if seg_can_decode_secret and "%" in new_val:
                    decoded = _bounded_unquote(new_val)
                    if decoded != new_val and ("://" in decoded or "=" in decoded):
                        scrubbed_dec = _scrub_urls_and_params(decoded, depth=depth + 1)
                        scrubbed_dec = _redact_bare_secret_params(scrubbed_dec, _decode_pass=False)
                        if scrubbed_dec != decoded:
                            new_val = scrubbed_dec
                out.append(f"{key}={new_val}")
            else:
                out.append(pair)
        elif depth < _MAX_SCRUB_DEPTH and pair and ("://" in pair or (seg_can_decode_secret and "%" in pair)):
            new_pair = _scrub_urls_and_params(pair, depth=depth + 1) if "://" in pair else pair
            if seg_can_decode_secret and "%" in new_pair:
                decoded = _bounded_unquote(new_pair)
                if decoded != new_pair and ("://" in decoded or "=" in decoded):
                    scrubbed_dec = _scrub_urls_and_params(decoded, depth=depth + 1)
                    scrubbed_dec = _redact_bare_secret_params(scrubbed_dec, _decode_pass=False)
                    if scrubbed_dec != decoded:
                        new_pair = scrubbed_dec
            out.append(new_pair)
        else:
            out.append(pair)
        if not delim:
            break
        out.append(delim)
        pos = end + 1
    return "".join(out)


def _scrub_single_url(scheme: str, rest: str, *, depth: int) -> str:
    n = len(rest)
    slash_pos = n
    for ch in ("/", "?", "#"):
        idx = rest.find(ch)
        if idx != -1 and idx < slash_pos:
            slash_pos = idx
    authority = rest[:slash_pos]
    tail = rest[slash_pos:]
    qf_pos = len(tail)
    for ch in ("?", "#"):
        idx = tail.find(ch)
        if idx != -1 and idx < qf_pos:
            qf_pos = idx
    path_part = tail[:qf_pos]
    qf_part = tail[qf_pos:]

    has_at_auth = "@" in authority
    host_for_check = authority
    if has_at_auth:
        last_at = authority.rfind("@")
        host_for_check = authority[last_at + 1:]
        authority = "[REDACTED]@" + host_for_check
    if "@" in path_part:
        is_safe_handle = (
            _is_valid_authority_no_creds(host_for_check)
            and path_part.startswith("/@")
            and "@" not in path_part[2:]
        )
        if not is_safe_handle:
            last_at = path_part.rfind("@")
            authority = "[REDACTED]"
            path_part = "@" + path_part[last_at + 1:]
    elif ";" in host_for_check:
        semi_idx = host_for_check.find(";")
        clean_host = host_for_check[:semi_idx + 1] + _scrub_kv_segment(host_for_check[semi_idx + 1:], depth=depth)
        authority = f"[REDACTED]@{clean_host}" if has_at_auth else clean_host

    if ";" in path_part:
        semi_idx = path_part.find(";")
        path_part = path_part[:semi_idx + 1] + _scrub_kv_segment(path_part[semi_idx + 1:], depth=depth)

    if qf_part:
        if qf_part.startswith("?"):
            hash_idx = qf_part.find("#")
            if hash_idx == -1:
                query_str = qf_part[1:]
                qf_part = "?" + _scrub_kv_segment(query_str, depth=depth)
            else:
                query_str = qf_part[1:hash_idx]
                frag_str = qf_part[hash_idx + 1:]
                qf_part = (
                    "?" + _scrub_kv_segment(query_str, depth=depth)
                    + "#" + _scrub_kv_segment(frag_str, depth=depth)
                )
        else:
            qf_part = "#" + _scrub_kv_segment(qf_part[1:], depth=depth)

    return f"{scheme}://{authority}{path_part}{qf_part}"


def _scrub_urls_and_params(text: str, *, depth: int = 0) -> str:
    if "://" not in text or depth > _MAX_SCRUB_DEPTH:
        return text
    out: list[str] = []
    n = len(text)
    pos = 0
    while pos < n:
        sep = text.find("://", pos)
        if sep == -1:
            out.append(text[pos:])
            break
        s_start = _scheme_start_before(text, sep, pos)
        if s_start >= sep:
            out.append(text[pos:sep + 3])
            pos = sep + 3
            continue
        out.append(text[pos:s_start])
        scheme = text[s_start:sep]
        auth_start = sep + 3

        next_sep = text.find("://", auth_start)
        next_scheme_start = _scheme_start_before(text, next_sep, auth_start) if next_sep != -1 else -1

        u_end = auth_start
        open_parens = 0
        seen_slash = False
        seen_qf = False
        while u_end < n:
            ch = text[u_end]
            if ch in _URL_HARD_DELIMS:
                break
            if ch == "(":
                open_parens += 1
            elif ch == ")":
                if open_parens == 0:
                    break
                open_parens -= 1
            elif ch == "/" and not seen_qf:
                seen_slash = True
            elif ch in ("?", "#"):
                seen_qf = True
            if next_scheme_start != -1 and u_end == next_scheme_start and not seen_qf:
                # Split before a second URL separated by `,`/`;` or nested inside the path component.
                prev = text[u_end - 1] if u_end > auth_start else ""
                if prev in (",", ";") or seen_slash:
                    if prev in (",", ";"):
                        u_end -= 1
                    break
            u_end += 1

        # Trim trailing sentence punctuation (keeping `]` of IPv6 literal with no path or `[REDACTED]`).
        raw_end = u_end
        while u_end > auth_start and text[u_end - 1] in _URL_TRAILING_PUNCT:
            if text[u_end - 1] == "]":
                if text[auth_start] == "[" and "/" not in text[auth_start:u_end]:
                    break
                if u_end >= 10 and text[u_end - 10:u_end] == "[REDACTED]":
                    break
            u_end -= 1

        rest = text[auth_start:u_end]
        out.append(_scrub_single_url(scheme, rest, depth=depth))
        if raw_end > u_end:
            out.append(text[u_end:raw_end])
        pos = raw_end
    return "".join(out)


def _redact_bare_params_once(text: str) -> str:
    if "=" not in text:
        return text
    if not any(ch in text for ch in "?&#;"):
        return text
    out: list[str] = []
    n = len(text)
    pos = 0
    for m in _BARE_PARAM_RE.finditer(text):
        key = m.group(2)
        if _is_secret_key(key):
            if (
                m.group(4) == "[REDACTED"
                and m.end() < n
                and text[m.end()] == "]"
            ):
                after = m.end() + 1
                if after >= n or text[after] in _AUTH_VALUE_DELIMS or text[after] in ("?", "#"):
                    continue
                end_pos = after
                while end_pos < n and text[end_pos] not in _AUTH_VALUE_DELIMS and text[end_pos] not in ("?", "#"):
                    end_pos += 1
                out.append(text[pos:m.start()])
                out.append(f"{m.group(1)}{key}=[REDACTED]")
                pos = end_pos
                continue
            out.append(text[pos:m.start()])
            out.append(f"{m.group(1)}{key}=[REDACTED]")
            pos = m.end()
    if not pos:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_bare_secret_params(text: str, *, _decode_pass: bool = True) -> str:
    res = _redact_bare_params_once(text)
    if not _decode_pass or "%" not in res:
        return res
    out: list[str] = []
    n = len(res)
    pos = 0
    while pos < n:
        if res[pos].isspace():
            out.append(res[pos])
            pos += 1
            continue
        end = pos
        while end < n and not res[end].isspace():
            end += 1
        word = res[pos:end]
        if "%" in word:
            decoded = _bounded_unquote(word)
            if decoded != word and any(
                decoded.count(tok) > word.count(tok)
                for tok in ("://", "@", "=", "?", "#", "&", ";", "/")
            ):
                scrubbed = _scrub_urls_and_params(decoded, depth=1)
                scrubbed = _redact_bare_params_once(scrubbed)
                if scrubbed != decoded:
                    out.append(scrubbed)
                else:
                    out.append(word)
            else:
                out.append(word)
        else:
            out.append(word)
        pos = end
    return "".join(out)


def _sanitize_text(text: Any) -> str:
    if type(text) is not str:
        return ""
    if not text:
        return ""
    s = _strip_ansi_and_controls(text)
    s = _redact_pem(s)
    s = _redact_auth_headers(s)
    s = _scrub_urls_and_params(s, depth=0)
    s = _redact_bare_secret_params(s)
    return s


# --- Strict JSON validation -------------------------------------------------------------------------------------------


def _preparse_json_check(
    raw_text: str,
    *,
    max_depth: int = _MAX_JSON_DEPTH,
    max_nodes: int = _MAX_JSON_NODES,
    max_digits: int = _MAX_JSON_DIGITS,
) -> None:
    n = len(raw_text)
    i = 0
    depth = 0
    nodes = 0
    in_string = False
    while i < n:
        ch = raw_text[i]
        if in_string:
            if ch == "\\":
                if i + 1 >= n:
                    raise ValueError("unterminated JSON escape")
                nxt = raw_text[i + 1]
                if nxt == "u":
                    if i + 6 > n:
                        raise ValueError("truncated JSON unicode escape")
                    try:
                        cp = int(raw_text[i + 2:i + 6], 16)
                    except ValueError as exc:
                        raise ValueError("invalid JSON unicode escape") from exc
                    if 0xD800 <= cp <= 0xDBFF:
                        if i + 12 > n or raw_text[i + 6:i + 8] != "\\u":
                            raise ValueError("lone high surrogate in JSON")
                        try:
                            low = int(raw_text[i + 8:i + 12], 16)
                        except ValueError as exc:
                            raise ValueError("invalid JSON low surrogate escape") from exc
                        if not (0xDC00 <= low <= 0xDFFF):
                            raise ValueError("lone high surrogate in JSON")
                        i += 12
                        continue
                    if 0xDC00 <= cp <= 0xDFFF:
                        raise ValueError("lone low surrogate in JSON")
                    i += 6
                    continue
                i += 2
                continue
            if ch == "\"":
                in_string = False
                i += 1
                continue
            code = ord(ch)
            if code < 0x20 or 0xD800 <= code <= 0xDFFF:
                raise ValueError("control character or lone surrogate in JSON string")
            i += 1
            continue

        if ch in " \t\r\n,:":
            i += 1
            continue
        if ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError("JSON nesting depth exceeded")
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node count exceeded")
            i += 1
            continue
        if ch in "}]":
            depth -= 1
            if depth < 0:
                raise ValueError("unbalanced JSON closing delimiter")
            i += 1
            continue
        if ch == "\"":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node count exceeded")
            in_string = True
            i += 1
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node count exceeded")
            digits = 0
            if ch == "-":
                i += 1
            while i < n and "0" <= raw_text[i] <= "9":
                digits += 1
                if digits > max_digits:
                    raise ValueError("JSON integer digit limit exceeded")
                i += 1
            if i < n and raw_text[i] == ".":
                i += 1
                while i < n and "0" <= raw_text[i] <= "9":
                    digits += 1
                    if digits > max_digits:
                        raise ValueError("JSON number digit limit exceeded")
                    i += 1
            if i < n and raw_text[i] in ("e", "E"):
                i += 1
                if i < n and raw_text[i] in ("+", "-"):
                    i += 1
                while i < n and "0" <= raw_text[i] <= "9":
                    digits += 1
                    if digits > max_digits:
                        raise ValueError("JSON exponent digit limit exceeded")
                    i += 1
            continue
        if ch.isascii() and ch.isalpha():
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node count exceeded")
            i += 1
            while i < n and raw_text[i].isascii() and raw_text[i].isalpha():
                i += 1
            continue
        raise ValueError("unexpected character in JSON")
    if in_string or depth != 0:
        raise ValueError("truncated JSON document")


def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if type(key) is not str or _has_lone_surrogate(key):
            raise ValueError("invalid JSON object key")
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = val
    return obj


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {token}")


def _parse_finite_float(token: str) -> float:
    if len(token) > _MAX_JSON_DIGITS + 32:
        raise ValueError("JSON float token too long")
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON float")
    return val


def _parse_bounded_int(token: str) -> int:
    digits = token[1:] if token.startswith("-") else token
    if len(digits) > _MAX_JSON_DIGITS:
        raise ValueError("JSON integer digit limit exceeded")
    return int(token)


def _strict_json_loads(raw_text: str, *, max_bytes: int = MAX_STATE_FILE_BYTES) -> Any:
    if type(raw_text) is not str:
        raise ValueError("JSON input must be str")
    if _has_lone_surrogate(raw_text):
        raise ValueError("lone surrogate in JSON input")
    if len(raw_text.encode("utf-8")) > max_bytes:
        raise ValueError("JSON byte cap exceeded")
    _preparse_json_check(raw_text)
    try:
        return json.loads(
            raw_text,
            object_pairs_hook=_no_dup_pairs,
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_float,
            parse_int=_parse_bounded_int,
        )
    except RecursionError as exc:
        raise ValueError("JSON recursion limit exceeded") from exc


# --- Safe path & descriptor I/O ---------------------------------------------------------------------------------------


def _validate_abs_dir_path(raw: Any) -> str | None:
    path_str = _fspath_str(raw)
    if path_str is None:
        return None
    if not path_str or not path_str.strip() or path_str != path_str.strip():
        return None
    if _has_control_or_surrogate(path_str):
        return None
    if path_str.startswith("~"):
        return None
    if not os.path.isabs(path_str):
        return None
    if "\\" in path_str:
        return None
    parts = path_str.split("/")
    if any(part == ".." for part in parts):
        return None
    return path_str


def _open_dir_nofollow(path_str: str) -> int | None:
    validated = _validate_abs_dir_path(path_str)
    if validated is None:
        return None
    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        cur_fd = os.open("/", dir_flags)
    except OSError:
        return None
    try:
        if not stat.S_ISDIR(os.fstat(cur_fd).st_mode):
            return None
        parts = [p for p in validated.split("/") if p and p != "."]
        for idx, part in enumerate(parts):
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if (
                    sys.platform == "darwin"
                    and idx == 0
                    and exc.errno == errno.ELOOP
                    and part in ("var", "tmp", "etc")
                ):
                    try:
                        st_link = os.stat(part, dir_fd=cur_fd, follow_symlinks=False)
                        link_target = os.readlink(part, dir_fd=cur_fd)
                    except OSError:
                        return None
                    if not stat.S_ISLNK(st_link.st_mode) or st_link.st_uid != 0:
                        return None
                    if link_target not in (f"private/{part}", f"/private/{part}"):
                        return None
                    priv_fd = -1
                    try:
                        priv_fd = os.open("private", dir_flags, dir_fd=cur_fd)
                        st_priv = os.fstat(priv_fd)
                        if (
                            not stat.S_ISDIR(st_priv.st_mode)
                            or st_priv.st_uid != 0
                            or _is_non_sticky_writable(st_priv.st_mode)
                        ):
                            return None
                        target_fd = os.open(part, dir_flags, dir_fd=priv_fd)
                    except OSError:
                        return None
                    finally:
                        if priv_fd >= 0:
                            os.close(priv_fd)
                    try:
                        st_target = os.fstat(target_fd)
                        if (
                            not stat.S_ISDIR(st_target.st_mode)
                            or st_target.st_uid != 0
                            or _is_non_sticky_writable(st_target.st_mode)
                        ):
                            os.close(target_fd)
                            return None
                    except OSError:
                        os.close(target_fd)
                        return None
                    next_fd = target_fd
                else:
                    return None
            try:
                if not stat.S_ISDIR(os.fstat(next_fd).st_mode):
                    os.close(next_fd)
                    return None
            except OSError:
                os.close(next_fd)
                return None
            os.close(cur_fd)
            cur_fd = next_fd
        ret_fd = cur_fd
        cur_fd = -1
        return ret_fd
    except OSError:
        return None
    finally:
        if cur_fd >= 0:
            os.close(cur_fd)


def _read_regular_fd(fd: int, max_bytes: int) -> bytes | None:
    st_file = os.fstat(fd)
    if not stat.S_ISREG(st_file.st_mode) or st_file.st_size > max_bytes:
        return None
    chunks: list[bytes] = []
    total = 0
    while True:
        want = min(8192, (max_bytes + 1) - total)
        if want <= 0:
            return None
        try:
            chunk = os.read(fd, want)
        except InterruptedError:
            continue
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def _read_regular_file_at(dir_fd: int, name: str, max_bytes: int) -> bytes | None:
    file_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    try:
        fd = os.open(name, file_flags, dir_fd=dir_fd)
        return _read_regular_fd(fd, max_bytes)
    except OSError:
        return None
    finally:
        if fd >= 0:
            os.close(fd)


def _resolve_paseo_home(
    paseo_home: str | Path | None,
    env_map: Mapping[str, Any],
) -> str | None:
    if paseo_home is not None:
        return _validate_abs_dir_path(paseo_home)
    if "PASEO_HOME" in env_map:
        return _validate_abs_dir_path(env_map["PASEO_HOME"])
    if "HOME" in env_map:
        home_base = _validate_abs_dir_path(env_map["HOME"])
    else:
        if pwd is None:
            return None
        try:
            pw_dir = pwd.getpwuid(os.getuid()).pw_dir
        except (KeyError, OSError, AttributeError):
            return None
        home_base = _validate_abs_dir_path(pw_dir)
    if home_base is None:
        return None
    return os.path.join(home_base, ".paseo")


# --- Bounded subprocess capture ---------------------------------------------------------------------------------------


def _kill_and_reap(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (OSError, ProcessLookupError, PermissionError):
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass


def _run_bounded(
    argv: Sequence[str],
    *,
    env: Mapping[str, str],
    timeout: float = _DEFAULT_SUBPROC_TIMEOUT,
    max_bytes: int = _MAX_SUBPROC_OUTPUT_BYTES,
) -> tuple[int, str, str] | None:
    if not _is_seq(argv) or not argv:
        return None
    if type(timeout) is bool or type(timeout) not in (int, float):
        return None
    try:
        timeout_f = float(timeout)
    except OverflowError:
        return None
    if not math.isfinite(timeout_f) or timeout_f <= 0.0:
        return None
    if type(max_bytes) is not int or max_bytes <= 0:
        return None
    cmd: list[str] = []
    for arg in argv:
        if type(arg) is not str or "\x00" in arg:
            return None
        cmd.append(arg)

    deadline = time.monotonic() + timeout_f
    proc: subprocess.Popen[bytes] | None = None
    sel: selectors.BaseSelector | None = None
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    stdout_len = 0
    stderr_len = 0
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=dict(env),
            close_fds=True,
            start_new_session=True,
        )
        if proc.stdout is None or proc.stderr is None:
            _kill_and_reap(proc)
            return None
        sel = selectors.DefaultSelector()
        for label, pipe in (("out", proc.stdout), ("err", proc.stderr)):
            os.set_blocking(pipe.fileno(), False)
            sel.register(pipe, selectors.EVENT_READ, data=label)
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _kill_and_reap(proc)
                return None
            events = sel.select(timeout=remaining)
            if not events:
                if time.monotonic() >= deadline:
                    _kill_and_reap(proc)
                    return None
                continue
            for key, _ in events:
                label = key.data
                fd = key.fileobj.fileno()
                try:
                    chunk = os.read(fd, 8192)
                except (BlockingIOError, InterruptedError):
                    continue
                except OSError:
                    sel.unregister(key.fileobj)
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                if label == "out":
                    stdout_len += len(chunk)
                    if stdout_len > max_bytes:
                        _kill_and_reap(proc)
                        return None
                    stdout_chunks.append(chunk)
                else:
                    stderr_len += len(chunk)
                    if stderr_len > max_bytes:
                        _kill_and_reap(proc)
                        return None
                    stderr_chunks.append(chunk)
        remaining = max(0.01, deadline - time.monotonic())
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            _kill_and_reap(proc)
            return None
        if type(rc) is not int:
            return None
        out_str = b"".join(stdout_chunks).decode("utf-8", errors="replace")
        err_str = b"".join(stderr_chunks).decode("utf-8", errors="replace")
        return rc, out_str, err_str
    except (OSError, ValueError):
        if proc is not None and proc.poll() is None:
            _kill_and_reap(proc)
        return None
    finally:
        if sel is not None:
            sel.close()
        if proc is not None:
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()


# --- Core policy helpers ----------------------------------------------------------------------------------------------


def _is_venice_ns(token: str) -> bool:
    if type(token) is not str:
        return False
    low = _strip_ansi_and_controls(token).strip().lower()
    if not low:
        return False
    return low == "venice" or low.startswith(("venice/", "venice:", "venice-"))


def is_venice_target(provider_spec: Any, model_spec: Any = None) -> bool:
    """True when `provider_spec` / `model_spec` targets Venice.ai (`venice`, `venice/*`, `venice:*`, `pi/venice*/*`)."""
    raw_prov = _strip_ansi_and_controls(provider_spec).strip() if type(provider_spec) is str else ""
    raw_model = _strip_ansi_and_controls(model_spec).strip() if type(model_spec) is str else ""
    if "/" in raw_prov:
        head, tail = raw_prov.split("/", 1)
    else:
        head, tail = raw_prov, ""
    if _is_venice_ns(head):
        return True
    for cand in (tail, raw_model):
        if _is_venice_ns(cand):
            return True
    return False


def format_target(provider_spec: Any, model_spec: Any = None) -> str:
    raw_prov = _sanitize_text(provider_spec).strip() if type(provider_spec) is str else ""
    raw_model = _sanitize_text(model_spec).strip() if type(model_spec) is str else ""
    if raw_prov and raw_model and "/" not in raw_prov:
        return _sanitize_text(f"{raw_prov}/{raw_model}")
    return raw_prov or raw_model or "venice"


def is_paseo_shim(binary: str | Path | None, *, env: Mapping[str, str] | None = None) -> bool:
    """True when `binary` resolves to a copy of `libexec/agent-bin/paseo` (checked by its header marker)."""
    raw_path = _fspath_str(binary)
    if raw_path is None or _has_control_or_surrogate(raw_path):
        return False
    raw = raw_path.strip()
    if not raw or raw_path != raw:
        return False
    if env is not None and not isinstance(env, Mapping):
        return False
    if os.sep not in raw and (os.altsep is None or os.altsep not in raw):
        if raw.startswith("-"):
            return False
        env_map = os.environ if env is None else env
        path_val = env_map.get("PATH")
        if path_val is not None and (type(path_val) is not str or _has_control_or_surrogate(path_val)):
            return False
        try:
            found = shutil.which(raw, path=path_val)
        except (OSError, RuntimeError, ValueError):
            return False
        if type(found) is not str or not found or _has_control_or_surrogate(found):
            return False
        raw = found
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = -1
    try:
        fd = os.open(raw, flags)
        st_file = os.fstat(fd)
        if not stat.S_ISREG(st_file.st_mode):
            return False
        chunks: list[bytes] = []
        total = 0
        while total < _MAX_SHIM_READ_BYTES:
            try:
                chunk = os.read(fd, _MAX_SHIM_READ_BYTES - total)
            except InterruptedError:
                continue
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        head = b"".join(chunks).split(b"\n")[:6]
    except (OSError, RuntimeError, ValueError):
        return False
    finally:
        if fd >= 0:
            os.close(fd)
    return any(line.startswith(PASEO_SHIM_MARKER) for line in head)


def safe_getcwd() -> str | None:
    try:
        cwd = os.getcwd()
    except (OSError, ValueError):
        return None
    if type(cwd) is not str or not cwd or _has_control_or_surrogate(cwd):
        return None
    return cwd


def is_dann_role(role: Any) -> bool:
    """True when a structured role string names a Dann agent role."""
    if type(role) is not str or _has_control_or_surrogate(role):
        return False
    low = role.strip().lower()
    if not low:
        return False
    return low in DANN_EXACT_ROLES or low.startswith(DANN_ROLE_PREFIXES)


def labels_dann_role(labels: Mapping[str, Any] | None) -> str | None:
    """Return the matched Dann role label string from `labels`, or None."""
    if not isinstance(labels, Mapping):
        return None
    for key in ("ade.role", "ade.coord.role"):
        val = labels.get(key)
        if is_dann_role(val):
            return f"{key}={_sanitize_text(val.strip())}"
    return None


def _short_hostname(host: str | None = None) -> str:
    if host is None:
        try:
            raw = socket.gethostname()
        except (OSError, ValueError):
            return ""
    else:
        raw = host
    if type(raw) is not str or _has_control_or_surrogate(raw):
        return ""
    stripped = raw.strip()
    if not stripped or stripped.startswith("-") or any(ch.isspace() for ch in stripped):
        return ""
    return stripped.split(".", 1)[0].lower()


def _current_username(user: str | None = None) -> str:
    """Read the real OS username from the uid passwd entry (never trusts USER/LOGNAME env vars)."""
    if user is not None:
        if type(user) is not str or _has_control_or_surrogate(user):
            return ""
        stripped = user.strip()
        if not stripped or stripped.startswith("-") or any(ch.isspace() for ch in stripped):
            return ""
        return stripped.lower()
    if pwd is None:
        return ""
    try:
        pw_name = pwd.getpwuid(os.getuid()).pw_name
    except (KeyError, OSError, AttributeError):
        return ""
    if type(pw_name) is not str or _has_control_or_surrogate(pw_name):
        return ""
    stripped = pw_name.strip()
    if not stripped or stripped.startswith("-") or any(ch.isspace() for ch in stripped):
        return ""
    return stripped.lower()


def _repo_name_from_remote(url: str) -> str | None:
    if type(url) is not str:
        return None
    s = url.rstrip("\r\n")
    if not s or _has_control_or_surrogate(s):
        return None
    s = s.strip()
    if not s:
        return None
    # Cut query and fragment first so slashes in `?ref=a/b` or `#a/b` never mask the repo name.
    qf_pos = len(s)
    for ch in ("?", "#"):
        idx = s.find(ch)
        if idx != -1 and idx < qf_pos:
            qf_pos = idx
    s = s[:qf_pos].rstrip("/")
    if not s:
        return None

    has_scheme = False
    scheme_end = s.find("://")
    if scheme_end != -1:
        has_scheme = True
        scheme = s[:scheme_end].lower()
        rest = s[scheme_end + 3:]
        if scheme == "file":
            path = rest
        else:
            slash_idx = rest.find("/")
            if slash_idx == -1:
                return None
            path = rest[slash_idx:]
    else:
        colon_idx = s.find(":")
        if colon_idx > 0 and "/" not in s[:colon_idx]:
            path = s[colon_idx + 1:]
            # Guard against credential-only `user:pass@host` without a path.
            if "@" in path and "/" not in path:
                return None
        else:
            path = s

    path = path.rstrip("/")
    if not path:
        return None
    tail = path.rsplit("/", 1)[-1]
    if not has_scheme and ":" in tail:
        tail = tail.rsplit(":", 1)[-1]
    if not has_scheme and "@" in tail:
        return None
    low = tail.strip().lower()
    if low.endswith(".git"):
        low = low[:-4]
    if not low or low in (".", "..") or "\\" in low or _has_control_or_surrogate(low):
        return None
    return low


def _validate_git_marker_bounded(path: str) -> bool:
    """Validate any regular `.git` file encountered along `path` ancestors via bounded O_NOFOLLOW read."""
    cur = path
    while True:
        parent = os.path.dirname(cur)
        parent_fd = _open_dir_nofollow(cur)
        if parent_fd is None:
            return False
        try:
            try:
                st_git = os.stat(".git", dir_fd=parent_fd, follow_symlinks=False)
            except OSError:
                st_git = None
            if st_git is not None:
                if stat.S_ISDIR(st_git.st_mode):
                    return True
                if stat.S_ISLNK(st_git.st_mode):
                    return False
                if not stat.S_ISREG(st_git.st_mode):
                    return False
                raw = _read_regular_file_at(parent_fd, ".git", _MAX_GIT_FILE_BYTES)
                if raw is None:
                    return False
                try:
                    text = raw.decode("utf-8", errors="strict").rstrip("\r\n")
                except UnicodeDecodeError:
                    return False
                if not text or _has_control_or_surrogate(text):
                    return False
                return text.startswith("gitdir:")
        finally:
            os.close(parent_fd)
        if parent == cur:
            return True
        cur = parent


def git_repo_of(cwd: str | None) -> str | None:
    """Return the lowercase git repository name for `cwd`, or None when `cwd` is not a readable git checkout.

    Fail closed: never falls back to a non-git directory's basename.
    """
    raw = _fspath_str(cwd)
    if raw is None or not raw or not raw.strip() or raw != raw.strip():
        return None
    if _has_control_or_surrogate(raw):
        return None
    if raw.startswith("~"):
        if "HOME" in os.environ and _validate_abs_dir_path(os.environ["HOME"]) is None:
            return None
        try:
            expanded = os.path.expanduser(raw)
        except (OSError, RuntimeError, ValueError):
            return None
        if type(expanded) is not str or expanded.startswith("~") or _has_control_or_surrogate(expanded):
            return None
    else:
        expanded = raw
    try:
        path = os.path.realpath(expanded, strict=True)
        if type(path) is not str or _has_control_or_surrogate(path) or not os.path.isdir(path):
            return None
    except (OSError, RuntimeError, ValueError):
        return None
    if not _validate_git_marker_bounded(path):
        return None
    env = {
        k: v
        for k, v in os.environ.items()
        if type(k) is str and type(v) is str and not k.startswith("GIT_")
    }
    env["GIT_TERMINAL_PROMPT"] = "0"
    common_res = _run_bounded(
        ["git", "-C", path, "rev-parse", "--path-format=absolute", "--git-common-dir"],
        env=env,
    )
    if common_res is None:
        return None
    common_rc, common_out, _ = common_res
    common_str = common_out.rstrip("\r\n")
    if common_rc != 0 or not common_str or _has_control_or_surrogate(common_str):
        return None
    common_str = common_str.strip()
    if not os.path.isabs(common_str):
        return None
    remote_res = _run_bounded(
        ["git", "-C", path, "config", "--get", "remote.origin.url"],
        env=env,
    )
    if remote_res is not None:
        remote_rc, remote_out, _ = remote_res
        if remote_rc == 0 and remote_out.strip():
            remote_name = _repo_name_from_remote(remote_out)
            if remote_name:
                return remote_name
    common = Path(common_str)
    raw_name = common.parent.name if common.name == ".git" else common.name
    low = raw_name.strip().lower()
    if low.endswith(".git"):
        low = low[:-4]
    if not low or low in (".", "..") or _has_control_or_surrogate(low):
        return None
    return low


def read_agent_state(agent_id: str | None, *, paseo_home: str | Path | None = None,
                     env: Mapping[str, str] | None = None,
                     allow_prefix: bool = False) -> tuple[dict[str, Any], str | None]:
    """Read `(labels, cwd)` from a local Paseo agent state file, failing closed to `({}, None)`.

    Rejects symlinked `agents/` or workspace directories, opens the state file with `O_NOFOLLOW`,
    verifies regular file type via `fstat`, and enforces a 256 KiB read cap. When `allow_prefix=True`,
    a unique lowercase UUID prefix (>= 6 hex/dash chars) matching exactly one state file is resolved.
    """
    if type(agent_id) is not str or type(allow_prefix) is not bool:
        return {}, None
    if _has_control_or_surrogate(agent_id):
        return {}, None
    if "/" in agent_id or "\\" in agent_id or ".." in agent_id or "." in agent_id:
        return {}, None
    aid = agent_id.strip().lower()
    if not aid:
        return {}, None
    exact = bool(UUID_RE.fullmatch(aid))
    if not exact and not (allow_prefix and UUID_PREFIX_RE.fullmatch(aid)):
        return {}, None
    if env is not None and not isinstance(env, Mapping):
        return {}, None
    env_map = os.environ if env is None else env
    home_str = _resolve_paseo_home(paseo_home, env_map)
    if home_str is None:
        return {}, None

    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    home_fd = _open_dir_nofollow(home_str)
    if home_fd is None:
        return {}, None
    agents_fd = -1
    raw_bytes: bytes | None = None
    try:
        try:
            agents_fd = os.open("agents", dir_flags, dir_fd=home_fd)
        except OSError:
            return {}, None
        finally:
            os.close(home_fd)
            home_fd = -1
        if not stat.S_ISDIR(os.fstat(agents_fd).st_mode):
            return {}, None
        matches: list[tuple[str, str]] = []
        with os.scandir(agents_fd) as entries:
            for entry in entries:
                ename = entry.name
                if not ename or ename in (".", "..") or "/" in ename or "\\" in ename:
                    continue
                if _has_control_or_surrogate(ename):
                    continue
                sub_fd = -1
                try:
                    sub_fd = os.open(ename, dir_flags, dir_fd=agents_fd)
                    if not stat.S_ISDIR(os.fstat(sub_fd).st_mode):
                        continue
                    if exact:
                        fname = f"{aid}.json"
                        try:
                            st_cand = os.stat(fname, dir_fd=sub_fd, follow_symlinks=False)
                        except OSError:
                            continue
                        if stat.S_ISREG(st_cand.st_mode):
                            matches.append((ename, fname))
                    else:
                        with os.scandir(sub_fd) as sub_entries:
                            for sub in sub_entries:
                                sname = sub.name
                                if not sname or "/" in sname or "\\" in sname or _has_control_or_surrogate(sname):
                                    continue
                                slow = sname.lower()
                                if (
                                    slow.endswith(".json")
                                    and slow[:-5].startswith(aid)
                                    and UUID_RE.fullmatch(slow[:-5])
                                ):
                                    try:
                                        st_cand = os.stat(sname, dir_fd=sub_fd, follow_symlinks=False)
                                    except OSError:
                                        continue
                                    if stat.S_ISREG(st_cand.st_mode):
                                        matches.append((ename, sname))
                                        if len(matches) > 1:
                                            return {}, None
                except OSError:
                    continue
                finally:
                    if sub_fd >= 0:
                        os.close(sub_fd)
                if len(matches) > 1:
                    return {}, None
        if len(matches) != 1:
            return {}, None
        sub_name, file_name = matches[0]
        sub_fd = -1
        try:
            sub_fd = os.open(sub_name, dir_flags, dir_fd=agents_fd)
            if not stat.S_ISDIR(os.fstat(sub_fd).st_mode):
                return {}, None
            raw_bytes = _read_regular_file_at(sub_fd, file_name, MAX_STATE_FILE_BYTES)
        except OSError:
            return {}, None
        finally:
            if sub_fd >= 0:
                os.close(sub_fd)
    except (OSError, RuntimeError, ValueError):
        return {}, None
    finally:
        if home_fd >= 0:
            os.close(home_fd)
        if agents_fd >= 0:
            os.close(agents_fd)

    if raw_bytes is None or len(raw_bytes) > MAX_STATE_FILE_BYTES:
        return {}, None
    try:
        raw_text = raw_bytes.decode("utf-8", errors="strict")
        data = _strict_json_loads(raw_text, max_bytes=MAX_STATE_FILE_BYTES)
    except (UnicodeDecodeError, ValueError):
        return {}, None
    if type(data) is not dict:
        return {}, None
    raw_labels = data.get("labels")
    labels = raw_labels if type(raw_labels) is dict else {}
    raw_cwd = data.get("cwd")
    cwd = (
        raw_cwd
        if type(raw_cwd) is str and raw_cwd.strip() and not _has_control_or_surrogate(raw_cwd)
        else None
    )
    return labels, cwd


def is_dann_agent(
    *,
    env: Mapping[str, str] | None = None,
    labels: Mapping[str, Any] | None = None,
    caller_labels: Mapping[str, Any] | None = None,
    roles: Sequence[str | None] = (),
    cwds: Sequence[str | None] = (),
    agent_ids: Sequence[str | None] = (),
    paseo_home: str | Path | None = None,
    host: str | None = None,
    user: str | None = None,
    allow_agent_prefix: bool = False,
) -> tuple[bool, str | None]:
    """Return `(True, reason)` when the caller/launch is a Dann agent (exempt from Venice approval).

    Only verified identity signals grant exemption: host/user `dann` (real uid passwd lookup),
    persisted Paseo state files of caller/lead/target agents (their stored `ade.role`/`ade.coord.role`
    or git repo), verified `caller_labels`/`roles` from predecessor/enrolled state, or a real git
    checkout of `techno-euphora`. Untrusted launch-time CLI `--label` arguments are never trusted.
    """
    _ = labels  # untrusted launch labels never self-grant Dann exemption
    if type(allow_agent_prefix) is not bool:
        return False, None
    if env is not None and not isinstance(env, Mapping):
        return False, None
    if not _is_seq(roles) or not _is_seq(cwds) or not _is_seq(agent_ids):
        return False, None
    if host is not None and type(host) is not str:
        return False, None
    if user is not None and type(user) is not str:
        return False, None
    env_map = os.environ if env is None else env
    short_host = _short_hostname(host)
    if short_host in DANN_HOSTS:
        return True, f"host={short_host}"
    uname = _current_username(user)
    if uname in DANN_USERS:
        return True, f"user={uname}"
    for r in roles:
        if is_dann_role(r):
            return True, f"role={_sanitize_text(r.strip())}"
    matched_caller = labels_dann_role(caller_labels)
    if matched_caller:
        return True, _sanitize_text(matched_caller)
    all_cwds: list[str] = []
    for c in cwds:
        c_str = _fspath_str(c)
        if c_str is not None and c_str.strip() and not _has_control_or_surrogate(c_str):
            all_cwds.append(c_str)
    seen_ids: set[str] = set()
    for aid in agent_ids:
        if type(aid) is not str or _has_control_or_surrogate(aid):
            continue
        norm_id = aid.strip().lower()
        if not norm_id or norm_id in seen_ids:
            continue
        seen_ids.add(norm_id)
        st_labels, st_cwd = read_agent_state(
            norm_id, paseo_home=paseo_home, env=env_map, allow_prefix=allow_agent_prefix,
        )
        matched = labels_dann_role(st_labels)
        if matched:
            return True, _sanitize_text(matched)
        if st_cwd:
            all_cwds.append(st_cwd)
    seen_cwds: set[str] = set()
    for c in all_cwds:
        if c in seen_cwds:
            continue
        seen_cwds.add(c)
        repo = git_repo_of(c)
        if repo in DANN_REPOS:
            return True, f"repo={_sanitize_text(repo)}"
    return False, None


def is_venice_operator_approved(env: Mapping[str, str] | None = None) -> bool:
    """True ONLY when `ADE_ALLOW_VENICE=1` is explicitly set in `env`."""
    if env is not None and not isinstance(env, Mapping):
        return False
    env_map = os.environ if env is None else env
    val = env_map.get(ALLOW_VENICE_ENV)
    if type(val) is not str or _has_control_or_surrogate(val):
        return False
    return val.strip() == "1"


def check_venice_launch(
    provider_spec: Any,
    model_spec: Any = None,
    *,
    env: Mapping[str, str] | None = None,
    labels: Mapping[str, Any] | None = None,
    caller_labels: Mapping[str, Any] | None = None,
    roles: Sequence[str | None] = (),
    cwds: Sequence[str | None] = (),
    agent_ids: Sequence[str | None] = (),
    paseo_home: str | Path | None = None,
    host: str | None = None,
    user: str | None = None,
    allow_agent_prefix: bool = False,
) -> tuple[bool, str]:
    """Judge whether launching/switching to `(provider_spec, model_spec)` is allowed.

    Returns `(allowed, detail)`:
    - `(True, "not-venice")` for non-Venice targets
    - `(True, "dann-exempt:<reason>")` for Dann agents (exempt without operator approval)
    - `(True, "operator-approved:ADE_ALLOW_VENICE=1")` when explicitly approved for this single launch
    - `(False, refusal_message)` otherwise (fail closed)
    """
    if not is_venice_target(provider_spec, model_spec):
        return True, "not-venice"
    dann_ok, dann_why = is_dann_agent(
        env=env,
        labels=labels,
        caller_labels=caller_labels,
        roles=roles,
        cwds=cwds,
        agent_ids=agent_ids,
        paseo_home=paseo_home,
        host=host,
        user=user,
        allow_agent_prefix=allow_agent_prefix,
    )
    if dann_ok:
        return True, _sanitize_text(f"dann-exempt:{dann_why}")
    if is_venice_operator_approved(env):
        return True, f"operator-approved:{ALLOW_VENICE_ENV}=1"
    target = format_target(provider_spec, model_spec)
    return False, _sanitize_text(
        f"refusing Venice.ai target {target!r}: Venice requires specific operator approval for Venice "
        f"(a generic gate override never authorizes Venice; Dann agents are exempt). "
        f"Ask the operator explicitly to approve Venice for this task, then set {ALLOW_VENICE_ENV}=1 "
        f"for that single launch"
    )


def _check_env_value(raw_val: str, forbidden: list[str]) -> None:
    if type(raw_val) is not str:
        return
    s = _strip_ansi_and_controls(raw_val).strip()
    key = s.split("=", 1)[0].strip().upper()
    if key in FORBIDDEN_CHILD_ENV_KEYS:
        if key not in forbidden:
            forbidden.append(key)
        return
    up = s.upper()
    for bad in FORBIDDEN_CHILD_ENV_KEYS:
        if bad in up and bad not in forbidden:
            forbidden.append(bad)


def _skip_global_opts(
    args: Sequence[str], i: int, *, paseo_home: str | None, has_remote_host: bool,
) -> tuple[int, str | None, bool, bool]:
    """Advance `i` past Paseo global options. Returns `(new_i, paseo_home, has_remote_host, hit_double_dash)`."""
    if not _is_seq(args) or type(i) is not int or i < 0 or type(has_remote_host) is not bool:
        return 0, None, False, False
    n = len(args)
    while i < n:
        tok = args[i]
        if type(tok) is not str or _has_control_or_surrogate(tok):
            return i, paseo_home, has_remote_host, False
        if tok == "--":
            return i, paseo_home, has_remote_host, True
        if not tok.startswith("-") or tok == "-":
            return i, paseo_home, has_remote_host, False
        if tok.startswith("--"):
            flag, sep, val = tok.partition("=")
            if flag == "--home":
                if sep:
                    cleaned = val.strip()
                    paseo_home = cleaned if cleaned and not _has_control_or_surrogate(cleaned) else None
                    i += 1
                else:
                    if i + 1 < n and type(args[i + 1]) is str:
                        cleaned = args[i + 1].strip()
                        paseo_home = cleaned if cleaned and not _has_control_or_surrogate(cleaned) else None
                    else:
                        paseo_home = None
                    i += 2
                continue
            if flag == "--host":
                has_remote_host = True
                i += 1 if sep else 2
                continue
            if not sep and flag in _PASEO_GLOBAL_VALUE_FLAGS:
                i += 2
            else:
                i += 1
            continue
        # Short flag or short cluster (e.g. `-H bigmac`, `-qo json`, `-qojson`)
        cluster = tok[1:]
        consumed_next = False
        for pos, ch in enumerate(cluster):
            if ch in _PASEO_GLOBAL_VALUE_SHORTS:
                if ch == "H":
                    has_remote_host = True
                if pos == len(cluster) - 1:
                    consumed_next = True
                break
        i += 2 if consumed_next else 1
    return i, paseo_home, has_remote_host, False


def inspect_paseo_argv(args: Sequence[str]) -> PaseoVeniceRequest:
    """Inspect a `paseo` CLI argv for `run`, `agent run|create|update`, or `schedule create|update`.

    Handles global options (`-o`, `--format`, `-H`, `--host`, `--home`, short clusters like `-qo`),
    subcommand options including short clusters (`-qm venice/...`, `-qmvenice/...`, `-qeADE_ALLOW_VENICE=1`),
    and `--env`/`-e` smuggling checks. Option parsing stops at `--`, so brief text is never parsed as flags.
    """
    if not _is_seq(args):
        return PaseoVeniceRequest(None, "", "", None, None, None, False, (), "invalid argv: expected sequence")
    n = len(args)
    i, paseo_home, has_remote_host, hit_dd = _skip_global_opts(
        args, 0, paseo_home=None, has_remote_host=False,
    )
    if hit_dd or i >= n:
        return PaseoVeniceRequest(None, "", "", None, None, paseo_home, has_remote_host, (), None)
    if type(args[i]) is not str or _has_control_or_surrogate(args[i]):
        return PaseoVeniceRequest(None, "", "", None, None, None, has_remote_host, (), "invalid argument token")

    first = args[i]
    verb: str | None = None
    if first == "run":
        verb = "run"
        i += 1
    elif first in ("agent", "schedule"):
        i += 1
        i, paseo_home, has_remote_host, hit_dd = _skip_global_opts(
            args, i, paseo_home=paseo_home, has_remote_host=has_remote_host,
        )
        if hit_dd or i >= n:
            return PaseoVeniceRequest(None, "", "", None, None, paseo_home, has_remote_host, (), None)
        if type(args[i]) is not str or _has_control_or_surrogate(args[i]):
            return PaseoVeniceRequest(None, "", "", None, None, None, has_remote_host, (), "invalid subcommand token")
        allowed_subs = ("run", "create", "update") if first == "agent" else ("create", "update")
        if args[i] in allowed_subs:
            verb = f"{first} {args[i]}"
            i += 1
        else:
            return PaseoVeniceRequest(None, "", "", None, None, paseo_home, has_remote_host, (), None)
    else:
        return PaseoVeniceRequest(None, "", "", None, None, paseo_home, has_remote_host, (), None)

    provider_spec = ""
    model_spec = ""
    cwd: str | None = None
    target_agent_id: str | None = None
    forbidden_env: list[str] = []
    parse_error: str | None = None

    while i < n:
        tok = args[i]
        if type(tok) is not str:
            parse_error = "non-string argument in argv"
            break
        if tok == "--":
            break
        if _has_control_or_surrogate(tok):
            # Still inspect `--env`/`-e` and provider/model smuggling before reporting parse_error.
            cleaned_tok = _strip_ansi_and_controls(tok)
            if cleaned_tok.startswith("--env="):
                _check_env_value(cleaned_tok[6:], forbidden_env)
            elif cleaned_tok.startswith("--provider="):
                provider_spec = _sanitize_text(cleaned_tok[11:]).strip()
            elif cleaned_tok.startswith("--model="):
                model_spec = _sanitize_text(cleaned_tok[8:]).strip()
            elif cleaned_tok.startswith("-") and not cleaned_tok.startswith("--"):
                fp, s_eq, ev = cleaned_tok.partition("=")
                cl = fp[1:]
                for cpos, cch in enumerate(cl):
                    if cch in _PASEO_SUBCMD_VALUE_SHORTS:
                        rem_c = cl[cpos + 1:]
                        val_c = f"{rem_c}={ev}" if (rem_c and s_eq) else (rem_c or ev)
                        if cch == "e":
                            _check_env_value(val_c, forbidden_env)
                        elif cch == "m":
                            model_spec = _sanitize_text(val_c).strip()
                        break
            parse_error = parse_error or "control character in argument"
            i += 1
            continue
        if not tok.startswith("-") or tok == "-":
            if verb == "agent update" and target_agent_id is None:
                target_agent_id = tok.strip()
            i += 1
            continue
        if tok.startswith("--"):
            flag, sep, val = tok.partition("=")
            if flag in _PASEO_SUBCMD_VALUE_FLAGS:
                if sep:
                    value = val
                    i += 1
                else:
                    if i + 1 >= n:
                        parse_error = f"missing value for {_sanitize_text(flag)}"
                        break
                    raw_next = args[i + 1]
                    if type(raw_next) is not str:
                        parse_error = f"non-string value for {_sanitize_text(flag)}"
                        break
                    value = raw_next
                    i += 2
                if _has_control_or_surrogate(value):
                    if flag == "--env":
                        _check_env_value(value, forbidden_env)
                    elif flag == "--provider":
                        provider_spec = _sanitize_text(value).strip()
                    elif flag == "--model":
                        model_spec = _sanitize_text(value).strip()
                    parse_error = parse_error or f"control character in {_sanitize_text(flag)}"
                    continue
                if flag == "--provider":
                    provider_spec = value.strip()
                elif flag == "--model":
                    model_spec = value.strip()
                elif flag in ("--cwd", "--dir"):
                    cwd = value.strip() or cwd
                elif flag == "--home":
                    paseo_home = value.strip() or None
                elif flag == "--host":
                    has_remote_host = True
                elif flag == "--env":
                    _check_env_value(value, forbidden_env)
            else:
                i += 1
            continue
        # Short flag or short cluster (e.g. `-m venice/x`, `-mvenice/x`, `-qm venice/x`, `-qeADE_ALLOW_VENICE=1`)
        flag_part, sep, eq_val = tok.partition("=")
        cluster = flag_part[1:]
        consumed_next = False
        for pos, ch in enumerate(cluster):
            if ch in _PASEO_SUBCMD_VALUE_SHORTS:
                rem = cluster[pos + 1:]
                if rem:
                    value = f"{rem}={eq_val}" if sep else rem
                elif sep:
                    value = eq_val
                else:
                    if i + 1 >= n:
                        parse_error = f"missing value for -{ch}"
                        consumed_next = False
                        break
                    raw_next = args[i + 1]
                    if type(raw_next) is not str:
                        parse_error = f"non-string value for -{ch}"
                        consumed_next = False
                        break
                    value = raw_next
                    consumed_next = True
                if _has_control_or_surrogate(value):
                    if ch == "e":
                        _check_env_value(value, forbidden_env)
                    elif ch == "m":
                        model_spec = _sanitize_text(value).strip()
                    parse_error = parse_error or f"control character in -{ch}"
                    break
                if ch == "m":
                    model_spec = value.strip()
                elif ch == "e":
                    _check_env_value(value, forbidden_env)
                elif ch == "C":
                    cwd = value.strip() or cwd
                elif ch == "H":
                    has_remote_host = True
                break
        if parse_error:
            break
        i += 2 if consumed_next else 1

    return PaseoVeniceRequest(
        verb=verb,
        provider_spec=provider_spec,
        model_spec=model_spec,
        cwd=cwd,
        target_agent_id=target_agent_id,
        paseo_home=paseo_home,
        has_remote_host=has_remote_host,
        forbidden_env_keys=tuple(forbidden_env),
        parse_error=_sanitize_text(parse_error) if parse_error else None,
    )
