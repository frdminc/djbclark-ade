"""Read-only fleet drift checks and explicitly requested local repairs."""
from __future__ import annotations

import contextlib
import errno
import fcntl
import http.client
import ipaddress
import json
import math
import os
import platform
import re
import selectors
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable
from urllib.parse import unquote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

import ade_claims
import ade_fleet_config as fleet
import ade_fleet_state as state
import ade_queue_age as notifications
import ade_sched
from ade_selfeval import FLEET_MAX_GAP, FLEET_STATE_FILE

BIN = Path(__file__).resolve().parent
LABEL = "com.djbclark.load-watch"
ISSUE = "https://github.com/frdminc/djbclark-ade/issues/1412"
RELEASE = "https://api.github.com/repos/frdminc/sudo-secretspec/releases/latest"
CORE_PROVIDERS = {"antigravity", "claude", "claude-mit", "codex", "pi"}
COORD_REQUIRED_PACKAGES = (
    "@nats-io/jetstream",
    "@nats-io/nats-core",
    "@nats-io/obj",
    "@nats-io/transport-node",
)
REQUIRED_COMMITS = {
    1410: "5642f233b22542fd5e1afd4fa85fb19d1a23b7c1",
    1420: "d80d8db66cab1e22a327ff50e2b158a1bab3d50a",
    1374: "4f7b5ef97d05200bc8f70b287663d61ee57fd789",
}

MAX_TIMEOUT_S = 300
MAX_STDOUT_BYTES = 1024 * 1024
MAX_JSON_BYTES = 1024 * 1024
MAX_RELEASE_BYTES = 256 * 1024
MAX_UNIT_BYTES = 256 * 1024
MAX_JSON_DEPTH = 128
MAX_JSON_NODES = 50_000
MAX_JSON_DIGITS = 4300
MAX_UNIX_TS = 253_402_300_799  # 9999-12-31T23:59:59Z
MAX_ABS_FINITE_NUM = 10**15
MAX_UNQUOTE_PASSES = 5
MAX_SCRUB_DEPTH = 4
MAX_PEM_HEADER_SPAN = 128
MAX_SCHEME_LEN = 32

_VERSION_RE = re.compile(
    r"(?<![A-Za-z0-9_])v?([0-9]{1,20})\.([0-9]{1,20})\.([0-9]{1,20})-sudo\.([0-9]{1,20})(?![A-Za-z0-9_])"
)
_POOL_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
_GIT_REF_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,255}")
_SYSTEMD_UNIT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9@:._+\-\\]{0,254}")
_SYSTEMD_KEY_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,127}")
_CAUSE_KEY_RE = re.compile(r"fleet\.[a-z_0-9]+\.[a-zA-Z0-9_-][a-zA-Z0-9_.-]*")
_DNS_LABEL_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_PORT_RE = re.compile(r"[1-9][0-9]{0,4}")
_ASCII_DIGITS_RE = re.compile(r"[0-9]+")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_BAD_PATH_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_CTRL_OR_ESC_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_JSON_SPECIAL_RE = re.compile(r'["{}\[\]0-9]')
_PEM_BEGIN_RE = re.compile(r"-----BEGIN ", re.IGNORECASE)
_PEM_LABEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,100}")
_AUTH_PARAM_VAL = (
    r"""(?:"(?:[^"\\\r\n]|\\[^\r\n])*"?|'(?:[^'\\\r\n]|\\[^\r\n])*'?|[^\s,=<>\"'][^\s,\"'<>]*)"""
)
_AUTH_PARAM = rf"[A-Za-z0-9._-]{{1,64}}[ \t]*=[ \t]*{_AUTH_PARAM_VAL}"
_AUTH_HEADER_RE = re.compile(
    r"(?i)\b((?:proxy-)?authorization)[ \t]*[:=][ \t]*"
    r"(?:\"(?:[^\"\\\r\n]|\\[^\r\n])*\"?|'(?:[^'\\\r\n]|\\[^\r\n])*'?"
    rf"|[A-Za-z][A-Za-z0-9._+-]{{0,31}}[ \t]+{_AUTH_PARAM}(?:[ \t]*,[ \t]*{_AUTH_PARAM})*"
    r"|[A-Za-z][A-Za-z0-9._+-]{0,31}[ \t]+"
    r"(?:\"(?:[^\"\\\r\n]|\\[^\r\n])*\"?|'(?:[^'\\\r\n]|\\[^\r\n])*'?|[^\s,;\"'<>]+)"
    rf"|{_AUTH_PARAM}"
    r"|[^\s,;\"'<>]+)"
)
_AUTH_SCHEME_RE = re.compile(r"(?i)\b(bearer|basic)[ \t]+([A-Za-z0-9._~+/=-]{4,})")
_TOKEN_SHAPES = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{8,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{8,}"),
    re.compile(r"\bxox[A-Za-z]?-?[A-Za-z0-9-]{6,}"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{12,}"),
    re.compile(r"\bAIza[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bhf_[A-Za-z0-9]{16,}"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"\b[0-9a-fA-F]{32,}\b"),
)
_LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{40,}={0,2}")
_BARE_KV_RE = re.compile(
    r"(^|[#?&;,\s])([A-Za-z0-9_.%+-]{1,64})=([^\s&#;\"'<>()\[\]{},]+)"
)
_URL_STOP_RE = re.compile(r"[ \t\n\r\"'<>()\[\]{}]")
_SPLIT_DELIMS_RE = re.compile(r"([&;,])")
_MATRIX_SPLIT_RE = re.compile(r"(;)")
_LAUNCHD_EXIT_RE = re.compile(r"(?m)^[ \t]*last exit code = 0[ \t]*$")

_URL_SECRET_KEYS = frozenset({
    "access_token",
    "api_key",
    "api_token",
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
    "csrf",
    "id_token",
    "jsessionid",
    "jwt",
    "key",
    "pass",
    "passwd",
    "password",
    "private_key",
    "pwd",
    "refresh_token",
    "sas",
    "secret",
    "session",
    "session_token",
    "sessionid",
    "sid",
    "sig",
    "signature",
    "token",
    "token_id",
    "webhook_secret",
    "x_amz_credential",
    "x_amz_security_token",
    "x_amz_signature",
    "x_goog_credential",
    "x_goog_signature",
    "xsrf",
})
_BARE_SECRET_KEYS = _URL_SECRET_KEYS - frozenset({
    "auth",
    "code",
    "csrf",
    "key",
    "pass",
    "session",
    "sid",
    "xsrf",
})
_SECRET_KEY_SUFFIXES = (
    "_token",
    "_secret",
    "_password",
    "_passwd",
    "_pwd",
    "_api_key",
    "_apikey",
    "_credential",
    "_credentials",
    "_signature",
    "_sig",
    "_key",
)


@dataclass(frozen=True)
class Finding:
    cause: str
    severity: str
    fix_class: str
    detail: str
    step: str
    magnitude: int = 1
    issue: str = ISSUE  # tracking-link hook for future issue integration


@dataclass(frozen=True)
class Repair:
    cause: str
    apply: Callable[[], bool]


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _is_finite_number(val: object) -> bool:
    if type(val) is int:
        return -MAX_ABS_FINITE_NUM <= val <= MAX_ABS_FINITE_NUM
    if type(val) is float:
        return math.isfinite(val)
    return False


def _safe_utc_datetime(now: object) -> datetime | None:
    if type(now) is int:
        if now < 0 or now > MAX_UNIX_TS:
            return None
        ts = float(now)
    elif type(now) is float:
        if not math.isfinite(now) or now < 0.0 or now > float(MAX_UNIX_TS):
            return None
        ts = now
    else:
        return None
    try:
        return datetime.fromtimestamp(ts, timezone.utc)
    except (OSError, OverflowError, ValueError):
        return None


def _valid_timeout(timeout: object) -> float | None:
    if type(timeout) is int:
        if timeout <= 0 or timeout > MAX_TIMEOUT_S:
            return None
        return float(timeout)
    if type(timeout) is float:
        if not math.isfinite(timeout) or timeout <= 0.0 or timeout > float(MAX_TIMEOUT_S):
            return None
        return timeout
    return None


def _validate_abs_path_str(raw: object) -> str | None:
    if type(raw) is not str or not raw:
        return None
    if raw != raw.strip() or _BAD_PATH_CHAR_RE.search(raw):
        return None
    if raw.startswith("~") or not os.path.isabs(raw):
        return None
    if ".." in Path(raw).parts:
        return None
    return raw


def _valid_git_ref(ref: object) -> bool:
    if type(ref) is not str or not _GIT_REF_RE.fullmatch(ref):
        return False
    if ".." in ref or "//" in ref or ref.endswith("/") or ref.endswith(".lock"):
        return False
    return True


def _valid_systemd_unit(unit: object) -> bool:
    return type(unit) is str and _SYSTEMD_UNIT_RE.fullmatch(unit) is not None


def _valid_systemd_key(key: object) -> bool:
    return type(key) is str and _SYSTEMD_KEY_RE.fullmatch(key) is not None


def _valid_https_url(url: object) -> bool:
    if type(url) is not str or not url or not url.startswith("https://"):
        return False
    if any(ch.isspace() for ch in url) or _BAD_PATH_CHAR_RE.search(url) or "\\" in url:
        return False
    try:
        parsed = urlsplit(url)
        _ = parsed.port
    except ValueError:
        return False
    if parsed.scheme != "https" or parsed.fragment != "":
        return False
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return False
    return bool(parsed.hostname)


def _strip_ansi_and_controls(text: str, *, keep_newlines: bool) -> str:
    if not _CTRL_OR_ESC_RE.search(text):
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        match = _CTRL_OR_ESC_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        i = match.start()
        if i > pos:
            out.append(text[pos:i])
        ch = text[i]
        if ch == "\x1b":
            if i + 1 >= n:
                pos = i + 1
                continue
            nxt = text[i + 1]
            o_nxt = ord(nxt)
            if nxt == "[":
                j = i + 2
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    pos = j + 1
                else:
                    pos = j
                continue
            if nxt == "]":
                pos = _find_string_seq_end(text, i + 2, allow_bel=True)
                continue
            if nxt in ("P", "X", "^", "_"):
                pos = _find_string_seq_end(text, i + 2, allow_bel=False)
                continue
            if 0x20 <= o_nxt <= 0x2E:
                # Keep 0x2F ('/') outside nF range so "\x1b/def" preserves "/def".
                j = i + 2
                while j < n and 0x20 <= ord(text[j]) <= 0x2E:
                    j += 1
                if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                    pos = j + 1
                else:
                    pos = j
                continue
            if 0x30 <= o_nxt <= 0x7E:
                pos = i + 2
                continue
            pos = i + 1
            continue
        if ch == "\x9b":
            j = i + 1
            while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                j += 1
            if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                pos = j + 1
            else:
                pos = j
            continue
        if ch == "\x9d":
            pos = _find_string_seq_end(text, i + 1, allow_bel=True)
            continue
        if ch in ("\x90", "\x98", "\x9e", "\x9f"):
            pos = _find_string_seq_end(text, i + 1, allow_bel=False)
            continue
        if ch in ("\n", "\r", "\u2028", "\u2029"):
            out.append("\n" if keep_newlines else " ")
        elif ch == "\t":
            out.append("\t" if keep_newlines else " ")
        pos = i + 1
    return "".join(out)


def _find_string_seq_end(text: str, start: int, *, allow_bel: bool) -> int:
    n = len(text)
    end = n
    esc_st = text.find("\x1b\\", start)
    if esc_st != -1:
        end = min(end, esc_st + 2)
    c1_st = text.find("\x9c", start)
    if c1_st != -1:
        end = min(end, c1_st + 1)
    if allow_bel:
        bel = text.find("\x07", start)
        if bel != -1:
            end = min(end, bel + 1)
    return end


def _redact_pem(text: str) -> str:
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        match = _PEM_BEGIN_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        start = match.start()
        hdr_start = start + 11
        hdr_end = text.find("-----", hdr_start, min(n, start + MAX_PEM_HEADER_SPAN))
        if hdr_end == -1:
            out.append(text[pos:hdr_start])
            pos = hdr_start
            continue
        label = text[hdr_start:hdr_end]
        if "--" in label or _PEM_LABEL_RE.fullmatch(label) is None:
            out.append(text[pos:hdr_start])
            pos = hdr_start
            continue
        out.append(text[pos:start])
        out.append("[REDACTED]")
        end_marker = f"-----END {label}-----"
        if label.isupper():
            end_idx = text.find(end_marker, hdr_end + 5)
            if end_idx == -1:
                # Fall back to case-insensitive scan only if uppercase marker is absent.
                end_match = re.compile(re.escape(end_marker), re.IGNORECASE).search(text, hdr_end + 5)
                if end_match is None:
                    pos = n
                    break
                pos = end_match.end()
            else:
                pos = end_idx + len(end_marker)
        else:
            end_match = re.compile(re.escape(end_marker), re.IGNORECASE).search(text, hdr_end + 5)
            if end_match is None:
                pos = n
                break
            pos = end_match.end()
    return "".join(out)


def _redact_auth_headers(text: str) -> str:
    def _replace_header(match: re.Match[str]) -> str:
        return f"{match.group(1)}: [REDACTED]"

    def _replace_scheme(match: re.Match[str]) -> str:
        scheme = match.group(1)
        val = match.group(2)
        if scheme.lower() == "basic" and val.isalpha() and len(val) < 16:
            return match.group(0)
        return f"{scheme} [REDACTED]"

    text = _AUTH_HEADER_RE.sub(_replace_header, text)
    return _AUTH_SCHEME_RE.sub(_replace_scheme, text)


def _multi_unquote(value: str) -> str:
    cur = value
    for _ in range(MAX_UNQUOTE_PASSES):
        if "%" not in cur:
            break
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _is_secret_key(raw_key: str, *, strict_bare: bool) -> bool:
    key = _multi_unquote(raw_key).strip().lower().replace("-", "_").replace(".", "_")
    if not key:
        return False
    allowed = _BARE_SECRET_KEYS if strict_bare else _URL_SECRET_KEYS
    if key in allowed:
        return True
    if strict_bare:
        for suffix in _SECRET_KEY_SUFFIXES:
            if suffix == "_key":
                if key.endswith("_api_key") or key.endswith("_private_key") or key.endswith("_access_key"):
                    return True
            elif key.endswith(suffix):
                return True
        return False
    return any(part in _URL_SECRET_KEYS for part in key.split("_") if part)


def _is_canonical_host_port(host_part: str, port_part: str) -> bool:
    if not host_part or _PORT_RE.fullmatch(port_part) is None:
        return False
    port = int(port_part)
    if port < 1 or port > 65535:
        return False
    if host_part.startswith("[") and host_part.endswith("]"):
        try:
            ipaddress.IPv6Address(host_part[1:-1])
            return True
        except ValueError:
            return False
    try:
        ipaddress.IPv4Address(host_part)
        return True
    except ValueError:
        pass
    lowered = host_part.lower()
    if lowered == "localhost":
        return True
    if len(host_part) > 253:
        return False
    if "." not in host_part:
        return _DNS_LABEL_RE.fullmatch(host_part) is not None and any(ch.isalpha() for ch in host_part)
    labels = host_part.split(".")
    if any(_DNS_LABEL_RE.fullmatch(label) is None for label in labels):
        return False
    return any(ch.isalpha() for ch in labels[-1])


def _split_host_and_port(before_slash: str) -> tuple[str, str] | None:
    if before_slash.startswith("["):
        rb = before_slash.find("]")
        if rb == -1 or rb + 1 >= len(before_slash) or before_slash[rb + 1] != ":":
            return None
        return before_slash[: rb + 1], before_slash[rb + 2 :]
    colon = before_slash.find(":")
    if colon == -1:
        return None
    return before_slash[:colon], before_slash[colon + 1 :]


def _scrub_kv_part(part: str, *, strict_bare: bool, depth: int) -> str:
    if "=" not in part:
        if depth < MAX_SCRUB_DEPTH:
            decoded = _multi_unquote(part)
            if "://" in decoded or "#" in decoded:
                scrubbed = _scrub_urls_and_tokens(decoded, depth=depth + 1)
                if scrubbed != decoded:
                    return scrubbed
        return part
    key, value = part.split("=", 1)
    if _is_secret_key(key, strict_bare=strict_bare):
        return f"{key}=[REDACTED]"
    if depth < MAX_SCRUB_DEPTH and value:
        decoded_val = _multi_unquote(value)
        if "://" in decoded_val or "#" in decoded_val or ("=" in decoded_val and "%" in value):
            scrubbed_val = _scrub_urls_and_tokens(decoded_val, depth=depth + 1)
            if scrubbed_val != decoded_val:
                return f"{key}={scrubbed_val}"
    return part


def _scrub_url_tail(tail: str, *, depth: int) -> str:
    # Split path, query, and fragment while preserving delimiters.
    q_idx = tail.find("?")
    h_idx = tail.find("#")
    if q_idx == -1 and h_idx == -1:
        path_part, rest = tail, ""
    elif h_idx != -1 and (q_idx == -1 or h_idx < q_idx):
        path_part, rest = tail[:h_idx], tail[h_idx:]
    else:
        path_part, rest = tail[:q_idx], tail[q_idx:]

    if ";" in path_part:
        pieces = _MATRIX_SPLIT_RE.split(path_part)
        for idx in range(2, len(pieces), 2):
            pieces[idx] = _scrub_kv_part(pieces[idx], strict_bare=False, depth=depth)
        path_part = "".join(pieces)

    if not rest:
        return path_part

    out_rest: list[str] = []
    pos = 0
    while pos < len(rest):
        delim = rest[pos]
        nxt_q = rest.find("?", pos + 1) if delim != "#" else -1
        nxt_h = rest.find("#", pos + 1) if delim != "#" else -1
        candidates = [idx for idx in (nxt_q, nxt_h) if idx != -1]
        end = min(candidates) if candidates else len(rest)
        body = rest[pos + 1 : end]
        pieces = _SPLIT_DELIMS_RE.split(body)
        for idx in range(0, len(pieces), 2):
            pieces[idx] = _scrub_kv_part(pieces[idx], strict_bare=False, depth=depth)
        out_rest.append(delim + "".join(pieces))
        pos = end
    return path_part + "".join(out_rest)


def _scheme_start_before(text: str, sep: int) -> int:
    low = max(0, sep - MAX_SCHEME_LEN)
    start = sep
    while start > low:
        ch = text[start - 1]
        if ch.isascii() and (ch.isalnum() or ch in "+.-"):
            start -= 1
        else:
            break
    while start < sep and not (text[start].isascii() and text[start].isalpha()):
        start += 1
    return start


def _looks_like_host_after_at(after_at: str) -> bool:
    seg = after_at.split("/", 1)[0]
    if not seg:
        return False
    return "." in seg or ":" in seg or seg.startswith("[") or seg.lower() == "localhost"


def _find_last_cred_at_in_path(auth_and_path: str, slash_idx: int) -> int:
    end = len(auth_and_path)
    while end > slash_idx + 1:
        idx = auth_and_path.rfind("@", slash_idx + 1, end)
        if idx == -1:
            return -1
        if auth_and_path[idx - 1] != "/":
            return idx
        if idx >= 3 and auth_and_path[idx - 3 : idx] == "://":
            return idx
        end = idx
    return -1


def _scrub_single_url(url: str, sep_offset: int, *, depth: int) -> str:
    scheme_prefix = url[: sep_offset + 3]
    rest = url[sep_offset + 3 :]
    if not rest:
        return url

    # Identify the boundary before query/fragment (or end of URL).
    q_idx = rest.find("?")
    h_idx = rest.find("#")
    qh_candidates = [idx for idx in (q_idx, h_idx) if idx != -1]
    auth_path_end = min(qh_candidates) if qh_candidates else len(rest)
    auth_and_path = rest[:auth_path_end]
    tail = rest[auth_path_end:]

    slash_idx = auth_and_path.find("/")
    if slash_idx == -1:
        at_idx = auth_and_path.rfind("@")
        if at_idx != -1:
            auth_and_path = "[REDACTED]@" + auth_and_path[at_idx + 1 :]
    else:
        before_slash = auth_and_path[:slash_idx]
        cred_at = _find_last_cred_at_in_path(auth_and_path, slash_idx)
        if cred_at != -1:
            auth_and_path = "[REDACTED]@" + auth_and_path[cred_at + 1 :]
        else:
            at_before = before_slash.rfind("@")
            if at_before != -1:
                at_in_path = auth_and_path.rfind("@", slash_idx + 1)
                if at_in_path != -1 and _looks_like_host_after_at(auth_and_path[at_in_path + 1 :]):
                    auth_and_path = "[REDACTED]@" + auth_and_path[at_in_path + 1 :]
                else:
                    auth_and_path = "[REDACTED]@" + auth_and_path[at_before + 1 :]
            else:
                at_in_path = auth_and_path.rfind("@", slash_idx + 1)
                if at_in_path != -1 and ":" in before_slash:
                    hp = _split_host_and_port(before_slash)
                    if hp is None or not _is_canonical_host_port(hp[0], hp[1]):
                        auth_and_path = "[REDACTED]@" + auth_and_path[at_in_path + 1 :]
                    elif (
                        "." not in hp[0]
                        and not hp[0].startswith("[")
                        and hp[0].lower() != "localhost"
                        and _looks_like_host_after_at(auth_and_path[at_in_path + 1 :])
                    ):
                        auth_and_path = "[REDACTED]@" + auth_and_path[at_in_path + 1 :]

    if tail:
        tail = _scrub_url_tail(tail, depth=depth)
    if ";" in auth_and_path:
        pieces = _MATRIX_SPLIT_RE.split(auth_and_path)
        for idx in range(2, len(pieces), 2):
            pieces[idx] = _scrub_kv_part(pieces[idx], strict_bare=False, depth=depth)
        auth_and_path = "".join(pieces)

    return scheme_prefix + auth_and_path + tail


def _scrub_urls(text: str, *, depth: int) -> str:
    n = len(text)
    if "://" not in text:
        return text
    out: list[str] = []
    pos = 0
    stop_end = -1
    while pos < n:
        sep = text.find("://", pos)
        if sep == -1:
            out.append(text[pos:])
            break
        scheme_start = _scheme_start_before(text, sep)
        if scheme_start < pos:
            scheme_start = pos
        if scheme_start == sep:
            out.append(text[pos : sep + 3])
            pos = sep + 3
            continue
        if stop_end <= sep + 3:
            stop_match = _URL_STOP_RE.search(text, sep + 3)
            stop_end = stop_match.start() if stop_match is not None else n
        limit = stop_end
        search_pos = sep + 3
        found_next = False
        while search_pos < stop_end:
            next_sep = text.find("://", search_pos, stop_end)
            if next_sep == -1:
                break
            next_scheme = _scheme_start_before(text, next_sep)
            if next_scheme == sep + 3 or (
                next_sep + 3 < stop_end
                and text[next_sep + 3] == "@"
                and next_scheme > sep + 3
                and text[next_scheme - 1] == "/"
            ):
                search_pos = next_sep + 3
                continue
            if sep + 3 <= next_scheme < next_sep:
                limit = next_scheme
                found_next = True
                break
            search_pos = next_sep + 3
        url_end = limit
        if found_next:
            while url_end > sep + 3 and text[url_end - 1] in ",;":
                url_end -= 1
        out.append(text[pos:scheme_start])
        out.append(_scrub_single_url(text[scheme_start:url_end], sep - scheme_start, depth=depth))
        pos = max(url_end, sep + 3)
    return "".join(out)


def _scrub_bare_kv(text: str, *, depth: int) -> str:
    if "=" not in text:
        return text

    def _replace(match: re.Match[str]) -> str:
        prefix = match.group(1)
        key = match.group(2)
        value = match.group(3)
        strict_bare = prefix not in ("#", "?", "&", ";")
        if _is_secret_key(key, strict_bare=strict_bare):
            return f"{prefix}{key}=[REDACTED]"
        if depth < MAX_SCRUB_DEPTH and value:
            decoded_val = _multi_unquote(value)
            if "://" in decoded_val or "#" in decoded_val or ("=" in decoded_val and "%" in value):
                scrubbed_val = _scrub_urls_and_tokens(decoded_val, depth=depth + 1)
                if scrubbed_val != decoded_val:
                    return f"{prefix}{key}={scrubbed_val}"
        return match.group(0)

    return _BARE_KV_RE.sub(_replace, text)


def _scrub_token_shapes(text: str) -> str:
    for pat in _TOKEN_SHAPES:
        text = pat.sub("[REDACTED]", text)

    def _replace_long(match: re.Match[str]) -> str:
        val = match.group(0)
        if val.count("/") >= 3 and val.islower() and "+" not in val and "=" not in val and not any(ch.isdigit() for ch in val):
            return val
        return "[REDACTED]"

    return _LONG_TOKEN_RE.sub(_replace_long, text)


def _scrub_urls_and_tokens(text: str, *, depth: int = 0) -> str:
    if depth == 0:
        text = _redact_pem(text)
    text = _redact_auth_headers(text)
    text = _scrub_urls(text, depth=depth)
    text = _scrub_bare_kv(text, depth=depth)
    if depth == 0 and "%" in text:
        decoded = _multi_unquote(text)
        if decoded != text:
            low_dec = decoded.lower()
            has_secret_marker = (
                "://" in decoded
                or "#" in decoded
                or "authorization" in low_dec
                or (
                    "=" in decoded
                    and (
                        "=" not in text
                        or any(
                            tok in low_dec
                            for tok in ("token", "secret", "pass", "pwd", "key", "auth", "sig", "sid", "cred", "sess", "cookie", "jwt", "sas")
                        )
                    )
                )
            )
            if has_secret_marker:
                scrubbed = _scrub_urls_and_tokens(decoded, depth=1)
                if scrubbed != decoded:
                    text = scrubbed
    if depth == 0:
        text = _scrub_token_shapes(text)
    return text


def _sanitize_text(text: object, *, max_len: int | None = None) -> str:
    if type(text) is not str:
        text = "" if text is None else str(text)
    cleaned = _strip_ansi_and_controls(text, keep_newlines=True)
    cleaned = _scrub_urls_and_tokens(cleaned, depth=0)
    collapsed = " ".join(cleaned.split())
    if max_len is not None and len(collapsed) > max_len:
        return collapsed[: max(0, max_len - 3)] + "..."
    return collapsed


def _validate_run_argv(argv: object) -> list[str] | None:
    if isinstance(argv, Mapping) or not isinstance(argv, Sequence):
        return None
    if issubclass(type(argv), (str, bytes, bytearray, memoryview)):
        return None
    try:
        args = list(argv)
    except (TypeError, ValueError):
        return None
    if not args or not args[0]:
        return None
    if not all(type(item) is str and "\x00" not in item for item in args):
        return None
    return args


def _validate_run_env(env: object) -> dict[str, str] | None:
    if env is None:
        return None
    if not isinstance(env, Mapping):
        return None
    out: dict[str, str] = {}
    for key, val in env.items():
        if (type(key) is not str or type(val) is not str
                or not key or "=" in key or "\x00" in key or "\x00" in val):
            return None
        out[key] = val
    return out


def _read_pipe_bounded(stream, deadline: float, max_bytes: int) -> bytes | None:
    fd = stream.fileno()
    try:
        os.set_blocking(fd, False)
    except OSError:
        return None
    chunks: list[bytes] = []
    total = 0
    limit = max_bytes + 1
    with selectors.DefaultSelector() as sel:
        sel.register(fd, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                return None
            events = sel.select(remaining)
            if not events:
                return None
            try:
                chunk = os.read(fd, min(65536, limit - total))
            except InterruptedError:
                continue
            except BlockingIOError:
                continue
            except OSError:
                return None
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None
            chunks.append(chunk)
    return b"".join(chunks)


def run(argv, *, discard=False, timeout=10, cwd=None, env=None, **kwargs):
    if kwargs or type(discard) is not bool:
        return subprocess.CompletedProcess([], 125, "")
    args = _validate_run_argv(argv)
    timeout_s = _valid_timeout(timeout)
    if args is None or timeout_s is None:
        return subprocess.CompletedProcess([], 125, "")
    safe_env = None
    if env is not None:
        safe_env = _validate_run_env(env)
        if safe_env is None:
            return subprocess.CompletedProcess([], 125, "")
    safe_cwd = None
    if cwd is not None:
        if type(cwd) is str:
            if not cwd or "\x00" in cwd:
                return subprocess.CompletedProcess([], 125, "")
            safe_cwd = cwd
        elif isinstance(cwd, os.PathLike):
            raw_cwd = os.fspath(cwd)
            if type(raw_cwd) is not str or not raw_cwd or "\x00" in raw_cwd:
                return subprocess.CompletedProcess([], 125, "")
            safe_cwd = raw_cwd
        else:
            return subprocess.CompletedProcess([], 125, "")

    deadline = time.monotonic() + timeout_s
    proc: subprocess.Popen[bytes] | None = None
    try:
        proc = subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL if discard else subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            cwd=safe_cwd,
            env=safe_env,
            shell=False,
            close_fds=True,
        )
        raw_out = b""
        if not discard:
            if proc.stdout is None:
                with contextlib.suppress(OSError):
                    proc.kill()
                with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                    proc.wait(timeout=2)
                return subprocess.CompletedProcess(args, 125, "")
            captured = _read_pipe_bounded(proc.stdout, deadline, MAX_STDOUT_BYTES)
            if captured is None:
                with contextlib.suppress(OSError):
                    proc.kill()
                with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                    proc.wait(timeout=2)
                return subprocess.CompletedProcess(args, 125, "")
            raw_out = captured
        remaining = max(0.0, deadline - time.monotonic())
        rc = proc.wait(timeout=remaining)
        text = "" if discard else raw_out.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
        return subprocess.CompletedProcess(args, rc, text)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        if proc is not None and proc.poll() is None:
            with contextlib.suppress(OSError):
                proc.kill()
            with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                proc.wait(timeout=2)
        return subprocess.CompletedProcess(args, 125, "")
    finally:
        if proc is not None and proc.stdout is not None:
            with contextlib.suppress(OSError):
                proc.stdout.close()


def _open_macos_system_symlink_dir(cur_fd: int, part: str, dir_flags: int) -> int:
    lst = os.lstat(part, dir_fd=cur_fd)
    if not stat.S_ISLNK(lst.st_mode) or lst.st_uid != 0:
        raise OSError(errno.ELOOP, "Refusing untrusted symlink")
    target = os.readlink(part, dir_fd=cur_fd)
    if target not in (f"private/{part}", f"/private/{part}"):
        raise OSError(errno.ELOOP, "Refusing unexpected system symlink target")
    priv_fd = os.open("private", dir_flags, dir_fd=cur_fd)
    try:
        priv_st = os.fstat(priv_fd)
        if (not stat.S_ISDIR(priv_st.st_mode) or priv_st.st_uid != 0
                or ((priv_st.st_mode & 0o022) and not (priv_st.st_mode & stat.S_ISVTX))):
            raise OSError(errno.ELOOP, "Refusing untrusted /private directory")
        next_fd = os.open(part, dir_flags, dir_fd=priv_fd)
    finally:
        os.close(priv_fd)
    try:
        next_st = os.fstat(next_fd)
        if (not stat.S_ISDIR(next_st.st_mode) or next_st.st_uid != 0
                or ((next_st.st_mode & 0o022) and not (next_st.st_mode & stat.S_ISVTX))
                or (part == "tmp" and not (next_st.st_mode & stat.S_ISVTX))):
            raise OSError(errno.ELOOP, "Refusing untrusted /private target directory")
    except OSError:
        os.close(next_fd)
        raise
    return next_fd


def _open_dir_nofollow(path: Path, *, create: bool = False, mode: int = 0o700) -> int:
    raw = os.fspath(path) if isinstance(path, os.PathLike) else path
    abs_str = _validate_abs_path_str(raw)
    if abs_str is None:
        raise ValueError("Invalid absolute directory path")
    parts = [part for part in abs_str.split("/") if part and part != "."]
    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    cur_fd = os.open("/", dir_flags)
    try:
        for idx, part in enumerate(parts):
            created = False
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, mode, dir_fd=cur_fd)
                    created = True
                except FileExistsError:
                    created = False
                if created:
                    try:
                        os.fsync(cur_fd)
                    except OSError as exc:
                        if exc.errno not in (errno.EINVAL, errno.EROFS, errno.ENOTSUP, errno.EOPNOTSUPP):
                            raise
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                if created:
                    os.fchmod(next_fd, mode)
            except OSError as exc:
                if (exc.errno == errno.ELOOP and idx == 0
                        and part in ("var", "tmp", "etc") and sys.platform == "darwin"):
                    next_fd = _open_macos_system_symlink_dir(cur_fd, part, dir_flags)
                else:
                    raise
            try:
                st = os.fstat(next_fd)
                if not stat.S_ISDIR(st.st_mode):
                    raise NotADirectoryError(errno.ENOTDIR, "Path component is not a directory")
            except OSError:
                os.close(next_fd)
                raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except OSError:
        os.close(cur_fd)
        raise


def _ensure_private_dir(path: Path) -> None:
    fd = _open_dir_nofollow(path, create=True, mode=0o700)
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
            raise OSError(errno.EPERM, "State directory has untrusted owner")
        if st.st_mode & 0o077:
            os.fchmod(fd, 0o700)
    finally:
        os.close(fd)


def _read_regular_nofollow(
    path: Path | str,
    *,
    max_bytes: int,
    allowed_uids: tuple[int, ...] | None = None,
    reject_writable: bool = False,
) -> tuple[bytes, os.stat_result]:
    raw = os.fspath(path) if isinstance(path, os.PathLike) else path
    abs_str = _validate_abs_path_str(raw)
    if abs_str is None:
        raise ValueError("Invalid absolute file path")
    target = Path(abs_str)
    leaf = target.name
    if not leaf or leaf in (".", ".."):
        raise ValueError("Invalid file name")
    dir_fd = _open_dir_nofollow(target.parent, create=False)
    try:
        file_flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        fd = os.open(leaf, file_flags, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "Not a regular file")
        if st.st_size > max_bytes:
            raise OSError(errno.EFBIG, "File exceeds maximum allowed size")
        if allowed_uids is not None and st.st_uid not in allowed_uids:
            raise OSError(errno.EPERM, "Untrusted file owner")
        if reject_writable and (st.st_mode & 0o022):
            raise OSError(errno.EPERM, "Unsafe file permissions")
        chunks: list[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            try:
                chunk = os.read(fd, min(65536, limit - total))
            except InterruptedError:
                continue
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise OSError(errno.EFBIG, "File exceeds maximum allowed size")
            chunks.append(chunk)
        return b"".join(chunks), st
    finally:
        os.close(fd)


def _scan_json_limits(text: str, *, max_depth: int, max_nodes: int, max_digits: int) -> None:
    n = len(text)
    depth = 0
    nodes = 0
    pos = 0
    in_number_tail = False
    while pos < n:
        match = _JSON_SPECIAL_RE.search(text, pos)
        if match is None:
            break
        i = match.start()
        ch = text[i]
        if ch == '"':
            in_number_tail = False
            j = i + 1
            while True:
                q = text.find('"', j)
                if q == -1:
                    raise ValueError("Unterminated JSON string")
                bs = q - 1
                while bs >= j and text[bs] == "\\":
                    bs -= 1
                if (q - 1 - bs) % 2 == 0:
                    pos = q + 1
                    break
                j = q + 1
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON exceeds node limit")
            continue
        if ch in "{[":
            in_number_tail = False
            depth += 1
            if depth > max_depth:
                raise ValueError("JSON exceeds depth limit")
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON exceeds node limit")
            pos = i + 1
            continue
        if ch in "}]":
            in_number_tail = False
            depth -= 1
            if depth < 0:
                raise ValueError("Unmatched JSON closing delimiter")
            pos = i + 1
            continue
        # ASCII digit run.
        d_match = _ASCII_DIGITS_RE.match(text, i)
        if d_match is None:
            raise ValueError("Invalid JSON number token")
        end = d_match.end()
        if end - i > max_digits:
            raise ValueError("JSON number exceeds digit limit")
        prev = text[i - 1] if i > 0 else ""
        if not (in_number_tail and prev in ".+-eE"):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON exceeds node limit")
        in_number_tail = end < n and text[end] in ".eE+-"
        pos = end
    if depth != 0:
        raise ValueError("Unclosed JSON container")


def _validate_parsed_json(value: object, *, max_nodes: int) -> None:
    stack: list[object] = [value]
    seen = 0
    while stack:
        item = stack.pop()
        seen += 1
        if seen > max_nodes:
            raise ValueError("JSON exceeds node limit")
        t = type(item)
        if t is str:
            if _SURROGATE_RE.search(item):
                raise ValueError("Lone surrogate in JSON string")
        elif t is float:
            if not math.isfinite(item):
                raise ValueError("Non-finite float in JSON")
        elif t is dict:
            for k, v in item.items():
                if type(k) is not str or _SURROGATE_RE.search(k):
                    raise ValueError("Invalid JSON key")
                stack.append(v)
        elif t is list:
            stack.extend(item)


def _parse_json_strict(
    raw: bytes | str,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
    max_digits: int = MAX_JSON_DIGITS,
) -> object:
    if type(raw) is bytes:
        if len(raw) > max_bytes:
            raise ValueError("JSON exceeds byte limit")
        text = raw.decode("utf-8", errors="strict")
    elif type(raw) is str:
        if len(raw) > max_bytes:
            raise ValueError("JSON exceeds byte limit")
        if _SURROGATE_RE.search(raw):
            raise ValueError("Lone surrogate in JSON text")
        if len(raw.encode("utf-8", errors="strict")) > max_bytes:
            raise ValueError("JSON exceeds byte limit")
        text = raw
    else:
        raise ValueError("JSON input must be bytes or str")

    _scan_json_limits(text, max_depth=max_depth, max_nodes=max_nodes, max_digits=max_digits)

    def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError("Duplicate JSON key")
            if _SURROGATE_RE.search(k):
                raise ValueError("Lone surrogate in JSON key")
            out[k] = v
        return out

    def _parse_finite_float(token: str) -> float:
        if len(token) > max_digits + 32:
            raise ValueError("JSON float token too long")
        val = float(token)
        if not math.isfinite(val):
            raise ValueError("Non-finite JSON float")
        return val

    def _parse_bounded_int(token: str) -> int:
        digits = token[1:] if token.startswith("-") else token
        if len(digits) > max_digits:
            raise ValueError("JSON integer exceeds digit limit")
        return int(token)

    def _reject_constant(token: str) -> object:
        raise ValueError(f"Non-finite JSON constant: {token}")

    parsed = json.loads(
        text,
        object_pairs_hook=_no_duplicate_keys,
        parse_float=_parse_finite_float,
        parse_int=_parse_bounded_int,
        parse_constant=_reject_constant,
    )
    _validate_parsed_json(parsed, max_nodes=max_nodes)
    return parsed


def read_json(path):
    try:
        raw, _ = _read_regular_nofollow(path, max_bytes=MAX_JSON_BYTES)
        value = _parse_json_strict(raw, max_bytes=MAX_JSON_BYTES)
        return value if type(value) is dict else {}
    except (OSError, ValueError, RecursionError):
        return {}


def load_fleet_causes(path: Path) -> dict[str, dict]:
    try:
        raw_bytes, _ = _read_regular_nofollow(path, max_bytes=MAX_JSON_BYTES)
    except FileNotFoundError:
        return {}
    raw = _parse_json_strict(raw_bytes, max_bytes=MAX_JSON_BYTES)
    if type(raw) is not dict:
        raise ValueError("Invalid fleet doctor cause state")
    causes = raw.get("causes")
    if type(raw.get("version")) is not int or raw.get("version") != 1 or type(causes) is not dict:
        raise ValueError("Invalid fleet doctor cause state")
    for cause, row in causes.items():
        if (type(cause) is not str or _CAUSE_KEY_RE.fullmatch(cause) is None
                or type(row) is not dict
                or any(not _is_finite_number(row.get(key)) for key in ("first_seen", "last_seen"))
                or any(not _is_finite_number(row.get(key, 0)) for key in ("notified_at", "notified_magnitude"))):
            raise ValueError("Invalid fleet doctor cause record")
    return causes


@contextlib.contextmanager
def locked(path: Path):
    """Exclusive lock on a stable sidecar inode opened with O_NOFOLLOW."""
    dir_fd = _open_dir_nofollow(path.parent, create=False)
    try:
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_APPEND
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        fd = os.open(path.name + ".lock", flags, 0o600, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "Lock path is not a regular file")
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def atomic_write(path: Path, data: dict) -> None:
    payload = (json.dumps(data, sort_keys=True, indent=1, allow_nan=False) + "\n").encode("utf-8")
    raw_path = os.fspath(path) if isinstance(path, os.PathLike) else path
    abs_str = _validate_abs_path_str(raw_path)
    if abs_str is None:
        raise ValueError("Invalid state file path")
    target = Path(abs_str)
    dir_fd = _open_dir_nofollow(target.parent, create=False)
    tmp_base = ""
    tmp_st: os.stat_result | None = None
    fd = -1
    replaced = False
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=target.name + ".", dir=target.parent)
        tmp_base = os.path.basename(tmp_name)
        tmp_st = os.fstat(fd)
        cur_st = os.lstat(tmp_base, dir_fd=dir_fd)
        if (not stat.S_ISREG(tmp_st.st_mode)
                or not stat.S_ISREG(cur_st.st_mode)
                or tmp_st.st_dev != cur_st.st_dev
                or tmp_st.st_ino != cur_st.st_ino):
            raise OSError(errno.EXDEV, "Temporary file changed directory or inode")
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as out:
            fd = -1
            out.write(payload)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp_base, target.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        os.fsync(dir_fd)
    finally:
        if fd != -1:
            with contextlib.suppress(OSError):
                os.close(fd)
        if tmp_base and not replaced and tmp_st is not None:
            with contextlib.suppress(OSError):
                cur_st = os.lstat(tmp_base, dir_fd=dir_fd)
                if (stat.S_ISREG(cur_st.st_mode)
                        and cur_st.st_dev == tmp_st.st_dev
                        and cur_st.st_ino == tmp_st.st_ino):
                    os.unlink(tmp_base, dir_fd=dir_fd)
        os.close(dir_fd)


def version(text):
    if type(text) is not str or len(text) > MAX_STDOUT_BYTES:
        return None
    match = _VERSION_RE.search(text)
    return tuple(map(int, match.groups())) if match else None


def latest_release():
    if not _valid_https_url(RELEASE):
        return None
    try:
        opener = build_opener(_NoRedirect())
        req = Request(RELEASE, headers={"Accept": "application/vnd.github+json"})
        with opener.open(req, timeout=8) as response:
            final_url = response.geturl()
            if not _valid_https_url(final_url):
                return None
            status = getattr(response, "status", 200)
            if type(status) is not int or status != 200:
                return None
            raw = response.read(MAX_RELEASE_BYTES + 1)
        if type(raw) is not bytes or len(raw) > MAX_RELEASE_BYTES:
            return None
        payload = _parse_json_strict(raw, max_bytes=MAX_RELEASE_BYTES)
        if type(payload) is not dict:
            return None
        tag_name = payload.get("tag_name")
        if type(tag_name) is not str:
            return None
        return version(tag_name)
    except (OSError, ValueError, KeyError, TypeError, RecursionError, http.client.HTTPException):
        return None


def coord_config(home):
    if not isinstance(home, os.PathLike) and type(home) is not str:
        return False, {}
    home_str = _validate_abs_path_str(os.fspath(home) if isinstance(home, os.PathLike) else home)
    if home_str is None:
        return False, {}
    home_path = Path(home_str)
    if "ADE_COORD_ENROLLMENT_MARKER" not in os.environ:
        marker = home_path / ".local/state/ade-coord/enrollment.json"
    else:
        marker_str = _validate_abs_path_str(os.environ["ADE_COORD_ENROLLMENT_MARKER"])
        if marker_str is None:
            return False, {}
        marker = Path(marker_str)
    enrollment = read_json(marker)
    enrolled_config = enrollment.get("config")
    enrolled_valid = _validate_abs_path_str(enrolled_config)
    enrolled = enrolled_valid is not None
    if "ADE_COORD_CONFIG" in os.environ:
        config_str = _validate_abs_path_str(os.environ["ADE_COORD_CONFIG"])
        if config_str is None:
            return enrolled, {}
        return enrolled, read_json(Path(config_str))
    return enrolled, read_json(Path(enrolled_valid)) if enrolled_valid is not None else {}


def paseo_home_dir(home):
    if not isinstance(home, os.PathLike) and type(home) is not str:
        return None
    home_str = _validate_abs_path_str(os.fspath(home) if isinstance(home, os.PathLike) else home)
    if home_str is None:
        return None
    home_path = Path(home_str)
    if "PASEO_HOME" not in os.environ:
        return home_path / ".paseo"
    raw = os.environ["PASEO_HOME"]
    if type(raw) is not str or not raw or raw != raw.strip() or _BAD_PATH_CHAR_RE.search(raw):
        return None
    if raw == "~":
        return home_path
    if raw.startswith("~/"):
        sub = raw[2:]
        if not sub:
            return home_path
        if sub.startswith("/") or _BAD_PATH_CHAR_RE.search(sub) or ".." in Path(sub).parts:
            return None
        return home_path / sub
    if raw.startswith("~"):
        return None
    validated = _validate_abs_path_str(raw)
    return Path(validated) if validated is not None else None


def configured_coord_runtime_root(home):
    """Resolve the runtime root for the configured ade-coord Paseo plugin without reading secrets."""
    paseo_home = paseo_home_dir(home)
    if paseo_home is None:
        return None
    config_file = paseo_home / "config.json"
    try:
        raw, _ = _read_regular_nofollow(
            config_file,
            max_bytes=MAX_JSON_BYTES,
            allowed_uids=(0, os.geteuid()),
            reject_writable=True,
        )
        data = _parse_json_strict(raw, max_bytes=MAX_JSON_BYTES)
    except (OSError, ValueError, RecursionError):
        return None
    if type(data) is not dict:
        return None
    plugins_enabled = data.get("pluginsEnabled", True)
    if type(plugins_enabled) is not bool or not plugins_enabled:
        return None
    plugins = data.get("plugins")
    if type(plugins) is not dict:
        return None
    entry = plugins.get("ade-coord")
    if type(entry) is not dict:
        return None
    entry_enabled = entry.get("enabled", True)
    if type(entry_enabled) is not bool or not entry_enabled:
        return None
    raw_path = entry.get("path")
    validated_path = _validate_abs_path_str(raw_path)
    if validated_path is None:
        return None
    try:
        plugin = Path(validated_path).resolve(strict=True)
        root = plugin.parent.parent.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if plugin != root / "plugins" / "ade-coord":
        return None
    return root


def _is_regular_file(path: Path) -> bool:
    try:
        return stat.S_ISREG(path.stat().st_mode)
    except OSError:
        return False


def missing_coord_packages(root):
    node_modules = root / "lib" / "ade-coord" / "node_modules"
    return [
        pkg for pkg in COORD_REQUIRED_PACKAGES
        if not _is_regular_file(node_modules / pkg / "package.json")
    ]


def check_coord_deps(add, home, repo=None):
    root = configured_coord_runtime_root(home)
    if root is None:
        return False
    missing = missing_coord_packages(root)
    safe_root = _sanitize_text(str(root))
    if missing:
        node_modules = root / "lib" / "ade-coord" / "node_modules"
        if not node_modules.is_dir():
            detail = f"Configured ade-coord runtime ({safe_root}) lacks lib/ade-coord/node_modules"
        else:
            detail = f"Configured ade-coord runtime ({safe_root}) is missing runtime packages: {', '.join(missing)}"
        add(
            "coord_deps_missing",
            "operator",
            detail,
            "Install the ade-coord-runtime CI artifact with bin/ade-coord-install, reconcile the ade-coord "
            "plugin to ~/.local/share/djbclark-ade/coord/current/plugins/ade-coord with "
            "bin/ade-paseo-plugins reconcile, and reload ade-coord; do not run npm install in a shared checkout",
            len(missing),
        )
        return True
    canonical = home / "src/djbclark-ade" if repo is None else repo
    try:
        from_checkout = root == canonical.resolve(strict=True)
    except (OSError, RuntimeError):
        from_checkout = False
    if from_checkout:
        add(
            "coord_runtime_from_checkout",
            "operator",
            f"Configured ade-coord runtime ({safe_root}) points at the canonical checkout instead of "
            "~/.local/share/djbclark-ade/coord/current",
            "Install the ade-coord-runtime CI artifact with bin/ade-coord-install, reconcile the ade-coord "
            "plugin to ~/.local/share/djbclark-ade/coord/current/plugins/ade-coord with "
            "bin/ade-paseo-plugins reconcile, reload ade-coord, and remove lib/ade-coord/node_modules and "
            "lib/ade-coord/package-lock.json from the shared checkout",
        )
    return False


def credential_boundary(config):
    # Match CoordDaemon's pinned locations and trusted executable checks.
    if type(config) is not dict:
        return None
    override = config.get("credential_boundary")
    if override is not None:
        validated = _validate_abs_path_str(override)
        if validated is None:
            return None
        candidates = [validated]
    else:
        candidates = [
            "/usr/local/bin/sudo-secretspec", "/run/current-system/sw/bin/sudo-secretspec",
            "/usr/bin/sudo-secretspec",
        ]
    for candidate in candidates:
        try:
            path = Path(candidate)
            if not path.is_absolute():
                continue
            resolved = path.resolve(strict=True)
            file = resolved.stat()
            owners = {0, os.geteuid()} if override else {0}
            parent = resolved.parent.stat()
            if not (override and parent.st_mode & stat.S_ISVTX):
                if parent.st_uid not in owners or parent.st_mode & 0o022:
                    continue
            if (stat.S_ISREG(file.st_mode) and file.st_uid in owners
                    and not file.st_mode & 0o022 and os.access(resolved, os.X_OK)):
                return str(resolved)
        except (OSError, RuntimeError):
            continue
    return None


def check_secrets(add, config):
    if type(config) is not dict:
        config = {}
    publish = "Install the approved latest sudo-secretspec release using the host provisioning workflow"
    executable = credential_boundary(config)
    latest = latest_release()
    if latest is None:
        add("secretspec_release_unknown", "info", "Latest release could not be verified",
            "Check GitHub connectivity and rerun doctor")
    if executable is None:
        add("secretspec_missing", "operator", "CoordDaemon has no trusted sudo-secretspec executable", publish)
        return
    ver_proc = run([executable, "--version"])
    installed = (
        version(ver_proc.stdout)
        if type(ver_proc.returncode) is int and ver_proc.returncode == 0
        else None
    )
    if installed is None:
        add("secretspec_version_unknown", "operator", "Installed version could not be parsed", publish)
    elif latest and installed < latest:
        current_tag = "%d.%d.%d-sudo.%d" % installed
        latest_tag = "%d.%d.%d-sudo.%d" % latest
        add("secretspec_old", "operator", f"Installed {current_tag}, latest {latest_tag}", publish)
    pool = config.get("secretspec_pool")
    if pool is not None and (type(pool) is not str or _POOL_RE.fullmatch(pool) is None):
        add("secretspec_pool_invalid", "operator", "CoordDaemon secret pool is invalid",
            "Correct secretspec_pool in the host's CoordDaemon configuration")
        return
    machine_failures = {}
    key_failures = {}
    for key in ("ADE_NATS_URL", "ADE_NATS_TOKEN"):
        argv = [executable, *(["--pool", pool] if pool else []), "get", key,
                "--reason=ade-fleet doctor credential presence check"]
        safe_env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/run/current-system/sw/bin"}
        machine = run([*argv, "--machine"], discard=True, cwd="/", env=safe_env)
        if type(machine.returncode) is not int or machine.returncode != 0:
            code = machine.returncode if type(machine.returncode) is int else 125
            machine_failures[key] = code
            key_failures[key] = code
            continue
        # sudo.17 returns 0 for both M (declared but unset) and V frames.
        # Plain source-get distinguishes absence through its exit code. Neither
        # call's stdout or stderr is captured, interpreted, or inherited.
        presence = run(argv, discard=True, cwd="/", env=safe_env)
        if type(presence.returncode) is not int or presence.returncode != 0:
            key_failures[key] = presence.returncode if type(presence.returncode) is int else 125
    if machine_failures:
        add("secretspec_machine_unverified", "operator",
            f"Daemon machine-mode reads failed for {', '.join(machine_failures)}",
            f"{publish} if machine mode is unavailable, then retest the failed machine-mode reads",
            len(machine_failures))
    for key, code in key_failures.items():
        add(f"{key.lower()}_unavailable", "operator", f"{key} presence could not be verified (exit {code})",
            f"Provision or authorize {key} in the host's machine credential pool, then rerun doctor")


def git(repo, *args, timeout=10):
    if not isinstance(repo, os.PathLike) and type(repo) is not str:
        return subprocess.CompletedProcess([], 125, "")
    repo_str = os.fspath(repo) if isinstance(repo, os.PathLike) else repo
    if (type(repo_str) is not str or not repo_str or repo_str.startswith("-")
            or _BAD_PATH_CHAR_RE.search(repo_str)):
        return subprocess.CompletedProcess([], 125, "")
    if not args or not all(type(arg) is str and "\x00" not in arg for arg in args):
        return subprocess.CompletedProcess([], 125, "")
    if _valid_timeout(timeout) is None:
        return subprocess.CompletedProcess([], 125, "")
    clean_env = {
        key: value for key, value in os.environ.items()
        if type(key) is str and type(value) is str and not key.startswith("GIT_")
        and "\x00" not in key and "\x00" not in value
    }
    clean_env["GIT_TERMINAL_PROMPT"] = "0"
    return run(["git", "--no-optional-locks", "-C", repo_str, *args], timeout=timeout, env=clean_env)


def checkout_snapshot(repo):
    if not isinstance(repo, Path):
        return None
    root = git(repo, "rev-parse", "--show-toplevel")
    if root is None or type(root.returncode) is not int or root.returncode != 0 or type(root.stdout) is not str:
        return None
    root_text = root.stdout.strip()
    if _validate_abs_path_str(root_text) is None:
        return None
    try:
        if Path(root_text).resolve() != repo.resolve():
            return None
    except (OSError, RuntimeError):
        return None
    branch_res = git(repo, "symbolic-ref", "--quiet", "--short", "HEAD")
    branch = branch_res.stdout.strip() if (
        branch_res is not None and type(branch_res.returncode) is int
        and branch_res.returncode == 0 and type(branch_res.stdout) is str
    ) else ""
    origin_res = git(repo, "remote", "get-url", "--", "origin")
    origin = origin_res.stdout.strip() if (
        origin_res is not None and type(origin_res.returncode) is int
        and origin_res.returncode == 0 and type(origin_res.stdout) is str
    ) else ""
    dirty = git(repo, "status", "--porcelain=v1", "--untracked-files=all", "--ignore-submodules=none")
    gitdir = git(repo, "rev-parse", "--absolute-git-dir")
    if (dirty is None or gitdir is None
            or type(dirty.returncode) is not int or dirty.returncode != 0 or type(dirty.stdout) is not str
            or type(gitdir.returncode) is not int or gitdir.returncode != 0 or type(gitdir.stdout) is not str):
        return None
    gitdir_text = gitdir.stdout.strip()
    if _validate_abs_path_str(gitdir_text) is None:
        return None
    local = Path(gitdir_text)
    busy = any((local / marker).exists() for marker in
               ("MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "rebase-merge", "rebase-apply", "sequencer"))
    return branch, origin, len(dirty.stdout.splitlines()), busy


def promotable(repo, snapshot):
    if snapshot is None or not isinstance(repo, Path) or type(snapshot) is not tuple or len(snapshot) != 4:
        return False
    try:
        if repo.is_symlink():
            return False
    except OSError:
        return False
    branch, origin, dirty, busy = snapshot
    if (not _valid_git_ref(branch) or type(origin) is not str
            or type(dirty) is not int or type(busy) is not bool):
        return False
    origins = {f"{prefix}{owner}/djbclark-ade{suffix}" for prefix in
               ("https://github.com/", "git@github.com:") for owner in ("frdminc", "djbclark")
               for suffix in ("", ".git")}
    try:
        # A maintainer's live claim takes precedence over scheduled promotion.
        claims = ade_claims.list_claims(strict=True)
        if type(claims) is not list:
            return False
        claimed = any(
            type(c) is dict and ade_claims.same_path(c.get("path"), repo) and ade_claims.claim_state_active(c)
            for c in claims
        )
    except (OSError, ValueError, RuntimeError):
        return False
    return branch == "master" and origin in origins and dirty == 0 and not busy and not claimed


def fast_forward(repo, target):
    if not _valid_git_ref(target):
        return False
    if not promotable(repo, checkout_snapshot(repo)):
        return False
    cat = git(repo, "cat-file", "-e", "--", f"{target}^{{commit}}")
    if cat is None or type(cat.returncode) is not int or cat.returncode != 0:
        fetched = git(repo, "fetch", "--no-tags", "--no-write-fetch-head", "--", "origin", target, timeout=30)
        if fetched is None or type(fetched.returncode) is not int or fetched.returncode != 0:
            return False
    if not promotable(repo, checkout_snapshot(repo)):
        return False
    anc = git(repo, "merge-base", "--is-ancestor", "--", "HEAD", target)
    if anc is None or type(anc.returncode) is not int or anc.returncode != 0:
        return False
    merged = git(repo, "merge", "--ff-only", "--no-autostash", "--", target)
    return merged is not None and type(merged.returncode) is int and merged.returncode == 0


def check_checkout(add, repairs, repo):
    snapshot = checkout_snapshot(repo)
    if snapshot is None:
        add("checkout_unavailable", "operator", "Canonical ADE checkout is unreadable",
            "Inspect ~/src/djbclark-ade and restore the primary checkout")
        return
    branch, _, dirty, busy = snapshot
    if dirty:
        add("checkout_dirty", "operator", f"{dirty} dirty paths",
            "Have the owning session move its changes to a claimed worktree", dirty)
    if branch != "master" or busy:
        add("checkout_in_use", "operator", "Checkout is off master or has an in-progress Git operation",
            "Have the owning session finish its Git operation and restore the primary master checkout")
    for pr, commit in REQUIRED_COMMITS.items():
        if not _valid_git_ref(commit):
            continue
        check = git(repo, "merge-base", "--is-ancestor", "--", commit, "HEAD")
        if check is None or type(check.returncode) is not int or check.returncode != 0:
            add(f"checkout_missing_{pr}", "operator", f"Required PR #{pr} is absent from checkout ancestry",
                f"Bring the canonical checkout forward to a published revision containing PR #{pr}")
    remote = git(repo, "ls-remote", "--exit-code", "--", "origin", "refs/heads/master")
    match = (
        re.fullmatch(r"([a-f0-9]{40})[ \t]+refs/heads/master", remote.stdout.strip())
        if remote is not None and type(remote.returncode) is int and remote.returncode == 0
        and type(remote.stdout) is str
        else None
    )
    if match is None:
        add("checkout_remote_unknown", "info", "Could not verify published origin/master",
            "Check origin and GitHub connectivity")
        return
    target = match[1]
    if not _valid_git_ref(target):
        add("checkout_remote_unknown", "info", "Could not verify published origin/master",
            "Check origin and GitHub connectivity")
        return
    comparison = git(repo, "rev-list", "--left-right", "--count", f"HEAD...{target}", "--")
    counts = (
        comparison.stdout.split()
        if comparison is not None and type(comparison.stdout) is str
        else []
    )
    if (comparison is None or type(comparison.returncode) is not int or comparison.returncode != 0
            or len(counts) != 2
            or not all(n.isascii() and n.isdecimal() and 1 <= len(n) <= 18 for n in counts)):
        # The published object can be absent in read-only mode. Fetch only during repair.
        auto = promotable(repo, snapshot)
        finding = add("checkout_behind", "auto" if auto else "operator",
                      "Published master object is missing locally; exact ahead/behind requires a fetch",
                      "Fetch published master and fast-forward only after verifying ancestry and a clean, unclaimed checkout")
        if auto:
            repairs.append(Repair(finding.cause, lambda t=target: fast_forward(repo, t)))
        return
    ahead, behind = map(int, counts)
    if ahead:
        add("checkout_ahead", "operator", f"Checkout is {ahead} commits ahead",
            "Have the owning session reconcile its commits with published master", ahead)
    if behind:
        auto = not ahead and promotable(repo, snapshot)
        finding = add("checkout_behind", "auto" if auto else "operator", f"Checkout is {behind} commits behind",
                      "On clean master, run git fetch origin and git merge --ff-only origin/master", behind)
        if auto:
            repairs.append(Repair(finding.cause, lambda t=target: fast_forward(repo, t)))


def fresh(beacon, host, config, now):
    now_dt = _safe_utc_datetime(now)
    if now_dt is None or type(beacon) is not dict or type(host) is not str:
        return False
    stale_s = getattr(config, "beacon_stale_seconds", None)
    skew_s = getattr(config, "beacon_future_skew_seconds", None)
    if not _is_finite_number(stale_s) or not _is_finite_number(skew_s):
        return False
    try:
        valid, _ = state.validate_beacon(beacon, now_dt, stale_s, skew_s)
    except (OverflowError, ValueError, TypeError):
        return False
    return valid is True and beacon.get("host") == host


def systemd_properties(unit, *keys):
    if not _valid_systemd_unit(unit) or not all(_valid_systemd_key(key) for key in keys):
        return {}
    proc = run(["systemctl", "--user", "show", "--all", *[f"--property={key}" for key in keys], "--", unit])
    if proc is None or type(proc.returncode) is not int or proc.returncode != 0 or type(proc.stdout) is not str:
        return {}
    parsed = ade_sched.parse_systemd_show(proc.stdout)
    return parsed if type(parsed) is dict else {}


def sampler_state(is_mac, local_fresh):
    if type(is_mac) is not bool:
        return "unknown", False
    local_ok = local_fresh is True
    if is_mac:
        domain = f"gui/{os.getuid()}"
        result = run(["launchctl", "print", f"{domain}/{LABEL}"])
        if result is None or type(result.returncode) is not int or type(result.stdout) is not str:
            return "unknown", False
        if result.returncode != 0:
            missing = result.returncode == ade_sched.LAUNCHD_NOT_LOADED_RC
            dom_res = run(["launchctl", "print", domain], discard=True) if missing else None
            domain_ok = dom_res is not None and type(dom_res.returncode) is int and dom_res.returncode == 0
            return ("inactive" if domain_ok else "unknown"), False
        return "active", local_ok and bool(_LAUNCHD_EXIT_RE.search(result.stdout))
    timer = systemd_properties(f"{LABEL}.timer", "LoadState", "ActiveState")
    service = systemd_properties(f"{LABEL}.service", "Result", "ExecMainCode", "ExecMainStatus",
                                 "ExecMainExitTimestampMonotonic")
    if type(timer) is not dict or type(service) is not dict:
        return "unknown", False
    last_exit = service.get("ExecMainExitTimestampMonotonic", "")
    mono = time.monotonic()
    recent = (
        type(last_exit) is str
        and last_exit.isascii()
        and last_exit.isdecimal()
        and 1 <= len(last_exit) <= 20
        and int(last_exit) > 0
        and _is_finite_number(mono)
        and 0.0 <= mono - int(last_exit) / 1e6 <= 90.0
    )
    success = recent and all(service.get(k) == v for k, v in
                             (("Result", "success"), ("ExecMainCode", "1"), ("ExecMainStatus", "0")))
    raw_state = timer.get("ActiveState", "unknown")
    clean_state = _sanitize_text(raw_state, max_len=64) if type(raw_state) is str and raw_state else "unknown"
    return (clean_state or "unknown"), local_ok and success


def sampler_start_argv(repo, is_mac):
    # A missing launchd job looks the same after bootout and after a load failure.
    if is_mac is not False:
        return None
    if not isinstance(repo, Path):
        return None
    timer = f"{LABEL}.timer"
    try:
        if not promotable(repo, checkout_snapshot(repo)):
            return None
        job = ade_sched.Job.from_plist(repo / "launchd" / f"{LABEL}.plist", ade=str(repo))
        rendered = ade_sched.render(job, "systemd")
        if not rendered.files:
            return None
        uid = os.getuid()
        for path, body in rendered.files.items():
            if not isinstance(path, Path) or type(body) is not str:
                return None
            raw_unit, _ = _read_regular_nofollow(
                path,
                max_bytes=MAX_UNIT_BYTES,
                allowed_uids=(uid,),
                reject_writable=True,
            )
            if raw_unit.decode("utf-8", errors="strict") != body:
                return None
        props = {}
        for unit in (f"{LABEL}.service", timer):
            props = systemd_properties(unit, "FragmentPath", "DropInPaths", "NeedDaemonReload",
                                       "ActiveState", "UnitFileState", "ActiveEnterTimestampMonotonic")
            frag_raw = props.get("FragmentPath", "")
            frag_str = _validate_abs_path_str(frag_raw)
            if frag_str is None:
                return None
            fragment = Path(frag_str)
            if (fragment.name != unit or fragment not in rendered.files
                    or props.get("DropInPaths") != "" or props.get("NeedDaemonReload") != "no"):
                return None
        # A previously active timer may have been stopped without disabling it.
        if (props.get("ActiveState") != "inactive"
                or props.get("UnitFileState") not in ("enabled", "enabled-runtime")
                or props.get("ActiveEnterTimestampMonotonic") != "0"):
            return None
        if not _valid_systemd_unit(timer):
            return None
        return ["systemctl", "--user", "--job-mode=fail", "start", timer]
    except (OSError, ValueError, ade_sched.SchedError):
        return None


def start_sampler(repo, is_mac):
    if type(is_mac) is not bool or not isinstance(repo, Path):
        return False
    try:
        with ade_sched.writer_lock(LABEL, None, None):
            argv = sampler_start_argv(repo, is_mac)
            if not argv:
                return False
            res = run(argv)
            return res is not None and type(res.returncode) is int and res.returncode == 0
    except ade_sched.SchedError:
        return False


def check_sampler(add, repairs, repo, is_mac, local_fresh):
    status, successful = sampler_state(is_mac, local_fresh)
    if status != "active":
        auto = status == "inactive" and sampler_start_argv(repo, is_mac) is not None
        finding = add("load_watch_unloaded", "auto" if auto else "operator",
                      f"Sampler job state is {_sanitize_text(status, max_len=64)}",
                      "Start the enabled ADE timer" if auto else
                      "Check whether the sampler was stopped deliberately before restoring it with load-watch install")
        if auto:
            repairs.append(Repair(finding.cause, lambda: start_sampler(repo, is_mac)))
    elif not successful:
        add("load_watch_unsuccessful", "operator", "Sampler lacks a recent successful run",
            "Inspect the load-watch job's logs and last exit status, then repair or restart with approval")


def scan(config, hosts, local, home, now):
    now_dt = _safe_utc_datetime(now)
    if now_dt is None:
        raise ValueError("Invalid scan timestamp")
    if type(local) is not str:
        raise ValueError("Invalid local host name")
    if not isinstance(home, Path) or _validate_abs_path_str(str(home)) is None:
        raise ValueError("Invalid home directory")
    findings, repairs, observed = [], [], set()
    client = state.CoordFleetClient(home=home)
    beacons, error = client.list_beacons(nats_prefix=config.nats_prefix)
    beacon_map = beacons if type(beacons) is dict else {}
    repo = home / "src/djbclark-ade"
    local_beacon = state.read_local_beacon(home=home) if local in hosts else None
    for host in hosts:
        if type(host) is not str:
            continue
        entry = config.host_by_name(host)
        if entry is None and host != local:
            continue

        def add(kind, fix_class, detail, step, magnitude=1, *, _host=host):
            safe_kind = _sanitize_text(kind, max_len=64)
            safe_host = _sanitize_text(_host, max_len=128)
            safe_fix = fix_class if type(fix_class) is str else "operator"
            safe_detail = _sanitize_text(detail)
            safe_step = _sanitize_text(step)
            safe_mag = magnitude if (type(magnitude) is int and magnitude >= 0) else 1
            cause = f"fleet.{safe_kind}.{safe_host}"
            finding = Finding(cause, "info" if safe_fix == "info" else "warning",
                              safe_fix, safe_detail, safe_step, safe_mag, _sanitize_text(ISSUE))
            findings.append(finding)
            return finding

        if entry and entry.enrolled_expected and error is None:
            observed.add((host, "nats"))
            remote_beacon = beacon_map.get(host)
            if not fresh(remote_beacon, host, config, now):
                age = state.beacon_age_seconds(remote_beacon, now_dt)
                detail = (
                    f"NATS beacon rejected (age {age:g}s)"
                    if _is_finite_number(age)
                    else "NATS has no fresh beacon"
                )
                add("no_beacon", "operator", detail,
                    f"Run ade-fleet doctor --host {host} on that host and restore enrollment and publishing")
        if host != local and error is not None and entry and entry.enrolled_expected:
            add("nats_unobserved", "info", "This observer could not determine remote beacon health",
                f"Run ade-fleet doctor on {host} or rerun from an enrolled observer")
        if host == local:
            observed.add((host, "local"))
            if error is not None and entry and entry.enrolled_expected:
                add("nats_unreachable", "operator", "This host cannot read fleet beacons from NATS",
                    "Restore the local CoordDaemon connection and check the broker")
            local_fresh = fresh(local_beacon, local, config, now)
            if not local_fresh:
                add("local_beacon_stale", "operator", "Local beacon.json is missing, invalid or stale",
                    "Inspect the load-watch sampler's last exit and logs")
            if entry and entry.enrolled_expected:
                enrolled, coord = coord_config(home)
                if not enrolled:
                    add("coord_unenrolled", "operator", "CoordDaemon enrollment marker is missing or invalid",
                        "Enroll this host using the approved ade-coord provisioning workflow")
                deps_missing = check_coord_deps(add, home, repo)
                sock = state.resolve_coord_sock(home=home)
                if sock is None or not sock.is_socket():
                    if not deps_missing:
                        add("coord_sock_absent", "operator", "CoordDaemon Unix socket is missing",
                            "Verify ade-coord enrollment and enable its Paseo plugin with operator approval")
                elif not client.daemon_available():
                    add("coord_daemon_unresponsive", "operator", "CoordDaemon failed its local socket probe",
                        "Inspect CoordDaemon logs and restart the daemon with operator approval")
                check_secrets(add, coord)
            checkout_start = len(findings)
            check_checkout(add, repairs, repo)
            if not any(item.cause in {f"fleet.checkout_remote_unknown.{host}", f"fleet.checkout_unavailable.{host}"}
                       for item in findings[checkout_start:]):
                observed.add((host, "checkout_remote"))
            check_sampler(add, repairs, repo, platform.system() == "Darwin", local_fresh)
        beacon = local_beacon if host == local else beacon_map.get(host)
        if entry and not entry.excluded and fresh(beacon, host, config, now):
            observed.add((host, "catalog"))
            providers = beacon.get("providers_available", [])
            available = (
                {provider for provider in providers if type(provider) is str}
                if type(providers) is list
                else set()
            )
            missing = sorted(CORE_PROVIDERS - available)
            if missing:
                add("provider_parity", "operator", f"Catalog missing {', '.join(missing)}",
                    "Provision the missing Paseo providers per fleet-load-distribution.md section XII.D", len(missing))
    return findings, repairs, observed


def cause_scope(cause):
    if type(cause) is not str:
        return "", "local"
    stripped = cause.removeprefix("fleet.")
    if "." not in stripped:
        return "", "local"
    kind, host = stripped.split(".", 1)
    return host, {"no_beacon": "nats", "provider_parity": "catalog",
                  "checkout_behind": "checkout_remote", "checkout_ahead": "checkout_remote"}.get(kind, "local")


def record_causes(previous, findings, observed, now):
    if not _is_finite_number(now):
        raise ValueError("Invalid timestamp")
    prev_map = previous if type(previous) is dict else {}
    current = {item.cause: item for item in findings if item.fix_class != "info"}
    updated = {
        key: value for key, value in prev_map.items()
        if type(key) is str and type(value) is dict and key not in current and cause_scope(key) not in observed
    }
    pending = []
    for key, item in current.items():
        raw_prior = prev_map.get(key)
        prior = raw_prior if type(raw_prior) is dict else {}
        last_seen = prior.get("last_seen")
        if not _is_finite_number(last_seen):
            prior = {}
        else:
            delta = now - last_seen
            if not math.isfinite(delta) or not (0 <= delta <= FLEET_MAX_GAP):
                prior = {}
        first_seen = prior.get("first_seen")
        if not _is_finite_number(first_seen):
            first_seen = now
        row = {**prior, "first_seen": first_seen, "last_seen": now}
        peak_raw = prior.get("notified_magnitude", 0)
        peak = peak_raw if (_is_finite_number(peak_raw) and peak_raw >= 0) else 0
        notified_at_raw = prior.get("notified_at", now)
        notified_at = notified_at_raw if _is_finite_number(notified_at_raw) else now
        mag = item.magnitude if (_is_finite_number(item.magnitude) and item.magnitude >= 0) else 1
        elapsed = now - notified_at
        if not peak or (mag > peak and math.isfinite(elapsed) and elapsed >= 86400):
            pending.append(item)
        updated[key] = row
    return updated, pending


def notify(item):
    cause = _sanitize_text(item.cause, max_len=200)
    detail = _sanitize_text(item.detail, max_len=500)
    step = _sanitize_text(item.step, max_len=500)
    issue = _sanitize_text(item.issue, max_len=256)
    message = _sanitize_text(f"Fleet doctor {cause} — {detail}. {step}. Tracking issue {issue}")
    run_notice = notifications.real_run
    target = notifications.watcher_target(run_notice, str(BIN / "load-watch"), 8)
    guard = str(notifications.GUARD_SHIM)
    if target and notifications.guard_usable(guard):
        watcher, host_args = target
        if notifications.watcher_live(run_notice, "paseo", watcher, 8, host_args):
            argv, env = notifications.send_argv_env("paseo", guard, watcher, message, host_args)
            res = run(argv, env=env)
            if res is not None and type(res.returncode) is int and res.returncode == 0:
                return True
    fallback = run(["hermes-ping", message])
    return fallback is not None and type(fallback.returncode) is int and fallback.returncode == 0


def process(args, config, hosts, local, home):
    if type(args.fix) is not bool or type(args.notify) is not bool:
        raise ValueError("Invalid doctor execution flags")
    path = home / FLEET_STATE_FILE
    prior = load_fleet_causes(path) if args.notify or args.fix else {}
    now = time.time()
    if _safe_utc_datetime(now) is None:
        raise ValueError("Invalid current timestamp")
    findings, repairs, observed = scan(config, hosts, local, home, now)
    outcomes = {}
    if args.fix:
        auto = {item.cause for item in findings if item.fix_class == "auto"}
        outcomes = {repair.cause: (repair.apply() is True) for repair in repairs if repair.cause in auto}
        if any(outcomes.values()):
            findings, _, observed = scan(config, hosts, local, home, time.time())
    failed = []
    if args.notify or args.fix:
        causes, pending = record_causes(prior, findings, observed, time.time())
        for item in pending if args.notify else ():
            if notify(item):
                causes[item.cause].update(notified_magnitude=item.magnitude, notified_at=time.time())
            else:
                failed.append(item.cause)
        atomic_write(path, {"version": 1, "causes": causes})
    return findings, outcomes, failed


def _resolve_home() -> Path:
    if "HOME" not in os.environ:
        home = Path.home()
    else:
        raw = os.environ["HOME"]
        validated = _validate_abs_path_str(raw)
        if validated is None:
            raise ValueError("Invalid HOME directory")
        home = Path(validated)
    if _validate_abs_path_str(str(home)) is None:
        raise ValueError("Invalid HOME directory")
    return home


def _sanitize_finding(item: Finding) -> dict[str, object]:
    raw = asdict(item)
    return {
        "cause": _sanitize_text(raw["cause"], max_len=256),
        "severity": _sanitize_text(raw["severity"], max_len=32),
        "fix_class": _sanitize_text(raw["fix_class"], max_len=32),
        "detail": _sanitize_text(raw["detail"]),
        "step": _sanitize_text(raw["step"]),
        "magnitude": raw["magnitude"] if type(raw["magnitude"]) is int else 1,
        "issue": _sanitize_text(raw["issue"], max_len=256),
    }


def _runtime_error(prefix: str, exc: BaseException) -> int:
    """One line on stderr and exit 2. Python's own exit 1 would look like findings."""
    text = _sanitize_text(str(exc), max_len=200)
    print(f"{prefix}: runtime error: {type(exc).__name__}: {text}", file=sys.stderr)
    return 2


def command(args):
    """Exit 2 for an unexpected exception, never Python's exit 1 (a scheduled findings code)."""
    try:
        return _command(args)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # noqa: BLE001 - exit 1 would look like findings under SuccessExitStatus
        return _runtime_error("ade-fleet doctor", exc)


def _command(args):
    try:
        config = fleet.load_fleet_config(overlay_path=args.overlay)
        home = _resolve_home()
        local = config.detect_local_host()
        if type(local) is not str or not fleet.valid_host_name(local):
            raise ValueError("Invalid local fleet host name")
        if args.host is not None and (type(args.host) is not str or not fleet.valid_host_name(args.host)):
            raise ValueError("Invalid fleet host name")
        hosts = sorted({local, *(host.name for host in config.hosts)}) if args.all else [args.host or local]
        if args.host and args.host != local and config.host_by_name(args.host) is None:
            raise ValueError("Unknown fleet host")
        if args.fix or args.notify:
            path = home / FLEET_STATE_FILE
            _ensure_private_dir(path.parent)
            with locked(path):
                findings, outcomes, failed = process(args, config, hosts, local, home)
        else:
            findings, outcomes, failed = process(args, config, hosts, local, home)
    except (ValueError, OSError) as exc:
        print(f"ade-fleet doctor: {_sanitize_text(str(exc), max_len=200)}", file=sys.stderr)
        return 2
    coverage = {
        _sanitize_text(host, max_len=128): "local and NATS" if host == local else "NATS only"
        for host in hosts
    }
    safe_findings = [_sanitize_finding(item) for item in findings]
    safe_outcomes = {_sanitize_text(cause, max_len=256): (success is True) for cause, success in outcomes.items()}
    safe_failed = [_sanitize_text(cause, max_len=256) for cause in failed]
    if args.json:
        print(json.dumps({
            "observer": _sanitize_text(local, max_len=128),
            "coverage": coverage,
            "findings": safe_findings,
            "repairs": safe_outcomes,
            "notification_failures": safe_failed,
        }, sort_keys=True, allow_nan=False))
    else:
        for host, scope in coverage.items():
            print(f"{host} ({scope})")
        for item in safe_findings:
            print(f"{item['cause']} [{item['severity']}/{item['fix_class']}] {item['detail']}. {item['step']}.")
        for cause, success in safe_outcomes.items():
            print(f"{cause} repair {'completed' if success else 'failed'}")
        for cause in safe_failed:
            print(f"{cause} notification failed")
    if safe_failed or not all(safe_outcomes.values()):
        return 2
    return int(any(item["fix_class"] != "info" for item in safe_findings))
