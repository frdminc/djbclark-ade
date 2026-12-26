"""Authenticate exact GitHub evaluation artifacts and retain immutable recovery ZIPs.

This read-only GitHub adapter does not grant deployment authority or execute
artifact contents. A protected caller supplies the expected evaluator, run,
attempt, jobs and ZIP digest; metadata claimed inside a receipt is not trusted.
"""
from __future__ import annotations

import hashlib
import hmac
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
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from ade_fork_release import ContractError, Receipt

REPOSITORY = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+\Z")
WORKFLOW_PATH = re.compile(r"\A\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml\Z")
SHA256 = re.compile(r"\A[0-9a-f]{64}\Z")
COMMIT = re.compile(r"\A(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_METADATA_BYTES = 4 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 100_000
MAX_INT_DIGITS = 4300
MAX_ERROR_CHARS = 512
MAX_ERROR_SCAN_CHARS = 65_536
DEFAULT_TIMEOUT_SECONDS = 90.0
_VERIFIED = object()
_BAD_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_MACOS_OS_ALIAS_NAMES = frozenset({"var", "tmp", "etc"})
_DIR_OPEN_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_TEMP_CREATE_FLAGS = (
    os.O_CREAT
    | os.O_EXCL
    | os.O_WRONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_READ_REG_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_SCHEME_BODY_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_HOST_LABEL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_IPV6_CHARS = frozenset("0123456789abcdefABCDEF:.")
_URL_STOP_CHARS = frozenset("\"'<>?#")
_QUERY_STOP_CHARS = frozenset("\"'<>")
_QUERY_DELIM_RE = re.compile(r"[?&#;]")
_QUERY_START_RE = re.compile(r"[?#]")
_JSON_STRUCT_RE = re.compile(r'[{}\[\],:"]')
_SECRET_QUERY_KEYS = frozenset({
    "access_token",
    "refresh_token",
    "id_token",
    "auth_token",
    "oauth_token",
    "session_token",
    "csrf_token",
    "bearer_token",
    "private_token",
    "client_token",
    "api_token",
    "security_token",
    "token",
    "jwt",
    "api_key",
    "apikey",
    "x_api_key",
    "private_key",
    "client_key",
    "auth_key",
    "access_key",
    "secret_key",
    "signing_key",
    "subscription_key",
    "master_key",
    "key",
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "secret",
    "client_secret",
    "api_secret",
    "webhook_secret",
    "shared_secret",
    "session_secret",
    "app_secret",
    "consumer_secret",
    "private_secret",
    "sig",
    "signature",
    "x_amz_signature",
    "x_amz_security_token",
    "x_amz_credential",
    "x_goog_signature",
    "x_goog_credential",
    "authorization",
    "auth",
    "credential",
    "credentials",
    "session_id",
    "sessionid",
    "code_verifier",
})
_SECRET_QUERY_SUFFIXES = (
    "_token",
    "_secret",
    "_password",
    "_passwd",
    "_api_key",
    "_apikey",
    "_access_key",
    "_private_key",
    "_secret_key",
    "_signature",
)


def _has_surrogate(value: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in value)


def _has_forbidden_chars(value: str) -> bool:
    return "\x00" in value or any(unicodedata.category(ch) in _BAD_UNICODE_CATEGORIES for ch in value)


def _is_positive_int(value: Any) -> bool:
    return type(value) is int and value > 0


def _validate_timeout(timeout: Any) -> float:
    if type(timeout) not in (int, float):
        raise ContractError("invalid timeout")
    try:
        value = float(timeout)
    except OverflowError as exc:
        raise ContractError("invalid timeout") from exc
    if not math.isfinite(value) or value <= 0:
        raise ContractError("invalid timeout")
    return value


def _strip_ansi(text: str) -> str:
    """Strip ANSI/ECMA-48 escape sequences in guaranteed O(n) time."""
    if "\x1b" not in text and "\x90" not in text and "\x98" not in text and "\x9b" not in text and "\x9d" not in text and "\x9e" not in text and "\x9f" not in text:
        return text
    n = len(text)
    out: list[str] = []
    i = 0
    # Cached terminator search positions keep repeated string escapes O(n) total.
    cached_bel = -2
    cached_st_esc = -2
    cached_st_c1 = -2

    def _find_terminator(start: int, *, allow_bel: bool) -> int:
        nonlocal cached_bel, cached_st_esc, cached_st_c1
        best = -1
        best_end = -1
        if allow_bel:
            if cached_bel != -1 and cached_bel < start:
                cached_bel = text.find("\x07", start)
            if cached_bel != -1:
                best = cached_bel
                best_end = cached_bel + 1
        if cached_st_esc != -1 and cached_st_esc < start:
            cached_st_esc = text.find("\x1b\\", start)
        if cached_st_esc != -1 and (best == -1 or cached_st_esc < best):
            best = cached_st_esc
            best_end = cached_st_esc + 2
        if cached_st_c1 != -1 and cached_st_c1 < start:
            cached_st_c1 = text.find("\x9c", start)
        if cached_st_c1 != -1 and (best == -1 or cached_st_c1 < best):
            best = cached_st_c1
            best_end = cached_st_c1 + 1
        return best_end

    def _skip_unterminated(start: int) -> int:
        nl = text.find("\n", start)
        cr = text.find("\r", start)
        if nl == -1 and cr == -1:
            return n
        if nl == -1:
            return cr
        if cr == -1:
            return nl
        return nl if nl < cr else cr

    while i < n:
        ch = text[i]
        if ch == "\x1b":
            if i + 1 >= n:
                break
            nxt = text[i + 1]
            code = ord(nxt)
            if nxt == "[":
                j = i + 2
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
            elif nxt == "]":
                end = _find_terminator(i + 2, allow_bel=True)
                i = end if end != -1 else _skip_unterminated(i + 2)
            elif nxt in ("P", "X", "^", "_"):
                end = _find_terminator(i + 2, allow_bel=False)
                i = end if end != -1 else _skip_unterminated(i + 2)
            elif 0x30 <= code <= 0x5F:
                i += 2
            elif 0x20 <= code <= 0x2F:
                j = i + 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                    # Avoid dropping 'd' from a literal path after a stray ESC like "\x1b/def".
                    if text[i + 1 : j] == "/" and "a" <= text[j] <= "z":
                        i += 1
                    else:
                        i = j + 1
                else:
                    i = j
            else:
                i += 1
        elif ch == "\x9b":
            j = i + 1
            while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                j += 1
            if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                j += 1
            i = j
        elif ch == "\x9d":
            end = _find_terminator(i + 1, allow_bel=True)
            i = end if end != -1 else _skip_unterminated(i + 1)
        elif ch in ("\x90", "\x98", "\x9e", "\x9f"):
            end = _find_terminator(i + 1, allow_bel=False)
            i = end if end != -1 else _skip_unterminated(i + 1)
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _is_canonical_port(port_text: str) -> bool:
    return (
        bool(port_text)
        and port_text.isascii()
        and port_text.isdigit()
        and not port_text.startswith("0")
        and len(port_text) <= 5
        and 1 <= int(port_text) <= 65535
    )


def _is_valid_ipv6_literal(host: str) -> bool:
    if not (host.startswith("[") and host.endswith("]")):
        return False
    inner = host[1:-1]
    if not inner or len(inner) > 64 or any(ch not in _IPV6_CHARS for ch in inner):
        return False
    try:
        ipaddress.IPv6Address(inner)
    except ValueError:
        return False
    return True


def _is_valid_host_name(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    trimmed = host[:-1] if host.endswith(".") and len(host) > 1 else host
    labels = trimmed.split(".")
    for label in labels:
        if not label or len(label) > 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        if any(ch not in _HOST_LABEL_CHARS for ch in label):
            return False
    return True


def _split_host_and_port(host_port: str) -> tuple[str, bool, bool]:
    if host_port.startswith("["):
        close = host_port.find("]")
        if close == -1:
            return "", False, False
        host = host_port[: close + 1]
        if not _is_valid_ipv6_literal(host):
            return "", False, False
        after = host_port[close + 1 :]
        if not after:
            return host, False, True
        if after.startswith(":"):
            port_ok = _is_canonical_port(after[1:])
            return host, port_ok, port_ok
        return "", False, False
    if ":" in host_port:
        host, _, port = host_port.partition(":")
        if ":" in port:
            return "", False, False
        port_ok = _is_canonical_port(port)
        return host, port_ok, port_ok and _is_valid_host_name(host)
    return host_port, False, _is_valid_host_name(host_port)


def _is_qualified_host(host: str) -> bool:
    return host.startswith("[") or host.lower() == "localhost" or "." in host


def _looks_like_host_after_at(rest_after_at: str) -> bool:
    seg = rest_after_at.split("/", 1)[0]
    if seg.startswith("[") and (close := seg.find("]")) != -1:
        seg = seg[: close + 1] + seg[close + 1 :].rstrip(",;)]}")
    else:
        seg = seg.rstrip(",;)]}")
    if not seg:
        return False
    host, has_port, is_valid = _split_host_and_port(seg)
    return is_valid and (_is_qualified_host(host) or has_port)


def _redact_url_body(body: str) -> str:
    first_at = body.find("@")
    if first_at < 0:
        return body
    last_at = body.rfind("@")
    if first_at == 0:
        if last_at == 0:
            return body
        return f"***@{body[last_at + 1:]}"
    if first_at == last_at:
        userinfo = body[:first_at]
        rest = body[first_at + 1 :]
        if "/" not in userinfo or not userinfo.endswith("/"):
            return f"***@{rest}"
        prefix = userinfo[:-1]
        if "/" in prefix:
            return f"***@{rest}"
        host, has_port, is_valid = _split_host_and_port(prefix)
        if is_valid and (_is_qualified_host(host) or has_port) and not _looks_like_host_after_at(rest):
            return body
        return f"***@{rest}"
    # Multiple '@' characters: preserve host/@user only for simple userinfo@host/@user.
    userinfo1 = body[:first_at]
    rest1 = body[first_at + 1 :]
    if "/" not in userinfo1:
        first_seg, slash, tail = rest1.partition("/")
        if slash == "/" and tail.startswith("@"):
            after_second_at = tail[1:]
            host, has_port, is_valid = _split_host_and_port(first_seg)
            if (
                is_valid
                and (_is_qualified_host(host) or has_port)
                and "@" not in after_second_at
                and not _looks_like_host_after_at(after_second_at)
            ):
                return f"***@{rest1}"
    return f"***@{body[last_at + 1:]}"


def _scrub_url_credentials(text: str) -> str:
    """Redact URL authority credentials in guaranteed O(n) time."""
    if "://" not in text:
        return text
    seps: list[tuple[int, int]] = []
    n = len(text)
    pos = 0
    while pos < n:
        sep = text.find("://", pos)
        if sep == -1:
            break
        floor = seps[-1][1] + 3 if seps else 0
        s = sep
        while s > floor and text[s - 1] in _SCHEME_BODY_CHARS:
            s -= 1
        while s < sep and not ("A" <= text[s] <= "Z" or "a" <= text[s] <= "z"):
            s += 1
        if s < sep:
            seps.append((s, sep))
        pos = sep + 3
    if not seps:
        return text
    out: list[str] = []
    cursor = 0
    for idx, (_scheme_start, sep) in enumerate(seps):
        body_start = sep + 3
        limit = seps[idx + 1][0] if idx + 1 < len(seps) else n
        body_end = body_start
        while body_end < limit:
            ch = text[body_end]
            if ch in _URL_STOP_CHARS or ch.isspace():
                break
            body_end += 1
        out.append(text[cursor:body_start])
        out.append(_redact_url_body(text[body_start:body_end]))
        cursor = body_end
    out.append(text[cursor:])
    return "".join(out)


def _is_secret_query_key(key: str) -> bool:
    norm = unquote(key) if "%" in key else key
    norm = norm.lower().replace("-", "_")
    return norm in _SECRET_QUERY_KEYS or norm.endswith(_SECRET_QUERY_SUFFIXES)


def _redact_query_value(val: str) -> str:
    if not val:
        return val
    sep = val.find("://")
    if sep != -1:
        s = sep
        while s > 0 and val[s - 1] in _SCHEME_BODY_CHARS:
            s -= 1
        while s < sep and not ("A" <= val[s] <= "Z" or "a" <= val[s] <= "z"):
            s += 1
        if s > 0 and s < sep and val[s - 1] == ",":
            prefix = val[: s - 1]
            return (f"***{val[s - 1:]}" if prefix else val)
    return "***"


def _scrub_secret_query_params(text: str) -> str:
    """Redact secret query/fragment parameter values in linear time."""
    if ("?" not in text and "#" not in text) or "=" not in text:
        return text
    n = len(text)
    out: list[str] = []
    cursor = 0
    while cursor < n:
        match = _QUERY_START_RE.search(text, cursor)
        if match is None:
            out.append(text[cursor:])
            break
        start = match.start()
        out.append(text[cursor:start])
        end = start + 1
        while end < n:
            ch = text[end]
            if ch in _QUERY_STOP_CHARS or ch.isspace():
                break
            end += 1
        segment = text[start:end]
        pos = 0
        seg_len = len(segment)
        while pos < seg_len:
            delim = _QUERY_DELIM_RE.search(segment, pos)
            if delim is None:
                part = segment[pos:]
                out.append(part)
                pos = seg_len
                break
            out.append(segment[pos : delim.end()])
            next_delim = _QUERY_DELIM_RE.search(segment, delim.end())
            part_end = next_delim.start() if next_delim is not None else seg_len
            part = segment[delim.end() : part_end]
            if "=" in part:
                key, eq, val = part.partition("=")
                if _is_secret_query_key(key):
                    out.append(key)
                    out.append(eq)
                    out.append(_redact_query_value(val))
                else:
                    out.append(part)
            else:
                out.append(part)
            pos = part_end
        cursor = end
    return "".join(out)


def _sanitize_error_text(value: Any, *, max_chars: int = MAX_ERROR_CHARS) -> str:
    if isinstance(value, (bytes, bytearray)):
        text = bytes(value[: MAX_ERROR_SCAN_CHARS * 4]).decode("utf-8", errors="replace")
    elif type(value) is str:
        text = value
    else:
        return ""
    if len(text) > MAX_ERROR_SCAN_CHARS:
        text = text[:MAX_ERROR_SCAN_CHARS]
    text = _strip_ansi(text)
    cleaned_chars: list[str] = []
    for ch in text:
        if ch in ("\r", "\n", "\t"):
            cleaned_chars.append(" ")
        elif ch == "\x00" or unicodedata.category(ch) in _BAD_UNICODE_CATEGORIES:
            continue
        else:
            cleaned_chars.append(ch)
    cleaned = "".join(cleaned_chars)
    cleaned = _scrub_url_credentials(cleaned)
    cleaned = _scrub_secret_query_params(cleaned).strip()
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars]
    return cleaned


def _prescan_json_bounds(raw: str, *, max_depth: int, max_nodes: int) -> None:
    """Reject excessive JSON nesting or node counts before json.loads allocates."""
    n = len(raw)
    nodes = 0
    stack: list[bool] = []  # True for object, False for array.
    expect_val = True
    pos = 0
    last_pos = 0
    while pos < n:
        match = _JSON_STRUCT_RE.search(raw, pos)
        if match is None:
            break
        idx = match.start()
        ch = match.group(0)
        if ch == '"':
            if expect_val:
                nodes += 1
                if nodes > max_nodes:
                    raise ContractError("github_evidence_unavailable")
                expect_val = False
            end = raw.find('"', idx + 1)
            while end != -1:
                bs = end - 1
                while bs > idx and raw[bs] == "\\":
                    bs -= 1
                if (end - 1 - bs) % 2 == 0:
                    break
                end = raw.find('"', end + 1)
            if end == -1:
                raise ContractError("github_evidence_unavailable")
            pos = end + 1
            last_pos = pos
            continue
        if ch in ("{", "["):
            is_obj = ch == "{"
            stack.append(is_obj)
            if len(stack) > max_depth:
                raise ContractError("github_evidence_unavailable")
            nodes += 1
            if nodes > max_nodes:
                raise ContractError("github_evidence_unavailable")
            expect_val = not is_obj
        elif ch == ":":
            if not stack or not stack[-1]:
                raise ContractError("github_evidence_unavailable")
            expect_val = True
        elif ch == ",":
            if not stack:
                raise ContractError("github_evidence_unavailable")
            if expect_val and raw[last_pos:idx].strip():
                nodes += 1
                if nodes > max_nodes:
                    raise ContractError("github_evidence_unavailable")
            expect_val = not stack[-1]
        else:  # "}" or "]"
            if not stack or stack.pop() != (ch == "}"):
                raise ContractError("github_evidence_unavailable")
            if expect_val and raw[last_pos:idx].strip():
                nodes += 1
                if nodes > max_nodes:
                    raise ContractError("github_evidence_unavailable")
            expect_val = False
        pos = idx + 1
        last_pos = pos
    if stack:
        raise ContractError("github_evidence_unavailable")
    if nodes == 0 and raw.strip():
        if max_nodes < 1:
            raise ContractError("github_evidence_unavailable")


def _parse_json_strict(
    raw: Any,
    *,
    max_bytes: int = MAX_METADATA_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> Any:
    if type(raw) is not str:
        raise ContractError("github_evidence_unavailable")
    if len(raw) > max_bytes:
        raise ContractError("github_metadata_too_large")
    try:
        encoded = raw.encode("utf-8")
    except UnicodeEncodeError:
        raise ContractError("github_evidence_unavailable") from None
    if len(encoded) > max_bytes:
        raise ContractError("github_metadata_too_large")

    _prescan_json_bounds(raw, max_depth=max_depth, max_nodes=max_nodes)

    container_count = 0

    def _reject_constant(_token: str) -> Any:
        raise ContractError("github_evidence_unavailable")

    def _parse_float(token: str) -> float:
        value = float(token)
        if not math.isfinite(value):
            raise ContractError("github_evidence_unavailable")
        return value

    def _parse_int(token: str) -> int:
        digits = token[1:] if token.startswith("-") else token
        if len(digits) > MAX_INT_DIGITS:
            raise ContractError("github_evidence_unavailable")
        return int(token)

    def _no_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        nonlocal container_count
        container_count += 1
        if container_count > max_nodes:
            raise ContractError("github_evidence_unavailable")
        result: dict[str, Any] = {}
        for key, value in pairs:
            if type(key) is not str or _has_surrogate(key) or key in result:
                raise ContractError("github_evidence_unavailable")
            result[key] = value
        return result

    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_no_duplicate_pairs,
            parse_float=_parse_float,
            parse_int=_parse_int,
            parse_constant=_reject_constant,
        )
    except ContractError:
        raise
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise ContractError("github_evidence_unavailable") from None

    stack: list[tuple[Any, int]] = [(parsed, 0)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes or depth > max_depth:
            raise ContractError("github_evidence_unavailable")
        kind = type(current)
        if kind is dict:
            if depth + 1 > max_depth or nodes + len(stack) + len(current) > max_nodes:
                raise ContractError("github_evidence_unavailable")
            for key, val in current.items():
                if type(key) is not str or _has_surrogate(key):
                    raise ContractError("github_evidence_unavailable")
                stack.append((val, depth + 1))
        elif kind is list:
            if depth + 1 > max_depth or nodes + len(stack) + len(current) > max_nodes:
                raise ContractError("github_evidence_unavailable")
            for item in current:
                stack.append((item, depth + 1))
        elif kind is str:
            if _has_surrogate(current):
                raise ContractError("github_evidence_unavailable")
        elif kind is float:
            if not math.isfinite(current):
                raise ContractError("github_evidence_unavailable")
        elif kind not in (int, bool, type(None)):
            raise ContractError("github_evidence_unavailable")
    return parsed


def _safe_close(fd: int | None) -> None:
    if fd is None:
        return
    try:
        os.close(fd)
    except OSError:
        pass


def _open_archive_dir(archive_dir: Path) -> int:
    if not isinstance(archive_dir, Path) or _has_forbidden_chars(str(archive_dir)):
        raise OSError("unsafe archive directory path")
    if ".." in archive_dir.parts:
        raise OSError("archive directory traversal refused")
    abs_dir = Path(os.path.abspath(str(archive_dir)))
    cur_fd = os.open("/", _DIR_OPEN_FLAGS)
    try:
        for idx, part in enumerate(abs_dir.parts[1:]):
            if part in ("", ".", "..") or _has_forbidden_chars(part):
                raise OSError("unsafe archive directory component")
            try:
                nxt = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except FileNotFoundError:
                try:
                    os.mkdir(part, 0o700, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                nxt = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except OSError:
                if sys.platform == "darwin" and idx == 0 and part in _MACOS_OS_ALIAS_NAMES:
                    lst = os.lstat(part, dir_fd=cur_fd)
                    if not stat.S_ISLNK(lst.st_mode) or lst.st_uid != 0:
                        raise
                    link_target = os.readlink(part, dir_fd=cur_fd)
                    if link_target not in (f"private/{part}", f"/private/{part}"):
                        raise
                    priv_fd = os.open("private", _DIR_OPEN_FLAGS, dir_fd=cur_fd)
                    try:
                        priv_st = os.fstat(priv_fd)
                        if not stat.S_ISDIR(priv_st.st_mode) or priv_st.st_uid != 0:
                            raise OSError("unsafe macOS alias target parent")
                        nxt = os.open(part, _DIR_OPEN_FLAGS, dir_fd=priv_fd)
                        try:
                            nxt_st = os.fstat(nxt)
                            if not stat.S_ISDIR(nxt_st.st_mode) or nxt_st.st_uid != 0:
                                raise OSError("unsafe macOS alias target")
                        except BaseException:
                            _safe_close(nxt)
                            raise
                    finally:
                        _safe_close(priv_fd)
                else:
                    raise
            old_fd = cur_fd
            cur_fd = nxt
            _safe_close(old_fd)
        return cur_fd
    except BaseException:
        _safe_close(cur_fd)
        raise


def _create_temp_file(dir_fd: int) -> tuple[int, str]:
    for _ in range(8):
        name = f".download-{secrets.token_hex(12)}"
        try:
            fd = os.open(name, _TEMP_CREATE_FLAGS, 0o600, dir_fd=dir_fd)
            return fd, name
        except FileExistsError:
            continue
    raise OSError("unable to allocate temporary download file")


@dataclass(frozen=True)
class Evaluation:
    """Expectations from protected enrollment, NEVER a candidate's own metadata."""

    repository: str
    repository_id: int
    workflow_id: int
    workflow_path: str
    evaluator_commit: str
    run_id: int
    run_attempt: int
    actor_id: int
    event: str
    jobs: tuple[str, ...]
    artifact_id: int
    artifact_name: str
    archive_sha256: str
    receipt_sha256: str
    workflow_ref: str | None = None

    def __post_init__(self):
        if (
            type(self.repository) is not str
            or _has_forbidden_chars(self.repository)
            or not REPOSITORY.fullmatch(self.repository)
            or self.repository.split("/")[-1] in (".", "..")
        ):
            raise ContractError("invalid evaluator repository")
        for name in ("repository_id", "workflow_id", "run_id", "run_attempt", "actor_id", "artifact_id"):
            value = getattr(self, name)
            if not _is_positive_int(value):
                raise ContractError(f"invalid {name}")
        if (
            type(self.workflow_path) is not str
            or _has_forbidden_chars(self.workflow_path)
            or not WORKFLOW_PATH.fullmatch(self.workflow_path)
        ):
            raise ContractError("invalid trusted workflow path")
        if type(self.evaluator_commit) is not str or not COMMIT.fullmatch(self.evaluator_commit):
            raise ContractError("invalid evaluator commit")
        for name in ("archive_sha256", "receipt_sha256"):
            value = getattr(self, name)
            if type(value) is not str or not SHA256.fullmatch(value):
                raise ContractError(f"invalid {name}")
        if type(self.event) is not str or self.event not in ("workflow_dispatch", "push", "pull_request"):
            raise ContractError("unsupported evaluation event")
        if (
            type(self.jobs) is not tuple
            or not self.jobs
            or any(type(v) is not str or not v.strip() or _has_forbidden_chars(v) for v in self.jobs)
            or len(set(self.jobs)) != len(self.jobs)
        ):
            raise ContractError("expected jobs must be unique nonempty names")
        if (
            type(self.artifact_name) is not str
            or not self.artifact_name
            or self.artifact_name != self.artifact_name.strip()
            or _has_forbidden_chars(self.artifact_name)
            or not self.artifact_name.endswith(f"-{self.run_id}-{self.run_attempt}")
        ):
            raise ContractError("artifact name must bind evaluation run and attempt")
        if self.workflow_ref is not None and (
            type(self.workflow_ref) is not str
            or not self.workflow_ref
            or _has_forbidden_chars(self.workflow_ref)
            or any(c.isspace() for c in self.workflow_ref)
        ):
            raise ContractError("invalid protected workflow ref")


def validate_metadata(expected: Evaluation, run: Any, jobs: Any, artifact: Any) -> None:
    """Consistency checks only; authentication also requires GitHub API reads."""
    if type(expected) is not Evaluation:
        raise ContractError("invalid evaluation expectation")
    expected.__post_init__()
    if type(run) is not dict or type(artifact) is not dict or type(jobs) is not list:
        raise ContractError("malformed GitHub evidence")
    wanted = {
        "id": expected.run_id, "run_attempt": expected.run_attempt,
        "workflow_id": expected.workflow_id,
        "head_sha": expected.evaluator_commit, "event": expected.event,
        "status": "completed", "conclusion": "success",
    }
    if any(type(run.get(k)) is not type(v) or run[k] != v for k, v in wanted.items()):
        raise ContractError("evaluation run identity or outcome mismatch")
    if "head_branch" in run and run["head_branch"] is not None:
        if type(run["head_branch"]) is not str or _has_forbidden_chars(run["head_branch"]):
            raise ContractError("evaluation branch mismatch")
    path = run.get("path")
    if type(path) is not str or _has_forbidden_chars(path):
        raise ContractError("evaluation workflow path mismatch")
    filename, separator, ref = path.partition("@")
    if (
        filename != expected.workflow_path
        or (separator and (not ref or _has_forbidden_chars(ref) or any(c.isspace() for c in ref)))
        or (expected.workflow_ref is not None and (not separator or ref != expected.workflow_ref))
    ):
        raise ContractError("evaluation workflow path or ref mismatch")
    for name in ("repository", "head_repository"):
        repo = run.get(name)
        if (
            type(repo) is not dict
            or not _is_positive_int(repo.get("id"))
            or repo["id"] != expected.repository_id
            or type(repo.get("full_name")) is not str
            or _has_forbidden_chars(repo["full_name"])
            or repo["full_name"] != expected.repository
        ):
            raise ContractError("evaluation repository mismatch")
    actor = run.get("triggering_actor")
    if type(actor) is not dict or not _is_positive_int(actor.get("id")) or actor["id"] != expected.actor_id:
        raise ContractError("evaluation actor mismatch")
    selected: dict[str, dict] = {}
    for job in jobs:
        if type(job) is not dict or type(job.get("name")) is not str or _has_forbidden_chars(job["name"]):
            raise ContractError("malformed job evidence")
        if "id" in job and not _is_positive_int(job["id"]):
            raise ContractError("malformed job evidence")
        if job["name"] not in expected.jobs:
            continue
        if job["name"] in selected:
            raise ContractError("ambiguous required job")
        if (
            not _is_positive_int(job.get("run_id"))
            or job["run_id"] != expected.run_id
            or not _is_positive_int(job.get("run_attempt"))
            or job["run_attempt"] != expected.run_attempt
            or type(job.get("head_sha")) is not str
            or job["head_sha"] != expected.evaluator_commit
            or type(job.get("status")) is not str
            or job["status"] != "completed"
            or type(job.get("conclusion")) is not str
            or job["conclusion"] != "success"
        ):
            raise ContractError("required job not successful at exact evaluation attempt")
        selected[job["name"]] = job
    if set(selected) != set(expected.jobs):
        raise ContractError("required job missing")
    if (
        not _is_positive_int(artifact.get("id"))
        or artifact["id"] != expected.artifact_id
        or type(artifact.get("name")) is not str
        or _has_forbidden_chars(artifact["name"])
        or artifact["name"] != expected.artifact_name
        or type(artifact.get("expired")) is not bool
        or artifact["expired"] is not False
        or type(artifact.get("digest")) is not str
        or artifact["digest"] != "sha256:" + expected.archive_sha256
    ):
        raise ContractError("artifact identity, retention or digest mismatch")
    origin = artifact.get("workflow_run")
    if (
        type(origin) is not dict
        or not _is_positive_int(origin.get("id"))
        or origin["id"] != expected.run_id
        or type(origin.get("head_sha")) is not str
        or origin["head_sha"] != expected.evaluator_commit
    ):
        raise ContractError("artifact does not belong to evaluation run")
    size = artifact.get("size_in_bytes")
    if not _is_positive_int(size) or size > MAX_ARCHIVE_BYTES:
        raise ContractError("artifact size outside bound")


@dataclass(frozen=True)
class VerifiedArtifact:
    """Produced only after authenticated API reads and download verification."""

    evaluation: Evaluation
    archive: Path
    _seal: object

    def __post_init__(self):
        if type(self.evaluation) is not Evaluation:
            raise ContractError("invalid verified artifact evaluation")
        if not isinstance(self.archive, Path) or _has_forbidden_chars(str(self.archive)):
            raise ContractError("invalid verified artifact archive path")

    def authenticates(self, receipt: Receipt) -> bool:
        # Exact receipt identity is supplied by protected enrollment. This is
        # NOT a receipt-supplied claim of its own evaluator or workflow.
        if type(receipt) is not Receipt or type(receipt.encoded) is not bytes:
            return False
        return self._seal is _VERIFIED and hmac.compare_digest(receipt.sha256, self.evaluation.receipt_sha256)


class GitHubEvaluation:
    """Use installed gh authentication without reading or printing credentials.

    Ordinary CLI failures expose only stable errors here, not untrusted raw logs.
    Callers may inject a trusted runner in tests; never accept one from receipts.
    """

    def __init__(self, runner=subprocess.run, *, timeout: int | float = DEFAULT_TIMEOUT_SECONDS):
        if not callable(runner):
            raise ContractError("invalid runner")
        self.run = runner
        self.timeout = _validate_timeout(timeout)
        self._last_error: str | None = None

    def api(self, endpoint: str, *, paginate=False, timeout: int | float | None = None):
        if (
            type(endpoint) is not str
            or not endpoint.strip()
            or endpoint.startswith("-")
            or _has_forbidden_chars(endpoint)
        ):
            raise ContractError("invalid GitHub endpoint")
        effective_timeout = _validate_timeout(self.timeout if timeout is None else timeout)
        argv = ["gh", "api", "--hostname", "github.com", "--method", "GET", endpoint]
        if paginate:
            argv.extend(["--paginate", "--slurp"])
        self._last_error = None
        try:
            result = self.run(
                argv,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=effective_timeout,
            )
            if type(result.returncode) is not int or result.returncode != 0:
                self._last_error = _sanitize_error_text(getattr(result, "stderr", None))
                raise ContractError("github_read_failed")
            return _parse_json_strict(result.stdout)
        except ContractError:
            raise
        except subprocess.TimeoutExpired as error:
            self._last_error = _sanitize_error_text(getattr(error, "stderr", None))
            raise ContractError("github_evidence_unavailable") from None
        except (OSError, ValueError):
            raise ContractError("github_evidence_unavailable") from None

    def verify(self, expected: Evaluation, archive_dir: Path, *, timeout: int | float | None = None) -> VerifiedArtifact:
        """Authenticate, download and retain an exact archive; installs nothing.

        Re-read the run/artifact after download to reject attempt changes or
        expiry/deletion. Deployment authority and current policy revocation must
        additionally be checked by the executor immediately before activation.
        """
        effective_timeout = _validate_timeout(self.timeout if timeout is None else timeout)
        try:
            return self._verify(expected, archive_dir, timeout=effective_timeout)
        except OSError:
            raise ContractError("archive_io_failed") from None

    def _verify(self, expected: Evaluation, archive_dir: Path, *, timeout: float) -> VerifiedArtifact:
        if type(expected) is not Evaluation:
            raise ContractError("invalid evaluation expectation")
        expected.__post_init__()
        base = "repos/" + expected.repository
        run_path = f"{base}/actions/runs/{expected.run_id}"
        artifact_path = f"{base}/actions/artifacts/{expected.artifact_id}"
        run = self.api(run_path, timeout=timeout)
        pages = self.api(f"{run_path}/attempts/{expected.run_attempt}/jobs?per_page=100", paginate=True, timeout=timeout)
        if type(pages) is not list or any(type(page) is not dict or type(page.get("jobs")) is not list for page in pages):
            raise ContractError("malformed paginated job evidence")
        jobs = [job for page in pages for job in page["jobs"]]
        artifact = self.api(artifact_path, timeout=timeout)
        validate_metadata(expected, run, jobs, artifact)
        dir_fd = _open_archive_dir(archive_dir)
        dest_name = expected.archive_sha256 + ".zip"
        destination = archive_dir / dest_name
        temp_name: str | None = None
        temp_created = False
        try:
            temp_fd: int | None
            temp_fd, temp_name = _create_temp_file(dir_fd)
            temp_created = True
            try:
                try:
                    out = os.fdopen(temp_fd, "wb")
                except BaseException:
                    _safe_close(temp_fd)
                    raise
                temp_fd = None
                with out:
                    argv = ["gh", "api", "--hostname", "github.com", "--method", "GET", artifact_path + "/zip"]
                    self._last_error = None
                    try:
                        result = self.run(
                            argv,
                            stdin=subprocess.DEVNULL,
                            stdout=out,
                            stderr=subprocess.PIPE,
                            check=False,
                            timeout=timeout,
                        )
                    except subprocess.TimeoutExpired as error:
                        self._last_error = _sanitize_error_text(getattr(error, "stderr", None))
                        raise ContractError("artifact_download_failed") from None
                    except OSError:
                        raise ContractError("artifact_download_failed") from None
                    if type(result.returncode) is not int or result.returncode != 0:
                        self._last_error = _sanitize_error_text(getattr(result, "stderr", None))
                        raise ContractError("artifact_download_failed")
                    out.flush()
                    out_stat = os.fstat(out.fileno())
                    if not stat.S_ISREG(out_stat.st_mode):
                        raise ContractError("archive_io_failed")
                    if out_stat.st_size > MAX_ARCHIVE_BYTES:
                        raise ContractError("artifact_download_too_large")
                    expected_id = (out_stat.st_dev, out_stat.st_ino)
                    os.fsync(out.fileno())

                verify_fd = os.open(temp_name, _READ_REG_FLAGS, dir_fd=dir_fd)
                try:
                    digest = _digest_fd(verify_fd, expected_id=expected_id)
                    if not hmac.compare_digest(digest, expected.archive_sha256):
                        raise ContractError("artifact_download_digest_mismatch")
                    validate_metadata(
                        expected,
                        self.api(run_path, timeout=timeout),
                        jobs,
                        self.api(artifact_path, timeout=timeout),
                    )
                    # Publish without overwriting any retained artifact. Existing files
                    # must already match the digest, including on a retry after a crash.
                    os.fchmod(verify_fd, 0o444)
                    os.fsync(verify_fd)
                finally:
                    _safe_close(verify_fd)

                try:
                    os.link(temp_name, dest_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd, follow_symlinks=False)
                except FileExistsError:
                    try:
                        existing_digest = _file_digest_at(dir_fd, dest_name)
                    except (OSError, ContractError):
                        raise ContractError("retained_artifact_corrupt") from None
                    if not hmac.compare_digest(existing_digest, expected.archive_sha256):
                        raise ContractError("retained_artifact_corrupt") from None
                os.fsync(dir_fd)
            except BaseException:
                if temp_created and temp_name is not None:
                    try:
                        os.unlink(temp_name, dir_fd=dir_fd)
                    except FileNotFoundError:
                        pass
                    except OSError:
                        pass
                raise
            try:
                os.unlink(temp_name, dir_fd=dir_fd)
            except OSError:
                raise ContractError("archive_cleanup_failed") from None
            return VerifiedArtifact(expected, destination, _VERIFIED)
        finally:
            _safe_close(dir_fd)


def _digest_fd(fd: int, *, expected_id: tuple[int, int] | None = None) -> str:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise ContractError("archive_not_regular_file")
    if expected_id is not None and (st.st_dev, st.st_ino) != expected_id:
        raise ContractError("archive_identity_changed")
    if st.st_size > MAX_ARCHIVE_BYTES:
        raise ContractError("artifact_download_too_large")
    sha = hashlib.sha256()
    total = 0
    while True:
        remaining = MAX_ARCHIVE_BYTES + 1 - total
        chunk = os.read(fd, min(1024 * 1024, remaining))
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_ARCHIVE_BYTES:
            raise ContractError("artifact_download_too_large")
        sha.update(chunk)
    return sha.hexdigest()


def _file_digest_at(dir_fd: int, name: str) -> str:
    fd = os.open(name, _READ_REG_FLAGS, dir_fd=dir_fd)
    try:
        return _digest_fd(fd)
    finally:
        _safe_close(fd)


def _file_digest(path: Path) -> str:
    if not isinstance(path, Path) or _has_forbidden_chars(str(path)):
        raise ContractError("archive_io_failed")
    fd = os.open(path, _READ_REG_FLAGS)
    try:
        return _digest_fd(fd)
    finally:
        _safe_close(fd)
