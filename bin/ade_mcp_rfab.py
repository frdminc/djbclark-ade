"""Bounded stdio bridge for RFab's POST-based Streamable HTTP tool endpoint."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import errno
import http.client
import json
import math
import os
import re
import select
import selectors
import shutil
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
from urllib.parse import urlsplit

HOST = "api.rfab.ai"
PATH = "/api/mcp"
MAX_BYTES = 8 * 1024 * 1024
REQUEST_TIMEOUT = 120
METHODS = {"initialize", "notifications/initialized", "ping", "tools/list", "tools/call"}

_ALLOWED_SCHEMES = frozenset({"https"})
_BROKER_TIMEOUT = 15.0
_MAX_KEY_BYTES = 16 * 1024
_MAX_REQUEST_TIMEOUT = 600.0
_MAX_JSON_DEPTH = 64
_MAX_JSON_NODES = 100_000
_MAX_JSON_NUMBER_CHARS = 4096
_MAX_SSE_LINES = 65_536
_MAX_HEADER_LEN = 512
_MAX_PROTOCOL_LEN = 64
_MAX_PATH_LEN = 4096
_MAX_URL_LEN = 2048
_MAX_SELECT_SLICE = 60.0
_FORBIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_IGNORED_DIR_FSYNC_ERRNOS = frozenset({
    errno.EINVAL,
    errno.EROFS,
    errno.EBADF,
    errno.ENOTSUP,
    errno.EOPNOTSUPP,
})
_ALLOWED_BROKER_ENV = (
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "TERM",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR",
    "XDG_STATE_HOME",
)
_REDACTED = "[redacted]"
_REDACTED_PEM = "[redacted-pem]"
_ANSI_ESC_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b[\]PX^_][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|\x1b[@-Z\\-_]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|[\x90\x98\x9d\x9e\x9f][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
)
_HEADER_NAMES = (
    "proxy-authorization",
    "authorization",
    "set-cookie",
    "cookie",
    "x-api-key",
    "x-auth-token",
    "x-api-token",
    "x-access-token",
    "x-amz-security-token",
    "x-goog-api-key",
    "private-token",
    "x-csrf-token",
    "x-session-id",
    "mcp-session-id",
)
_AUTH_ONLY_HEADERS = frozenset({"authorization", "proxy-authorization"})
_JSON_SECRET_KEYS = (
    "api_key",
    "api-key",
    "apikey",
    "access_key",
    "access-key",
    "access_token",
    "access-token",
    "auth_token",
    "auth-token",
    "refresh_token",
    "refresh-token",
    "id_token",
    "id-token",
    "client_secret",
    "client-secret",
    "secret_key",
    "secret-key",
    "private_key",
    "private-key",
    "webhook_secret",
    "webhook-secret",
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "oauth_token",
    "oauth-token",
    "auth_code",
    "auth-code",
    "authorization_code",
    "authorization-code",
    "jwt",
    "session_id",
    "session-id",
    "jsessionid",
    "phpsessid",
)
_YAML_SECRET_KEYS = frozenset(_JSON_SECRET_KEYS)
_SENSITIVE_PARAMS = frozenset({
    *_HEADER_NAMES,
    *_JSON_SECRET_KEYS,
    "auth",
    "bearer",
    "credential",
    "credentials",
    "oauth_token",
    "pass",
    "secret",
    "session",
    "sessionid",
    "sid",
    "sig",
    "signature",
    "token",
    "x-amz-credential",
    "x-amz-signature",
})
_CLI_VALUE_FLAGS = frozenset({
    *_JSON_SECRET_KEYS,
    "api-token",
    "api_token",
    "authorization",
    "bearer",
    "bearer-token",
    "bearer_token",
    "cookie",
    "credential",
    "credentials",
    "pass",
    "private-token",
    "private_token",
    "session-token",
    "session_token",
    "x-api-key",
    "x-auth-token",
})
_CLI_USERPW_FLAGS = frozenset({"user", "proxy-user"})
_BASIC_SAFE_WORDS = frozenset({
    "auth",
    "authentication",
    "access",
    "http",
    "info",
    "mode",
    "error",
    "usage",
    "help",
})
_AWS_SIG_SCHEME = "aws4-hmac-" + "sha256"
_AUTH_SCHEMES = ("bearer", "basic", "digest", "hawk", _AWS_SIG_SCHEME)
_SLACK_HOOK_HOSTS = ("hooks." + "slack.com/", "hooks." + "slack-gov.com/")
_SLACK_HOOK_KINDS = ("services/", "triggers/", "workflows/")
_PEM_BEGIN = "-----be" + "gin "
_PEM_END = "-----e" + "nd "
_PREFIX_RULES_ALNUM_US = (
    ("github_" + "pat_", 12),
    ("gh" + "p_", 12),
    ("gh" + "o_", 12),
    ("gh" + "u_", 12),
    ("gh" + "s_", 12),
    ("gh" + "r_", 12),
)
_PREFIX_RULES_HYPHEN = (
    ("sk-" + "svcacct-", 8),
    ("sk-" + "admin-", 8),
    ("sk-" + "or-v1-", 8),
    ("sk-" + "proj-", 8),
    ("sk-" + "ant-", 8),
    ("gl" + "pat-", 10),
    ("xa" + "i-", 12),
    ("xo" + "xb-", 10),
    ("xo" + "xa-", 10),
    ("xo" + "xp-", 10),
    ("xo" + "xr-", 10),
    ("xo" + "xs-", 10),
    ("xa" + "pp-", 10),
)
_PREFIX_RULES_ALNUM_ONLY = (
    ("sk_" + "live_", 12),
    ("sk_" + "test_", 12),
    ("rk_" + "live_", 12),
    ("rk_" + "test_", 12),
    ("hf" + "_", 12),
    ("np" + "m_", 12),
)
_PREFIX_YA29 = "ya" + "29."
_PREFIX_AWS = ("AK" + "IA", "AS" + "IA", "AB" + "IA", "AC" + "CA")
_PREFIX_JWT = "ey" + "J"
_AWS_TAIL_CHARS = frozenset("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")
_ALNUM_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
_ALNUM_US_CHARS = _ALNUM_CHARS | frozenset("_")
_B64URL_CHARS = _ALNUM_US_CHARS | frozenset("-")
_PARAM_DELIMS = frozenset("?&;# \t\n\"'`/,()[]{}:=")
_EQ_ENCODED_TOKENS = ("%3d", "%253d")
_ENC_DELIM_SUFFIXES = ("%23", "%2523", "%26", "%2526", "%3b", "%253b", "%3f", "%253f")
_URI_STOP_CHARS = frozenset(" \t\n\"'`<>")
_URI_OUTER_DELIMS = frozenset("),;}")
_KEY_VAL_STOP_CHARS = frozenset("&#; \t\n\"'`,})>")
_AUTH_WORD_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-_.")
_IDENT_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-_")
_PEM_LABEL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789 _-")
_HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-")
_BARE_AT_DELIMS = frozenset(" \t\n\"'`<>/?&;=,()[]{}\\")
_BARE_AT_HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:")
_BARE_AT_SAFE_PREFIXES = ("mailto:", "http:", "https:")
_BARE_AT_DIGEST_PREFIXES = ("sha256:", "sha512:", "sha384:", "sha1:", "md5:")
_ASCII_CTRL_TRANS = str.maketrans(
    {
        **{i: None for i in range(0x20) if i not in (0x09, 0x0A, 0x0D)},
        0x09: " ",
        0x0D: None,
        0x7F: None,
    }
)
_URI_FAST_STOP_RE = re.compile(r"[\s\"'`<>),;}?#\[\]\\]")
_ENC_URI_STOP_RE = re.compile(
    r"[\s\"'`<>),;}?&#\[\]\\]|%(?:25)?(?:20|22|23|27|29|2c|3b|3c|3e|3f|5b|5c|5d|7d)",
    re.IGNORECASE,
)
_ENC_DELIM_LAST_CHARS = frozenset("36bf")
_KEY_VAL_STOP_RE = re.compile(r"[&#; \t\n\"'`,})>\[\]]")
_ENC_KEY_VAL_STOP_RE = re.compile(
    r"[&#; \t\n\"'`,})>\[\]]|%(?:25)?(?:23|26|3b)",
    re.IGNORECASE,
)
_CLI_FLAG_RE = re.compile(
    r"(?:^|(?<=[\s\"'(\[{,;]))(--[a-z][a-z0-9_-]*|-[uU])",
    re.IGNORECASE,
)
_TOKEN_RUN_RE = re.compile(r"[A-Za-z0-9_.-]+")


class BridgeError(Exception):
    """A fixed, safe diagnostic. Never use an upstream error body as its text."""


def _validate_text(
    value: object,
    label: str,
    *,
    allow_empty: bool = False,
    max_len: int = _MAX_PATH_LEN,
) -> str:
    if type(value) is not str:
        raise BridgeError(f"Invalid {label}")
    if not allow_empty and not value:
        raise BridgeError(f"Invalid {label}")
    if len(value) > max_len:
        raise BridgeError(f"Invalid {label}")
    if _ANSI_ESC_RE.search(value):
        raise BridgeError(f"Invalid {label}")
    for ch in value:
        if ch == "\x00" or unicodedata.category(ch) in _FORBIDDEN_CATEGORIES:
            raise BridgeError(f"Invalid {label}")
    return value


def _validate_home(value: object) -> str:
    home = _validate_text(value, "HOME", allow_empty=False, max_len=_MAX_PATH_LEN)
    if not os.path.isabs(home):
        raise BridgeError("Invalid HOME")
    if ".." in home.split(os.sep):
        raise BridgeError("Invalid HOME")
    return home


def _validate_positive_timeout(value: object, label: str, *, maximum: float | None = None) -> float:
    if type(value) not in (int, float):
        raise BridgeError(f"Invalid {label}")
    fval = float(value)
    if not math.isfinite(fval) or fval <= 0:
        raise BridgeError(f"Invalid {label}")
    if maximum is not None and fval > maximum:
        raise BridgeError(f"Invalid {label}")
    return fval


def _validate_header_value(value: object, label: str, *, max_len: int = _MAX_HEADER_LEN) -> str:
    text = _validate_text(value, label, allow_empty=False, max_len=max_len)
    if any(not 33 <= ord(ch) < 127 for ch in text):
        raise BridgeError(f"Invalid {label}")
    return text


def _validate_broker_bin(broker_bin: object) -> str:
    if type(broker_bin) is str:
        raw = broker_bin
    elif isinstance(broker_bin, os.PathLike):
        raw = os.fspath(broker_bin)
        if type(raw) is not str:
            raise BridgeError("RFAB_API_KEY could not be resolved")
    else:
        raise BridgeError("RFAB_API_KEY could not be resolved")
    try:
        _validate_text(raw, "secretspec-bin", allow_empty=False, max_len=_MAX_PATH_LEN)
    except BridgeError:
        raise BridgeError("RFAB_API_KEY could not be resolved") from None
    if raw != "sudo-secretspec" and not os.path.isabs(raw):
        raise BridgeError("RFAB_API_KEY could not be resolved")
    return raw


def _validate_http_url(url: object) -> tuple[str, int, str]:
    raw = _validate_text(url, "URL", allow_empty=False, max_len=_MAX_URL_LEN)
    if "\\" in raw:
        raise BridgeError("Invalid URL")
    parsed = urlsplit(raw)
    if parsed.scheme not in _ALLOWED_SCHEMES:
        raise BridgeError("Invalid URL scheme")
    if not parsed.netloc or "@" in parsed.netloc:
        raise BridgeError("Invalid URL authority")
    if parsed.fragment:
        raise BridgeError("Invalid URL fragment")
    hostport = parsed.netloc
    if hostport.startswith("["):
        end_bracket = hostport.find("]")
        if end_bracket < 0:
            raise BridgeError("Invalid URL host")
        host = hostport[1:end_bracket]
        rest = hostport[end_bracket + 1:]
        if not host:
            raise BridgeError("Invalid URL host")
        if rest:
            if not rest.startswith(":"):
                raise BridgeError("Invalid URL port")
            raw_port = rest[1:]
            if not (raw_port.isascii() and raw_port.isdigit()):
                raise BridgeError("Invalid URL port")
            port = int(raw_port)
            if not 1 <= port <= 65535:
                raise BridgeError("Invalid URL port")
        else:
            port = 443
    else:
        if hostport.count(":") > 1:
            raise BridgeError("Invalid URL port")
        if ":" in hostport:
            host, raw_port = hostport.split(":", 1)
            if not (raw_port.isascii() and raw_port.isdigit()):
                raise BridgeError("Invalid URL port")
            port = int(raw_port)
            if not 1 <= port <= 65535:
                raise BridgeError("Invalid URL port")
        else:
            host = hostport
            port = 443
        if not host or any(ch not in _HOST_CHARS for ch in host):
            raise BridgeError("Invalid URL host")
    try:
        parsed_port = parsed.port
    except ValueError:
        raise BridgeError("Invalid URL port") from None
    if parsed_port is not None and parsed_port != port:
        raise BridgeError("Invalid URL port")
    path = parsed.path or "/"
    if not path.startswith("/"):
        raise BridgeError("Invalid URL path")
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return host, port, path


def _read_regular_file_bounded(path: str | os.PathLike[str], *, max_bytes: int = MAX_BYTES) -> bytes:
    """Read a regular non-symlink file safely with O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC."""
    raw_path = os.fspath(path)
    _validate_text(raw_path, "path", allow_empty=False, max_len=_MAX_PATH_LEN)
    if type(max_bytes) is not int or max_bytes < 0:
        raise BridgeError("Invalid byte limit")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(raw_path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BridgeError("Refusing non-regular file")
        if st.st_size > max_bytes:
            raise BridgeError("File exceeded byte limit")
        chunks = bytearray()
        while True:
            remaining = max_bytes + 1 - len(chunks)
            if remaining <= 0:
                raise BridgeError("File exceeded byte limit")
            try:
                chunk = os.read(fd, min(65536, remaining))
            except InterruptedError:
                continue
            if not chunk:
                break
            chunks.extend(chunk)
            if len(chunks) > max_bytes:
                raise BridgeError("File exceeded byte limit")
        return bytes(chunks)
    finally:
        os.close(fd)


def _fsync_directory(directory: str) -> None:
    """Fsync parent directory; ignore only unsupported-fsync errnos, re-raise EIO/ENOSPC."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    dir_fd = os.open(directory, dir_flags)
    try:
        try:
            os.fsync(dir_fd)
        except OSError as exc:
            if exc.errno not in _IGNORED_DIR_FSYNC_ERRNOS:
                raise
    finally:
        os.close(dir_fd)


def _atomic_write_bytes(path: str | os.PathLike[str], data: bytes, *, mode: int = 0o600) -> None:
    """Atomically write bytes with mkstemp + fchmod(0o600) + fsync + os.replace + dir fsync."""
    raw_path = os.fspath(path)
    _validate_text(raw_path, "path", allow_empty=False, max_len=_MAX_PATH_LEN)
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise BridgeError("Invalid file payload")
    parent = os.path.dirname(raw_path) or "."
    base = os.path.basename(raw_path)
    if not base or base in (".", ".."):
        raise BridgeError("Invalid path")
    fd, tmp_path = tempfile.mkstemp(prefix=f".{base}.", dir=parent)
    replaced = False
    try:
        os.fchmod(fd, mode)
        view = memoryview(data)
        written = 0
        while written < len(view):
            try:
                count = os.write(fd, view[written:])
            except InterruptedError:
                continue
            if count <= 0:
                raise OSError(errno.EIO, "Short write")
            written += count
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_path, raw_path)
        replaced = True
        _fsync_directory(parent)
    finally:
        if fd >= 0:
            os.close(fd)
        if not replaced:
            try:
                os.unlink(tmp_path)
            except FileNotFoundError:
                pass


def _reject_dup_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Duplicate JSON key")
        obj[key] = value
    return obj


def _reject_constant(_value: str) -> object:
    raise ValueError("Non-finite JSON constant")


def _parse_finite_float(raw: str) -> float:
    val = float(raw)
    if not math.isfinite(val):
        raise ValueError("Non-finite JSON float")
    return val


def _scan_json_limits(
    text: str,
    *,
    max_depth: int = _MAX_JSON_DEPTH,
    max_nodes: int = _MAX_JSON_NODES,
) -> None:
    """Iterative O(N) JSON pre-parse gate enforcing depth, node count, and valid tokens."""
    n = len(text)
    i = 0
    nodes = 0
    # Container frames: 0=array, 1=obj-expect-key-or-end, 2=obj-expect-colon,
    # 3=obj-expect-value, 4=obj-expect-comma-or-end, 5=arr-expect-comma-or-end.
    stack: list[int] = []
    root_done = False

    def skip_ws(pos: int) -> int:
        while pos < n and text[pos] in " \t\r\n":
            pos += 1
        return pos

    def consume_string(pos: int) -> int:
        pos += 1
        while pos < n:
            ch = text[pos]
            if ch == '"':
                return pos + 1
            if ch == "\\":
                pos += 1
                if pos >= n:
                    raise ValueError("Unterminated JSON escape")
                esc = text[pos]
                if esc in '"\\/bfnrt':
                    pos += 1
                elif esc == "u":
                    hex_part = text[pos + 1:pos + 5]
                    if len(hex_part) != 4 or any(c not in "0123456789abcdefABCDEF" for c in hex_part):
                        raise ValueError("Invalid JSON unicode escape")
                    code = int(hex_part, 16)
                    pos += 5
                    if 0xD800 <= code <= 0xDBFF:
                        if (
                            pos + 6 <= n
                            and text[pos:pos + 2] == "\\u"
                            and all(c in "0123456789abcdefABCDEF" for c in text[pos + 2:pos + 6])
                        ):
                            low = int(text[pos + 2:pos + 6], 16)
                            if 0xDC00 <= low <= 0xDFFF:
                                pos += 6
                                continue
                        raise ValueError("Lone JSON high surrogate")
                    if 0xDC00 <= code <= 0xDFFF:
                        raise ValueError("Lone JSON low surrogate")
                else:
                    raise ValueError("Invalid JSON escape")
                continue
            code = ord(ch)
            if code < 0x20 or 0xD800 <= code <= 0xDFFF:
                raise ValueError("Invalid control or surrogate in JSON string")
            pos += 1
        raise ValueError("Unterminated JSON string")

    def consume_number(pos: int) -> int:
        start = pos
        if pos < n and text[pos] == "-":
            pos += 1
        if pos >= n:
            raise ValueError("Invalid JSON number")
        if text[pos] == "0":
            pos += 1
        elif "1" <= text[pos] <= "9":
            while pos < n and "0" <= text[pos] <= "9":
                pos += 1
        else:
            raise ValueError("Invalid JSON number")
        if pos < n and text[pos] == ".":
            pos += 1
            if pos >= n or not ("0" <= text[pos] <= "9"):
                raise ValueError("Invalid JSON fraction")
            while pos < n and "0" <= text[pos] <= "9":
                pos += 1
        if pos < n and text[pos] in "eE":
            pos += 1
            if pos < n and text[pos] in "+-":
                pos += 1
            if pos >= n or not ("0" <= text[pos] <= "9"):
                raise ValueError("Invalid JSON exponent")
            while pos < n and "0" <= text[pos] <= "9":
                pos += 1
        if pos - start > _MAX_JSON_NUMBER_CHARS:
            raise ValueError("JSON number exceeded limit")
        return pos

    while True:
        i = skip_ws(i)
        if not stack:
            if root_done:
                if i != n:
                    raise ValueError("Trailing JSON data")
                return
            if i >= n:
                raise ValueError("Empty JSON input")
            expect_value = True
        else:
            state = stack[-1]
            if state == 1:
                if i >= n:
                    raise ValueError("Unterminated JSON object")
                if text[i] == "}":
                    stack.pop()
                    i += 1
                    if not stack:
                        root_done = True
                    elif stack[-1] == 3:
                        stack[-1] = 4
                    elif stack[-1] == 0:
                        stack[-1] = 5
                    continue
                if text[i] != '"':
                    raise ValueError("Expected JSON object key")
                i = consume_string(i)
                nodes += 1
                if nodes > max_nodes:
                    raise ValueError("JSON node limit exceeded")
                stack[-1] = 2
                continue
            if state == 2:
                if i >= n or text[i] != ":":
                    raise ValueError("Expected JSON colon")
                i += 1
                stack[-1] = 3
                continue
            if state == 4:
                if i >= n:
                    raise ValueError("Unterminated JSON object")
                if text[i] == "}":
                    stack.pop()
                    i += 1
                    if not stack:
                        root_done = True
                    elif stack[-1] == 3:
                        stack[-1] = 4
                    elif stack[-1] == 0:
                        stack[-1] = 5
                    continue
                if text[i] != ",":
                    raise ValueError("Expected JSON comma or '}'")
                i = skip_ws(i + 1)
                if i >= n or text[i] != '"':
                    raise ValueError("Expected JSON object key")
                i = consume_string(i)
                nodes += 1
                if nodes > max_nodes:
                    raise ValueError("JSON node limit exceeded")
                stack[-1] = 2
                continue
            if state == 0:
                if i >= n:
                    raise ValueError("Unterminated JSON array")
                if text[i] == "]":
                    stack.pop()
                    i += 1
                    if not stack:
                        root_done = True
                    elif stack[-1] == 3:
                        stack[-1] = 4
                    elif stack[-1] == 0:
                        stack[-1] = 5
                    continue
                expect_value = True
            elif state == 5:
                if i >= n:
                    raise ValueError("Unterminated JSON array")
                if text[i] == "]":
                    stack.pop()
                    i += 1
                    if not stack:
                        root_done = True
                    elif stack[-1] == 3:
                        stack[-1] = 4
                    elif stack[-1] == 0:
                        stack[-1] = 5
                    continue
                if text[i] != ",":
                    raise ValueError("Expected JSON comma or ']'")
                i = skip_ws(i + 1)
                expect_value = True
            else:
                expect_value = True

        if expect_value:
            if i >= n:
                raise ValueError("Unexpected end of JSON input")
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node limit exceeded")
            ch = text[i]
            if ch == "{":
                if len(stack) >= max_depth:
                    raise ValueError("JSON depth limit exceeded")
                stack.append(1)
                i += 1
                continue
            if ch == "[":
                if len(stack) >= max_depth:
                    raise ValueError("JSON depth limit exceeded")
                stack.append(0)
                i += 1
                continue
            if ch == '"':
                i = consume_string(i)
            elif ch == "-" or "0" <= ch <= "9":
                i = consume_number(i)
            elif text.startswith("true", i):
                i += 4
            elif text.startswith("false", i):
                i += 5
            elif text.startswith("null", i):
                i += 4
            else:
                raise ValueError("Invalid JSON value")
            if not stack:
                root_done = True
            elif stack[-1] == 3:
                stack[-1] = 4
            elif stack[-1] == 0:
                stack[-1] = 5


def _parse_json_strict(
    raw: bytes | bytearray | str,
    *,
    max_bytes: int = MAX_BYTES,
    max_depth: int = _MAX_JSON_DEPTH,
    max_nodes: int = _MAX_JSON_NODES,
) -> object:
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > max_bytes:
            raise ValueError("JSON payload exceeded byte limit")
        text = raw.decode("utf-8", errors="strict")
    elif type(raw) is str:
        if len(raw) > max_bytes:
            raise ValueError("JSON payload exceeded byte limit")
        encoded_len = len(raw.encode("utf-8", errors="strict"))
        if encoded_len > max_bytes:
            raise ValueError("JSON payload exceeded byte limit")
        text = raw
    else:
        raise ValueError("JSON payload must be bytes or str")
    if text.startswith("\ufeff"):
        raise ValueError("Unexpected UTF-8 BOM in JSON")
    _scan_json_limits(text, max_depth=max_depth, max_nodes=max_nodes)
    return json.loads(
        text,
        object_pairs_hook=_reject_dup_keys,
        parse_constant=_reject_constant,
        parse_float=_parse_finite_float,
    )


class _NeedleCursor:
    """Cache per-needle str.find offsets with -1 sentinel for strict O(N) scans."""

    def __init__(self, haystack: str) -> None:
        self._haystack = haystack
        self._active: dict[str, int] = {}

    def prime(self, needles: tuple[str, ...]) -> None:
        for needle in needles:
            pos = self._haystack.find(needle, 0)
            if pos != -1:
                self._active[needle] = pos

    def find(self, needle: str, start: int) -> int:
        pos = self._active.get(needle)
        if pos is None:
            return -1
        if pos >= start:
            return pos
        pos = self._haystack.find(needle, start)
        if pos == -1:
            del self._active[needle]
            return -1
        self._active[needle] = pos
        return pos

    def next_match(self, start: int) -> tuple[int, str]:
        best_pos = -1
        best_needle = ""
        dead: list[str] = []
        for needle, cached in self._active.items():
            pos = cached
            if pos < start:
                pos = self._haystack.find(needle, start)
                if pos == -1:
                    dead.append(needle)
                    continue
                self._active[needle] = pos
            if best_pos == -1 or pos < best_pos or (pos == best_pos and len(needle) > len(best_needle)):
                best_pos = pos
                best_needle = needle
        for needle in dead:
            del self._active[needle]
        return best_pos, best_needle


def _strip_ansi_and_controls(text: str) -> str:
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    if text.isascii():
        if "\x1b" in text:
            text = _ANSI_ESC_RE.sub("", text)
        return text.translate(_ASCII_CTRL_TRANS)
    if "\x1b" in text or any(0x80 <= ord(ch) <= 0x9F for ch in text):
        text = _ANSI_ESC_RE.sub("", text)
    if text.isascii():
        return text.translate(_ASCII_CTRL_TRANS)
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if 0x20 <= code < 0x7F or ch == "\n":
            out.append(ch)
        elif ch == "\t":
            out.append(" ")
        elif code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            continue
        else:
            cat = unicodedata.category(ch)
            if cat in ("Cf", "Cs"):
                continue
            if cat in ("Zl", "Zp"):
                out.append("\n")
            else:
                out.append(ch)
    return "".join(out)


def _redact_pem_blocks(text: str) -> str:
    lower = text.lower()
    begin_pos = lower.find(_PEM_BEGIN, 0)
    if begin_pos == -1:
        return text
    end_cache = lower.find(_PEM_END, 0)
    out: list[str] = []
    cursor = 0
    n = len(text)
    while begin_pos != -1:
        label_start = begin_pos + len(_PEM_BEGIN)
        close_dashes = lower.find("-----", label_start, min(n, label_start + 70))
        if (
            close_dashes == -1
            or close_dashes == label_start
            or any(ch not in _PEM_LABEL_CHARS for ch in lower[label_start:close_dashes])
        ):
            begin_pos = lower.find(_PEM_BEGIN, label_start)
            continue
        out.append(text[cursor:begin_pos])
        out.append(_REDACTED_PEM)
        hdr_end = close_dashes + 5
        if end_cache != -1 and end_cache < hdr_end:
            end_cache = lower.find(_PEM_END, hdr_end)
        if end_cache == -1:
            return "".join(out)
        end_label_start = end_cache + len(_PEM_END)
        end_close = lower.find("-----", end_label_start, min(n, end_label_start + 70))
        if end_close == -1:
            return "".join(out)
        cursor = end_close + 5
        begin_pos = lower.find(_PEM_BEGIN, cursor)
    out.append(text[cursor:])
    return "".join(out)


def _scan_json_escaped_value(text: str, pos: int) -> int:
    n = len(text)
    while pos < n:
        if text.startswith('\\\\\\"', pos):
            pos += 4
            continue
        if text.startswith("\\\\\\\\", pos):
            pos += 4
            continue
        if text.startswith('\\"', pos):
            return pos
        if text.startswith("\\\\", pos):
            pos += 2
            continue
        if text[pos] in ('"', "\n"):
            return pos
        pos += 1
    return pos


def _scan_quoted_value(text: str, pos: int, quote: str) -> int:
    n = len(text)
    while pos < n:
        ch = text[pos]
        if ch == "\\" and pos + 1 < n:
            pos += 2
            continue
        if ch == quote or ch == "\n":
            return pos
        pos += 1
    return pos


def _consume_token_with_brackets(
    text: str,
    pos: int,
    stop_chars: frozenset[str],
    *,
    lower: str | None = None,
) -> int:
    n = len(text)
    depth = 0
    while pos < n:
        ch = text[pos]
        if ch == "[":
            depth += 1
            pos += 1
            continue
        if ch == "]":
            if depth > 0:
                depth -= 1
                pos += 1
                continue
            break
        if ch == "\n" or (depth == 0 and ch in stop_chars):
            break
        if (
            lower is not None
            and depth == 0
            and ch == "%"
            and lower.startswith(("%23", "%26", "%3b", "%2523", "%2526", "%253b"), pos)
        ):
            break
        pos += 1
    return pos


def _consume_header_line_with_folds(text: str, pos: int) -> int:
    n = len(text)
    while pos < n:
        nl = text.find("\n", pos)
        if nl == -1:
            return n
        if nl + 1 < n and text[nl + 1] == " ":
            pos = nl + 1
            continue
        return nl
    return n


def _is_word_boundary_before(lower: str, pos: int) -> bool:
    return pos == 0 or lower[pos - 1] not in _IDENT_CHARS


def _skip_hws(text: str, pos: int) -> int:
    n = len(text)
    while pos < n and text[pos] == " ":
        pos += 1
    return pos


def _looks_like_next_key_or_header(lower: str, pos: int) -> bool:
    n = len(lower)
    if pos >= n or lower[pos] not in _IDENT_CHARS:
        return False
    end = pos
    while end < n and lower[end] in _IDENT_CHARS:
        end += 1
    return end < n and lower[end] in (":", "=")


def _keep_redacted(existing: str) -> str:
    """Preserve case when text is already a redacted marker or starts with one."""
    if existing.lower() == _REDACTED:
        return existing
    n_red = len(_REDACTED)
    if (
        len(existing) > n_red
        and existing[:n_red].lower() == _REDACTED
        and existing[n_red] in " /:;@\n"
    ):
        return existing[:n_red]
    return _REDACTED


def _is_redacted_marker(value: str) -> bool:
    low = value.lower()
    return low == _REDACTED or low == f"[{_REDACTED}]"


def _redact_headers_and_json_keys(text: str) -> str:
    has_colon = ":" in text
    has_eq = "=" in text
    if not has_colon and not has_eq:
        return text
    lower = text.lower()
    all_names = (*_HEADER_NAMES, *_JSON_SECRET_KEYS) if has_colon else _HEADER_NAMES
    header_set = frozenset(_HEADER_NAMES)
    cursor_finder = _NeedleCursor(lower)
    cursor_finder.prime(all_names)
    pos, needle = cursor_finder.next_match(0)
    if pos == -1:
        return text
    n = len(text)
    out: list[str] = []
    emitted = 0
    while pos != -1:
        name_end = pos + len(needle)
        if not _is_word_boundary_before(lower, pos):
            pos, needle = cursor_finder.next_match(pos + 1)
            continue
        if name_end < n and lower[name_end] in _IDENT_CHARS:
            pos, needle = cursor_finder.next_match(name_end)
            continue
        is_json_esc_key = pos >= 2 and text[pos - 2:pos] == '\\"' and text[name_end:name_end + 2] == '\\"'
        is_json_key = (not is_json_esc_key) and pos >= 1 and text[pos - 1] in ('"', "'") and name_end < n and text[name_end] == text[pos - 1]
        if is_json_esc_key:
            after = _skip_hws(text, name_end + 2)
            if after < n and text[after] == ":":
                val_pos = _skip_hws(text, after + 1)
                if text.startswith('\\"', val_pos):
                    val_start = val_pos + 2
                    val_end = _scan_json_escaped_value(text, val_start)
                    out.append(text[emitted:val_start])
                    out.append(_keep_redacted(text[val_start:val_end]))
                    emitted = val_end
                    pos, needle = cursor_finder.next_match(val_end)
                    continue
        elif is_json_key:
            quote = text[pos - 1]
            after = _skip_hws(text, name_end + 1)
            if after < n and text[after] == ":":
                val_pos = _skip_hws(text, after + 1)
                if val_pos < n and text[val_pos] == quote:
                    val_start = val_pos + 1
                    val_end = _scan_quoted_value(text, val_start, quote)
                    out.append(text[emitted:val_start])
                    out.append(_keep_redacted(text[val_start:val_end]))
                    emitted = val_end
                    pos, needle = cursor_finder.next_match(val_end)
                    continue
                if val_pos < n and text[val_pos] != "\n":
                    val_end = _consume_token_with_brackets(text, val_pos, frozenset(",}] \n"))
                    if val_end > val_pos:
                        out.append(text[emitted:val_pos])
                        out.append(_keep_redacted(text[val_pos:val_end]))
                        emitted = val_end
                        pos, needle = cursor_finder.next_match(val_end)
                        continue
        elif needle in header_set:
            after = _skip_hws(text, name_end)
            if after < n and text[after] == ":":
                val_start = _skip_hws(text, after + 1)
                if text.startswith('\\"', val_start):
                    inner_start = val_start + 2
                    val_end = _scan_json_escaped_value(text, inner_start)
                    out.append(text[emitted:inner_start])
                    out.append(_keep_redacted(text[inner_start:val_end]))
                    emitted = val_end
                    pos, needle = cursor_finder.next_match(val_end)
                    continue
                if val_start >= n or text[val_start] == "\n":
                    # Handle newline directly after header name only when folded or explicit auth scheme.
                    if val_start < n and text[val_start] == "\n":
                        next_pos = val_start + 1
                        if next_pos < n and text[next_pos] == " ":
                            val_end = _consume_header_line_with_folds(text, next_pos)
                            out.append(text[emitted:after + 1])
                            out.append(" ")
                            out.append(_REDACTED)
                            emitted = val_end
                            pos, needle = cursor_finder.next_match(val_end)
                            continue
                    pos, needle = cursor_finder.next_match(val_start)
                    continue
                if needle in _AUTH_ONLY_HEADERS or needle in ("cookie", "set-cookie"):
                    val_end = _consume_header_line_with_folds(text, val_start)
                else:
                    if text[val_start] in ('"', "'"):
                        q = text[val_start]
                        q_end = _scan_quoted_value(text, val_start + 1, q)
                        val_end = q_end + 1 if q_end < n and text[q_end] == q else q_end
                        if val_end < n and text[val_end] == " ":
                            peek = _skip_hws(text, val_end)
                            if peek < n and text[peek] != "\n" and not _looks_like_next_key_or_header(lower, peek):
                                val_end = _consume_header_line_with_folds(text, peek)
                    else:
                        val_end = _consume_header_line_with_folds(text, val_start)
                if val_end > val_start:
                    out.append(text[emitted:val_start])
                    out.append(_keep_redacted(text[val_start:val_end]))
                    emitted = val_end
                    pos, needle = cursor_finder.next_match(val_end)
                    continue
            elif after < n and text[after] == "=":
                val_pos = _skip_hws(text, after + 1)
                if text.startswith('\\"', val_pos):
                    inner_start = val_pos + 2
                    val_end = _scan_json_escaped_value(text, inner_start)
                    out.append(text[emitted:inner_start])
                    out.append(_keep_redacted(text[inner_start:val_end]))
                    emitted = val_end
                    pos, needle = cursor_finder.next_match(val_end)
                    continue
                if val_pos < n and text[val_pos] in ('"', "'"):
                    q = text[val_pos]
                    q_end = _scan_quoted_value(text, val_pos + 1, q)
                    out.append(text[emitted:val_pos + 1])
                    out.append(_keep_redacted(text[val_pos + 1:q_end]))
                    emitted = q_end
                    after_q = q_end + 1 if q_end < n and text[q_end] == q else q_end
                    if needle in _AUTH_ONLY_HEADERS:
                        peek = _skip_hws(text, after_q)
                        if peek < n and text[peek] not in ("\n", ",", "}", "]", ";") and not _looks_like_next_key_or_header(lower, peek):
                            extra_end = _consume_header_line_with_folds(text, peek)
                            out.append(text[q_end:after_q])
                            out.append(" ")
                            out.append(_REDACTED)
                            emitted = extra_end
                            pos, needle = cursor_finder.next_match(extra_end)
                            continue
                    pos, needle = cursor_finder.next_match(after_q)
                    continue
                if needle in _AUTH_ONLY_HEADERS and val_pos < n and text[val_pos] != "\n":
                    val_end = _consume_token_with_brackets(text, val_pos, frozenset(",}];\n"))
                    if val_end > val_pos:
                        out.append(text[emitted:val_pos])
                        out.append(_keep_redacted(text[val_pos:val_end]))
                        emitted = val_end
                        pos, needle = cursor_finder.next_match(val_end)
                        continue
        elif has_colon and needle in _YAML_SECRET_KEYS:
            after = _skip_hws(text, name_end)
            if after < n and text[after] == ":":
                val_start = _skip_hws(text, after + 1)
                if text.startswith('\\"', val_start):
                    inner_start = val_start + 2
                    val_end = _scan_json_escaped_value(text, inner_start)
                    out.append(text[emitted:inner_start])
                    out.append(_keep_redacted(text[inner_start:val_end]))
                    emitted = val_end
                    pos, needle = cursor_finder.next_match(val_end)
                    continue
                if val_start >= n or text[val_start] == "\n":
                    pos, needle = cursor_finder.next_match(val_start)
                    continue
                if text[val_start] in ('"', "'"):
                    q = text[val_start]
                    q_end = _scan_quoted_value(text, val_start + 1, q)
                    after_q = q_end + 1 if q_end < n and text[q_end] == q else q_end
                    peek = _skip_hws(text, after_q) if after_q < n and text[after_q] == " " else after_q
                    if peek < n and text[peek] not in ("\n", ",", "}", "]") and not _looks_like_next_key_or_header(lower, peek):
                        nl = text.find("\n", peek)
                        val_end = n if nl == -1 else nl
                        out.append(text[emitted:val_start])
                        out.append(_keep_redacted(text[val_start:val_end]))
                        emitted = val_end
                        pos, needle = cursor_finder.next_match(val_end)
                        continue
                    if q_end > val_start + 1:
                        out.append(text[emitted:val_start + 1])
                        out.append(_keep_redacted(text[val_start + 1:q_end]))
                        emitted = q_end
                    pos, needle = cursor_finder.next_match(after_q)
                    continue
                nl = text.find("\n", val_start)
                val_end = n if nl == -1 else nl
                if val_end > val_start:
                    first_tok = text[val_start:val_end].strip()
                    if first_tok in ("|", ">", "|-", ">-", "|+", ">+") and val_end < n:
                        scan_nl = val_end
                        key_indent = pos
                        floor = max(emitted, pos - 128)
                        while key_indent > floor and text[key_indent - 1] == " ":
                            key_indent -= 1
                        min_indent = pos - key_indent
                        while scan_nl < n:
                            next_line_start = scan_nl + 1
                            sp_end = _skip_hws(text, next_line_start)
                            if sp_end == n or text[sp_end] == "\n":
                                scan_nl = sp_end
                                continue
                            if sp_end - next_line_start > min_indent:
                                next_nl = text.find("\n", sp_end)
                                val_end = n if next_nl == -1 else next_nl
                                scan_nl = val_end
                                continue
                            break
                    out.append(text[emitted:val_start])
                    out.append(_keep_redacted(text[val_start:val_end]))
                    emitted = val_end
                    pos, needle = cursor_finder.next_match(val_end)
                    continue
        pos, needle = cursor_finder.next_match(name_end)
    out.append(text[emitted:])
    return "".join(out)


def _consume_param_list(text: str, pos: int) -> int:
    """Consume Hawk/Digest/AWS4 key=value comma-separated auth parameters in O(N)."""
    n = len(text)
    while pos < n:
        pos = _skip_hws(text, pos)
        if pos >= n or text[pos] == "\n":
            break
        key_start = pos
        while pos < n and text[pos].lower() in _AUTH_WORD_CHARS:
            pos += 1
        if pos == key_start or pos >= n or text[pos] != "=":
            return key_start
        pos += 1
        if text.startswith('\\"', pos):
            end_q = _scan_json_escaped_value(text, pos + 2)
            pos = end_q + 2 if text.startswith('\\"', end_q) else end_q
        elif pos < n and text[pos] in ('"', "'"):
            q = text[pos]
            end_q = _scan_quoted_value(text, pos + 1, q)
            pos = end_q + 1 if end_q < n and text[end_q] == q else end_q
        else:
            pos = _consume_token_with_brackets(text, pos, frozenset(",; \n\"'}])"))
        after = _skip_hws(text, pos)
        if after < n and text[after] == ",":
            pos = after + 1
            continue
        return pos
    return pos


def _redact_auth_schemes_and_webhooks(text: str) -> str:
    lower = text.lower()
    finder = _NeedleCursor(lower)
    finder.prime((*_AUTH_SCHEMES, *_SLACK_HOOK_HOSTS))
    pos, needle = finder.next_match(0)
    if pos == -1:
        return text
    n = len(text)
    out: list[str] = []
    emitted = 0
    while pos != -1:
        if needle in _SLACK_HOOK_HOSTS:
            path_start = pos + len(needle)
            matched_kind = next((k for k in _SLACK_HOOK_KINDS if lower.startswith(k, path_start)), None)
            if matched_kind is not None:
                tok_start = path_start + len(matched_kind)
                tok_end = _consume_token_with_brackets(text, tok_start, frozenset(" \n\"'<>(),;]}?"))
                if tok_end > tok_start:
                    out.append(text[emitted:tok_start])
                    out.append(_keep_redacted(text[tok_start:tok_end]))
                    emitted = tok_end
                    pos, needle = finder.next_match(tok_end)
                    continue
            pos, needle = finder.next_match(path_start)
            continue

        end_name = pos + len(needle)
        if not _is_word_boundary_before(lower, pos) or end_name >= n or text[end_name] != " ":
            pos, needle = finder.next_match(end_name)
            continue
        val_start = _skip_hws(text, end_name)
        if val_start >= n or text[val_start] == "\n":
            pos, needle = finder.next_match(val_start)
            continue
        if needle in ("hawk", "digest", _AWS_SIG_SCHEME):
            param_end = _consume_param_list(text, val_start)
            if param_end > val_start:
                out.append(text[emitted:val_start])
                out.append(_keep_redacted(text[val_start:param_end]))
                emitted = param_end
                pos, needle = finder.next_match(param_end)
                continue
            if lower.startswith(_REDACTED, val_start):
                pos, needle = finder.next_match(val_start + len(_REDACTED))
                continue
            pos, needle = finder.next_match(val_start)
            continue

        if text.startswith('\\"', val_start):
            inner = val_start + 2
            val_end = _scan_json_escaped_value(text, inner)
            out.append(text[emitted:inner])
            out.append(_keep_redacted(text[inner:val_end]))
            emitted = val_end
            pos, needle = finder.next_match(val_end)
            continue
        if text[val_start] in ('"', "'"):
            q = text[val_start]
            val_end = _scan_quoted_value(text, val_start + 1, q)
            out.append(text[emitted:val_start + 1])
            out.append(_keep_redacted(text[val_start + 1:val_end]))
            emitted = val_end
            pos, needle = finder.next_match(val_end)
            continue

        val_end = _consume_token_with_brackets(text, val_start, frozenset(" \n\"',;)}>"))
        if val_end <= val_start:
            pos, needle = finder.next_match(val_start)
            continue
        tok = text[val_start:val_end]
        if needle == "basic" and tok.lower() in _BASIC_SAFE_WORDS:
            pos, needle = finder.next_match(val_end)
            continue
        # Swallow redaction-smuggled extra token right after "[redacted] " for Bearer.
        if needle == "bearer" and val_end < n and text[val_end] == " ":
            peek = _skip_hws(text, val_end)
            if (
                tok.lower() == _REDACTED
                and peek < n
                and text[peek] != "\n"
                and text[peek] not in "\"',;})>"
                and not _looks_like_next_key_or_header(lower, peek)
            ):
                val_end = _consume_token_with_brackets(text, peek, frozenset(" \n\"',;)}>"))
        out.append(text[emitted:val_start])
        out.append(_keep_redacted(text[val_start:val_end]))
        emitted = val_end
        pos, needle = finder.next_match(val_end)
    out.append(text[emitted:])
    return "".join(out)


def _is_valid_host_port(prefix: str) -> bool:
    if ":" not in prefix:
        return False
    host, port = prefix.rsplit(":", 1)
    if not host or not port or len(port) > 5 or not (port.isascii() and port.isdigit()):
        return False
    return 1 <= int(port) <= 65535


def _is_redacted_ahead(lower: str, text: str, pos: int) -> bool:
    if lower.startswith(_REDACTED, pos):
        return True
    if text[pos:pos + 1] == " ":
        return lower.startswith(_REDACTED, _skip_hws(text, pos))
    return False


def _scan_uri_authority_stop(text: str, auth_start: int, scan_limit: int) -> tuple[int, int, int, int]:
    """Scan [auth_start, scan_limit) respecting [] brackets and \\\"/\\' escapes in O(N)."""
    fast_m = _URI_FAST_STOP_RE.search(text, auth_start, scan_limit)
    if fast_m is None or fast_m.group(0) not in ("[", "]", "\\"):
        i = fast_m.start() if fast_m is not None else scan_limit
        first_slash = text.find("/", auth_start, i)
        last_at_before_q = text.rfind("@", auth_start, i)
        last_at_in_auth = last_at_before_q if first_slash == -1 else text.rfind("@", auth_start, first_slash)
        return i, first_slash, last_at_in_auth, last_at_before_q
    i = auth_start
    depth = 0
    first_slash = -1
    last_at_in_auth = -1
    last_at_before_q = -1
    while i < scan_limit:
        ch = text[i]
        if ch == "[":
            depth += 1
            i += 1
            continue
        if ch == "]":
            if depth > 0:
                depth -= 1
                i += 1
                continue
            break
        if ch == "\\" and i + 1 < scan_limit and text[i + 1] in ('"', "'"):
            break
        if depth == 0 and (ch in _URI_STOP_CHARS or ch in _URI_OUTER_DELIMS):
            break
        if ch in ("?", "#"):
            break
        if ch == "/":
            if first_slash == -1:
                first_slash = i
        elif ch == "@":
            if first_slash == -1:
                last_at_in_auth = i
            last_at_before_q = i
        i += 1
    return i, first_slash, last_at_in_auth, last_at_before_q


def _redact_uri_userinfo(text: str) -> str:
    lower = text.lower()
    scheme_pos = lower.find("://", 0)
    dbl_pos = lower.find("//", 0)
    if scheme_pos == -1 and dbl_pos == -1:
        return text
    n = len(text)
    out: list[str] = []
    emitted = 0
    cursor = 0

    while True:
        while scheme_pos != -1 and scheme_pos < cursor:
            scheme_pos = lower.find("://", cursor)
        while dbl_pos != -1 and dbl_pos < cursor:
            dbl_pos = lower.find("//", cursor)
        if scheme_pos == -1 and dbl_pos == -1:
            break

        if scheme_pos != -1 and (dbl_pos == -1 or scheme_pos <= dbl_pos):
            auth_start = scheme_pos + 3
            next_scheme = lower.find("://", auth_start)
            scheme_pos = next_scheme
            scan_limit = next_scheme if next_scheme != -1 else n
        else:
            # Scheme-relative // after =, %3d, %253d, start, whitespace, quote, (, or before [redacted].
            is_valid_rel = dbl_pos == 0 or (
                text[dbl_pos - 1] != ":"
                and (
                    text[dbl_pos - 1] in "= \n\"'`("
                    or lower[max(0, dbl_pos - 3):dbl_pos] == "%3d"
                    or lower[max(0, dbl_pos - 5):dbl_pos] == "%253d"
                    or _is_redacted_ahead(lower, text, dbl_pos + 2)
                )
            )
            if not is_valid_rel:
                cursor = dbl_pos + 2
                continue
            auth_start = dbl_pos + 2
            next_scheme = lower.find("://", auth_start)
            scan_limit = next_scheme if next_scheme != -1 else n
            dbl_pos = lower.find("//", auth_start)

        peek = _skip_hws(text, auth_start) if text[auth_start:auth_start + 1] == " " else auth_start
        if lower.startswith(_REDACTED, peek):
            scan = peek + len(_REDACTED)
            has_sp_smug = False
            while scan < scan_limit:
                after_ws = _skip_hws(text, scan)
                if after_ws > scan:
                    has_sp_smug = True
                    scan = after_ws
                if lower.startswith(_REDACTED, scan):
                    scan += len(_REDACTED)
                    has_sp_smug = True
                    continue
                if text.startswith("//", scan):
                    scan += 2
                    has_sp_smug = True
                    continue
                break
            if has_sp_smug and scan < scan_limit:
                cand_start = scan + 1 if text[scan:scan + 1] == "/" else scan
                cand_end, smug_slash, smug_at_in_auth, smug_at_before_q = _scan_uri_authority_stop(
                    text, cand_start, scan_limit
                )
                smug_at = smug_at_in_auth
                if smug_at == -1 and smug_at_before_q != -1:
                    if cand_start > scan:
                        if smug_slash == -1 or text[cand_start:cand_start + 1] == "@":
                            smug_at = smug_at_before_q
                    elif smug_slash != -1:
                        smug_prefix = text[cand_start:smug_slash]
                        if (
                            smug_prefix == ""
                            or _is_redacted_marker(smug_prefix)
                            or (":" in smug_prefix and not _is_valid_host_port(smug_prefix))
                        ):
                            smug_at = smug_at_before_q
                if smug_at != -1:
                    out.append(text[emitted:auth_start])
                    out.append(_keep_redacted(text[peek:smug_at]))
                    emitted = smug_at
                    cursor = max(cand_end, smug_at + 1)
                    continue
                if scan > peek + len(_REDACTED):
                    cursor = scan
                    continue

        i, first_slash, last_at_in_auth, last_at_before_q = _scan_uri_authority_stop(
            text, auth_start, scan_limit
        )
        redact_end = -1
        if last_at_before_q != -1:
            if first_slash == -1:
                redact_end = last_at_in_auth
            else:
                prefix = text[auth_start:first_slash]
                if last_at_in_auth != -1 and last_at_before_q == last_at_in_auth:
                    redact_end = last_at_in_auth
                elif prefix == "" or _is_redacted_marker(prefix):
                    redact_end = last_at_before_q
                elif ":" in prefix and not _is_valid_host_port(prefix):
                    redact_end = last_at_before_q
                elif last_at_in_auth != -1:
                    redact_end = last_at_in_auth

        if redact_end != -1:
            out.append(text[emitted:auth_start])
            out.append(_keep_redacted(text[auth_start:redact_end]))
            emitted = redact_end
            cursor = max(i, redact_end + 1)
        else:
            if first_slash != -1:
                inner_dbl = lower.find("//", first_slash, i)
                if inner_dbl != -1 and _is_redacted_ahead(lower, text, inner_dbl + 2):
                    cursor = inner_dbl
                    continue
            cursor = max(i, auth_start)

    out.append(text[emitted:])
    return "".join(out)


def _decode_pct_param_name(raw: str) -> str:
    value = raw.lower()
    for _ in range(2):
        if "%" not in value:
            break
        buf: list[str] = []
        i = 0
        m = len(value)
        changed = False
        while i < m:
            if value[i] == "%" and i + 2 < m:
                hx = value[i + 1:i + 3]
                if all(c in "0123456789abcdef" for c in hx):
                    buf.append(chr(int(hx, 16)))
                    i += 3
                    changed = True
                    continue
            buf.append(value[i])
            i += 1
        value = "".join(buf)
        if not changed:
            break
    return value


def _extract_param_key(lower: str, eq_pos: int, floor: int, has_pct: bool) -> tuple[str, bool]:
    start = max(floor, eq_pos - 64)
    i = eq_pos - 1
    while i >= start:
        ch = lower[i]
        if ch in _PARAM_DELIMS:
            return lower[i + 1:eq_pos], ch in "?&;#"
        if has_pct and ch in _ENC_DELIM_LAST_CHARS:
            for suffix in _ENC_DELIM_SUFFIXES:
                slen = len(suffix)
                if i + 1 >= slen and lower[i + 1 - slen:i + 1] == suffix:
                    return lower[i + 1:eq_pos], True
        i -= 1
    if start == 0:
        return lower[0:eq_pos], False
    if has_pct:
        for suffix in _ENC_DELIM_SUFFIXES:
            slen = len(suffix)
            if start >= slen and lower[start - slen:start] == suffix:
                return lower[start:eq_pos], True
    return lower[start:eq_pos], lower[start - 1] in "?&;#"


def _find_earliest(lower: str, tokens: tuple[str, ...], start: int, end: int) -> int:
    best = -1
    for tok in tokens:
        idx = lower.find(tok, start, end)
        if idx != -1 and (best == -1 or idx < best):
            best = idx
    return best


def _find_latest(lower: str, tokens: tuple[str, ...], start: int, end: int) -> int:
    best = -1
    for tok in tokens:
        idx = lower.rfind(tok, start, end)
        if idx > best:
            best = idx
    return best


def _redact_encoded_uri_userinfo(text: str) -> str:
    """Redact userinfo in single/double percent-encoded URIs in strict O(N) time."""
    if "%" not in text:
        return text
    lower = text.lower()
    has_enc_at = "%40" in lower or "%2540" in lower
    has_enc_scheme = "%3a%2f%2f" in lower or "%253a%252f%252f" in lower
    if not (has_enc_at or has_enc_scheme):
        return text
    if not has_enc_at and "@" not in lower:
        return text
    scheme_tokens = ("://", "%3a%2f%2f", "%253a%252f%252f", "%2f%2f", "%252f%252f")
    slash_tokens = ("/", "%2f", "%252f")
    at_tokens = ("@", "%40", "%2540")
    finder = _NeedleCursor(lower)
    finder.prime(scheme_tokens)
    pos, needle = finder.next_match(0)
    if pos == -1:
        return text
    n = len(text)
    out: list[str] = []
    emitted = 0
    while pos != -1:
        if needle in ("%2f%2f", "%252f%252f"):
            is_valid = pos == 0 or (
                text[pos - 1] in "= \n\"'`("
                or lower[max(0, pos - 3):pos] == "%3d"
                or lower[max(0, pos - 5):pos] == "%253d"
            )
            if not is_valid:
                pos, needle = finder.next_match(pos + len(needle))
                continue
        auth_start = pos + len(needle)
        next_pos, next_needle = finder.next_match(auth_start)
        scan_limit = next_pos if next_pos != -1 else n
        fast_m = _ENC_URI_STOP_RE.search(text, auth_start, scan_limit)
        if fast_m is None or fast_m.group(0).lower() not in ("[", "]", "\\", "%5b", "%5d", "%255b", "%255d"):
            i = fast_m.start() if fast_m is not None else scan_limit
        else:
            i = auth_start
            depth = 0
            while i < scan_limit:
                ch = text[i]
                if ch == "[":
                    depth += 1
                    i += 1
                    continue
                if ch == "]":
                    if depth > 0:
                        depth -= 1
                        i += 1
                        continue
                    break
                if ch == "%":
                    if lower.startswith("%255b", i):
                        depth += 1
                        i += 5
                        continue
                    if lower.startswith("%5b", i):
                        depth += 1
                        i += 3
                        continue
                    if lower.startswith("%255d", i):
                        if depth > 0:
                            depth -= 1
                            i += 5
                            continue
                        break
                    if lower.startswith("%5d", i):
                        if depth > 0:
                            depth -= 1
                            i += 3
                            continue
                        break
                    if depth == 0 and (
                        lower.startswith(("%20", "%22", "%23", "%27", "%29", "%2c", "%3b", "%3c", "%3e", "%3f", "%5c", "%7d"), i)
                        or lower.startswith(("%2520", "%2522", "%2523", "%2527", "%2529", "%252c", "%253b", "%253c", "%253e", "%253f", "%255c", "%257d"), i)
                    ):
                        break
                    i += 1
                    continue
                if ch == "\\" and i + 1 < scan_limit and text[i + 1] in ('"', "'"):
                    break
                if depth == 0 and (ch in _URI_STOP_CHARS or ch in _URI_OUTER_DELIMS or ch in ("?", "&", "#")):
                    break
                i += 1

        first_slash = _find_earliest(lower, slash_tokens, auth_start, i)
        last_at_before_q = _find_latest(lower, at_tokens, auth_start, i)
        last_at_in_auth = last_at_before_q if first_slash == -1 else _find_latest(lower, at_tokens, auth_start, first_slash)
        redact_end = -1
        if last_at_before_q != -1:
            if first_slash == -1:
                redact_end = last_at_in_auth
            else:
                prefix = text[auth_start:first_slash]
                norm_prefix = (
                    prefix.lower()
                    .replace("%253a", ":")
                    .replace("%3a", ":")
                    .replace("%255b", "[")
                    .replace("%5b", "[")
                    .replace("%255d", "]")
                    .replace("%5d", "]")
                )
                if last_at_in_auth != -1 and last_at_before_q == last_at_in_auth:
                    redact_end = last_at_in_auth
                elif norm_prefix == "" or _is_redacted_marker(norm_prefix):
                    redact_end = last_at_before_q
                elif ":" in norm_prefix and not _is_valid_host_port(norm_prefix):
                    redact_end = last_at_before_q
                elif last_at_in_auth != -1:
                    redact_end = last_at_in_auth

        if redact_end != -1:
            out.append(text[emitted:auth_start])
            out.append(_keep_redacted(text[auth_start:redact_end]))
            emitted = redact_end
            cursor = max(i, redact_end + 1)
        else:
            cursor = max(i, auth_start)
        if next_pos != -1 and next_pos >= cursor:
            pos, needle = next_pos, next_needle
        else:
            pos, needle = finder.next_match(cursor)
    if not out:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _redact_cli_flags(text: str) -> str:
    """Redact sensitive CLI flag values and -u/--user/--proxy-user user:pass arguments."""
    if "-" not in text:
        return text
    n = len(text)
    out: list[str] = []
    emitted = 0
    cursor = 0
    while cursor < n:
        m = _CLI_FLAG_RE.search(text, cursor)
        if m is None:
            break
        flag = m.group(1)
        end = m.end()
        if flag in ("-u", "-U"):
            if end < n and text[end] == " ":
                val_pos = _skip_hws(text, end)
                if val_pos >= n or text[val_pos] == "\n":
                    cursor = val_pos
                    continue
                if text.startswith('\\"', val_pos):
                    inner = val_pos + 2
                    val_end = _scan_json_escaped_value(text, inner)
                    val = text[inner:val_end]
                    if ":" in val or _is_redacted_marker(val):
                        out.append(text[emitted:inner])
                        out.append(_keep_redacted(val))
                        emitted = val_end
                    cursor = val_end
                    continue
                if text[val_pos] in ('"', "'"):
                    q = text[val_pos]
                    inner = val_pos + 1
                    val_end = _scan_quoted_value(text, inner, q)
                    val = text[inner:val_end]
                    if ":" in val or _is_redacted_marker(val):
                        out.append(text[emitted:inner])
                        out.append(_keep_redacted(val))
                        emitted = val_end
                    cursor = val_end
                    continue
                val_end = _consume_token_with_brackets(text, val_pos, frozenset(" \n\"',;)}>"))
                val = text[val_pos:val_end]
                if ":" in val or _is_redacted_marker(val):
                    out.append(text[emitted:val_pos])
                    out.append(_keep_redacted(val))
                    emitted = val_end
                cursor = val_end
                continue
            if end < n and text[end] not in " \t\n\"'`<>(),;]=}":
                val_end = _consume_token_with_brackets(text, end, frozenset(" \n\"',;)}>"))
                val = text[end:val_end]
                col_i = val.find(":")
                eq_i = val.find("=")
                if col_i != -1 and (eq_i == -1 or col_i < eq_i) and not val[:col_i + 1].lower().endswith(_BARE_AT_SAFE_PREFIXES):
                    out.append(text[emitted:end])
                    out.append(_keep_redacted(val))
                    emitted = val_end
                cursor = val_end
                continue
            cursor = end
            continue

        name = flag[2:].lower()
        is_userpw = name in _CLI_USERPW_FLAGS
        is_secret = name in _CLI_VALUE_FLAGS
        if not (is_userpw or is_secret) or end >= n or text[end] not in ("=", " "):
            cursor = end
            continue
        is_eq = text[end] == "="
        val_pos = _skip_hws(text, end + 1) if is_eq else _skip_hws(text, end)
        if not is_eq and val_pos < n and text[val_pos:val_pos + 2] == "--":
            cursor = val_pos
            continue
        if val_pos >= n or text[val_pos] == "\n":
            cursor = val_pos
            continue
        if text.startswith('\\"', val_pos):
            inner = val_pos + 2
            val_end = _scan_json_escaped_value(text, inner)
        elif text[val_pos] in ('"', "'"):
            q = text[val_pos]
            inner = val_pos + 1
            val_end = _scan_quoted_value(text, inner, q)
        else:
            inner = val_pos
            stop = _KEY_VAL_STOP_CHARS if is_eq else frozenset(" \n\"',;)}>")
            val_end = _consume_token_with_brackets(text, inner, stop)
        if val_end > inner:
            val = text[inner:val_end]
            if not is_userpw or ":" in val or _is_redacted_marker(val):
                out.append(text[emitted:inner])
                out.append(_keep_redacted(val))
                emitted = val_end
        cursor = max(val_end, end + 1)
    if not out:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _redact_query_and_kv_params(text: str) -> str:
    if "=" not in text and "%" not in text:
        return text
    lower = text.lower()
    has_pct = "%" in lower
    finder: _NeedleCursor | None = None
    if has_pct:
        finder = _NeedleCursor(lower)
        finder.prime(("=", *_EQ_ENCODED_TOKENS))
        pos, needle = finder.next_match(0)
        needle_len = len(needle)
    else:
        pos = lower.find("=", 0)
        needle_len = 1
    if pos == -1:
        return text
    n = len(text)
    out: list[str] = []
    emitted = 0
    while pos != -1:
        val_start = pos + needle_len
        raw_key, has_query_delim = _extract_param_key(lower, pos, emitted, has_pct)
        norm_key = _decode_pct_param_name(raw_key) if "%" in raw_key else raw_key
        if norm_key.startswith("--"):
            norm_key = norm_key.lstrip("-")
        is_sensitive = norm_key in _SENSITIVE_PARAMS or (
            norm_key in ("key", "code") and has_query_delim
        )
        if not is_sensitive:
            if finder is not None:
                pos, needle = finder.next_match(val_start)
                needle_len = len(needle)
            else:
                pos = lower.find("=", val_start)
            continue
        if val_start >= n:
            break
        if text.startswith('\\"', val_start):
            inner = val_start + 2
            val_end = _scan_json_escaped_value(text, inner)
            if val_end > inner:
                out.append(text[emitted:inner])
                out.append(_keep_redacted(text[inner:val_end]))
                emitted = val_end
            next_pos = val_end
        elif text[val_start] in ('"', "'"):
            q = text[val_start]
            inner = val_start + 1
            val_end = _scan_quoted_value(text, inner, q)
            if val_end > inner:
                out.append(text[emitted:inner])
                out.append(_keep_redacted(text[inner:val_end]))
                emitted = val_end
            next_pos = val_end
        else:
            stop_re = _ENC_KEY_VAL_STOP_RE if needle_len > 1 else _KEY_VAL_STOP_RE
            stop_m = stop_re.search(text, val_start)
            if stop_m is None:
                val_end = n
            elif stop_m.group(0) in ("[", "]"):
                val_end = _consume_token_with_brackets(
                    text,
                    val_start,
                    _KEY_VAL_STOP_CHARS,
                    lower=lower if needle_len > 1 else None,
                )
            else:
                val_end = stop_m.start()
            if val_end > val_start:
                raw_val = text[val_start:val_end]
                if (
                    raw_val.startswith("//")
                    and raw_val[2:].lower() == _REDACTED
                    and val_end < n
                    and text[val_end] == " "
                ):
                    peek = _skip_hws(text, val_end)
                    if peek < n and text[peek] != "\n" and text[peek] not in "&#;\"'`,})>":
                        val_end = _consume_token_with_brackets(text, peek, _KEY_VAL_STOP_CHARS)
                        raw_val = text[val_start:val_end]
                out.append(text[emitted:val_start])
                out.append(_keep_redacted(raw_val))
                emitted = val_end
                next_pos = val_end
            else:
                next_pos = val_start
        if finder is not None:
            pos, needle = finder.next_match(next_pos)
            needle_len = len(needle)
        else:
            pos = lower.find("=", next_pos)
    out.append(text[emitted:])
    return "".join(out)


def _redact_bare_at_host(text: str) -> str:
    """Redact bare user:pass@host and user:pass@/ forms that lack a :// or // prefix."""
    at_pos = text.find("@", 0)
    if at_pos == -1:
        return text
    n = len(text)
    out: list[str] = []
    emitted = 0
    cursor = 0
    while at_pos != -1:
        tok_start = at_pos
        while tok_start > cursor and text[tok_start - 1] not in _BARE_AT_DELIMS:
            tok_start -= 1
        tok_end = at_pos + 1
        if tok_end < n and text[tok_end] == "[":
            close_br = text.find("]", tok_end + 1)
            if close_br != -1:
                tok_end = close_br + 1
                while tok_end < n and text[tok_end] not in _BARE_AT_DELIMS:
                    tok_end += 1
        else:
            while tok_end < n and text[tok_end] not in _BARE_AT_DELIMS:
                tok_end += 1
        last_at = text.rfind("@", tok_start, tok_end)
        prefix = text[tok_start:last_at]
        host = text[last_at + 1:tok_end]
        followed_by_slash = tok_end < n and text[tok_end] == "/"
        if ":" in prefix and not prefix.lower().startswith(_BARE_AT_SAFE_PREFIXES):
            host_lower = host.lower()
            is_digest = host_lower.startswith(_BARE_AT_DIGEST_PREFIXES)
            is_valid_host = (
                bool(host)
                and not is_digest
                and (host[0] == "[" or all(ch in _BARE_AT_HOST_CHARS for ch in host))
            )
            if followed_by_slash and not host:
                out.append(text[emitted:tok_start])
                out.append(_REDACTED)
                emitted = last_at
            elif is_valid_host:
                colon_idx = prefix.find(":")
                has_pw = colon_idx + 1 < len(prefix)
                plausible_host = (
                    followed_by_slash
                    or "." in host
                    or ":" in host
                    or host_lower == "localhost"
                    or host[0] == "["
                )
                if has_pw or plausible_host:
                    out.append(text[emitted:tok_start])
                    out.append(_REDACTED)
                    emitted = last_at
        cursor = max(tok_end, last_at + 1)
        at_pos = text.find("@", cursor)
    if not out:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _is_secret_token(tok: str) -> bool:
    tlen = len(tok)
    if tlen < 14:
        return False
    first = tok[0]
    if first == "g":
        for pfx, min_tail in _PREFIX_RULES_ALNUM_US:
            if tok.startswith(pfx):
                tail = tok[len(pfx):]
                return len(tail) >= min_tail and all(ch in _ALNUM_US_CHARS for ch in tail)
        glpat_pfx = "gl" + "pat-"
        if tok.startswith(glpat_pfx):
            tail = tok[len(glpat_pfx):]
            return len(tail) >= 10 and all(ch in _B64URL_CHARS for ch in tail)
        return False
    if first == "s":
        for pfx, min_tail in _PREFIX_RULES_HYPHEN:
            if pfx[0] == "s" and tok.startswith(pfx):
                tail = tok[len(pfx):]
                return len(tail) >= min_tail and all(ch in _B64URL_CHARS for ch in tail)
        for pfx, min_tail in _PREFIX_RULES_ALNUM_ONLY:
            if pfx[0] == "s" and tok.startswith(pfx):
                tail = tok[len(pfx):]
                return len(tail) >= min_tail and all(ch in _ALNUM_CHARS for ch in tail)
        if tok.startswith("sk" + "-"):
            tail = tok[3:]
            return len(tail) >= 20 and all(ch in _ALNUM_CHARS for ch in tail)
        return False
    if first == "r":
        for pfx, min_tail in _PREFIX_RULES_ALNUM_ONLY:
            if pfx[0] == "r" and tok.startswith(pfx):
                tail = tok[len(pfx):]
                return len(tail) >= min_tail and all(ch in _ALNUM_CHARS for ch in tail)
        return False
    if first == "x":
        for pfx, min_tail in _PREFIX_RULES_HYPHEN:
            if pfx[0] == "x" and tok.startswith(pfx):
                tail = tok[len(pfx):]
                return len(tail) >= min_tail and all(ch in _B64URL_CHARS for ch in tail)
        return False
    if first == "h":
        hf_pfx = "hf" + "_"
        if tok.startswith(hf_pfx):
            tail = tok[len(hf_pfx):]
            return len(tail) >= 12 and all(ch in _ALNUM_CHARS for ch in tail)
        return False
    if first == "n":
        npm_pfx = "np" + "m_"
        if tok.startswith(npm_pfx):
            tail = tok[len(npm_pfx):]
            return len(tail) >= 12 and all(ch in _ALNUM_CHARS for ch in tail)
        return False
    if first == "y":
        if tok.startswith(_PREFIX_YA29):
            tail = tok[len(_PREFIX_YA29):]
            return len(tail) >= 10 and all(ch in _B64URL_CHARS or ch == "." for ch in tail)
        return False
    if first == "A":
        return tlen == 20 and tok[:4] in _PREFIX_AWS and all(ch in _AWS_TAIL_CHARS for ch in tok[4:])
    if first == "e":
        if tok.startswith(_PREFIX_JWT) and tok.count(".") == 2:
            p0, p1, p2 = tok.split(".")
            return (
                len(p0) >= 6
                and len(p1) >= 6
                and (p1.startswith(_PREFIX_JWT) or len(p2) >= 6)
                and all(ch in _B64URL_CHARS for ch in p0)
                and all(ch in _B64URL_CHARS for ch in p1)
                and all(ch in _B64URL_CHARS for ch in p2)
            )
        return False
    if "." in tok and tok.count(".") == 2:
        p0, p1, p2 = tok.split(".")
        is_discord_shape = (
            (first in "MNO" and 20 <= len(p0) <= 30 and 5 <= len(p1) <= 8 and len(p2) >= 24)
            or (24 <= len(p0) <= 28 and 6 <= len(p1) <= 7 and 27 <= len(p2) <= 45)
        )
        return (
            is_discord_shape
            and all(ch in _B64URL_CHARS for ch in p0)
            and all(ch in _B64URL_CHARS for ch in p1)
            and all(ch in _B64URL_CHARS for ch in p2)
        )
    return False


def _redact_token_prefixes(text: str) -> str:
    """Redact known API token prefixes, AWS key IDs, Discord bot tokens, and JWTs in O(N)."""
    if len(text) < 14:
        return text
    if (
        "_" not in text
        and "-" not in text
        and "." not in text
        and not any(pfx in text for pfx in _PREFIX_AWS)
    ):
        return text
    dot_ya29 = "." + _PREFIX_YA29
    out: list[str] = []
    emitted = 0
    for m in _TOKEN_RUN_RE.finditer(text):
        start, end = m.span()
        if end - start < 14:
            continue
        raw_tok = m.group(0)
        core = raw_tok.rstrip(".")
        core_end = start + len(core)
        lead_len = len(core) - len(core.lstrip("."))
        if lead_len:
            core = core[lead_len:]
            core_start = start + lead_len
        else:
            core_start = start
        if _is_secret_token(core):
            out.append(text[emitted:core_start])
            out.append(_REDACTED)
            emitted = core_end
        elif "." in core:
            ya_idx = core.find(dot_ya29)
            if ya_idx != -1 and _is_secret_token(core[ya_idx + 1:]):
                ya_start = core_start + ya_idx + 1
                out.append(text[emitted:ya_start])
                out.append(_REDACTED)
                emitted = core_end
                continue
            seg_pos = core_start
            for seg in core.split("."):
                seg_end = seg_pos + len(seg)
                if len(seg) >= 14 and _is_secret_token(seg):
                    out.append(text[emitted:seg_pos])
                    out.append(_REDACTED)
                    emitted = seg_end
                seg_pos = seg_end + 1
    if not out:
        return text
    out.append(text[emitted:])
    return "".join(out)


def sanitize_diagnostic(text: object) -> str:
    """Linear-time, idempotent Day-1 sanitizer for diagnostic text."""
    if isinstance(text, (bytes, bytearray)):
        s = text.decode("utf-8", errors="replace")
    elif type(text) is str:
        s = text
    else:
        s = str(text)
    if not s:
        return s
    s = _strip_ansi_and_controls(s)
    s = _redact_pem_blocks(s)
    s = _redact_headers_and_json_keys(s)
    s = _redact_auth_schemes_and_webhooks(s)
    s = _redact_cli_flags(s)
    s = _redact_uri_userinfo(s)
    s = _redact_encoded_uri_userinfo(s)
    s = _redact_query_and_kv_params(s)
    s = _redact_bare_at_host(s)
    s = _redact_token_prefixes(s)
    return s


def _broker_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    source = os.environ if base_env is None else base_env
    clean: dict[str, str] = {}
    for key in _ALLOWED_BROKER_ENV:
        if key not in source:
            continue
        raw = source[key]
        if key == "HOME":
            try:
                clean[key] = _validate_home(raw)
            except BridgeError:
                raise BridgeError("RFAB_API_KEY could not be resolved") from None
            continue
        try:
            clean[key] = _validate_text(raw, key, allow_empty=True, max_len=_MAX_PATH_LEN)
        except BridgeError:
            continue
    return clean


def _kill_process_group(pid: int | None) -> None:
    if type(pid) is not int or pid <= 1:
        return
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def _run_broker_capture(argv: list[str], *, env: dict[str, str], timeout: float, max_bytes: int) -> tuple[int, bytes]:
    deadline = time.monotonic() + _validate_positive_timeout(timeout, "broker timeout", maximum=120.0)
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=env,
        shell=False,
        start_new_session=True,
        close_fds=True,
    )
    stdout = proc.stdout
    buf = bytearray()
    sel = selectors.DefaultSelector()
    try:
        if stdout is None:
            raise BridgeError("RFAB_API_KEY could not be resolved")
        os.set_blocking(stdout.fileno(), False)
        sel.register(stdout, selectors.EVENT_READ)
        eof = False
        while not eof:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise BridgeError("RFAB_API_KEY could not be resolved")
            events = sel.select(timeout=min(remaining, _MAX_SELECT_SLICE))
            if not events:
                continue
            for _key, _mask in events:
                while True:
                    to_read = max_bytes + 1 - len(buf)
                    if to_read <= 0:
                        raise BridgeError("RFAB_API_KEY could not be resolved")
                    try:
                        chunk = os.read(stdout.fileno(), min(4096, to_read))
                    except BlockingIOError:
                        break
                    except InterruptedError:
                        continue
                    if not chunk:
                        eof = True
                        break
                    buf.extend(chunk)
                    if len(buf) > max_bytes:
                        raise BridgeError("RFAB_API_KEY could not be resolved")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise BridgeError("RFAB_API_KEY could not be resolved")
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            raise BridgeError("RFAB_API_KEY could not be resolved") from None
        return rc, bytes(buf)
    except BaseException:
        if proc.poll() is None:
            _kill_process_group(proc.pid)
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass
        raise
    finally:
        sel.close()
        if stdout is not None:
            stdout.close()


def read_key(broker_bin: str | os.PathLike[str] = "sudo-secretspec") -> str:
    broker = _validate_broker_bin(broker_bin)
    env = _broker_env()
    if broker == "sudo-secretspec":
        resolved = shutil.which(broker, path=env.get("PATH"))
        if not resolved:
            raise BridgeError("RFAB_API_KEY could not be resolved")
        argv_bin = resolved
    else:
        argv_bin = broker
    try:
        rc, raw = _run_broker_capture(
            [argv_bin, "get", "RFAB_API_KEY", "--reason", "mcp-rfab-request"],
            env=env,
            timeout=_BROKER_TIMEOUT,
            max_bytes=_MAX_KEY_BYTES,
        )
        text = raw.decode("utf-8", errors="strict")
    except (OSError, UnicodeError, ValueError, subprocess.SubprocessError):
        raise BridgeError("RFAB_API_KEY could not be resolved") from None
    key = text.strip()
    if rc or not key or len(key) > _MAX_KEY_BYTES or any(not 33 <= ord(char) < 127 for char in key):
        raise BridgeError("RFAB_API_KEY could not be resolved")
    return key


def messages(fd: int, idle_timeout: float):
    """Yield NDJSON frames. Partial input cannot keep the bridge alive indefinitely."""
    if type(fd) is not int or fd < 0:
        raise BridgeError("Invalid input descriptor")
    timeout = _validate_positive_timeout(idle_timeout, "idle timeout")
    pending = bytearray()
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        try:
            ready = select.select([fd], [], [], min(remaining, _MAX_SELECT_SLICE))[0]
        except InterruptedError:
            continue
        if not ready:
            continue
        try:
            chunk = os.read(fd, 65536)
        except BlockingIOError:
            continue
        except InterruptedError:
            continue
        if not chunk:
            return
        pending.extend(chunk)
        while (end := pending.find(b"\n")) >= 0:
            if end > MAX_BYTES:
                raise BridgeError("MCP request exceeded the frame limit")
            yield bytes(pending[:end])
            del pending[:end + 1]
            deadline = time.monotonic() + timeout
        if len(pending) > MAX_BYTES:
            raise BridgeError("MCP request exceeded the frame limit")
        if time.monotonic() >= deadline:
            return


def _check_content_length(headers) -> None:
    if headers is None or not hasattr(headers, "get_all"):
        return
    values = headers.get_all("Content-Length")
    if not values:
        return
    if len(values) != 1:
        raise BridgeError("Invalid RFab MCP response")
    raw = values[0].strip()
    if not (raw.isascii() and raw.isdigit()):
        raise BridgeError("Invalid RFab MCP response")
    if int(raw) > MAX_BYTES:
        raise BridgeError("RFab MCP response exceeded the frame limit")


def _read_bounded_body(response) -> bytes:
    buf = bytearray()
    while len(buf) <= MAX_BYTES:
        chunk = response.read(MAX_BYTES + 1 - len(buf))
        if not chunk:
            break
        if not isinstance(chunk, (bytes, bytearray)):
            raise BridgeError("Invalid RFab MCP response")
        buf.extend(chunk)
    if len(buf) > MAX_BYTES:
        raise BridgeError("RFab MCP response exceeded the frame limit")
    return bytes(buf)


def response_messages(response):
    headers = getattr(response, "headers", None)
    _check_content_length(headers)
    if headers is not None and hasattr(headers, "get_all"):
        ct_values = headers.get_all("Content-Type")
        if ct_values and len(ct_values) != 1:
            raise BridgeError("Invalid RFab MCP response")
    content_type = headers.get_content_type() if headers is not None else ""
    if content_type != "text/event-stream":
        body = _read_bounded_body(response)
        yield _parse_json_strict(body, max_bytes=MAX_BYTES)
        return

    data: list[bytes] = []
    remaining = MAX_BYTES
    lines_seen = 0
    while line := response.readline(remaining + 1):
        lines_seen += 1
        if lines_seen > _MAX_SSE_LINES:
            raise BridgeError("RFab MCP response exceeded the frame limit")
        remaining -= len(line)
        if remaining < 0:
            raise BridgeError("RFab MCP response exceeded the frame limit")
        line = line.rstrip(b"\r\n")
        if not line and data:
            yield _parse_json_strict(b"\n".join(data), max_bytes=MAX_BYTES)
            data.clear()
        elif line.startswith(b"data:"):
            data.append(line[5:].removeprefix(b" "))


def _redact_key_in_value(root: object, key: str) -> object:
    """Iteratively redact key inside strings and dict keys without breaking JSON syntax."""
    if not key:
        return root
    stack: list[tuple[object, object | None, object | None]] = [(root, None, None)]
    result_root: object = root
    while stack:
        node, parent, slot = stack.pop()
        if type(node) is str:
            if key in node:
                replaced = node.replace(key, _REDACTED)
                if parent is None:
                    result_root = replaced
                elif isinstance(parent, list):
                    parent[slot] = replaced
                elif isinstance(parent, dict):
                    parent[slot] = replaced
        elif isinstance(node, list):
            copy = list(node)
            if parent is None:
                result_root = copy
            else:
                parent[slot] = copy
            for idx, item in enumerate(copy):
                if type(item) is str or isinstance(item, (list, dict)):
                    stack.append((item, copy, idx))
        elif isinstance(node, dict):
            copy = {}
            for k, v in node.items():
                nk = k.replace(key, _REDACTED) if type(k) is str and key in k else k
                copy[nk] = v
            if parent is None:
                result_root = copy
            else:
                parent[slot] = copy
            for k, v in list(copy.items()):
                if type(v) is str or isinstance(v, (list, dict)):
                    stack.append((v, copy, k))
    return result_root


def _build_tls_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _is_valid_request_id(request_id: object) -> bool:
    if type(request_id) is int:
        return True
    if type(request_id) is str:
        try:
            _validate_text(request_id, "request id", allow_empty=False, max_len=256)
        except BridgeError:
            return False
        return True
    return False


class Bridge:
    def __init__(self, connect=None, output=None, *, read_key=read_key):
        self.connect = http.client.HTTPSConnection if connect is None else connect
        self.read_key = read_key
        self.output = sys.stdout if output is None else output
        self.key = None
        self.session = None
        self.protocol = None

    def emit(self, message):
        payload = _redact_key_in_value(message, self.key) if self.key else message
        encoded = json.dumps(payload, ensure_ascii=False, allow_nan=False)
        encoded = encoded.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
        print(encoded, file=self.output, flush=True)

    @contextmanager
    def request(self, method, body=None, timeout=REQUEST_TIMEOUT):
        valid_timeout = _validate_positive_timeout(timeout, "request timeout", maximum=_MAX_REQUEST_TIMEOUT)
        host, port, req_path = _validate_http_url(f"https://{HOST}{PATH}")
        key = _validate_header_value(self.key, "RFAB_API_KEY", max_len=_MAX_KEY_BYTES)
        headers = {"Authorization": "Bearer " + key, "Accept": "application/json, text/event-stream"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if self.session is not None:
            headers["Mcp-Session-Id"] = _validate_header_value(
                self.session, "Mcp-Session-Id", max_len=_MAX_HEADER_LEN
            )
        if self.protocol is not None:
            headers["MCP-Protocol-Version"] = _validate_header_value(
                self.protocol, "MCP-Protocol-Version", max_len=_MAX_PROTOCOL_LEN
            )
        if self.connect is http.client.HTTPSConnection:
            connection = self.connect(host, port=port, timeout=valid_timeout, context=_build_tls_context())
        else:
            connection = self.connect(host, timeout=valid_timeout)
        try:
            connection.request(method, req_path, body=body, headers=headers)
            yield connection.getresponse()
        finally:
            connection.close()

    def forward(self, message):
        if not isinstance(message, dict):
            return
        method = message.get("method")
        request_id = message.get("id")
        expects_result = "id" in message
        if type(method) is not str or method not in METHODS:
            if expects_result and method is not None:
                self.emit({
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "error": {"code": -32601, "message": "RFab MCP exposes tools only"},
                })
            return
        initializing = method == "initialize"
        try:
            if expects_result and not _is_valid_request_id(request_id):
                raise BridgeError("Invalid RFab MCP request id")
            if initializing:
                if self.protocol is not None:
                    raise BridgeError("RFab MCP session is already initialized")
                if not expects_result:
                    raise BridgeError("RFab MCP initialize requires a request id")
                # The remote server needs no access to local roots, client sampling or elicitation.
                params = message.get("params", {})
                if not isinstance(params, dict):
                    raise BridgeError("Invalid RFab MCP initialize params")
                message = {**message, "params": {**params, "capabilities": {}}}
                self.key = _validate_header_value(self.read_key(), "RFAB_API_KEY", max_len=_MAX_KEY_BYTES)
            elif self.protocol is None:
                raise BridgeError("Initialize the RFab MCP session first")
            payload = json.dumps(message, allow_nan=False).encode("utf-8", errors="strict")
            if len(payload) > MAX_BYTES:
                raise BridgeError("MCP request exceeded the frame limit")
            with self.request("POST", payload) as response:
                status = getattr(response, "status", None)
                if type(status) is not int or not 100 <= status <= 599:
                    raise BridgeError("Invalid RFab MCP response")
                if status == 202 and not expects_result:
                    return
                if 300 <= status < 400 or status != 200:
                    raise BridgeError(f"RFab MCP HTTP {status}")
                for reply in response_messages(response):
                    if not isinstance(reply, dict) or type(reply.get("jsonrpc")) is not str or reply.get("jsonrpc") != "2.0":
                        raise BridgeError("Invalid RFab MCP response")
                    if "method" in reply:
                        if type(reply["method"]) is str and reply["method"] == "notifications/progress" and "id" not in reply:
                            self.emit(reply)
                        continue
                    reply_id = reply.get("id")
                    matching = (
                        expects_result
                        and "id" in reply
                        and type(reply_id) is type(request_id)
                        and reply_id == request_id
                    )
                    if not matching:
                        continue
                    if initializing and "result" in reply and "error" not in reply:
                        result = reply["result"]
                        if not isinstance(result, dict):
                            raise BridgeError("Invalid RFab MCP initialization result")
                        version = result.get("protocolVersion")
                        if type(version) is not str or not version:
                            raise BridgeError("RFab MCP initialization omitted the protocol version")
                        version = _validate_header_value(version, "MCP-Protocol-Version", max_len=_MAX_PROTOCOL_LEN)
                        caps = result.get("capabilities", {})
                        if not isinstance(caps, dict):
                            raise BridgeError("Invalid RFab MCP capabilities")
                        headers = getattr(response, "headers", None)
                        session: str | None = None
                        if headers is not None:
                            if hasattr(headers, "get_all"):
                                session_values = headers.get_all("Mcp-Session-Id")
                                if session_values:
                                    if len(session_values) != 1:
                                        raise BridgeError("Invalid Mcp-Session-Id")
                                    session = _validate_header_value(
                                        session_values[0], "Mcp-Session-Id", max_len=_MAX_HEADER_LEN
                                    )
                            else:
                                raw_session = headers.get("Mcp-Session-Id")
                                if raw_session is not None:
                                    session = _validate_header_value(
                                        raw_session, "Mcp-Session-Id", max_len=_MAX_HEADER_LEN
                                    )
                        new_result = {**result, "capabilities": {"tools": caps["tools"]} if "tools" in caps else {}}
                        reply = {**reply, "result": new_result}
                        self.session = session
                        self.protocol = version
                    self.emit(reply)
                    return
                if expects_result:
                    raise BridgeError("RFab MCP response omitted the requested result")
        except BrokenPipeError:
            raise
        except (OSError, ValueError, TypeError, AttributeError, http.client.HTTPException, BridgeError) as exc:
            detail = str(exc) if isinstance(exc, BridgeError) else "RFab MCP transport failed"
            safe_detail = sanitize_diagnostic(detail).replace("\n", " ")
            if expects_result:
                self.emit({
                    "jsonrpc": "2.0",
                    "id": request_id if _is_valid_request_id(request_id) else None,
                    "error": {"code": -32000, "message": safe_detail},
                })
            else:
                print(f"ade-mcp-rfab: {safe_detail}", file=sys.stderr)
        finally:
            if initializing and self.protocol is None:
                self.key = None

    def close(self):
        if self.session:
            try:
                with self.request("DELETE", timeout=3):
                    pass
            except (OSError, ValueError, BridgeError, http.client.HTTPException):
                pass
        self.key = self.session = self.protocol = None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--idle-timeout", type=float, default=300, metavar="SECONDS")
    parser.add_argument(
        "--secretspec-bin",
        default="sudo-secretspec",
        metavar="PATH",
        help="absolute path to the credential broker",
    )
    args = parser.parse_args(argv)
    if not math.isfinite(args.idle_timeout) or args.idle_timeout <= 0:
        parser.error("--idle-timeout must be positive and finite")
    try:
        _validate_text(args.secretspec_bin, "secretspec-bin", allow_empty=False, max_len=_MAX_PATH_LEN)
    except BridgeError:
        parser.error("--secretspec-bin contains invalid characters")
    if args.secretspec_bin != "sudo-secretspec" and not os.path.isabs(args.secretspec_bin):
        parser.error("--secretspec-bin must be an absolute path")
    bridge = Bridge(read_key=lambda: read_key(args.secretspec_bin))
    try:
        for frame in messages(sys.stdin.fileno(), args.idle_timeout):
            if not frame.strip():
                continue
            try:
                message = _parse_json_strict(frame, max_bytes=MAX_BYTES)
                if (
                    not isinstance(message, dict)
                    or type(message.get("jsonrpc")) is not str
                    or message.get("jsonrpc") != "2.0"
                ):
                    raise ValueError
            except (ValueError, UnicodeError):
                bridge.emit({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid MCP frame"}})
                continue
            bridge.forward(message)
    except BrokenPipeError:
        pass
    except BridgeError as exc:
        print(f"ade-mcp-rfab: {sanitize_diagnostic(str(exc)).replace(chr(10), ' ')}", file=sys.stderr)
        return 1
    finally:
        bridge.close()
    return 0
