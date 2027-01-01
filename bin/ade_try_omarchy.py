"""ade_try_omarchy: read-only readiness probe for the Try Omarchy Apple Silicon Linux VM."""
from __future__ import annotations

import argparse
import errno
import ipaddress
import json
import math
import os
import pwd
import re
import selectors
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
import unicodedata
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

DEFAULT_APP_PATH = Path("/Applications/Try Omarchy.app")
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 2222
DEFAULT_TIMEOUT_S = 2.0
MAX_TIMEOUT_S = 30.0
MAX_SETTINGS_BYTES = 65_536
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 4_096
MAX_JSON_NUMBER_DIGITS = 4_300
MAX_JSON_ESCAPES = 4_096
MAX_SUBPROCESS_BYTES = 262_144
MAX_UNQUOTE_ROUNDS = 4
MAX_HOST_LEN = 255
MAX_PID = 2_147_483_647

_SAFE_TARGET_RE = re.compile(r"\A[A-Za-z0-9._@:\[\]-]+\Z")
_SAFE_HOST_RE = re.compile(r"\A[A-Za-z0-9.:\[\]-]+\Z")
_HOST_PORT_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*:([1-9][0-9]{0,4})")
_PORT_RE = re.compile(r"[1-9][0-9]{0,4}")
_REDACTED = "[REDACTED]"
_HARD_STOPS = frozenset(" \t\n\"'<>`")
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_PEM_BEGIN = "-----BEGIN "
_PEM_END = "-----END "
_AUTH_HDR_NEEDLE = "author" + "ization"
_PROXY_AUTH_PREFIX = "proxy-"
_ESCAPED_ISO_PREFIXES = frozenset("()*+#% ")

_KNOWN_SCHEMES = frozenset(
    {
        "http",
        "https",
        "ws",
        "wss",
        "ftp",
        "ftps",
        "sftp",
        "ssh",
        "git",
        "scp",
        "rsync",
        "file",
        "svn",
        "hg",
        "bzr",
        "s3",
        "gs",
        "az",
        "tcp",
        "udp",
        "tls",
        "ssl",
        "postgres",
        "postgresql",
        "mysql",
        "mariadb",
        "sqlite",
        "redis",
        "rediss",
        "mongodb",
        "amqp",
        "amqps",
        "ldap",
        "ldaps",
        "nats",
        "mqtt",
        "mqtts",
        "kafka",
        "grpc",
        "grpcs",
        "socks",
        "socks4",
        "socks5",
        "telnet",
        "smtp",
        "smtps",
        "imap",
        "imaps",
        "pop3",
        "pop3s",
        "nfs",
        "smb",
        "cifs",
        "vnc",
        "rdp",
        "rtsp",
        "rtmp",
        "rtmps",
        "docker",
        "oci",
        "vault",
        "consul",
        "etcd",
        "jdbc",
        "odbc",
        "mssql",
        "oracle",
        "git+ssh",
        "git+https",
        "svn+ssh",
        "mongodb+srv",
        "postgres+asyncpg",
        "mysql+pymysql",
    }
)

_SECRET_EXACT_KEYS = frozenset(
    {
        "token",
        "accesstoken",
        "authtoken",
        "idtoken",
        "refreshtoken",
        "sessiontoken",
        "csrftoken",
        "xsrftoken",
        "apitoken",
        "bearertoken",
        "privatetoken",
        "oauthtoken",
        "securitytoken",
        "clienttoken",
        "jwttoken",
        "xamzsecuritytoken",
        "key",
        "apikey",
        "xapikey",
        "accesskey",
        "accesskeyid",
        "secretkey",
        "secretaccesskey",
        "privatekey",
        "sessionkey",
        "clientkey",
        "signingkey",
        "authkey",
        "masterkey",
        "encryptionkey",
        "xamzcredential",
        "xamzsignature",
        "secret",
        "clientsecret",
        "apisecret",
        "appsecret",
        "sharedsecret",
        "webhooksecret",
        "authsecret",
        "hmacsecret",
        "jwtsecret",
        "password",
        "passwd",
        "pass",
        "pwd",
        "passphrase",
        "userpassword",
        "dbpassword",
        "auth",
        "author" + "ization",
        "proxy" + "author" + "ization",
        "credential",
        "credentials",
        "creds",
        "signature",
        "sig",
        "hmac",
        "xamzsig",
        "xgoogsignature",
        "xgoogcredential",
        "cookie",
        "setcookie",
        "session",
        "sessionid",
        "sessid",
        "sid",
        "jsessionid",
        "phpsessid",
        "aspsessionid",
        "aspnetsessionid",
        "cfid",
        "cftoken",
        "connectsid",
        "jwt",
        "bearer",
        "sas",
        "code",
        "authcode",
        "oauthcode",
    }
)

_SECRET_SUFFIXES = (
    "token",
    "secret",
    "password",
    "passwd",
    "passphrase",
    "apikey",
    "accesskey",
    "accesskeyid",
    "secretkey",
    "privatekey",
    "sessionid",
    "sessid",
    "jsessionid",
    "phpsessid",
    "signature",
    "credential",
    "credentials",
    "authkey",
    "signingkey",
    "clientkey",
    "author" + "ization",
    "pwd",
    "cookie",
    "setcookie",
    "bearer",
    "hmac",
)

_DIR_OPEN_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_FILE_OPEN_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_FSYNC_IGNORED_ERRNOS = frozenset(
    code
    for code in (
        errno.EINVAL,
        errno.EROFS,
        getattr(errno, "ENOTSUP", None),
        getattr(errno, "EOPNOTSUPP", None),
    )
    if code is not None
)

_JSON_VALID_ESCAPES = frozenset('"\\/bfnrt')
_JSON_ROOT_VALUE = 0
_JSON_OBJ_START = 1
_JSON_OBJ_KEY = 2
_JSON_OBJ_COLON = 3
_JSON_OBJ_COMMA_OR_END = 4
_JSON_ARR_START = 5
_JSON_ARR_VALUE = 6
_JSON_ARR_COMMA_OR_END = 7
_JSON_DONE = 8
_JSON_WS = frozenset(" \t\r\n")

ProcRunner = Callable[..., subprocess.CompletedProcess[str]]


def _has_unsafe_chars(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            return True
        if code >= 0xAD and unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp"):
            return True
    return False


def _validate_abs_dir_value(value: Any, label: str) -> Path:
    if type(value) is not str:
        raise ValueError(f"{label} must be a str")
    if not value or not value.strip() or value != value.strip() or _has_unsafe_chars(value):
        raise ValueError(f"invalid {label}")
    if not value.startswith("/"):
        raise ValueError(f"{label} must be absolute")
    if ".." in value.split("/"):
        raise ValueError(f"{label} must not contain '..'")
    return Path(value)


def _resolve_home_dir(env: Mapping[str, Any] | None = None) -> Path:
    """Resolve HOME strictly: absent falls back to pwd; present-invalid fails closed."""
    environ = os.environ if env is None else env
    if "HOME" in environ:
        return _validate_abs_dir_value(environ["HOME"], "HOME")
    try:
        pw_dir = pwd.getpwuid(os.getuid()).pw_dir
    except (AttributeError, KeyError, OSError) as exc:
        raise ValueError("cannot determine home directory") from exc
    return _validate_abs_dir_value(pw_dir, "pwd home")


def _default_support_dir() -> Path:
    try:
        return _resolve_home_dir() / "Library" / "Application Support" / "Try Omarchy"
    except ValueError:
        return Path("/nonexistent/Library/Application Support/Try Omarchy")


DEFAULT_SUPPORT_DIR = _default_support_dir()


def _expand_container_path(raw: Any) -> Path | None:
    if type(raw) is not str or not raw.strip() or _has_unsafe_chars(raw):
        return None
    val = raw.strip()
    if ".." in val.split("/"):
        return None
    if val == "~" or val.startswith("~/"):
        try:
            home = _resolve_home_dir()
        except ValueError:
            return None
        candidate = home if val == "~" else home / val[2:]
    elif val.startswith("~"):
        return None
    else:
        candidate = Path(val)
    if not candidate.is_absolute() or ".." in candidate.parts:
        return None
    return candidate


def _validate_bin_path(value: Any, label: str) -> str:
    if type(value) is not str:
        raise ValueError(f"invalid {label}")
    if not value or not value.strip() or value != value.strip() or _has_unsafe_chars(value):
        raise ValueError(f"invalid {label}")
    if not value.startswith("/") or ".." in value.split("/"):
        raise ValueError(f"invalid {label}")
    return value


def _find_executable(name: str, explicit: str | None) -> str | None:
    if explicit is not None:
        return _validate_bin_path(explicit, f"{name} binary")
    if "PATH" not in os.environ:
        return None
    path_env = os.environ["PATH"]
    if type(path_env) is not str or _has_unsafe_chars(path_env):
        return None
    safe_dirs: list[str] = []
    for entry in path_env.split(os.pathsep):
        if not entry or not entry.startswith("/") or ".." in entry.split("/"):
            continue
        safe_dirs.append(entry)
    if not safe_dirs:
        return None
    return shutil.which(name, path=os.pathsep.join(safe_dirs))


def _skip_csi(text: str, pos: int) -> int:
    """Advance past an ECMA-48 CSI sequence body (param + intermediate + final/abort)."""
    n = len(text)
    j = pos
    while j < n and 0x30 <= ord(text[j]) <= 0x3F:
        j += 1
    while j < n and 0x20 <= ord(text[j]) <= 0x2F:
        j += 1
    if j >= n:
        return n
    code = ord(text[j])
    if 0x40 <= code <= 0x7E or code in (0x18, 0x1A):
        return j + 1
    return j


def _skip_control_string(text: str, pos: int, *, allow_bel: bool) -> int:
    """Advance past a multiline OSC/DCS/SOS/PM/APC string terminated by ST (or BEL for OSC)."""
    n = len(text)
    j = pos
    while j < n:
        ch = text[j]
        if ch == "\x1b":
            if j + 1 < n and text[j + 1] == "\\":
                return j + 2
            j += 1
            continue
        if ch == "\x9c":
            return j + 1
        if allow_bel and ch == "\x07":
            return j + 1
        j += 1
    return n


def _strip_ansi_keep_newlines(text: str) -> str:
    """O(N) manual ECMA-48 ANSI and C0/DEL/C1/Cf stripper preserving LF for line-aware scrubbing."""
    if not text or (text.isascii() and text.isprintable()):
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        code = ord(ch)
        if code == 0x1B:
            if i + 1 >= n:
                i += 1
                continue
            nxt = text[i + 1]
            nxt_code = ord(nxt)
            if nxt == "[":
                i = _skip_csi(text, i + 2)
            elif nxt == "]":
                i = _skip_control_string(text, i + 2, allow_bel=True)
            elif nxt in ("P", "X", "^", "_"):
                i = _skip_control_string(text, i + 2, allow_bel=False)
            elif nxt in _ESCAPED_ISO_PREFIXES:
                if i + 2 < n and 0x30 <= ord(text[i + 2]) <= 0x7E:
                    i += 3
                else:
                    i += 1
            elif 0x30 <= nxt_code <= 0x7E and nxt != "/":
                i += 2
            else:
                # Preserves paths/text after lone ESC such as "\x1b/def" -> "/def".
                i += 1
            continue
        if code == 0x9B:
            i = _skip_csi(text, i + 1)
            continue
        if code == 0x9D:
            i = _skip_control_string(text, i + 1, allow_bel=True)
            continue
        if code in (0x90, 0x98, 0x9E, 0x9F):
            i = _skip_control_string(text, i + 1, allow_bel=False)
            continue
        if ch == "\r":
            if i + 1 < n and text[i + 1] == "\n":
                i += 1
            out.append("\n")
            i += 1
            continue
        if ch == "\n":
            out.append("\n")
            i += 1
            continue
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            out.append(" ")
            i += 1
            continue
        if code >= 0xAD:
            cat = unicodedata.category(ch)
            if cat == "Cf":
                i += 1
                continue
            if cat == "Cc":
                out.append(" ")
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _scrub_pem_blocks(text: str) -> str:
    """O(N) PEM block and bare begin-header scrubber using monotonic cached marker positions."""
    if _PEM_BEGIN not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    next_end = text.find(_PEM_END, 0)
    next_begin = text.find(_PEM_BEGIN, 0)
    begin_len = len(_PEM_BEGIN)
    end_len = len(_PEM_END)
    while next_begin != -1:
        if next_begin < pos:
            next_begin = text.find(_PEM_BEGIN, pos)
            if next_begin == -1:
                break
        if next_begin > pos:
            out.append(text[pos:next_begin])
        if next_end != -1 and next_end < next_begin:
            next_end = text.find(_PEM_END, next_begin)
        after_begin = text.find(_PEM_BEGIN, next_begin + begin_len)
        if next_end != -1 and (after_begin == -1 or next_end < after_begin):
            end_line = text.find("\n", next_end + end_len)
            if end_line == -1:
                end_line = n
            close_dashes = text.find("-----", next_end + end_len, end_line)
            block_end = close_dashes + 5 if close_dashes != -1 else end_line
            out.append(_REDACTED)
            pos = block_end
            next_begin = after_begin
        else:
            line_end = text.find("\n", next_begin + begin_len)
            if line_end == -1:
                line_end = n
            if next_end == -1:
                # No end marker anywhere ahead: redact bare header through end of line in O(1),
                # and if the header closed with '-----', also consume contiguous key-body lines.
                end_pos = line_end
                if text.find("-----", next_begin + begin_len, line_end) != -1:
                    scan = line_end
                    while scan < n and text[scan] == "\n":
                        nxt_nl = text.find("\n", scan + 1)
                        if nxt_nl == -1:
                            nxt_nl = n
                        body_line = text[scan + 1 : nxt_nl].strip()
                        if not body_line or " " in body_line or "\t" in body_line:
                            break
                        if not all(
                            _is_ascii_alnum(c) or c in ("+", "/", "=", "_", "-") for c in body_line
                        ):
                            break
                        end_pos = nxt_nl
                        scan = nxt_nl
                out.append(_REDACTED)
                pos = end_pos
                next_begin = after_begin
            else:
                seg_end = line_end if after_begin == -1 or line_end < after_begin else after_begin
                if not out or out[-1] != _REDACTED:
                    out.append(_REDACTED)
                pos = seg_end
                next_begin = after_begin
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _scan_quoted_value(text: str, pos: int, quote: str, escaped: bool, line_end: int) -> int:
    """Scan past a quoted or backslash-escaped-quoted span without crossing line_end."""
    j = pos
    while j < line_end:
        ch = text[j]
        if escaped:
            if ch == "\\" and j + 1 < line_end:
                nxt = text[j + 1]
                if nxt == quote:
                    return j + 2
                if nxt == "\\":
                    j += 2
                    continue
            j += 1
            continue
        if ch == "\\" and j + 1 < line_end:
            j += 2
            continue
        if ch == quote:
            return j + 1
        j += 1
    return line_end


def _scrub_auth_headers(text: str) -> str:
    """O(N) Authorization and Proxy-Authorization header redactor preserving 'Unauthorized: ...'."""
    low = text.lower()
    if _AUTH_HDR_NEEDLE not in low:
        return text
    n = len(text)
    needle_len = len(_AUTH_HDR_NEEDLE)
    out: list[str] = []
    pos = 0
    search_pos = 0
    while True:
        idx = low.find(_AUTH_HDR_NEEDLE, search_pos)
        if idx == -1:
            break
        hdr_start = idx
        if idx >= len(_PROXY_AUTH_PREFIX) and low[idx - len(_PROXY_AUTH_PREFIX) : idx] == _PROXY_AUTH_PREFIX:
            hdr_start = idx - len(_PROXY_AUTH_PREFIX)
        if hdr_start > 0 and text[hdr_start - 1].isalnum():
            search_pos = idx + needle_len
            continue
        j = idx + needle_len
        closed_hdr_quote = False
        if j < n and text[j] in ('"', "'"):
            closed_hdr_quote = True
            j += 1
        elif j + 1 < n and text[j] == "\\" and text[j + 1] in ('"', "'"):
            closed_hdr_quote = True
            j += 2
        while j < n and text[j] in (" ", "\t"):
            j += 1
        if j >= n or text[j] != ":":
            search_pos = idx + needle_len
            continue
        j += 1
        while j < n and text[j] in (" ", "\t"):
            j += 1
        line_end = text.find("\n", j)
        if line_end == -1:
            line_end = n
        if j >= line_end:
            search_pos = j
            continue
        # Detect outer wrapper quote such as curl -H "Authorization: ..." or \"Authorization: ...\".
        outer_quote: str | None = None
        outer_escaped = False
        if not closed_hdr_quote:
            if hdr_start > 0 and text[hdr_start - 1] in ('"', "'"):
                if hdr_start >= 2 and text[hdr_start - 2] == "\\":
                    outer_quote = text[hdr_start - 1]
                    outer_escaped = True
                else:
                    outer_quote = text[hdr_start - 1]
                    outer_escaped = False
        if outer_quote is not None:
            close_end = _scan_quoted_value(text, j, outer_quote, outer_escaped, line_end)
            if outer_escaped and close_end >= 2 and text[close_end - 2 : close_end] == "\\" + outer_quote:
                val_end = close_end - 2
            elif not outer_escaped and close_end > j and text[close_end - 1] == outer_quote:
                val_end = close_end - 1
            else:
                val_end = close_end
            out.append(text[pos:j])
            out.append(_REDACTED)
            pos = val_end
            search_pos = close_end
            continue
        if text[j] in ('"', "'"):
            q = text[j]
            close_end = _scan_quoted_value(text, j + 1, q, False, line_end)
            if close_end > j + 1 and text[close_end - 1] == q:
                out.append(text[pos : j + 1])
                out.append(_REDACTED)
                out.append(q)
                pos = close_end
                search_pos = close_end
                continue
        if j + 1 < line_end and text[j] == "\\" and text[j + 1] in ('"', "'"):
            q = text[j + 1]
            close_end = _scan_quoted_value(text, j + 2, q, True, line_end)
            if close_end >= j + 4 and text[close_end - 2 : close_end] == "\\" + q:
                out.append(text[pos : j + 2])
                out.append(_REDACTED)
                out.append("\\" + q)
                pos = close_end
                search_pos = close_end
                continue
        # Unquoted value (single/short token, Bearer/Basic/custom, Digest/Hawk/AWS4 multi-part): redact to EOL.
        out.append(text[pos:j])
        out.append(_REDACTED)
        pos = line_end
        search_pos = line_end
    if pos == 0:
        return text
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _is_ascii_alpha(ch: str) -> bool:
    code = ord(ch)
    return (0x41 <= code <= 0x5A) or (0x61 <= code <= 0x7A)


def _is_ascii_alnum(ch: str) -> bool:
    code = ord(ch)
    return (0x30 <= code <= 0x39) or (0x41 <= code <= 0x5A) or (0x61 <= code <= 0x7A)


def _is_scheme_cont(ch: str) -> bool:
    return _is_ascii_alnum(ch) or ch in ("+", "-", ".")


def _is_host_start(ch: str) -> bool:
    return _is_ascii_alnum(ch) or ch == "["


def _find_next_scheme(text: str, start: int) -> tuple[int, int]:
    """Return (scheme_start, sep_idx) for the next RFC 3986 `<scheme>://` at or after start."""
    pos = start
    while True:
        sep = text.find("://", pos)
        if sep == -1:
            return -1, -1
        s = sep
        limit = start if start > sep - 32 else sep - 32
        while s > limit and _is_scheme_cont(text[s - 1]):
            s -= 1
        while s < sep and not _is_ascii_alpha(text[s]):
            s += 1
        if s < sep and _is_ascii_alpha(text[s]):
            return s, sep
        pos = sep + 3


_HEX_PAIR_BYTES = {
    f"{hi}{lo}": int(f"{hi}{lo}", 16)
    for hi in "0123456789abcdefABCDEF"
    for lo in "0123456789abcdefABCDEF"
}


def _unquote_once(text: str) -> tuple[str, bool]:
    if "%" not in text:
        return text, False
    n = len(text)
    out: list[str] = []
    pending: bytearray | None = None
    pos = 0
    changed = False
    pair_get = _HEX_PAIR_BYTES.get
    find_pct = text.find
    append = out.append
    while True:
        idx = find_pct("%", pos)
        if idx == -1 or idx + 2 >= n:
            if pending:
                append(pending.decode("utf-8", errors="replace"))
            if not changed:
                return text, False
            append(text[pos:])
            return "".join(out), True
        byte = pair_get(text[idx + 1 : idx + 3])
        if byte is None:
            if pending:
                append(pending.decode("utf-8", errors="replace"))
                pending.clear()
            append(text[pos : idx + 1])
            pos = idx + 1
            continue
        if idx > pos:
            if pending:
                append(pending.decode("utf-8", errors="replace"))
                pending.clear()
            append(text[pos:idx])
        if byte < 0x80:
            if pending:
                append(pending.decode("utf-8", errors="replace"))
                pending.clear()
            append(chr(byte))
        else:
            if pending is None:
                pending = bytearray()
            pending.append(byte)
        changed = True
        pos = idx + 3


def _unquote_bounded(text: str, max_rounds: int) -> tuple[str, int]:
    cur = text
    rounds = 0
    while rounds < max_rounds and "%" in cur:
        nxt, changed = _unquote_once(cur)
        if not changed:
            break
        cur = nxt
        rounds += 1
    return cur, rounds


def _normalize_param_key(key: str, rounds_left: int) -> str:
    candidate = key
    if rounds_left > 0 and "%" in candidate:
        candidate, _ = _unquote_bounded(candidate, rounds_left)
    chars: list[str] = []
    for ch in candidate.lower():
        if _is_ascii_alnum(ch):
            chars.append(ch)
    return "".join(chars)


def _is_secret_key(key: str, rounds_left: int) -> bool:
    norm = _normalize_param_key(key, rounds_left)
    if not norm:
        return False
    if norm in _SECRET_EXACT_KEYS:
        return True
    return norm.endswith(_SECRET_SUFFIXES)


def _is_valid_host_port_slice(seg: str, start: int, end: int) -> bool:
    """True when seg[start:end] is empty, has no ':', or is a valid host:port / [IPv6][:port]."""
    if start >= end or seg.find(":", start, end) == -1:
        return True
    if seg[start] == "[":
        close = seg.find("]", start + 1, end)
        if close <= start + 1 or close - (start + 1) > 45:
            return False
        inner = seg[start + 1 : close]
        if ":" not in inner:
            return False
        try:
            socket.inet_pton(socket.AF_INET6, inner)
        except (OSError, ValueError):
            return False
        if close + 1 == end:
            return True
        if seg[close + 1] != ":":
            return False
        if _PORT_RE.fullmatch(seg, close + 2, end) is None:
            return False
        return int(seg[close + 2 : end]) <= 65535
    match = _HOST_PORT_RE.fullmatch(seg, start, end)
    if match is None:
        return False
    return int(match.group(1)) <= 65535


def _find_last_credential_at(seg: str, start: int, end: int) -> int:
    """Scan [start, end) (stopping before ?/#) for the last credential-bearing '@'."""
    last = -1
    region_start = start
    cached_region = -1
    cached_is_cred = False
    j = start
    find = seg.find
    while True:
        at = find("@", j, end)
        if at == -1:
            break
        if at > start and at + 1 < end and _is_host_start(seg[at + 1]):
            prev = seg[at - 1]
            if prev != "/":
                last = at
                region_start = at + 1
                cached_region = -1
            elif at - 2 >= start and seg[at - 2] == ":" and not (at - 3 >= start and seg[at - 3] == "/"):
                # Handles "usr:/@example.test" while preserving "[::1]:8080/@alice/repo" and "file:///@alice".
                last = at
                region_start = at + 1
                cached_region = -1
            else:
                if cached_region != region_start:
                    auth_end = find("/", region_start, at - 1)
                    if auth_end == -1:
                        auth_end = at - 1
                    cached_is_cred = not _is_valid_host_port_slice(seg, region_start, auth_end)
                    cached_region = region_start
                if cached_is_cred:
                    last = at
                    region_start = at + 1
                    cached_region = -1
        j = at + 1
    return last


def _find_qf_start(seg: str, start: int) -> int:
    q = seg.find("?", start)
    h = seg.find("#", start)
    if q == -1:
        return h
    if h == -1:
        return q
    return q if q < h else h


def _scrub_param_chunk(chunk: str, rounds_left: int) -> tuple[str, bool]:
    """Scrub one `key=val` or bare percent-encoded chunk inside a path-matrix, query, or fragment."""
    eq = chunk.find("=")
    if eq == -1:
        if rounds_left > 0 and "%" in chunk:
            decoded, used = _unquote_bounded(chunk, rounds_left)
            if used > 0 and any(tok in decoded for tok in ("://", "@", "?", "#", ";", "=")):
                scrubbed = _scrub_url_and_bare_secrets(decoded, 0)
                if scrubbed != decoded:
                    return scrubbed, True
        return chunk, False
    key = chunk[:eq]
    val = chunk[eq + 1 :]
    if not val:
        return chunk, False
    if _is_secret_key(key, rounds_left):
        return f"{key}={_REDACTED}", True
    if rounds_left > 0 and "%" in val:
        decoded, used = _unquote_bounded(val, rounds_left)
        if used > 0 and any(tok in decoded for tok in ("://", "@", "?", "#", ";", "=")):
            scrubbed = _scrub_url_and_bare_secrets(decoded, 0)
            if scrubbed != decoded:
                return f"{key}={_REDACTED}", True
    elif any(tok in val for tok in ("://", "@", "?", "#", ";", "=")):
        scrubbed = _scrub_url_and_bare_secrets(val, rounds_left)
        if scrubbed != val:
            return f"{key}={_REDACTED}", True
    return chunk, False


def _scrub_path_matrix_and_qf(seg: str, start: int, rounds_left: int) -> tuple[str, bool]:
    """Scrub `;name=val` matrix params in path and `?`/`#` params in query/fragment in O(N)."""
    n = len(seg)
    if start >= n:
        return "", False
    # Fast path when no parameter delimiters or percent escapes appear after start.
    if (
        ";" not in seg[start:]
        and "?" not in seg[start:]
        and "#" not in seg[start:]
        and "=" not in seg[start:]
        and "%" not in seg[start:]
    ):
        return seg[start:], False
    out: list[str] = []
    changed = False
    pos = start
    in_qf = False
    while pos < n:
        ch = seg[pos]
        if ch in ("?", "#"):
            in_qf = True
            out.append(ch)
            pos += 1
            continue
        if ch == "&" and in_qf:
            out.append(ch)
            pos += 1
            continue
        if ch == ";":
            out.append(ch)
            pos += 1
            end = pos
            while end < n:
                ec = seg[end]
                if ec in (";", "?", "#") or (not in_qf and ec == "/") or (in_qf and ec == "&"):
                    break
                end += 1
            chunk, c_changed = _scrub_param_chunk(seg[pos:end], rounds_left)
            if c_changed:
                changed = True
            out.append(chunk)
            pos = end
            continue
        end = pos
        while end < n:
            ec = seg[end]
            if ec in (";", "?", "#") or (in_qf and ec == "&"):
                break
            end += 1
        chunk_raw = seg[pos:end]
        if in_qf or "=" in chunk_raw or (rounds_left > 0 and "%" in chunk_raw):
            chunk, c_changed = _scrub_param_chunk(chunk_raw, rounds_left)
            if c_changed:
                changed = True
            out.append(chunk)
        else:
            out.append(chunk_raw)
        pos = end
    return "".join(out), changed


def _scrub_url_segment(seg: str, rel_sep: int, rounds_left: int) -> tuple[str, bool]:
    scheme = seg[:rel_sep].lower()
    after_sep = rel_sep + 3
    changed = False
    slash_end = after_sep
    if scheme not in _KNOWN_SCHEMES:
        while slash_end < len(seg) and seg[slash_end] == "/":
            slash_end += 1
    if (
        scheme not in _KNOWN_SCHEMES
        and slash_end < len(seg)
        and seg[slash_end] == "@"
        and (slash_end == after_sep or (slash_end + 1 < len(seg) and _is_host_start(seg[slash_end + 1])))
    ):
        # Handles fake-scheme credential forms such as "usr://@example.test" and "usr:///@example.test".
        auth_start = slash_end + 1
        changed = True
        lead = _REDACTED + "@"
    else:
        lead = seg[:after_sep]
        auth_start = after_sep
    qf_idx = _find_qf_start(seg, auth_start)
    auth_limit = len(seg) if qf_idx == -1 else qf_idx
    last_at = _find_last_credential_at(seg, auth_start, auth_limit)
    if last_at != -1:
        lead = lead + _REDACTED
        rest_start = last_at
        changed = True
    else:
        rest_start = auth_start
    # Preserve host/path segment before the first matrix/query/fragment marker unless it needs scanning.
    tail, tail_changed = _scrub_path_matrix_and_qf(seg, rest_start, rounds_left)
    if tail_changed:
        changed = True
    return lead + tail, changed


def _scrub_bare_segment(seg: str, rounds_left: int) -> tuple[str, bool]:
    if not seg:
        return seg, False
    has_at = "@" in seg
    has_delim = any(ch in seg for ch in (";", "?", "#", "="))
    has_pct = "%" in seg
    if not has_at and not has_delim and not has_pct:
        return seg, False
    if rounds_left > 0 and has_pct and not has_at and not has_delim:
        decoded, used = _unquote_bounded(seg, rounds_left)
        if used > 0 and any(tok in decoded for tok in ("://", "@", "?", "#", ";", "=")):
            scrubbed = _scrub_url_and_bare_secrets(decoded, 0)
            if scrubbed != decoded:
                return scrubbed, True
        return seg, False
    changed = False
    out_prefix = ""
    rest_start = 0
    if has_at:
        qf_idx = _find_qf_start(seg, 0)
        auth_limit = len(seg) if qf_idx == -1 else qf_idx
        last_at = _find_last_credential_at(seg, 0, auth_limit)
        if last_at != -1:
            out_prefix = _REDACTED
            rest_start = last_at
            changed = True
    tail, tail_changed = _scrub_path_matrix_and_qf(seg, rest_start, rounds_left)
    if tail_changed:
        changed = True
    if not changed:
        return seg, False
    return out_prefix + tail, True


def _scrub_url_and_bare_secrets(text: str, rounds_left: int) -> str:
    """O(N) monotonic URL, authority, matrix, query/fragment, and pct-encoded secret scrubber."""
    n = len(text)
    if n == 0:
        return text
    if (
        "://" not in text
        and "@" not in text
        and ";" not in text
        and "?" not in text
        and "#" not in text
        and "=" not in text
        and "%" not in text
    ):
        return text
    out: list[str] = []
    pos = 0
    seg_end = 0
    next_scheme_start, next_scheme_sep = _find_next_scheme(text, 0)
    prev_secret_assign = False
    while pos < n:
        ch = text[pos]
        if ch in _HARD_STOPS:
            if prev_secret_assign and ch in ('"', "'"):
                line_end = text.find("\n", pos + 1)
                if line_end == -1:
                    line_end = n
                close_end = _scan_quoted_value(text, pos + 1, ch, False, line_end)
                if close_end > pos + 1 and text[close_end - 1] == ch:
                    out.append(ch)
                    out.append(_REDACTED)
                    out.append(ch)
                    pos = close_end
                    prev_secret_assign = False
                    continue
            out.append(ch)
            pos += 1
            prev_secret_assign = False
            continue
        if pos >= seg_end:
            seg_end = pos
            while seg_end < n and text[seg_end] not in _HARD_STOPS:
                seg_end += 1
        if next_scheme_start != -1 and next_scheme_start < pos:
            next_scheme_start, next_scheme_sep = _find_next_scheme(text, pos)
        if next_scheme_start == pos and next_scheme_sep < seg_end:
            after_start, after_sep = _find_next_scheme(text, next_scheme_sep + 3)
            if after_start != -1 and after_start < seg_end:
                url_end = after_start - 1 if text[after_start - 1] in (",", ";") else after_start
            else:
                url_end = seg_end
            scrubbed, _ = _scrub_url_segment(text[pos:url_end], next_scheme_sep - pos, rounds_left)
            out.append(scrubbed)
            pos = url_end
            next_scheme_start, next_scheme_sep = after_start, after_sep
            prev_secret_assign = False
            continue
        if next_scheme_start != -1 and next_scheme_start < seg_end:
            prefix_end = next_scheme_start - 1 if text[next_scheme_start - 1] in (",", ";") else next_scheme_start
            if prefix_end == pos:
                out.append(text[pos])
                pos += 1
                prev_secret_assign = False
                continue
            scrubbed, _ = _scrub_bare_segment(text[pos:prefix_end], rounds_left)
            out.append(scrubbed)
            pos = prefix_end
            prev_secret_assign = False
            continue
        raw_seg = text[pos:seg_end]
        if raw_seg.endswith("="):
            eq_key = raw_seg[:-1]
            for sep in ("&", ";", "?", "#"):
                sep_idx = eq_key.rfind(sep)
                if sep_idx != -1:
                    eq_key = eq_key[sep_idx + 1 :]
            prev_secret_assign = _is_secret_key(eq_key, rounds_left)
        else:
            prev_secret_assign = False
        scrubbed, _ = _scrub_bare_segment(raw_seg, rounds_left)
        out.append(scrubbed)
        pos = seg_end
    return "".join(out)


def _strip_controls(text: str) -> str:
    """Strip ECMA-48 ANSI/C0/C1/Cf controls and redact PEM, auth headers, and URL/param secrets."""
    if type(text) is not str:
        raise TypeError("text must be a str")
    stripped = _strip_ansi_keep_newlines(text)
    stripped = _scrub_pem_blocks(stripped)
    stripped = _scrub_auth_headers(stripped)
    stripped = _scrub_url_and_bare_secrets(stripped, MAX_UNQUOTE_ROUNDS)
    return stripped.replace("\n", " ").strip()


def _sanitize(text: str, limit: int = 160) -> str:
    if type(limit) is not int or limit < 1:
        raise ValueError("limit must be a positive int")
    cleaned = _strip_controls(text)
    if len(cleaned) > limit:
        if limit <= 3:
            return cleaned[:limit]
        return cleaned[: limit - 3] + "..."
    return cleaned


def _unbracket_host(host: str) -> str:
    if type(host) is not str:
        raise ValueError("host must be a str")
    if host.startswith("[") and host.endswith("]"):
        return host[1:-1]
    return host


def is_loopback_host(host: str) -> bool:
    """True for localhost or a loopback IPv4/IPv6 literal."""
    if type(host) is not str or _has_unsafe_chars(host):
        return False
    stripped = _unbracket_host(host.strip())
    if not stripped:
        return False
    if stripped.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(stripped).is_loopback
    except ValueError:
        return False


def validate_host(host: str) -> str:
    if type(host) is not str:
        raise ValueError(f"unsafe host ({type(host).__name__})")
    if _has_unsafe_chars(host):
        raise ValueError(f"unsafe host {_sanitize(host, 80)!r}")
    stripped = host.strip()
    if (
        not stripped
        or len(stripped) > MAX_HOST_LEN
        or stripped.startswith("-")
        or "://" in stripped
        or ".." in stripped
        or not _SAFE_HOST_RE.fullmatch(stripped)
    ):
        raise ValueError(f"unsafe host {_sanitize(host, 80)!r}")
    if "[" in stripped or "]" in stripped:
        if not (stripped.startswith("[") and stripped.endswith("]")):
            raise ValueError(f"unsafe host {_sanitize(host, 80)!r}")
        try:
            ipaddress.IPv6Address(stripped[1:-1])
        except ValueError as exc:
            raise ValueError(f"unsafe host {_sanitize(host, 80)!r}") from exc
    return stripped


def validate_port(port: Any) -> int:
    if type(port) is not int or not (1 <= port <= 65535):
        desc = port if type(port) is int and -65536 <= port <= 65536 else type(port).__name__
        raise ValueError(f"port must be an integer between 1 and 65535, got {desc!r}")
    return port


def validate_timeout(timeout: Any) -> float:
    if type(timeout) is not int and type(timeout) is not float:
        raise ValueError(f"timeout must be a number, got {type(timeout).__name__}")
    if type(timeout) is int and (timeout <= 0 or timeout > MAX_TIMEOUT_S):
        raise ValueError(f"timeout must be in (0, {MAX_TIMEOUT_S}]")
    try:
        val = float(timeout)
    except OverflowError as exc:
        raise ValueError(f"timeout must be in (0, {MAX_TIMEOUT_S}]") from exc
    if not math.isfinite(val) or val <= 0.0 or val > MAX_TIMEOUT_S:
        raise ValueError(f"timeout must be in (0, {MAX_TIMEOUT_S}]")
    return val


def validate_ssh_target(target: str) -> str:
    if type(target) is not str:
        raise ValueError(f"unsafe ssh target ({type(target).__name__})")
    if _has_unsafe_chars(target):
        raise ValueError(f"unsafe ssh target {_sanitize(target, 80)!r}")
    stripped = target.strip()
    if (
        not stripped
        or len(stripped) > MAX_HOST_LEN
        or stripped.startswith("-")
        or stripped.startswith("@")
        or stripped.endswith("@")
        or "://" in stripped
        or stripped.count("@") > 1
        or not _SAFE_TARGET_RE.fullmatch(stripped)
    ):
        raise ValueError(f"unsafe ssh target {_sanitize(target, 80)!r}")
    if "@" in stripped:
        user, host_part = stripped.split("@", 1)
        if (
            not user
            or user.startswith("-")
            or not host_part
            or host_part.startswith("-")
            or ".." in host_part
            or not _SAFE_HOST_RE.fullmatch(host_part)
        ):
            raise ValueError(f"unsafe ssh target {_sanitize(target, 80)!r}")
        if "[" in host_part or "]" in host_part:
            validate_host(host_part)
    elif ".." in stripped:
        raise ValueError(f"unsafe ssh target {_sanitize(target, 80)!r}")
    return stripped


def _fsync_dir_fd(cur_fd: int) -> None:
    try:
        os.fsync(cur_fd)
    except OSError as exc:
        if exc.errno not in _FSYNC_IGNORED_ERRNOS:
            raise


def _open_macos_root_alias_fd(root_fd: int, part: str) -> int:
    """Safely traverse macOS root symlinks (/var, /tmp, /etc -> private/<part>) with O_NOFOLLOW."""
    if part not in ("var", "tmp", "etc"):
        raise OSError(errno.ELOOP, "refused symlink")
    alias_st = os.lstat(part, dir_fd=root_fd)
    if not stat.S_ISLNK(alias_st.st_mode) or alias_st.st_uid != 0:
        raise OSError(errno.ELOOP, "refused symlink")
    target = os.readlink(part, dir_fd=root_fd)
    if target not in (f"private/{part}", f"/private/{part}"):
        raise OSError(errno.ELOOP, "refused symlink")
    priv_fd = os.open("private", _DIR_OPEN_FLAGS, dir_fd=root_fd)
    try:
        priv_st = os.fstat(priv_fd)
        if not stat.S_ISDIR(priv_st.st_mode) or priv_st.st_uid != 0 or (priv_st.st_mode & 0o022) != 0:
            raise OSError(errno.EACCES, "unsafe private directory")
        _fsync_dir_fd(priv_fd)
        target_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=priv_fd)
    finally:
        os.close(priv_fd)
    try:
        target_st = os.fstat(target_fd)
        if not stat.S_ISDIR(target_st.st_mode) or target_st.st_uid != 0:
            raise OSError(errno.EACCES, "unsafe alias target")
        mode = stat.S_IMODE(target_st.st_mode)
        writable_bad = (mode & 0o022) != 0
        if writable_bad and not (part == "tmp" and mode == 0o1777):
            raise OSError(errno.EACCES, "unsafe alias target permissions")
        _fsync_dir_fd(target_fd)
        return target_fd
    except OSError:
        os.close(target_fd)
        raise


def _is_symlink_at(dir_fd: int, name: str) -> bool:
    try:
        return stat.S_ISLNK(os.lstat(name, dir_fd=dir_fd).st_mode)
    except OSError:
        return False


def _open_dir_walk(path: Path) -> tuple[int, str | None]:
    """Open an absolute directory by walking components with dir_fd + O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC."""
    if not isinstance(path, Path):
        return -1, "invalid path"
    raw = str(path)
    if not raw or _has_unsafe_chars(raw) or not path.is_absolute():
        return -1, "invalid path"
    parts = path.parts[1:]
    for part in parts:
        if part in ("", ".", "..") or "/" in part or "\x00" in part:
            return -1, "invalid path"
    try:
        cur_fd = os.open("/", _DIR_OPEN_FLAGS)
    except OSError as exc:
        return -1, f"unreadable ({_sanitize(exc.strerror or type(exc).__name__, 80)})"
    try:
        root_st = os.fstat(cur_fd)
        if not stat.S_ISDIR(root_st.st_mode):
            os.close(cur_fd)
            return -1, "not a directory"
        _fsync_dir_fd(cur_fd)
    except OSError as exc:
        os.close(cur_fd)
        return -1, f"unreadable ({_sanitize(exc.strerror or type(exc).__name__, 80)})"
    for idx, part in enumerate(parts):
        try:
            next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
        except FileNotFoundError:
            os.close(cur_fd)
            return -1, None
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                is_sym = exc.errno == errno.ELOOP or _is_symlink_at(cur_fd, part)
                if is_sym and idx == 0 and sys.platform == "darwin" and part in ("var", "tmp", "etc"):
                    try:
                        next_fd = _open_macos_root_alias_fd(cur_fd, part)
                    except OSError:
                        os.close(cur_fd)
                        return -1, "refused symlink"
                elif is_sym:
                    os.close(cur_fd)
                    return -1, "refused symlink"
                else:
                    os.close(cur_fd)
                    return -1, "not a directory"
            else:
                os.close(cur_fd)
                return -1, f"unreadable ({_sanitize(exc.strerror or type(exc).__name__, 80)})"
        os.close(cur_fd)
        cur_fd = next_fd
        try:
            st = os.fstat(cur_fd)
            if not stat.S_ISDIR(st.st_mode):
                os.close(cur_fd)
                return -1, "not a directory"
            _fsync_dir_fd(cur_fd)
        except OSError as exc:
            os.close(cur_fd)
            return -1, f"unreadable ({_sanitize(exc.strerror or type(exc).__name__, 80)})"
    return cur_fd, None


def _open_subdir_at(parent_fd: int, name: str) -> tuple[int, str | None]:
    if type(name) is not str or not name or name in (".", "..") or "/" in name or _has_unsafe_chars(name):
        return -1, "invalid path"
    try:
        sub_fd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=parent_fd)
    except FileNotFoundError:
        return -1, None
    except OSError as exc:
        if exc.errno == errno.ELOOP or (exc.errno == errno.ENOTDIR and _is_symlink_at(parent_fd, name)):
            return -1, "refused symlink"
        if exc.errno == errno.ENOTDIR:
            return -1, "not a directory"
        return -1, f"unreadable ({_sanitize(exc.strerror or type(exc).__name__, 80)})"
    try:
        st = os.fstat(sub_fd)
        if not stat.S_ISDIR(st.st_mode):
            os.close(sub_fd)
            return -1, "not a directory"
        _fsync_dir_fd(sub_fd)
    except OSError as exc:
        os.close(sub_fd)
        return -1, f"unreadable ({_sanitize(exc.strerror or type(exc).__name__, 80)})"
    return sub_fd, None


def _is_non_symlink_dir(path: Path) -> bool:
    fd, _err = _open_dir_walk(path)
    if fd < 0:
        return False
    os.close(fd)
    return True


def _validate_json_string(text: str, start: int, escapes_used: int) -> tuple[int, int]:
    """Validate one RFC 8259 string literal starting at opening quote; return (end_idx, escapes_used)."""
    n = len(text)
    j = start + 1
    while j < n:
        ch = text[j]
        code = ord(ch)
        if ch == '"':
            return j + 1, escapes_used
        if code < 0x20 or 0xD800 <= code <= 0xDFFF:
            raise ValueError("invalid character in JSON string")
        if ch == "\\":
            escapes_used += 1
            if escapes_used > MAX_JSON_ESCAPES:
                raise ValueError("JSON escape limit exceeded")
            j += 1
            if j >= n:
                raise ValueError("unterminated JSON escape")
            esc = text[j]
            if esc in _JSON_VALID_ESCAPES:
                j += 1
                continue
            if esc != "u":
                raise ValueError("invalid JSON escape")
            if j + 4 >= n:
                raise ValueError("truncated JSON unicode escape")
            hex_part = text[j + 1 : j + 5]
            for hc in hex_part:
                if hc not in _HEX_CHARS:
                    raise ValueError("invalid JSON unicode escape")
            cp = int(hex_part, 16)
            j += 5
            if 0xDC00 <= cp <= 0xDFFF:
                raise ValueError("lone JSON low surrogate")
            if 0xD800 <= cp <= 0xDBFF:
                if j + 5 >= n or text[j] != "\\" or text[j + 1] != "u":
                    raise ValueError("lone JSON high surrogate")
                escapes_used += 1
                if escapes_used > MAX_JSON_ESCAPES:
                    raise ValueError("JSON escape limit exceeded")
                low_hex = text[j + 2 : j + 6]
                for hc in low_hex:
                    if hc not in _HEX_CHARS:
                        raise ValueError("invalid JSON unicode escape")
                low_cp = int(low_hex, 16)
                if not (0xDC00 <= low_cp <= 0xDFFF):
                    raise ValueError("lone JSON high surrogate")
                j += 6
            continue
        j += 1
    raise ValueError("unterminated JSON string")


def _validate_json_number(text: str, start: int) -> int:
    """Validate one RFC 8259 number literal starting at start; enforce digit cap."""
    n = len(text)
    j = start
    digits = 0
    if text[j] == "-":
        j += 1
        if j >= n:
            raise ValueError("invalid JSON number")
    if text[j] == "0":
        j += 1
        digits += 1
        if j < n and "0" <= text[j] <= "9":
            raise ValueError("leading zero in JSON number")
    elif "1" <= text[j] <= "9":
        while j < n and "0" <= text[j] <= "9":
            j += 1
            digits += 1
            if digits > MAX_JSON_NUMBER_DIGITS:
                raise ValueError("JSON number digit limit exceeded")
    else:
        raise ValueError("invalid JSON number")
    if j < n and text[j] == ".":
        j += 1
        frac_digits = 0
        while j < n and "0" <= text[j] <= "9":
            j += 1
            frac_digits += 1
            digits += 1
            if digits > MAX_JSON_NUMBER_DIGITS:
                raise ValueError("JSON number digit limit exceeded")
        if frac_digits == 0:
            raise ValueError("invalid JSON fraction")
    if j < n and text[j] in ("e", "E"):
        j += 1
        if j < n and text[j] in ("+", "-"):
            j += 1
        exp_digits = 0
        while j < n and "0" <= text[j] <= "9":
            j += 1
            exp_digits += 1
            digits += 1
            if digits > MAX_JSON_NUMBER_DIGITS:
                raise ValueError("JSON number digit limit exceeded")
        if exp_digits == 0:
            raise ValueError("invalid JSON exponent")
    return j


def _validate_json_text(text: str) -> None:
    """O(N) non-recursive RFC 8259 pre-parse gate enforcing size, depth, nodes, digits, escapes, and surrogates."""
    n = len(text)
    if n > MAX_SETTINGS_BYTES:
        raise ValueError(f"exceeds {MAX_SETTINGS_BYTES} byte limit")
    stack: list[int] = [_JSON_ROOT_VALUE]
    nodes = 0
    escapes = 0
    i = 0
    while i < n:
        ch = text[i]
        if ch in _JSON_WS:
            i += 1
            continue
        state = stack[-1]
        if state == _JSON_DONE:
            raise ValueError("trailing JSON data")
        if state == _JSON_OBJ_START:
            if ch == "}":
                stack.pop()
                i += 1
                continue
            if ch != '"':
                raise ValueError("expected JSON object key")
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError("JSON node limit exceeded")
            i, escapes = _validate_json_string(text, i, escapes)
            stack[-1] = _JSON_OBJ_COLON
            continue
        if state == _JSON_OBJ_KEY:
            if ch != '"':
                raise ValueError("expected JSON object key")
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError("JSON node limit exceeded")
            i, escapes = _validate_json_string(text, i, escapes)
            stack[-1] = _JSON_OBJ_COLON
            continue
        if state == _JSON_OBJ_COLON:
            if ch != ":":
                raise ValueError("expected ':'")
            stack[-1] = _JSON_OBJ_COMMA_OR_END
            stack.append(_JSON_ROOT_VALUE)
            i += 1
            continue
        if state == _JSON_OBJ_COMMA_OR_END:
            if ch == ",":
                stack[-1] = _JSON_OBJ_KEY
                i += 1
                continue
            if ch == "}":
                stack.pop()
                i += 1
                continue
            raise ValueError("expected ',' or '}'")
        if state == _JSON_ARR_START:
            if ch == "]":
                stack.pop()
                i += 1
                continue
            stack[-1] = _JSON_ARR_COMMA_OR_END
            stack.append(_JSON_ROOT_VALUE)
            continue
        if state == _JSON_ARR_COMMA_OR_END:
            if ch == ",":
                stack[-1] = _JSON_ARR_VALUE
                i += 1
                continue
            if ch == "]":
                stack.pop()
                i += 1
                continue
            raise ValueError("expected ',' or ']'")
        if state == _JSON_ARR_VALUE:
            stack[-1] = _JSON_ARR_COMMA_OR_END
            stack.append(_JSON_ROOT_VALUE)
            continue
        # state == _JSON_ROOT_VALUE
        nodes += 1
        if nodes > MAX_JSON_NODES:
            raise ValueError("JSON node limit exceeded")
        if ch == "{":
            stack.pop()
            if not stack:
                stack.append(_JSON_DONE)
            stack.append(_JSON_OBJ_START)
            if len(stack) - 1 > MAX_JSON_DEPTH:
                raise ValueError("JSON depth limit exceeded")
            i += 1
            continue
        if ch == "[":
            stack.pop()
            if not stack:
                stack.append(_JSON_DONE)
            stack.append(_JSON_ARR_START)
            if len(stack) - 1 > MAX_JSON_DEPTH:
                raise ValueError("JSON depth limit exceeded")
            i += 1
            continue
        if ch == '"':
            i, escapes = _validate_json_string(text, i, escapes)
            stack.pop()
            if not stack:
                stack.append(_JSON_DONE)
            continue
        if ch == "-" or "0" <= ch <= "9":
            i = _validate_json_number(text, i)
            stack.pop()
            if not stack:
                stack.append(_JSON_DONE)
            continue
        if ch == "t" and text[i : i + 4] == "true":
            i += 4
            stack.pop()
            if not stack:
                stack.append(_JSON_DONE)
            continue
        if ch == "f" and text[i : i + 5] == "false":
            i += 5
            stack.pop()
            if not stack:
                stack.append(_JSON_DONE)
            continue
        if ch == "n" and text[i : i + 4] == "null":
            i += 4
            stack.pop()
            if not stack:
                stack.append(_JSON_DONE)
            continue
        raise ValueError("invalid JSON token")
    if stack != [_JSON_DONE]:
        raise ValueError("incomplete JSON document")


def _no_dup_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = val
    return obj


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"forbidden JSON constant {_sanitize(token, 32)!r}")


def _parse_json_float(raw: str) -> float:
    val = float(raw)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON float")
    return val


def _parse_json_int(raw: str) -> int:
    digits = len(raw) - 1 if raw.startswith("-") else len(raw)
    if digits > MAX_JSON_NUMBER_DIGITS:
        raise ValueError("JSON integer exceeds digit limit")
    return int(raw)


def _read_regular_json_from_dirfd(dir_fd: int, filename: str) -> tuple[dict[str, Any] | None, str | None, bool]:
    """Read and strictly validate a JSON object file relative to dir_fd. Returns (data, err, found)."""
    if type(filename) is not str or not filename or filename in (".", "..") or "/" in filename or _has_unsafe_chars(filename):
        return None, "invalid filename", True
    try:
        fd = os.open(filename, _FILE_OPEN_FLAGS, dir_fd=dir_fd)
    except FileNotFoundError:
        return None, None, False
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return None, "refused symlink", True
        return None, f"unreadable ({_sanitize(exc.strerror or type(exc).__name__, 80)})", True

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "refused non-regular file", True
        if st.st_size > MAX_SETTINGS_BYTES:
            return None, f"exceeds {MAX_SETTINGS_BYTES} byte limit", True
        with os.fdopen(fd, "rb") as fh:
            fd = -1  # ownership transferred to fh
            raw = fh.read(MAX_SETTINGS_BYTES + 1)
    except OSError as exc:
        return None, f"unreadable ({_sanitize(exc.strerror or type(exc).__name__, 80)})", True
    finally:
        if fd >= 0:
            os.close(fd)

    if len(raw) > MAX_SETTINGS_BYTES:
        return None, f"exceeds {MAX_SETTINGS_BYTES} byte limit", True
    try:
        text = raw.decode("utf-8", errors="strict")
        _validate_json_text(text)
        data = json.loads(
            text,
            strict=True,
            object_pairs_hook=_no_dup_object_pairs,
            parse_constant=_reject_json_constant,
            parse_float=_parse_json_float,
            parse_int=_parse_json_int,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        reason = _sanitize(str(exc), 80) if str(exc) else type(exc).__name__
        return None, f"invalid JSON ({reason})", True
    if type(data) is not dict:
        return None, "expected JSON object", True
    return data, None, True


def _read_regular_json(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    """Walk parent dirs with dir_fd + O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC, pre-parse validate, and load JSON."""
    if not isinstance(path, Path):
        return None, "invalid path"
    if not path.name or path.name in (".", ".."):
        return None, "invalid path"
    parent_fd, parent_err = _open_dir_walk(path.parent)
    if parent_fd < 0:
        return None, parent_err
    try:
        data, err, _found = _read_regular_json_from_dirfd(parent_fd, path.name)
        return data, err
    finally:
        os.close(parent_fd)


def _extract_ssh_forward_port(settings_obj: dict[str, Any]) -> int | None:
    """Read a TCP SSH port forward (guest 22) from Try Omarchy settings.json.

    Supports Try Omarchy's persisted `portForwardingPreferences` v1 payload
    (`{"schemaVersion": 1, "mappings": [{"hostPort": ..., "guestPort": 22, "protocol": "tcp"}]}`)
    as well as legacy/synthetic direct-array keys (`portForwards`, `port_forwards`, `forwards`).
    """
    if type(settings_obj) is not dict:
        return None
    body = settings_obj.get("settings")
    if type(body) is not dict:
        body = settings_obj

    mapping_lists: list[list[Any]] = []
    pf_prefs = body.get("portForwardingPreferences")
    if type(pf_prefs) is dict:
        schema_ver = pf_prefs.get("schemaVersion")
        if type(schema_ver) is int and schema_ver == 1:
            mappings = pf_prefs.get("mappings")
            if type(mappings) is list:
                mapping_lists.append(mappings)

    for key in ("portForwards", "port_forwards", "forwards"):
        items = body.get(key)
        if type(items) is list:
            mapping_lists.append(items)

    for items in mapping_lists:
        for entry in items:
            if type(entry) is not dict:
                continue
            if "protocol" in entry:
                proto = entry.get("protocol")
            elif "proto" in entry:
                proto = entry.get("proto")
            else:
                proto = None
            if proto is not None:
                if type(proto) is not str:
                    continue
                if proto.strip() and proto.strip().lower() != "tcp":
                    continue
            if "guestPort" in entry:
                guest = entry.get("guestPort")
            elif "guest_port" in entry:
                guest = entry.get("guest_port")
            else:
                guest = entry.get("guest")
            if "hostPort" in entry:
                host = entry.get("hostPort")
            elif "host_port" in entry:
                host = entry.get("host_port")
            else:
                host = entry.get("host")
            if "enabled" in entry and entry.get("enabled") is not True:
                continue
            if type(guest) is int and guest == 22 and type(host) is int and 1 <= host <= 65535:
                return host
    return None


def _extract_network_mode(settings_obj: dict[str, Any]) -> str | None:
    """Read network mode from `networkPreferences` (v1) or direct `networkMode`/`network`."""
    if type(settings_obj) is not dict:
        return None
    body = settings_obj.get("settings")
    if type(body) is not dict:
        body = settings_obj
    net_prefs = body.get("networkPreferences")
    if type(net_prefs) is dict:
        ver = net_prefs.get("version")
        if type(ver) is int and ver == 1:
            prefs = net_prefs.get("preferences")
            if type(prefs) is dict:
                mode = prefs.get("mode")
                if type(mode) is str and mode.strip():
                    return _sanitize(mode, 32)
    net = body.get("networkMode", body.get("network"))
    if type(net) is str and net.strip():
        return _sanitize(net, 32)
    return None


def inspect_settings(support_dir: Path = DEFAULT_SUPPORT_DIR) -> dict[str, Any]:
    """Read-only inspection of Try Omarchy's storage-location.json and settings.json."""
    notes: list[str] = []
    info: dict[str, Any] = {
        "support_dir_present": False,
        "storage_dir": None,
        "ssh_forward_port": None,
        "network_mode": None,
        "note": None,
    }
    if support_dir is DEFAULT_SUPPORT_DIR:
        try:
            _resolve_home_dir()
        except ValueError as exc:
            info["note"] = f"support_dir: {_sanitize(str(exc), 80)}"
            return info

    support_fd, support_err = _open_dir_walk(support_dir)
    if support_fd < 0:
        if support_err:
            info["note"] = f"support_dir: {support_err}"
        return info

    info["support_dir_present"] = True
    storage_dir: Path | None = None
    storage_fd = -1
    try:
        loc_data, loc_err, _loc_found = _read_regular_json_from_dirfd(support_fd, "storage-location.json")
        if loc_err:
            notes.append(f"storage-location.json: {loc_err}")
        elif type(loc_data) is dict:
            inner = loc_data.get("settings") if type(loc_data.get("settings")) is dict else loc_data
            prefs = inner.get("storageLocationPreferences")
            if type(prefs) is dict:
                schema_ver = prefs.get("schemaVersion")
                if type(schema_ver) is int and schema_ver == 1:
                    val = prefs.get("containerPath")
                    if type(val) is str and val.strip():
                        candidate = _expand_container_path(val)
                        if candidate is not None:
                            storage_dir = candidate
                        else:
                            notes.append("storage-location.json: ignored invalid storage path")
            if storage_dir is None:
                for key in ("containerPath", "storageRoot", "storage_root", "path", "folder"):
                    val = inner.get(key)
                    if type(val) is str and val.strip():
                        candidate = _expand_container_path(val)
                        if candidate is not None:
                            storage_dir = candidate
                        else:
                            notes.append("storage-location.json: ignored invalid storage path")
                        break

        if storage_dir is None:
            for sub in ("VM", "vm"):
                cand_fd, _sub_err = _open_subdir_at(support_fd, sub)
                if cand_fd >= 0:
                    storage_dir = support_dir / sub
                    storage_fd = cand_fd
                    break
            if storage_dir is None:
                storage_dir = support_dir
                storage_fd = support_fd
                support_fd = -1
        else:
            opened_fd, storage_err = _open_dir_walk(storage_dir)
            if opened_fd < 0:
                if storage_err == "refused symlink" or storage_err is not None:
                    notes.append(f"storage_dir: {storage_err}")
                    info["note"] = "; ".join(notes)
                    return info
                info["storage_dir"] = _sanitize(str(storage_dir), 256)
                info["note"] = "; ".join(notes) if notes else None
                return info
            storage_fd = opened_fd

        settings_data, settings_err, found = _read_regular_json_from_dirfd(storage_fd, "settings.json")
        # Try Omarchy stores settings.json in <storage>/v1/settings.json (v1.5+),
        # <storage>/VM/v1/settings.json, <storage>/VM/settings.json, or <storage>/settings.json.
        if not found:
            for rel_parts in (("v1",), ("VM", "v1"), ("VM",)):
                cur_fd = -1
                parent_fd = storage_fd
                cur_path = storage_dir
                ok = True
                for part in rel_parts:
                    next_fd, _sub_err = _open_subdir_at(parent_fd, part)
                    if parent_fd != storage_fd:
                        os.close(parent_fd)
                    if next_fd < 0:
                        ok = False
                        cur_fd = -1
                        break
                    cur_fd = next_fd
                    parent_fd = cur_fd
                    cur_path = cur_path / part
                if ok and cur_fd >= 0:
                    cand_data, cand_err, cand_found = _read_regular_json_from_dirfd(cur_fd, "settings.json")
                    if cand_found:
                        os.close(storage_fd)
                        storage_fd = cur_fd
                        storage_dir = cur_path
                        settings_data, settings_err, found = cand_data, cand_err, True
                        break
                    os.close(cur_fd)

        info["storage_dir"] = _sanitize(str(storage_dir), 256)
        if settings_err:
            notes.append(f"settings.json: {settings_err}")
        elif type(settings_data) is dict:
            info["ssh_forward_port"] = _extract_ssh_forward_port(settings_data)
            info["network_mode"] = _extract_network_mode(settings_data)
        info["note"] = "; ".join(notes) if notes else None
        return info
    finally:
        if storage_fd >= 0:
            os.close(storage_fd)
        if support_fd >= 0:
            os.close(support_fd)


def _kill_and_reap(proc: subprocess.Popen[bytes]) -> None:
    """Kill the subprocess process group (falling back to proc.kill) and reap it."""
    if proc.returncode is None:
        if hasattr(os, "killpg"):
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass
        else:
            try:
                proc.kill()
            except OSError:
                pass
    try:
        proc.wait(timeout=2.0)
    except (subprocess.TimeoutExpired, OSError):
        pass


def _run_bounded_command(
    argv: Sequence[str],
    *,
    timeout: float,
    max_bytes: int = MAX_SUBPROCESS_BYTES,
) -> subprocess.CompletedProcess[str]:
    """Run argv via Popen with combined byte cap, deadline, process-group kill, and reap."""
    safe_timeout = validate_timeout(timeout)
    if type(max_bytes) is not int or max_bytes < 1:
        raise ValueError("max_bytes must be a positive int")
    proc = subprocess.Popen(
        list(argv),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        close_fds=True,
    )
    stdout_pipe = proc.stdout
    stderr_pipe = proc.stderr
    if stdout_pipe is None or stderr_pipe is None:
        _kill_and_reap(proc)
        if stdout_pipe is not None:
            stdout_pipe.close()
        if stderr_pipe is not None:
            stderr_pipe.close()
        raise OSError("subprocess pipes unavailable")

    sel = selectors.DefaultSelector()
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    total_bytes = 0
    try:
        for pipe, bucket in ((stdout_pipe, out_chunks), (stderr_pipe, err_chunks)):
            fd = pipe.fileno()
            os.set_blocking(fd, False)
            sel.register(fd, selectors.EVENT_READ, data=(pipe, bucket))
        deadline = time.monotonic() + safe_timeout
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                _kill_and_reap(proc)
                raise subprocess.TimeoutExpired(list(argv), safe_timeout)
            events = sel.select(timeout=remaining)
            if not events:
                _kill_and_reap(proc)
                raise subprocess.TimeoutExpired(list(argv), safe_timeout)
            for key, _mask in events:
                pipe, bucket = key.data
                chunk_limit = min(65_536, max_bytes - total_bytes + 1)
                try:
                    chunk = os.read(key.fd, chunk_limit)
                except BlockingIOError:
                    continue
                except OSError:
                    sel.unregister(key.fd)
                    continue
                if not chunk:
                    sel.unregister(key.fd)
                    continue
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    _kill_and_reap(proc)
                    raise ValueError(f"subprocess output exceeded {max_bytes} byte limit")
                bucket.append(chunk)
        remaining = max(0.0, deadline - time.monotonic())
        try:
            returncode = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            _kill_and_reap(proc)
            raise
    except BaseException:
        if proc.returncode is None:
            _kill_and_reap(proc)
        raise
    finally:
        sel.close()
        stdout_pipe.close()
        stderr_pipe.close()

    return subprocess.CompletedProcess(
        args=list(argv),
        returncode=returncode,
        stdout=b"".join(out_chunks).decode("utf-8", errors="replace"),
        stderr=b"".join(err_chunks).decode("utf-8", errors="replace"),
    )


def _exec_command(
    argv: Sequence[str],
    *,
    timeout: float,
    runner: ProcRunner,
) -> subprocess.CompletedProcess[str]:
    safe_timeout = validate_timeout(timeout)
    if runner is subprocess.run:
        return _run_bounded_command(argv, timeout=safe_timeout)
    res = runner(
        list(argv),
        capture_output=True,
        text=True,
        check=False,
        timeout=safe_timeout,
        stdin=subprocess.DEVNULL,
    )
    stdout = res.stdout if type(res.stdout) is str else ""
    stderr = res.stderr if type(res.stderr) is str else ""
    if len(stdout.encode("utf-8", errors="replace")) + len(stderr.encode("utf-8", errors="replace")) > MAX_SUBPROCESS_BYTES:
        raise ValueError(f"subprocess output exceeded {MAX_SUBPROCESS_BYTES} byte limit")
    returncode = res.returncode if type(res.returncode) is int else 1
    return subprocess.CompletedProcess(args=list(argv), returncode=returncode, stdout=stdout, stderr=stderr)


def parse_ps_output(stdout: str, app_name: str = "Try Omarchy.app") -> dict[str, Any]:
    """Classify Try Omarchy launcher vs running QEMU VM processes from `ps -axo pid=,comm=` (macOS).

    Try Omarchy bundles its patched QEMU runtime at `Contents/Resources/runtime/bin/Try Omarchy`
    (also matches `qemu-system*` under the app bundle) and its launcher at `Contents/MacOS/omarchy-vm-helper`.
    """
    if type(stdout) is not str:
        raise ValueError("ps stdout must be a str")
    if type(app_name) is not str or not app_name or "/" in app_name or app_name in (".", "..") or _has_unsafe_chars(app_name):
        raise ValueError("invalid app_name")
    vm_pids: list[int] = []
    helper_pids: list[int] = []
    app_marker = f"/{app_name}/Contents/"
    for raw_line in stdout.split("\n"):
        line = raw_line.rstrip("\r").strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) < 2 or not parts[0].isascii() or not parts[0].isdigit() or len(parts[0]) > 10:
            continue
        pid = int(parts[0])
        if pid < 1 or pid > MAX_PID:
            continue
        comm_path = parts[1].strip()
        if not comm_path.startswith("/") or _has_unsafe_chars(comm_path) or app_marker not in comm_path:
            continue
        if ".." in comm_path.split("/"):
            continue
        idx = comm_path.find(app_marker)
        tail = comm_path[idx + len(app_marker) :].strip()
        if not tail:
            continue
        exe_name = Path(tail).name
        if tail == "Resources/runtime/bin/Try Omarchy" or "qemu-system" in exe_name:
            vm_pids.append(pid)
        elif exe_name == "omarchy-vm-helper":
            helper_pids.append(pid)
    return {
        "vm_running": bool(vm_pids),
        "launcher_running": bool(helper_pids),
        "vm_pids": vm_pids,
        "helper_pids": helper_pids,
        "note": None,
    }


def detect_vm_processes(
    *,
    app_name: str = "Try Omarchy.app",
    platform_name: str | None = None,
    runner: ProcRunner = subprocess.run,
    ps_bin: str | None = None,
    timeout: float = 3.0,
) -> dict[str, Any]:
    """Inspect local process table on macOS via `ps -axo pid=,comm=` (full exec path, no args)."""
    safe_timeout = validate_timeout(timeout)
    if platform_name is not None and (type(platform_name) is not str or _has_unsafe_chars(platform_name)):
        raise ValueError("invalid platform_name")
    plat = (platform_name if platform_name is not None else sys.platform).lower()
    if plat != "darwin":
        return {
            "vm_running": False,
            "launcher_running": False,
            "vm_pids": [],
            "helper_pids": [],
            "note": f"not macOS ({_sanitize(plat, 32)})",
        }
    try:
        exe = _find_executable("ps", ps_bin) or "/bin/ps"
    except ValueError as exc:
        return {
            "vm_running": False,
            "launcher_running": False,
            "vm_pids": [],
            "helper_pids": [],
            "note": f"ps failed: {_sanitize(str(exc))}",
        }
    try:
        res = _exec_command([exe, "-axo", "pid=,comm="], timeout=safe_timeout, runner=runner)
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        return {
            "vm_running": False,
            "launcher_running": False,
            "vm_pids": [],
            "helper_pids": [],
            "note": f"ps failed: {_sanitize(str(exc))}",
        }
    if res.returncode != 0:
        return {
            "vm_running": False,
            "launcher_running": False,
            "vm_pids": [],
            "helper_pids": [],
            "note": f"ps exited {res.returncode}",
        }
    return parse_ps_output(res.stdout, app_name=app_name)


def resolve_ssh_target_config(
    target: str,
    *,
    timeout: float = DEFAULT_TIMEOUT_S,
    runner: ProcRunner = subprocess.run,
    ssh_bin: str | None = None,
) -> tuple[str | None, int | None, str | None]:
    """Resolve effective `(hostname, port, err)` for an SSH target via read-only `ssh -G`."""
    safe_target = validate_ssh_target(target)
    safe_timeout = validate_timeout(timeout)
    try:
        _resolve_home_dir()
    except ValueError as exc:
        return None, None, _sanitize(str(exc))
    try:
        exe = _find_executable("ssh", ssh_bin)
    except ValueError as exc:
        return None, None, _sanitize(str(exc))
    if not exe:
        return None, None, "ssh not found on PATH"
    try:
        res = _exec_command([exe, "-G", "--", safe_target], timeout=max(safe_timeout, 3.0), runner=runner)
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        return None, None, f"ssh -G failed: {_sanitize(str(exc))}"
    if res.returncode != 0:
        return None, None, f"ssh -G exited {res.returncode}"
    resolved_host: str | None = None
    resolved_port: int | None = None
    for raw_line in res.stdout.split("\n"):
        line = raw_line.rstrip("\r").strip()
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        key, val = parts[0].lower(), parts[1].strip()
        if key == "hostname" and resolved_host is None:
            if _has_unsafe_chars(val):
                return None, None, "ssh -G returned unsafe hostname"
            resolved_host = val
        elif key == "port" and resolved_port is None and val.isascii() and val.isdigit() and len(val) <= 5:
            p = int(val)
            if 1 <= p <= 65535:
                resolved_port = p
    return resolved_host, resolved_port, None


def probe_tcp(host: str, port: int, timeout: float = DEFAULT_TIMEOUT_S) -> tuple[bool, str]:
    """Attempt a bounded TCP connect to verify the forwarded SSH port is listening."""
    safe_host = validate_host(host)
    safe_port = validate_port(port)
    safe_timeout = validate_timeout(timeout)
    connect_host = _unbracket_host(safe_host)
    try:
        with socket.create_connection((connect_host, safe_port), timeout=safe_timeout):
            return True, "ok"
    except OSError as exc:
        return False, _sanitize(exc.strerror or type(exc).__name__)


def probe_ssh(
    *,
    host: str,
    port: int,
    target: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_S,
    runner: ProcRunner = subprocess.run,
    ssh_bin: str | None = None,
) -> dict[str, Any]:
    """Run hardened read-only SSH readiness check (`BatchMode=yes`, `StrictHostKeyChecking=yes`, no forwarding/mux)."""
    safe_host = _unbracket_host(validate_host(host))
    safe_port = validate_port(port)
    safe_timeout = validate_timeout(timeout)
    try:
        _resolve_home_dir()
    except ValueError as exc:
        return {"checked": True, "ok": False, "status": "env-error", "detail": _sanitize(str(exc))}
    try:
        exe = _find_executable("ssh", ssh_bin)
    except ValueError as exc:
        return {"checked": True, "ok": False, "status": "exec-error", "detail": _sanitize(str(exc))}
    if not exe:
        return {"checked": True, "ok": False, "status": "ssh-missing", "detail": "ssh not found on PATH"}
    connect_timeout = max(1, int(math.ceil(safe_timeout)))
    argv = [
        exe,
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        f"ConnectTimeout={connect_timeout}",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "NumberOfPasswordPrompts=0",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ForwardX11=no",
        "-o",
        "PermitLocalCommand=no",
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPath=none",
        "-p",
        str(safe_port),
    ]
    if target is not None:
        safe_target = validate_ssh_target(target)
        argv.extend(["--", safe_target, "true"])
    else:
        argv.extend(["--", safe_host, "true"])
    try:
        res = _exec_command(argv, timeout=connect_timeout + 3.0, runner=runner)
    except subprocess.TimeoutExpired:
        return {"checked": True, "ok": False, "status": "timeout", "detail": "ssh timed out"}
    except (OSError, ValueError) as exc:
        return {"checked": True, "ok": False, "status": "exec-error", "detail": _sanitize(str(exc))}

    if res.returncode == 0:
        return {"checked": True, "ok": True, "status": "ok", "detail": "ssh ready"}
    raw_err = res.stderr if res.stderr.strip() else res.stdout
    full_err = _strip_controls(raw_err)
    low = full_err.lower()
    if "host key verification failed" in low or "remote host identification has changed" in low:
        status = "host-key-unknown"
    elif "permission denied" in low:
        status = "auth-failed"
    else:
        status = "ssh-failed"
    return {
        "checked": True,
        "ok": False,
        "status": status,
        "detail": _sanitize(full_err) or f"ssh exited {res.returncode}",
    }


def probe_status(
    *,
    app_path: Path = DEFAULT_APP_PATH,
    support_dir: Path = DEFAULT_SUPPORT_DIR,
    host: str | None = None,
    port: int | None = None,
    timeout: float = DEFAULT_TIMEOUT_S,
    allow_non_loopback: bool = False,
    ssh_check: bool = False,
    ssh_target: str | None = None,
    platform_name: str | None = None,
    runner: ProcRunner = subprocess.run,
    ps_bin: str | None = None,
    ssh_bin: str | None = None,
    tcp_probe: Callable[[str, int, float], tuple[bool, str]] = probe_tcp,
) -> dict[str, Any]:
    """Return a structured read-only readiness snapshot for Try Omarchy."""
    timeout = validate_timeout(timeout)
    if type(allow_non_loopback) is not bool:
        raise ValueError("allow_non_loopback must be a bool")
    if type(ssh_check) is not bool:
        raise ValueError("ssh_check must be a bool")
    if platform_name is not None and (type(platform_name) is not str or _has_unsafe_chars(platform_name)):
        raise ValueError("invalid platform_name")

    resolved_target_host: str | None = None
    resolved_target_port: int | None = None
    if ssh_target is not None:
        ssh_target = validate_ssh_target(ssh_target)
        r_host, r_port, r_err = resolve_ssh_target_config(
            ssh_target, timeout=timeout, runner=runner, ssh_bin=ssh_bin
        )
        if r_err or not r_host:
            raise ValueError(
                f"cannot resolve ssh target {_sanitize(ssh_target, 80)!r} ({_sanitize(r_err or 'no hostname', 120)})"
            )
        resolved_target_host = validate_host(r_host)
        if not allow_non_loopback and not is_loopback_host(resolved_target_host):
            raise ValueError(
                f"refusing ssh target {_sanitize(ssh_target, 80)!r} resolving to non-loopback host "
                f"{_sanitize(resolved_target_host, 80)!r} without --allow-non-loopback"
            )
        if r_port is not None:
            resolved_target_port = validate_port(r_port)

    if host is not None:
        effective_host = validate_host(host)
    elif resolved_target_host is not None:
        effective_host = resolved_target_host
    else:
        effective_host = DEFAULT_HOST

    if not allow_non_loopback and not is_loopback_host(effective_host):
        raise ValueError(
            f"refusing non-loopback host {_sanitize(effective_host, 80)!r} without --allow-non-loopback"
        )

    plat = (platform_name if platform_name is not None else sys.platform).lower()
    installed = plat == "darwin" and _is_non_symlink_dir(app_path)
    settings = (
        inspect_settings(support_dir)
        if plat == "darwin"
        else {
            "support_dir_present": False,
            "storage_dir": None,
            "ssh_forward_port": None,
            "network_mode": None,
            "note": None,
        }
    )
    if port is not None:
        effective_port = validate_port(port)
    elif resolved_target_port is not None:
        effective_port = validate_port(resolved_target_port)
    elif settings["ssh_forward_port"] is not None:
        effective_port = validate_port(settings["ssh_forward_port"])
    else:
        effective_port = DEFAULT_PORT

    procs = detect_vm_processes(
        app_name=app_path.name,
        platform_name=plat,
        runner=runner,
        ps_bin=ps_bin,
        timeout=max(timeout, 3.0),
    )

    tcp_ok = False
    tcp_detail = "vm not running"
    if procs["vm_running"]:
        raw_ok, raw_detail = tcp_probe(effective_host, effective_port, timeout)
        tcp_ok = raw_ok is True
        tcp_detail = _sanitize(raw_detail) if type(raw_detail) is str else ""

    ssh_result: dict[str, Any] = {"checked": False, "ok": None, "status": "skipped", "detail": ""}
    if ssh_check:
        if procs["vm_running"] and tcp_ok:
            ssh_result = probe_ssh(
                host=effective_host,
                port=effective_port,
                target=ssh_target,
                timeout=timeout,
                runner=runner,
                ssh_bin=ssh_bin,
            )
        else:
            ssh_result = {
                "checked": False,
                "ok": False,
                "status": "skipped",
                "detail": "vm or tcp port not ready",
            }

    ready = bool(procs["vm_running"] and tcp_ok and (ssh_result["ok"] is True if ssh_check else True))
    proc_note = _sanitize(procs["note"]) if type(procs.get("note")) is str else None
    if ready:
        reason = f"Try Omarchy VM running and reachable on {effective_host}:{effective_port}"
    elif proc_note:
        reason = f"process check failed ({proc_note})"
    elif not procs["vm_running"]:
        if procs["launcher_running"]:
            reason = "launcher open, VM not running"
        elif not installed:
            reason = "Try Omarchy.app not installed"
        else:
            reason = "Try Omarchy VM not running"
    elif not tcp_ok:
        reason = f"VM running, SSH port {effective_host}:{effective_port} not reachable ({tcp_detail})"
    elif ssh_check and not ssh_result["ok"]:
        reason = f"SSH check failed ({_sanitize(str(ssh_result['status']), 40)}: {_sanitize(str(ssh_result['detail']))})"
    else:
        reason = f"Try Omarchy VM not ready on {effective_host}:{effective_port}"

    return {
        "ready": ready,
        "reason": reason,
        "platform": _sanitize(plat, 32),
        "installed": installed,
        "app_path": _sanitize(str(app_path), 256),
        "vm_running": procs["vm_running"],
        "launcher_running": procs["launcher_running"],
        "vm_pids": procs["vm_pids"],
        "process_note": proc_note,
        "host": effective_host,
        "port": effective_port,
        "tcp_reachable": tcp_ok,
        "tcp_detail": tcp_detail,
        "ssh": ssh_result,
        "settings": settings,
    }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ade-try-omarchy-status",
        description=(
            "Read-only readiness probe for the Try Omarchy Linux VM (opportunistic testing). "
            "Exits 0 when running and reachable, 1 when not ready, 2 on invalid arguments."
        ),
    )
    p.add_argument("--json", action="store_true", help="Emit JSON output.")
    p.add_argument(
        "--host",
        default=None,
        help=f"Host to probe (default: resolved --ssh-target hostname or {DEFAULT_HOST}).",
    )
    p.add_argument(
        "--port",
        type=int,
        default=None,
        help=f"SSH forward port (default: --ssh-target/settings.json or {DEFAULT_PORT}).",
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_S,
        help=f"Probe timeout in seconds (default: {DEFAULT_TIMEOUT_S}, max: {MAX_TIMEOUT_S}).",
    )
    p.add_argument(
        "--allow-non-loopback",
        action="store_true",
        help="Allow probing a non-loopback host or SSH target (e.g., bridged VM IP).",
    )
    p.add_argument(
        "--ssh-check",
        action="store_true",
        help="Also run non-interactive hardened `ssh -o BatchMode=yes -o StrictHostKeyChecking=yes ... true`.",
    )
    p.add_argument(
        "--ssh-target",
        default=None,
        help="SSH host alias or user@host for --ssh-check (e.g. `omarchy`; host/port resolved via `ssh -G`).",
    )
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        result = probe_status(
            host=args.host,
            port=args.port,
            timeout=args.timeout,
            allow_non_loopback=args.allow_non_loopback,
            ssh_check=args.ssh_check,
            ssh_target=args.ssh_target,
        )
    except ValueError as exc:
        print(f"ade-try-omarchy-status: {_sanitize(str(exc), 256)}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        state = "READY" if result["ready"] else "NOT-READY"
        print(f"{state}: {result['reason']}")
    return 0 if result["ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
