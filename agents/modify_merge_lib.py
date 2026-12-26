"""Owned-key merge for agents/ chezmoi modify_ helpers (Phase 1 residual, 2026-11-10).

Desired (rendered template) keys are owned and applied; keys that exist only in the live
file stay. Dicts merge recursively. When both values are lists, retain desired entries
first, then live-only entries, without deep-equality duplicates — except any dictionary
`args` list (positional argv, replaced atomically whole like Codex top-level `notify`).
Scalars and differing types use desired. No secrets,
no companion render, and no write to the operator's live ~/.claude or ~/.codex paths
(order 11): those targets are refused until a later chezmoi apply slice owns that step.
"""
from __future__ import annotations

import datetime
import errno
import json
import math
import os
import re
import stat
import sys
import tempfile
import tomllib
import unicodedata
from pathlib import Path
from typing import Any

# Live targets this helper must not write (order 11 / "no live ~/.claude apply").
_LIVE_REFUSE = (
    Path(".claude") / "settings.json",
    Path(".codex") / "config.toml",
)

# Resource bounds for untrusted file/stdin I/O and structured config parsing/merging.
MAX_TEXT_BYTES = 2 * 1024 * 1024
MAX_DEPTH = 64
MAX_NODES = 100_000
MAX_INT_DIGITS = 128
_MAX_INT_ABS = 10**MAX_INT_DIGITS
_READ_CHUNK_BYTES = 65_536
_MAX_LABEL_LEN = 64
_MAX_HOME_LEN = 4096
_CONCRETE_PATH_TYPE = type(Path("."))

_FSYNC_IGNORED_ERRNOS = frozenset(
    {
        errno.EINVAL,
        errno.EROFS,
        errno.EBADF,
        errno.ENOTSUP,
        errno.EOPNOTSUPP,
    }
)

_TRUSTED_DARWIN_ROOT_ALIASES: dict[str, str] = {
    "/tmp": "/private/tmp",
    "/var": "/private/var",
    "/etc": "/private/etc",
}

_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_REDACTED = "[REDACTED]"
_REDACTED_WORD = "REDACTED"

_BARE_KEY = re.compile(r"^[A-Za-z0-9_-]+$")
_TOML_LOC_RE = re.compile(r"\(at line \d+, column \d+\)")
_JSON_STR_SAFE_RE = re.compile(r'[^"\\\x00-\x1f]+')
_TOML_BASIC_SAFE_RE = re.compile(r'[^"\\\r\n]+')
_TOML_ML_BASIC_SAFE_RE = re.compile(r'[^"\\]+')
_TOML_LIT_SAFE_RE = re.compile(r"[^'\r\n]+")
_TOML_ML_LIT_SAFE_RE = re.compile(r"[^']+")
_HEX4_RE = re.compile(r"[0-9A-Fa-f]{4}")
_HEX8_RE = re.compile(r"[0-9A-Fa-f]{8}")
_TOML_BARE_KEY_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
)
_TOML_VAL_TOKEN_RE = re.compile(r"[A-Za-z0-9_+.:-]+")
_TOML_DATE_LIKE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}|^\d{2}:\d{2}")

# ---- Linear-time O(N) idempotent diagnostic sanitizer --------------------------------------

_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|(?=\x1b)|$)"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c]*(?:\x1b\\|\x9c|(?=\x1b)|$)"
    r"|\x1b[ -/]+[@-~]"
    r"|\x1b[@-Z\\-_]"
    r"|\x1b"
)

_PEM_BEGIN = "".join(("-----", "BEGIN "))
_PEM_END = "".join(("-----", "END "))
_PEM_LABEL_TAIL_RE = re.compile(
    "".join((r"[A-Z0-9 -]{0,64}", "PRIVATE", " KEY(?: BLOCK)?-----"))
)
_PEM_END_TAIL_RE = _PEM_LABEL_TAIL_RE
_PEM_BODY_LINE_RE = re.compile(
    r"^(?:[A-Za-z0-9+/=]{12,}|[A-Za-z0-9+/]{2,}={1,2}|Proc-Type:.*|DEK-Info:.*|Version:.*|Comment:.*|Hash:.*|Cipher:.*)$"
)
_PPK_PREFIX_LOW = "".join(("putty-", "user-", "key-", "file-"))
_PPK_PRIV_LINES_LOW = "".join(("private-", "lines:"))
_PPK_LINE_PREFIXES = (
    "encryption:",
    "comment:",
    "public-lines:",
    "private-lines:",
    "private-mac:",
    "private-hash:",
    "key-derivation:",
    "argon2-",
)
_PPK_DATA_LINE_RE = re.compile(r"^(?:[A-Za-z0-9+/=]{12,}|[A-Za-z0-9+/]{2,}={1,2})$")

_SECRET_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "www-authenticate",
        "proxy-authenticate",
        "cookie",
        "set-cookie",
        "api-key",
        "apikey",
        "x-api-key",
        "x-auth-token",
        "auth-token",
        "x-access-token",
        "access-token",
        "x-refresh-token",
        "refresh-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-session-token",
        "session-token",
        "private-token",
        "x-private-token",
        "x-gitlab-token",
        "x-github-token",
        "x-vault-token",
        "x-slack-signature",
        "x-hub-signature",
        "x-hub-signature-256",
        "x-goog-api-key",
        "x-goog-signature",
        "x-goog-iap-jwt-assertion",
        "x-amz-signature",
        "x-amz-security-token",
        "x-amz-credential",
        "x-aws-ec2-metadata-token",
        "ocp-apim-subscription-key",
        "x-functions-key",
        "x-secret-key",
        "x-client-secret",
        "x-webhook-secret",
        "x-hmac-signature",
        "x-signature",
    }
)

_SECRET_KV_KEYS = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "api_token",
        "session_token",
        "csrf_token",
        "xsrf_token",
        "oauth_token",
        "bearer",
        "bearer_token",
        "private_token",
        "secret_token",
        "api_key",
        "apikey",
        "key",
        "x_api_key",
        "x_auth_token",
        "x_goog_api_key",
        "x_goog_signature",
        "x_goog_sig",
        "x_amz_signature",
        "x_amz_security_token",
        "x_amz_credential",
        "secret",
        "client_secret",
        "app_secret",
        "api_secret",
        "shared_secret",
        "webhook_secret",
        "signing_secret",
        "password",
        "passwd",
        "pwd",
        "pass",
        "passphrase",
        "password_hash",
        "db_password",
        "proxy_password",
        "user_pass",
        "auth",
        "authorization",
        "proxy_authorization",
        "sig",
        "signature",
        "hmac",
        "session",
        "sessionid",
        "session_id",
        "jsessionid",
        "phpsessid",
        "sid",
        "cookie",
        "set_cookie",
        "otp",
        "totp",
        "hotp",
        "auth_code",
        "authorization_code",
        "mfa_code",
        "jwt",
        "credential",
        "credentials",
        "private_key",
        "access_key",
        "secret_key",
        "signing_key",
        "master_key",
        "encryption_key",
        "client_key",
    }
)

_SECRET_YAML_KEYS = _SECRET_KV_KEYS - {"key"}

_URL_ONLY_PARAM_KEYS = frozenset({"code"})

_HEADER_WORD_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
)

_YAML_BLOCK_IND_RE = re.compile(r"^[|>][+-]?\d?[+-]?(?:[ \t]+#[^\n]*)?$")
_YAML_KEY_LINE_RE = re.compile(
    r'^([ \t]*)(?:-\s+)?(["\']?)([A-Za-z][A-Za-z0-9_ -]{1,40})\2[ \t]*:(?:[ \t]+|$)'
)
_JSON_KEY_RE = re.compile(
    r'(\\?"|\')([A-Za-z][A-Za-z0-9_.-]{1,40})\1[ \t]*:[ \t]*'
)
_PARAM_FAST_KEYS = frozenset(
    k for base in (_SECRET_KV_KEYS | _URL_ONLY_PARAM_KEYS | {"next"}) for k in (base, base.replace("_", "-"))
)
_PARAM_RAW_EQ_RE = re.compile(r"([A-Za-z][A-Za-z0-9_.-]{2,36})=")
_PARAM_ENC_EQ_RE = re.compile(r"(?i)([A-Za-z][A-Za-z0-9_.-]{2,36})(=|%3d|%253d)")
_SCHEME_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+.-"
)
_URI_TOKEN_DELIMS = frozenset(" \t\r\n\"'<>()[]{}`|,;")
_BARE_HOST_RE = re.compile(
    r"(?:\[REDACTED\]|\[[0-9a-fA-F:]+\]|localhost"
    r"|\d{1,3}(?:\.\d{1,3}){3}"
    r"|[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)"
)
_BARE_USER_SKIP_SCHEMES = frozenset(
    {
        "http",
        "https",
        "ftp",
        "ftps",
        "ssh",
        "git",
        "mailto",
        "file",
        "data",
        "urn",
        "sha256",
        "sha512",
        "sha1",
        "md5",
        "tcp",
        "udp",
        "unix",
        "ws",
        "wss",
    }
)
_SSH_SCHEMES = frozenset({"ssh", "git+ssh"})
_BARE_STOP = frozenset(" \t\r\n\"'<>()[]{}`|,;=/?#@")
_BENIGN_TAIL_WORDS = frozenset(
    {
        "get",
        "post",
        "put",
        "delete",
        "patch",
        "head",
        "options",
        "http",
        "https",
        "tls",
        "ssl",
        "tcp",
        "udp",
        "ssh",
        "ftp",
        "json",
        "toml",
        "yaml",
        "xml",
        "html",
        "text",
        "utf8",
        "utf-8",
        "ascii",
        "true",
        "false",
        "null",
        "none",
        "nil",
        "yes",
        "no",
        "ok",
        "err",
        "error",
        "warn",
        "warning",
        "info",
        "debug",
        "trace",
        "fail",
        "failed",
        "failure",
        "denied",
        "rejected",
        "refused",
        "invalid",
        "expired",
        "missing",
        "forbidden",
        "unauthorized",
        "timeout",
        "timed",
        "retry",
        "retrying",
        "aborted",
        "canceled",
        "cancelled",
        "eof",
        "eol",
        "nul",
        "cr",
        "lf",
        "crlf",
    }
)

_SINGLE_AUTH_SCHEME_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])"
    r"(Bearer|Basic|OAuth|X-Api-Key|X-Apikey|Api-Key|Apikey|X-Goog-Api-Key|X-Auth-Token|Private-Token)"
    r"([ \t]+)"
)
_STRUCTURED_AUTH_SCHEME_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])(Digest|Hawk|AWS4-HMAC-SHA256)([ \t]+)"
)
_STRUCTURED_KV_PAIR_RE = re.compile(
    r'[A-Za-z][A-Za-z0-9_-]{0,31}=(?:(?:"[^"\n\r]{0,512}")|(?:[^\s,"\'\n\r]{1,512}))'
)

_ALWAYS_SECRET_CLI_FLAGS = frozenset(
    {
        "--token",
        "--bearer",
        "--oauth2-bearer",
        "--api-key",
        "--apikey",
        "--password",
        "--passwd",
        "--pass",
        "--secret",
        "--client-secret",
        "--auth-token",
        "--access-token",
        "--refresh-token",
        "--private-token",
        "--proxy-user",
        "--proxy-pass",
        "--proxy-password",
    }
)
_CRED_USER_COMMANDS = frozenset(
    {
        "curl",
        "wget",
        "aria2c",
        "http",
        "httpie",
        "ftp",
        "lftp",
        "svn",
        "mysql",
        "mariadb",
        "psql",
        "mongo",
        "mongosh",
        "redis-cli",
        "htpasswd",
        "smbclient",
        "mosquitto_pub",
        "mosquitto_sub",
    }
)
_NONCRED_USER_COMMANDS = frozenset(
    {
        "adb",
        "docker",
        "podman",
        "su",
        "sudo",
        "runuser",
        "chown",
        "ps",
        "id",
        "systemctl",
        "journalctl",
        "ssh",
        "scp",
        "rsync",
        "crontab",
        "killall",
        "pkill",
        "useradd",
        "usermod",
        "userdel",
    }
)
_NONCRED_SHORT_U_COMMANDS = frozenset(
    {
        "python",
        "python3",
        "pypy",
        "pypy3",
        "diff",
        "git",
        "grep",
        "rg",
        "sort",
        "uniq",
        "date",
        "cut",
        "ps",
        "id",
        "ls",
        "ln",
        "cp",
        "mv",
        "rm",
        "mkdir",
        "chmod",
        "chown",
        "tar",
        "unzip",
        "zip",
        "sed",
        "awk",
        "perl",
        "ruby",
        "env",
        "xargs",
        "systemctl",
        "journalctl",
        "mount",
        "umount",
        "adb",
        "uv",
    }
)
_WRAPPER_COMMANDS = frozenset(
    {"env", "sudo", "timeout", "nice", "nohup", "time", "command", "exec", "xargs"}
)
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_CLI_SEG_SPLIT_RE = re.compile(r"([\n;|&()]+)")
_CLI_HEAD_TOK_RE = re.compile(r'"[^"\n]*"|\'[^\'\n]*\'|[^\s]+')
_CLI_FLAG_MATCH_RE = re.compile(
    r'(?:^|(?<=[ \t]))(?:'
    r'(--(?i:token|bearer|oauth2-bearer|api-key|apikey|password|passwd|pass|secret|client-secret'
    r'|auth-token|access-token|refresh-token|private-token|proxy-user|proxy-pass|proxy-password|user))'
    r'(=|[ \t]+)'
    r'|(-[uU])([ \t]+|(?=[^\s;|&()]))'
    r')("[^"\n]*"|\'[^\'\n]*\'|[^\s]+)'
)
_ASCII_CTRL_STRIP_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+")

_WEBHOOK_URL_RE = re.compile(
    r"https?://(?:"
    r"hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_-]{10,}"
    r"|(?:(?:canary|ptb)\.)?discord(?:app)?\.com/api(?:/v\d+)?/webhooks/\d{15,25}/[A-Za-z0-9_-]{20,}"
    r"|api\.telegram\.org/bot\d{6,15}:[A-Za-z0-9_-]{20,}"
    r")"
)

_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])(?:"
    r"MII[A-Za-z0-9+/_-]{37,}(?:={0,2})"
    r"|MIGH[A-Za-z0-9+/_-]{36,}(?:={0,2})"
    r"|MIG[A-Za-z0-9+/_-]{37,}(?:={0,2})"
    r"|MHcCAQEE[A-Za-z0-9+/_-]{32,}(?:={0,2})"
    r"|MC4CAQAw[A-Za-z0-9+/_-]{32,}(?:={0,2})"
    r"|LS0tLS1CRUdJTi[A-Za-z0-9+/_-]{16,}(?:={0,2})"
    r")(?![A-Za-z0-9+/_=-])"
    r"|(?<![A-Za-z0-9_-])[MNO][A-Za-z0-9_-]{17,32}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{24,45}(?![A-Za-z0-9_-])"
    r"|(?<![A-Za-z0-9])(?:"
    r"eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}"
    r"|sk-(?:ant-[A-Za-z0-9_-]{16,}|proj-[A-Za-z0-9_-]{16,}|live_[A-Za-z0-9]{16,}|test_[A-Za-z0-9]{16,}|[A-Za-z0-9_-]{20,})"
    r"|rk_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|whsec_[A-Za-z0-9]{16,}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|ya29\.[0-9A-Za-z_-]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]{16,}"
    r"|xapp-\d-[A-Za-z0-9-]{16,}"
    r"|pypi-[A-Za-z0-9_-]{20,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|mfa\.[A-Za-z0-9_-]{20,}"
    r"|glpat-[A-Za-z0-9_-]{16,}"
    r"|npm_[A-Za-z0-9]{20,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|pplx-[A-Za-z0-9]{20,}"
    r"|gsk_[A-Za-z0-9]{20,}"
    r"|xai-[A-Za-z0-9]{20,}"
    r"|dop_v1_[0-9a-f]{40,}"
    r"|hvs\.[A-Za-z0-9_-]{20,}"
    r")(?![A-Za-z0-9_-])"
)


class _NeedleFinder:
    """Monotonic O(N)-total substring finder over a fixed string."""

    __slots__ = ("_haystack", "_needle", "_pos")

    def __init__(self, haystack: str, needle: str) -> None:
        self._haystack = haystack
        self._needle = needle
        self._pos = -2

    def find_from(self, start: int) -> int:
        if self._pos == -1:
            return -1
        if self._pos < start:
            self._pos = self._haystack.find(self._needle, start)
        return self._pos


def _strip_controls_and_ansi(text: str) -> str:
    """Strip ANSI/C1/control chars while preserving LF and TAB for header/YAML folding."""
    if text.isascii():
        cleaned = _ANSI_ESCAPE_RE.sub("", text) if "\x1b" in text else text
    elif (
        "\x1b" in text
        or "\x9b" in text
        or "\x9d" in text
        or "\x90" in text
        or "\x98" in text
        or "\x9e" in text
        or "\x9f" in text
    ):
        cleaned = _ANSI_ESCAPE_RE.sub("", text)
    else:
        cleaned = text
    if "\r" in cleaned:
        cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    if cleaned.isascii():
        return _ASCII_CTRL_STRIP_RE.sub("", cleaned)
    out: list[str] = []
    append = out.append
    for ch in cleaned:
        code = ord(ch)
        if ch in ("\n", "\t"):
            append(ch)
            continue
        if code < 0x20 or code == 0x7F or (0x80 <= code <= 0x9F):
            continue
        if code > 0x7F and unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            continue
        append(ch)
    return "".join(out)


def _collapse_redacted_brackets(text: str) -> str:
    """Collapse repeated brackets around REDACTED in O(N) without regex backtracking."""
    if _REDACTED_WORD not in text:
        return text
    n = len(text)
    out: list[str] = []
    last_emit = 0
    pos = 0
    word_len = len(_REDACTED_WORD)
    while pos < n:
        idx = text.find(_REDACTED_WORD, pos)
        if idx == -1:
            break
        left = idx
        while left > last_emit and text[left - 1] == "[":
            left -= 1
        right = idx + word_len
        while right < n and text[right] == "]":
            right += 1
        l_cnt = idx - left
        r_cnt = right - (idx + word_len)
        min_pair = l_cnt if l_cnt < r_cnt else r_cnt
        if min_pair >= 2:
            keep_left = l_cnt - min_pair
            keep_right = r_cnt - min_pair
            out.append(text[last_emit : left + keep_left])
            out.append(_REDACTED)
            last_emit = right - keep_right
            pos = right
        else:
            pos = idx + word_len
    if last_emit == 0:
        return text
    out.append(text[last_emit:])
    return "".join(out)


def _is_smuggled_secret_tail(tok: str) -> bool:
    """Return True iff `tok` after `[REDACTED] ` looks like a smuggled secret, not benign prose/URL/flag."""
    if not tok or len(tok) < 4 or tok == _REDACTED:
        return False
    if tok.startswith("-") or tok.endswith(":"):
        return False
    low = tok.lower()
    if "://" in tok or low.startswith(
        (
            "mailto:",
            "urn:",
            "file:",
            "data:",
            "http:",
            "https:",
            "ssh:",
            "git:",
            "ftp:",
            "ws:",
            "wss:",
            "http/",
            "git@",
        )
    ):
        return False
    # Exclude key=value pairs (`status=ok`, `code=0`, `token=`) while allowing base64 trailing `=` padding.
    if "=" in tok:
        stripped_eq = tok.rstrip("=")
        if "=" in stripped_eq:
            return False
        if not tok.endswith("==") and (len(tok) % 4 != 0 or stripped_eq.islower()):
            return False
    core = tok.rstrip(".!?")
    if not core or len(core) < 4:
        return False
    core_low = core.lower()
    if core_low in _BENIGN_TAIL_WORDS:
        return False
    # Preserve plain Unix paths like `/var/log/app.log` unless they carry token-like digits/case/symbols.
    if core.startswith("/") and not any(
        ("0" <= c <= "9") or ("A" <= c <= "Z") or c in "=+_" for c in core
    ):
        return False
    if core.isascii() and core.isalpha():
        if core.islower() or (core[0].isupper() and core[1:].islower()):
            return len(core) >= 24
        if core.isupper():
            return len(core) >= 12
        return True
    if core.isascii() and core.isdigit():
        return len(core) >= 6
    if "-" in core and not core.startswith("-") and not core.endswith("-") and "--" not in core and len(core) < 24:
        if all(seg.isascii() and seg.isalpha() and seg.islower() for seg in core.split("-") if seg):
            return False
    if "." in core and not core.startswith(".") and not core.endswith(".") and ".." not in core and len(core) < 24:
        if all(seg.isascii() and seg.isalpha() and seg.islower() for seg in core.split(".") if seg):
            return False
    if core_low.startswith("v") and len(core) <= 10 and all(c in "0123456789." for c in core_low[1:]):
        return False

    has_upper = any("A" <= c <= "Z" for c in core)
    has_lower = any("a" <= c <= "z" for c in core)
    has_digit = any("0" <= c <= "9" for c in core)
    has_sym = any(c in "_+/=~!@#$%^&*:" for c in core)

    if has_digit and (has_upper or has_lower):
        return True
    if has_upper and has_lower:
        return True
    if has_sym:
        return True
    return len(core) >= 16


def _consume_smuggled_tails(
    text: str,
    pos: int,
    stop_chars: str,
    *,
    low: str = "",
    pct_level: int = 0,
) -> tuple[int, bool]:
    """Consume any space-separated smuggled secret tails immediately after `[REDACTED]` in O(N)."""
    n = len(text)
    cur = pos
    accepted_end = pos
    consumed_any = False

    while cur < n:
        ws_end = cur
        if pct_level == 0:
            while ws_end < n and text[ws_end] in (" ", "\t"):
                ws_end += 1
        elif pct_level == 1:
            while ws_end < n:
                if text[ws_end] in (" ", "\t"):
                    ws_end += 1
                elif text[ws_end] == "%" and low.startswith("%20", ws_end):
                    ws_end += 3
                else:
                    break
        else:
            while ws_end < n:
                if text[ws_end] in (" ", "\t"):
                    ws_end += 1
                elif text[ws_end] == "%" and low.startswith("%2520", ws_end):
                    ws_end += 5
                elif text[ws_end] == "%" and low.startswith("%20", ws_end):
                    ws_end += 3
                else:
                    break
        if ws_end == cur or ws_end >= n:
            break

        # Never split `[REDACTED]` on `']'` while scanning a repeated placeholder.
        if text.startswith(_REDACTED, ws_end):
            tok_end = ws_end + len(_REDACTED)
            while tok_end < n and text[tok_end] not in stop_chars:
                if pct_level == 1 and text[tok_end] == "%" and low[tok_end : tok_end + 3] in (
                    "%26",
                    "%23",
                    "%3b",
                    "%3f",
                    "%20",
                    "%0a",
                    "%0d",
                ):
                    break
                if pct_level == 2 and text[tok_end] == "%" and (
                    low[tok_end : tok_end + 5] in ("%2526", "%2523", "%253b", "%253f", "%2520")
                    or low[tok_end : tok_end + 3] in ("%26", "%23", "%3b", "%3f", "%20")
                ):
                    break
                tok_end += 1
            if tok_end > ws_end + len(_REDACTED):
                accepted_end = tok_end
                consumed_any = True
                cur = tok_end
                continue
            cur = tok_end
            continue

        tok_end = ws_end
        while tok_end < n:
            ch = text[tok_end]
            if ch == "[" and text.startswith(_REDACTED, tok_end):
                tok_end += len(_REDACTED)
                continue
            if ch in stop_chars:
                break
            if pct_level == 1 and ch == "%" and low[tok_end : tok_end + 3] in (
                "%26",
                "%23",
                "%3b",
                "%3f",
                "%20",
                "%0a",
                "%0d",
            ):
                break
            if pct_level == 2 and ch == "%" and (
                low[tok_end : tok_end + 5] in ("%2526", "%2523", "%253b", "%253f", "%2520")
                or low[tok_end : tok_end + 3] in ("%26", "%23", "%3b", "%3f", "%20")
            ):
                break
            tok_end += 1
        if tok_end == ws_end:
            break
        tok = text[ws_end:tok_end]
        if _is_smuggled_secret_tail(tok):
            accepted_end = tok_end
            consumed_any = True
            cur = tok_end
            continue
        break

    return accepted_end, consumed_any


def _parse_ppk_line_count(llow: str) -> int:
    """Extract declared line count from `public-lines: N` / `private-lines: N` (clamped)."""
    colon = llow.find(":")
    if colon == -1:
        return 0
    rest = llow[colon + 1 :].strip()
    if rest.isascii() and rest.isdigit():
        cnt = int(rest)
        if 0 <= cnt <= 2048:
            return cnt
    return 0


def _redact_pem_and_ppk(text: str) -> str:
    """Redact complete/truncated PEM private key blocks and PuTTY PPK blocks in O(N)."""
    if _PEM_BEGIN in text:
        n = len(text)
        finder_beg = _NeedleFinder(text, _PEM_BEGIN)
        finder_end = _NeedleFinder(text, _PEM_END)
        finder_rn = _NeedleFinder(text, "\\r\\n")
        finder_en = _NeedleFinder(text, "\\n")
        finder_q = _NeedleFinder(text, '"')
        finder_nl = _NeedleFinder(text, "\n")
        out: list[str] = []
        pos = 0
        last_emit = 0
        while pos < n:
            idx = finder_beg.find_from(pos)
            if idx == -1:
                break
            tail_start = idx + len(_PEM_BEGIN)
            m = _PEM_LABEL_TAIL_RE.match(text, tail_start)
            if m is None:
                pos = tail_start
                continue
            hdr_end = m.end()
            next_beg = finder_beg.find_from(hdr_end)
            end_cand = finder_end.find_from(hdr_end)
            has_end_ahead = (
                end_cand != -1
                and (next_beg == -1 or end_cand < next_beg)
                and (end_cand - hdr_end) <= 65_536
                and _PEM_END_TAIL_RE.match(text, end_cand + len(_PEM_END)) is not None
            )
            escaped_mode = text.startswith("\\r\\n", hdr_end) or text.startswith("\\n", hdr_end)
            end_pos = hdr_end
            if escaped_mode:
                scan = hdr_end
                while scan < n:
                    if text.startswith("\\r\\n", scan):
                        sep_len = 4
                    elif text.startswith("\\n", scan):
                        sep_len = 2
                    else:
                        break
                    line_start = scan + sep_len
                    cands = [
                        c
                        for c in (
                            finder_rn.find_from(line_start),
                            finder_en.find_from(line_start),
                            finder_q.find_from(line_start),
                        )
                        if c != -1
                    ]
                    line_end = min(cands) if cands else n
                    line = text[line_start:line_end].strip()
                    if line.startswith(_PEM_END) and _PEM_END_TAIL_RE.match(line, len(_PEM_END)):
                        end_pos = line_end
                        break
                    if line and (
                        _PEM_BODY_LINE_RE.match(line)
                        or (has_end_ahead and line_start < end_cand and not any(c.isspace() for c in line))
                    ):
                        end_pos = line_end
                        scan = line_end
                        continue
                    break
            else:
                scan = hdr_end
                while scan < n and text[scan] in " \t":
                    scan += 1
                while scan < n and text[scan] == "\n":
                    line_start = scan + 1
                    nl = finder_nl.find_from(line_start)
                    line_end = n if nl == -1 else nl
                    line = text[line_start:line_end].strip()
                    if line.startswith(_PEM_END) and _PEM_END_TAIL_RE.match(line, len(_PEM_END)):
                        end_pos = line_end
                        break
                    if line and (
                        _PEM_BODY_LINE_RE.match(line)
                        or (has_end_ahead and line_start < end_cand and not any(c.isspace() for c in line))
                    ):
                        end_pos = line_end
                        scan = line_end
                        continue
                    break
            out.append(text[last_emit:idx])
            out.append(_REDACTED)
            last_emit = end_pos
            pos = end_pos
        if last_emit:
            out.append(text[last_emit:])
            text = "".join(out)

    low = text.lower()
    if _PPK_PREFIX_LOW in low:
        n = len(text)
        finder_ppk = _NeedleFinder(low, _PPK_PREFIX_LOW)
        finder_mac = _NeedleFinder(low, "private-mac:")
        finder_hash = _NeedleFinder(low, "private-hash:")
        finder_rn = _NeedleFinder(text, "\\r\\n")
        finder_en = _NeedleFinder(text, "\\n")
        finder_q = _NeedleFinder(text, '"')
        finder_nl = _NeedleFinder(text, "\n")
        out_p: list[str] = []
        pos = 0
        last_emit = 0
        while pos < n:
            idx = finder_ppk.find_from(pos)
            if idx == -1:
                break
            nl = finder_nl.find_from(idx)
            line_lim = n if nl == -1 else nl
            next_ppk = finder_ppk.find_from(idx + len(_PPK_PREFIX_LOW))
            mac_cand = finder_mac.find_from(idx)
            hash_cand = finder_hash.find_from(idx)
            term_cand = (
                min(mac_cand, hash_cand)
                if (mac_cand != -1 and hash_cand != -1)
                else (mac_cand if mac_cand != -1 else hash_cand)
            )
            has_term_ahead = (
                term_cand != -1
                and (next_ppk == -1 or term_cand < next_ppk)
                and (term_cand - idx) <= 65_536
            )
            esc_rn = finder_rn.find_from(idx)
            esc_n = finder_en.find_from(idx)
            esc_cand = -1
            if esc_rn != -1 and esc_rn < line_lim:
                esc_cand = esc_rn
            if esc_n != -1 and esc_n < line_lim and (esc_cand == -1 or esc_n < esc_cand):
                esc_cand = esc_n
            q_lim = finder_q.find_from(idx)
            if esc_cand != -1 and (q_lim == -1 or esc_cand < q_lim):
                end_pos = esc_cand
                scan = esc_cand
                pending_lines = 0
                while scan < n:
                    sep = 4 if text.startswith("\\r\\n", scan) else (2 if text.startswith("\\n", scan) else 0)
                    if not sep:
                        break
                    ls = scan + sep
                    cands = [
                        c
                        for c in (
                            finder_rn.find_from(ls),
                            finder_en.find_from(ls),
                            finder_q.find_from(ls),
                            finder_nl.find_from(ls),
                        )
                        if c != -1
                    ]
                    le = min(cands) if cands else n
                    stripped = text[ls:le].strip()
                    llow = stripped.lower()
                    if llow.startswith(_PPK_LINE_PREFIXES):
                        end_pos = le
                        scan = le
                        if llow.startswith(("private-mac:", "private-hash:")):
                            break
                        if llow.startswith(("public-lines:", "private-lines:")):
                            pending_lines = _parse_ppk_line_count(llow)
                        else:
                            pending_lines = 0
                        continue
                    if stripped and pending_lines > 0 and not any(c.isspace() for c in stripped):
                        end_pos = le
                        scan = le
                        pending_lines -= 1
                        continue
                    if stripped and (
                        _PPK_DATA_LINE_RE.match(stripped)
                        or (has_term_ahead and ls < term_cand and not any(c.isspace() for c in stripped))
                    ):
                        end_pos = le
                        scan = le
                        continue
                    break
            else:
                end_pos = line_lim
                if nl == -1 and idx > 0 and text[idx - 1] in ('"', "'"):
                    close_q = text.find(text[idx - 1], idx)
                    if close_q != -1:
                        end_pos = close_q
                scan = end_pos
                pending_lines = 0
                while scan < n and text[scan] == "\n":
                    ls = scan + 1
                    next_nl = finder_nl.find_from(ls)
                    le = n if next_nl == -1 else next_nl
                    stripped = text[ls:le].strip()
                    llow = stripped.lower()
                    if llow.startswith(_PPK_LINE_PREFIXES):
                        end_pos = le
                        scan = le
                        if llow.startswith(("private-mac:", "private-hash:")):
                            break
                        if llow.startswith(("public-lines:", "private-lines:")):
                            pending_lines = _parse_ppk_line_count(llow)
                        else:
                            pending_lines = 0
                        continue
                    if stripped and pending_lines > 0 and not any(c.isspace() for c in stripped):
                        end_pos = le
                        scan = le
                        pending_lines -= 1
                        continue
                    if stripped and (
                        _PPK_DATA_LINE_RE.match(stripped)
                        or (has_term_ahead and ls < term_cand and not any(c.isspace() for c in stripped))
                    ):
                        end_pos = le
                        scan = le
                        continue
                    break
            out_p.append(text[last_emit:idx])
            out_p.append(_REDACTED)
            last_emit = end_pos
            pos = end_pos
        if last_emit:
            out_p.append(text[last_emit:])
            text = "".join(out_p)
            low = text.lower()

    # Catch partial PPK excerpts that begin at `Private-Lines: N` without the top header.
    if _PPK_PRIV_LINES_LOW in low:
        n = len(text)
        finder_pl = _NeedleFinder(low, _PPK_PRIV_LINES_LOW)
        finder_nl = _NeedleFinder(text, "\n")
        out_pl: list[str] = []
        pos = 0
        last_emit = 0
        while pos < n:
            idx = finder_pl.find_from(pos)
            if idx == -1:
                break
            if idx > 0 and text[idx - 1] not in ("\n", " ", "\t", '"', "'"):
                pos = idx + len(_PPK_PRIV_LINES_LOW)
                continue
            nl = finder_nl.find_from(idx)
            line_end = n if nl == -1 else nl
            cnt = _parse_ppk_line_count(low[idx:line_end].strip())
            if cnt <= 0:
                pos = line_end
                continue
            end_pos = line_end
            scan = line_end
            rem = cnt
            while scan < n and text[scan] == "\n":
                ls = scan + 1
                next_nl = finder_nl.find_from(ls)
                le = n if next_nl == -1 else next_nl
                stripped = text[ls:le].strip()
                llow = stripped.lower()
                if rem > 0 and stripped and not any(c.isspace() for c in stripped):
                    end_pos = le
                    scan = le
                    rem -= 1
                    continue
                if llow.startswith(("private-mac:", "private-hash:")):
                    end_pos = le
                    scan = le
                    break
                break
            out_pl.append(text[last_emit:idx])
            out_pl.append(_REDACTED)
            last_emit = end_pos
            pos = end_pos
        if last_emit:
            out_pl.append(text[last_emit:])
            text = "".join(out_pl)
    return text


def _is_header_boundary(text: str, idx: int) -> bool:
    if idx == 0:
        return True
    prev = text[idx - 1]
    if prev in ("\n", '"', "'", " ", "\t"):
        return True
    if idx >= 2 and text[idx - 2 : idx] in ("\\n", "\\r", "\\t", '\\"'):
        return True
    return False


def _match_secret_header_before_colon(text: str, colon: int) -> int:
    """Return start index of a sensitive HTTP header name immediately before `colon`, or -1."""
    end = colon
    while end > 0 and text[end - 1] in (" ", "\t"):
        end -= 1
    if end == 0 or text[end - 1] not in _HEADER_WORD_CHARS:
        return -1

    min_pos = end - 48 if end > 48 else 0
    cur = end
    words: list[tuple[int, str]] = []
    for _ in range(3):
        w_end = cur
        while cur > min_pos and text[cur - 1] in _HEADER_WORD_CHARS:
            if cur >= 2 and text[cur - 2] == "\\" and text[cur - 1] in ("n", "r", "t"):
                break
            cur -= 1
        if cur == w_end:
            break
        words.append((cur, text[cur:w_end]))
        sp = cur
        while sp > min_pos and text[sp - 1] in (" ", "\t"):
            sp -= 1
        if sp == cur or sp == min_pos or text[sp - 1] not in _HEADER_WORD_CHARS:
            break
        cur = sp

    # Shortest sensitive header in _SECRET_HEADERS is 6 chars (`cookie`/`apikey`).
    for k in range(len(words), 0, -1):
        start_idx = words[k - 1][0]
        if end - start_idx < 6:
            continue
        if not _is_header_boundary(text, start_idx):
            continue
        if k == 1:
            norm = words[0][1].lower()
        else:
            norm = "-".join(words[j][1] for j in range(k - 1, -1, -1)).lower()
        if norm in _SECRET_HEADERS:
            return start_idx
    return -1


def _scan_quoted_header_value_end(text: str, start: int, quote: str, escaped_quote: bool) -> int:
    """Linearly find end of a quoted/JSON-escaped HTTP header value (with obs-fold)."""
    n = len(text)
    i = start
    while i < n:
        ch = text[i]
        if ch == "\n":
            if i + 1 < n and text[i + 1] in (" ", "\t"):
                i += 2
                continue
            return i
        if ch == "\\":
            if i + 1 < n:
                nxt = text[i + 1]
                if escaped_quote and nxt == quote:
                    return i
                if nxt == "r" and text.startswith("\\r\\n", i):
                    after = i + 4
                    if after < n and (text[after] in (" ", "\t") or text.startswith("\\t", after)):
                        i = after + (2 if text.startswith("\\t", after) else 1)
                        continue
                    return i
                if nxt == "n":
                    after = i + 2
                    if after < n and (text[after] in (" ", "\t") or text.startswith("\\t", after)):
                        i = after + (2 if text.startswith("\\t", after) else 1)
                        continue
                    return i
                i += 2
                continue
        if not escaped_quote and ch == quote:
            return i
        i += 1
    return n


def _redact_http_headers(text: str) -> str:
    """Redact sensitive HTTP headers (incl. multi-space, quoted, obs-fold, JSON-escaped) in O(N)."""
    if ":" not in text:
        return text
    n = len(text)
    out: list[str] = []
    last_emit = 0
    pos = 0
    while pos < n:
        colon = text.find(":", pos)
        if colon == -1:
            break
        # O(1) skip for `://` URI scheme separators and colons with <3 trailing header word chars.
        if colon + 2 < n and text[colon + 1] == "/" and text[colon + 2] == "/":
            pos = colon + 3
            continue
        if colon < 6:
            pos = colon + 1
            continue
        prev1 = text[colon - 1]
        if prev1 not in _HEADER_WORD_CHARS and prev1 not in (" ", "\t"):
            pos = colon + 1
            continue
        if prev1 not in (" ", "\t") and (
            text[colon - 2] not in _HEADER_WORD_CHARS or text[colon - 3] not in _HEADER_WORD_CHARS
        ):
            pos = colon + 1
            continue
        name_start = _match_secret_header_before_colon(text, colon)
        if name_start == -1:
            pos = colon + 1
            continue
        val_start = colon + 1
        while val_start < n and text[val_start] in (" ", "\t"):
            val_start += 1
        # Detect enclosing quote (quoted or escaped-quote header flag)
        # or JSON-escaped newline boundary (`\\n` / `\\r` / `\\t`) inside a JSON string.
        open_quote = ""
        escaped_quote = False
        if name_start >= 1 and text[name_start - 1] in ('"', "'"):
            open_quote = text[name_start - 1]
            escaped_quote = name_start >= 2 and text[name_start - 2] == "\\"
        elif name_start >= 2 and text[name_start - 2 : name_start] in ("\\n", "\\r", "\\t"):
            # Inside a JSON-escaped string; stop at closing `"` or `\"` as well as escaped newline.
            open_quote = '"'
            escaped_quote = False
        if open_quote:
            val_end = _scan_quoted_header_value_end(text, val_start, open_quote, escaped_quote)
            # Also stop before `\"` when inside a double-escaped JSON string (`\\n...\\"`).
            if not escaped_quote and name_start >= 2 and text[name_start - 2 : name_start] in ("\\n", "\\r", "\\t"):
                esc_q = text.find('\\"', val_start, val_end)
                if esc_q != -1:
                    val_end = esc_q
        else:
            # Unquoted header: scan to newline (consuming RFC 7230 obs-fold continuations)
            # or literal JSON-escaped newline.
            i = val_start
            while i < n:
                ch = text[i]
                if ch == "\n":
                    if i + 1 < n and text[i + 1] in (" ", "\t"):
                        i += 2
                        continue
                    break
                if ch == "\\" and (text.startswith("\\r\\n", i) or text.startswith("\\n", i)):
                    sep = 4 if text.startswith("\\r\\n", i) else 2
                    after = i + sep
                    if after < n and (text[after] in (" ", "\t") or text.startswith("\\t", after)):
                        i = after + (2 if text.startswith("\\t", after) else 1)
                        continue
                    break
                i += 1
            val_end = i
        raw_val = text[val_start:val_end]
        if raw_val.strip() == _REDACTED and "\n" not in raw_val:
            pos = val_end
            continue
        out.append(text[last_emit:val_start])
        out.append(_REDACTED)
        last_emit = val_end
        pos = val_end
    if last_emit == 0:
        return text
    out.append(text[last_emit:])
    return "".join(out)


def _scan_quoted_string_end(text: str, quote_pos: int, quote: str, escaped: bool) -> int:
    """Monotonically scan a quoted string starting at quote_pos; return index after closing quote."""
    n = len(text)
    i = quote_pos + (2 if escaped else 1)
    while i < n:
        ch = text[i]
        if ch == "\\":
            if escaped and i + 1 < n and text[i + 1] == quote:
                return i + 2
            i += 2
            continue
        if not escaped and ch == quote:
            return i + 1
        i += 1
    return n


def _redact_json_and_yaml_secrets(text: str) -> str:
    """Redact JSON/JSON-escaped secret fields and YAML inline + block scalar secrets in O(N)."""
    if ":" not in text:
        return text

    # 1. JSON / JSON-escaped `"secret_key": "value"` (handles 50k_json_esc in linear O(N)).
    n = len(text)
    out: list[str] = []
    last_emit = 0
    pos = 0
    while pos < n:
        m = _JSON_KEY_RE.search(text, pos)
        if m is None:
            break
        key_norm = m.group(2).lower().replace("-", "_").replace(".", "_")
        if key_norm not in _SECRET_KV_KEYS:
            pos = m.end()
            continue
        val_pos = m.end()
        if val_pos >= n:
            break
        # Quoted or backslash-escaped quoted value.
        if text[val_pos] in ('"', "'") or (
            text[val_pos] == "\\" and val_pos + 1 < n and text[val_pos + 1] in ('"', "'")
        ):
            escaped = text[val_pos] == "\\"
            q = text[val_pos + 1] if escaped else text[val_pos]
            open_len = 2 if escaped else 1
            after = _scan_quoted_string_end(text, val_pos, q, escaped)
            close_len = open_len if (after - val_pos >= 2 * open_len and text[after - open_len:after] == text[val_pos:val_pos + open_len]) else 0
            inner_start = val_pos + open_len
            inner_end = after - close_len
            inner = text[inner_start:inner_end]
            if inner == _REDACTED:
                pos = after
                continue
            out.append(text[last_emit:inner_start])
            out.append(_REDACTED)
            if close_len:
                out.append(text[inner_end:after])
            last_emit = after
            pos = after
            continue
        # Non-quoted JSON scalar (number/null/bool/bare token) — skip null/bool/containers.
        if text[val_pos] in ("{", "["):
            pos = val_pos + 1
            continue
        val_end = val_pos
        while val_end < n and text[val_end] not in ",}\r\n \t]":
            val_end += 1
        raw_val = text[val_pos:val_end]
        if raw_val in ("", "null", "true", "false", _REDACTED):
            pos = val_end
            continue
        out.append(text[last_emit:val_pos])
        out.append(_REDACTED)
        last_emit = val_end
        pos = val_end
    if last_emit:
        out.append(text[last_emit:])
        text = "".join(out)

    # 2. YAML inline values & YAML block scalars (`|`, `|-`, `|+`, `>`, `>-`, `>+`).
    lines = text.split("\n")
    out_lines: list[str] = []
    idx = 0
    num_lines = len(lines)
    changed = False
    while idx < num_lines:
        line = lines[idx]
        m = _YAML_KEY_LINE_RE.match(line)
        if m is None:
            out_lines.append(line)
            idx += 1
            continue
        key_norm = "_".join(m.group(3).strip().lower().replace("-", "_").split())
        if key_norm not in _SECRET_YAML_KEYS:
            out_lines.append(line)
            idx += 1
            continue
        prefix = line[: m.end()]
        rest = line[m.end() :]
        rest_stripped = rest.strip()
        key_indent = len(m.group(1).expandtabs(4))
        if rest_stripped == "" or _YAML_BLOCK_IND_RE.match(rest_stripped):
            # Consume indented block scalar / nested continuation lines.
            j = idx + 1
            consumed_any = False
            while j < num_lines:
                nxt = lines[j]
                if nxt.strip() == "":
                    j += 1
                    continue
                nxt_indent = len(nxt[: len(nxt) - len(nxt.lstrip(" \t"))].expandtabs(4))
                if nxt_indent > key_indent:
                    consumed_any = True
                    j += 1
                    continue
                break
            if consumed_any or _YAML_BLOCK_IND_RE.match(rest_stripped):
                # Trim trailing blank lines belonging to outer document, keep separation clean.
                while j > idx + 1 and lines[j - 1].strip() == "":
                    j -= 1
                sep = "" if prefix.endswith((" ", "\t")) else " "
                out_lines.append(f"{prefix}{sep}{_REDACTED}")
                changed = True
                idx = j
                continue
            out_lines.append(line)
            idx += 1
            continue
        # Inline YAML value (quoted or unquoted).
        if rest_stripped in ("null", "~", "true", "false", _REDACTED, f'"{_REDACTED}"', f"'{_REDACTED}'"):
            out_lines.append(line)
            idx += 1
            continue
        if rest_stripped[0] in ('"', "'") and len(rest_stripped) >= 2 and rest_stripped[-1] == rest_stripped[0]:
            q = rest_stripped[0]
            out_lines.append(f"{prefix}{q}{_REDACTED}{q}")
            changed = True
            idx += 1
            continue
        out_lines.append(f"{prefix}{_REDACTED}")
        changed = True
        idx += 1
    return "\n".join(out_lines) if changed else text


def _is_port_digits(s: str) -> bool:
    return 1 <= len(s) <= 5 and s.isascii() and s.isdigit()


def _extract_scheme_before(text: str, low: str, sep_pos: int) -> str:
    """Return lowercase URI scheme immediately before `sep_pos`, or empty string if invalid."""
    s_start = sep_pos
    while s_start > 0 and sep_pos - s_start < 16 and text[s_start - 1] in _SCHEME_CHARS:
        s_start -= 1
    scheme = low[s_start:sep_pos]
    if not scheme or not scheme[0].isalpha():
        return ""
    return scheme


def _redact_raw_and_eq_uri_userinfo(text: str) -> str:
    """Redact raw `scheme://`, `scheme:\\/\\/`, and `=//` URI userinfo in strict O(N)."""
    has_raw_at = "@" in text
    has_pct = "%" in text and "%40" in text.lower()
    if not has_raw_at and not has_pct:
        return text
    has_scheme = "://" in text
    has_esc = ":\\/\\/" in text
    has_eq = "=//" in text
    if not has_scheme and not has_esc and not has_eq:
        return text

    n = len(text)
    low = text.lower()
    finder_at = _NeedleFinder(text, "@") if has_raw_at else None
    finder_pct_at = _NeedleFinder(low, "%40") if has_pct else None
    finder_scheme = _NeedleFinder(text, "://") if has_scheme else None
    finder_esc_scheme = _NeedleFinder(text, ":\\/\\/") if has_esc else None
    finder_eq_dbl = _NeedleFinder(text, "=//") if has_eq else None
    red_len = len(_REDACTED)

    out: list[str] = []
    last_emit = 0
    pos = 0

    while pos < n:
        if not has_esc and not has_eq:
            sep_pos = finder_scheme.find_from(pos) if finder_scheme is not None else -1
            if sep_pos == -1:
                break
            kind = "raw"
        else:
            sep_pos = -1
            kind = ""
            if finder_scheme is not None:
                c_s = finder_scheme.find_from(pos)
                if c_s != -1:
                    sep_pos = c_s
                    kind = "raw"
            if finder_esc_scheme is not None:
                c_e = finder_esc_scheme.find_from(pos)
                if c_e != -1 and (sep_pos == -1 or c_e < sep_pos):
                    sep_pos = c_e
                    kind = "esc"
            if finder_eq_dbl is not None:
                c_q = finder_eq_dbl.find_from(pos)
                if c_q != -1 and (sep_pos == -1 or c_q < sep_pos):
                    sep_pos = c_q
                    kind = "eq"
            if sep_pos == -1:
                break

        scheme = ""
        if kind in ("raw", "esc"):
            scheme = _extract_scheme_before(text, low, sep_pos)
            if not scheme:
                pos = sep_pos + (3 if kind == "raw" else 5)
                continue
            auth_start = sep_pos + (3 if kind == "raw" else 5)
        else:
            auth_start = sep_pos + 3

        # Quick O(1) check: if no `@` or `%40` exists anywhere at/after auth_start, done!
        if not has_pct:
            nearest_at = finder_at.find_from(auth_start) if finder_at is not None else -1
        else:
            next_at = finder_at.find_from(auth_start) if finder_at is not None else -1
            next_pct = finder_pct_at.find_from(auth_start) if finder_pct_at is not None else -1
            nearest_at = (
                min(next_at, next_pct)
                if (next_at != -1 and next_pct != -1)
                else (next_at if next_at != -1 else next_pct)
            )
        if nearest_at == -1:
            break

        # Find end of URL token (stopping before next valid scheme separator or `=//`).
        # Skip scheme-less `://` (e.g. `https://://<S>@example.com`) so it stays inside the authority.
        limit = n
        if finder_scheme is not None:
            scan_s = auth_start
            nxt_s = finder_scheme.find_from(scan_s)
            while nxt_s != -1 and not _extract_scheme_before(text, low, nxt_s):
                scan_s = nxt_s + 3
                nxt_s = finder_scheme.find_from(scan_s)
            if nxt_s != -1 and nxt_s < limit:
                limit = nxt_s
        if finder_esc_scheme is not None:
            scan_es = auth_start
            nxt_es = finder_esc_scheme.find_from(scan_es)
            while nxt_es != -1 and not _extract_scheme_before(text, low, nxt_es):
                scan_es = nxt_es + 5
                nxt_es = finder_esc_scheme.find_from(scan_es)
            if nxt_es != -1 and nxt_es < limit:
                limit = nxt_es
        if finder_eq_dbl is not None:
            nxt_eq = finder_eq_dbl.find_from(auth_start)
            if nxt_eq != -1 and nxt_eq < limit:
                limit = nxt_eq

        # If nearest `@`/`%40` is beyond the next scheme separator, jump directly to the
        # last separator before nearest_at in C-speed O(N) (earlier empty schemes cannot reach it).
        if nearest_at >= limit:
            jump = limit
            if has_scheme:
                r = text.rfind("://", limit, nearest_at)
                if r > jump:
                    jump = r
            if has_esc:
                r = text.rfind(":\\/\\/", limit, nearest_at)
                if r > jump:
                    jump = r
            if has_eq:
                r = text.rfind("=//", limit, nearest_at)
                if r > jump:
                    jump = r
            pos = jump
            continue

        # O(1) fast-skip for already-redacted `scheme://[REDACTED]@host` with no further `@`/`%40` before limit.
        if (
            not has_pct
            and auth_start + red_len < limit
            and text[auth_start] == "["
            and text.startswith(_REDACTED, auth_start)
            and text[auth_start + red_len] == "@"
        ):
            after_at = auth_start + red_len + 1
            if not (after_at < limit and text[after_at] == "/"):
                next_at2 = finder_at.find_from(after_at) if finder_at is not None else -1
                if next_at2 == -1 or next_at2 >= limit:
                    pos = after_at
                    continue

        # Scan authority from auth_start up to first delimiter, `?`, `#`, or `/`.
        i = auth_start
        first_slash = -1
        last_at_before_slash = -1
        last_at_len = 1
        # Allow leading spaces strictly when followed by `[REDACTED]` (e.g. `https:// [REDACTED] <S>@host`).
        if i < limit and text[i] in (" ", "\t"):
            sp_k = i
            while sp_k < limit and text[sp_k] in (" ", "\t"):
                sp_k += 1
            if text.startswith(_REDACTED, sp_k):
                i = sp_k + red_len
        while i < limit:
            ch = text[i]
            if ch == "[" and text.startswith(_REDACTED, i):
                i += len(_REDACTED)
                continue
            if ch in (" ", "\t") and i > auth_start and text[auth_start:i].lstrip(" \t").startswith(_REDACTED):
                # Handle spaced smuggling inside authority (`https://[REDACTED] <S>@example.com/a`).
                s_end = i
                while s_end < limit and text[s_end] in (" ", "\t"):
                    s_end += 1
                k = s_end
                tok_at = -1
                tok_at_len = 1
                tok_slash = -1
                while k < limit and text[k] not in _URI_TOKEN_DELIMS and text[k] not in ("?", "#"):
                    if text[k] == "/" and tok_slash == -1:
                        tok_slash = k
                    elif text[k] == "@":
                        tok_at = k
                        tok_at_len = 1
                    elif text[k] == "%" and low.startswith("%40", k):
                        tok_at = k
                        tok_at_len = 3
                        k += 3
                        continue
                    k += 1
                if (
                    tok_at != -1
                    and "://" not in text[s_end:k]
                    and not low.startswith("mailto:", s_end)
                    and (
                        tok_slash == -1
                        or tok_at < tok_slash
                        or _BARE_HOST_RE.match(text, tok_at + tok_at_len) is not None
                    )
                ):
                    last_at_before_slash = tok_at
                    last_at_len = tok_at_len
                    first_slash = -1
                    i = k
                break
            if ch in _URI_TOKEN_DELIMS or ch in ("?", "#"):
                break
            if ch == "/":
                first_slash = i
                break
            if kind == "esc" and ch == "\\" and i + 1 < limit and text[i + 1] == "/":
                first_slash = i
                break
            if ch == "@":
                last_at_before_slash = i
                last_at_len = 1
                i += 1
                continue
            if ch == "%" and low.startswith("%40", i):
                last_at_before_slash = i
                last_at_len = 3
                i += 3
                continue
            i += 1

        # Determine whether to look past first_slash for slash-in-password or
        # redacted-marker smuggling before a real authority separator.
        # Never cross a real hostname before a path containing `@`.
        target_at = last_at_before_slash
        target_at_len = last_at_len
        if first_slash != -1:
            pre_slash = text[auth_start:first_slash]
            pre_low = low[auth_start:first_slash]
            allow_past_slash = False
            require_host_after_at = False
            if last_at_before_slash == -1:
                if pre_slash == "" and scheme != "file":
                    # Empty authority before `/` (e.g. `https:///<S>@example.com/a`).
                    allow_past_slash = True
                elif pre_slash == _REDACTED or pre_slash.startswith(_REDACTED):
                    # Bracketed redaction marker cannot be a real hostname.
                    allow_past_slash = True
                elif ":" in pre_slash or "%3a" in pre_low:
                    # Non-port colon (raw or %3A) before `/` indicates slash inside credential,
                    # while preserving real `host:port/@handle` (e.g. `example.com:8443/@alice/post`).
                    if ":" in pre_slash:
                        colon_idx = pre_slash.find(":")
                        host_part = pre_slash[:colon_idx]
                        after_colon = pre_slash[colon_idx + 1 :]
                    else:
                        colon_idx = pre_low.find("%3a")
                        host_part = pre_slash[:colon_idx]
                        after_colon = pre_slash[colon_idx + 3 :]
                    host_looks_real = (
                        ("." in host_part)
                        or (host_part.lower() == "localhost")
                        or pre_slash.startswith("[")
                    )
                    if not (host_looks_real and _is_port_digits(after_colon)) and not pre_slash.startswith("["):
                        allow_past_slash = True
                elif "." not in pre_slash and pre_low != "localhost" and not pre_slash.startswith("["):
                    # Bare non-FQDN label before `/` (e.g. `https://<S>/@example.com/a` or
                    # `https://alice/<S>@example.com/a`); require a real host after `@`.
                    allow_past_slash = True
                    require_host_after_at = True
            elif last_at_before_slash + last_at_len == first_slash:
                # Empty host immediately before slash (`@/`).
                allow_past_slash = True
            if allow_past_slash:
                j = first_slash
                last_at_extended = target_at
                last_at_ext_len = target_at_len
                while j < limit:
                    ch = text[j]
                    if ch == "[" and text.startswith(_REDACTED, j):
                        j += len(_REDACTED)
                        continue
                    if ch in _URI_TOKEN_DELIMS or ch in ("?", "#"):
                        break
                    if ch == "@":
                        last_at_extended = j
                        last_at_ext_len = 1
                        j += 1
                        continue
                    if ch == "%" and low.startswith("%40", j):
                        last_at_extended = j
                        last_at_ext_len = 3
                        j += 3
                        continue
                    j += 1
                if last_at_extended != -1 and (
                    not require_host_after_at
                    or _BARE_HOST_RE.match(text, last_at_extended + last_at_ext_len) is not None
                ):
                    target_at = last_at_extended
                    target_at_len = last_at_ext_len

        if target_at != -1:
            userinfo = text[auth_start:target_at]
            # Preserve key-authenticated SSH remote URIs (no password colon and not smuggled).
            if (
                kind == "raw"
                and scheme in _SSH_SCHEMES
                and ":" not in userinfo
                and "%3a" not in userinfo.lower()
                and "@" not in userinfo
                and "%40" not in userinfo.lower()
                and _REDACTED_WORD not in userinfo
            ):
                pos = target_at + target_at_len
                continue
            if userinfo == _REDACTED:
                pos = target_at + target_at_len
                continue
            out.append(text[last_emit:auth_start])
            out.append(_REDACTED)
            last_emit = target_at
            pos = target_at + target_at_len
            continue

        # No `@` before delimiter; advance monotonically past scanned non-`@` authority.
        pos = max(i, auth_start + 1)

    if last_emit == 0:
        return text
    out.append(text[last_emit:])
    return "".join(out)


def _redact_encoded_uri_userinfo(text: str, level: int) -> str:
    """Redact 1x (`%3A%2F%2F`) or 2x (`%253A%252F%252F`) pct-encoded URI userinfo in O(N)."""
    low = text.lower()
    if level == 1:
        sep = "%3a%2f%2f"
        eq_sep = "%3d%2f%2f"
        at_needles = ("@", "%40")
        slash_pcts: tuple[str, ...] = ("%2f",)
        space_pcts: tuple[str, ...] = ("%20",)
        colon_pcts: tuple[str, ...] = ("%3a", ":")
        red_prefixes: tuple[str, ...] = (_REDACTED.lower(), "%5bredacted%5d")
        other_stop_pcts: tuple[str, ...] = ("%3f", "%23", "%26", "%09", "%0a", "%0d")
    else:
        sep = "%253a%252f%252f"
        eq_sep = "%253d%252f%252f"
        at_needles = ("@", "%40", "%2540")
        slash_pcts = ("%252f", "%2f")
        space_pcts = ("%2520", "%20")
        colon_pcts = ("%253a", "%3a", ":")
        red_prefixes = (_REDACTED.lower(), "%5bredacted%5d", "%255bredacted%255d")
        other_stop_pcts = (
            "%253f",
            "%2523",
            "%2526",
            "%3f",
            "%23",
            "%26",
            "%09",
            "%0a",
            "%0d",
        )

    if sep not in low and eq_sep not in low:
        return text
    if not any(nd in low for nd in at_needles):
        return text

    n = len(text)
    finder_sep = _NeedleFinder(low, sep)
    finder_eq = _NeedleFinder(low, eq_sep)
    at_finders = [_NeedleFinder(low, nd) for nd in at_needles]

    out: list[str] = []
    last_emit = 0
    pos = 0

    while pos < n:
        c1 = finder_sep.find_from(pos)
        c2 = finder_eq.find_from(pos)
        if c1 == -1 and c2 == -1:
            break
        if c1 != -1 and (c2 == -1 or c1 < c2):
            sep_pos = c1
            sep_len = len(sep)
            is_eq = False
        else:
            sep_pos = c2
            sep_len = len(eq_sep)
            is_eq = True

        scheme = ""
        if not is_eq:
            scheme = _extract_scheme_before(text, low, sep_pos)
            if not scheme:
                pos = sep_pos + sep_len
                continue

        auth_start = sep_pos + sep_len
        # O(1) amortized check: is there ANY `@` / `%40` / `%2540` at or after auth_start?
        nearest_at = -1
        for af in at_finders:
            idx = af.find_from(auth_start)
            if idx != -1 and (nearest_at == -1 or idx < nearest_at):
                nearest_at = idx
        if nearest_at == -1:
            break

        # Cap scan at the next encoded scheme separator so repeated `https%3A%2F%2F` stays O(N).
        nxt1 = finder_sep.find_from(auth_start)
        nxt2 = finder_eq.find_from(auth_start)
        limit = n
        if nxt1 != -1 and nxt1 < limit:
            limit = nxt1
        if nxt2 != -1 and nxt2 < limit:
            limit = nxt2

        if nearest_at >= limit:
            pos = max(
                limit,
                low.rfind(sep, limit, nearest_at),
                low.rfind(eq_sep, limit, nearest_at),
            )
            continue

        # Scan encoded authority monotonically up to delimiter or encoded slash/query/fragment.
        i = auth_start
        last_at = -1
        last_at_len = 0
        first_slash = -1
        while i < limit:
            ch = text[i]
            if ch == "[" and text.startswith(_REDACTED, i):
                i += len(_REDACTED)
                continue
            if ch in _URI_TOKEN_DELIMS or ch in ("/", "?", "#", "&"):
                if ch == "/":
                    first_slash = i
                break
            if ch == "@":
                last_at = i
                last_at_len = 1
                i += 1
                continue
            if ch == "%":
                if level == 2 and low.startswith("%2540", i):
                    last_at = i
                    last_at_len = 5
                    i += 5
                    continue
                if low.startswith("%40", i):
                    last_at = i
                    last_at_len = 3
                    i += 3
                    continue
                hit_slash = False
                for sp in slash_pcts:
                    if low.startswith(sp, i):
                        first_slash = i
                        hit_slash = True
                        break
                if hit_slash:
                    break
                hit_space = False
                for sp in space_pcts:
                    if low.startswith(sp, i):
                        if low[auth_start:i].startswith(red_prefixes):
                            # Allow encoded space after redacted marker (`%5BREDACTED%5D%20<S>%40host`).
                            i += len(sp)
                            hit_space = True
                            break
                        hit_space = False
                        break
                else:
                    hit_space = False
                if hit_space:
                    continue
                if any(low.startswith(sp, i) for sp in space_pcts) or any(
                    low.startswith(sp, i) for sp in other_stop_pcts
                ):
                    break
            i += 1

        target_at = last_at
        target_at_len = last_at_len
        if first_slash != -1:
            pre_low = low[auth_start:first_slash]
            allow_past_slash = False
            require_host_after_at = False
            if last_at == -1:
                if pre_low == "" and scheme != "file":
                    allow_past_slash = True
                elif pre_low.startswith(red_prefixes):
                    allow_past_slash = True
                elif any(cp in pre_low for cp in colon_pcts):
                    colon_pos = -1
                    colon_len = 1
                    for cp in colon_pcts:
                        idx_c = pre_low.find(cp)
                        if idx_c != -1 and (colon_pos == -1 or idx_c < colon_pos):
                            colon_pos = idx_c
                            colon_len = len(cp)
                    host_part = pre_low[:colon_pos]
                    after_colon = pre_low[colon_pos + colon_len :]
                    host_looks_real = (
                        ("." in host_part)
                        or (host_part == "localhost")
                        or pre_low.startswith(("[", "%5b", "%255b"))
                    )
                    if not (host_looks_real and _is_port_digits(after_colon)):
                        allow_past_slash = True
                elif "." not in pre_low and pre_low != "localhost" and not pre_low.startswith(("[", "%5b", "%255b")):
                    allow_past_slash = True
                    require_host_after_at = True
            elif last_at + last_at_len == first_slash:
                allow_past_slash = True

            if allow_past_slash:
                j = first_slash
                ext_at = target_at
                ext_len = target_at_len
                while j < limit:
                    ch = text[j]
                    if ch == "[" and text.startswith(_REDACTED, j):
                        j += len(_REDACTED)
                        continue
                    if ch in _URI_TOKEN_DELIMS or ch in ("?", "#", "&"):
                        break
                    if ch == "@":
                        ext_at = j
                        ext_len = 1
                        j += 1
                        continue
                    if ch == "%":
                        if level == 2 and low.startswith("%2540", j):
                            ext_at = j
                            ext_len = 5
                            j += 5
                            continue
                        if low.startswith("%40", j):
                            ext_at = j
                            ext_len = 3
                            j += 3
                            continue
                        if any(low.startswith(sp, j) for sp in other_stop_pcts) or any(
                            low.startswith(sp, j) for sp in space_pcts
                        ):
                            break
                    j += 1
                if ext_at != -1 and (
                    not require_host_after_at
                    or _BARE_HOST_RE.match(text, ext_at + ext_len) is not None
                ):
                    target_at = ext_at
                    target_at_len = ext_len

        if target_at != -1:
            userinfo = text[auth_start:target_at]
            if (
                not is_eq
                and scheme in _SSH_SCHEMES
                and ":" not in userinfo
                and "%3a" not in userinfo.lower()
                and "%253a" not in userinfo.lower()
                and _REDACTED_WORD not in userinfo
            ):
                pos = target_at + target_at_len
                continue
            if userinfo == _REDACTED:
                pos = target_at + target_at_len
                continue
            out.append(text[last_emit:auth_start])
            out.append(_REDACTED)
            last_emit = target_at
            pos = target_at + target_at_len
            continue

        pos = max(i, auth_start + 1)

    if last_emit == 0:
        return text
    out.append(text[last_emit:])
    return "".join(out)


def _redact_bare_user_pass_at_host(text: str) -> str:
    """Redact scheme-less credentials before `@host` in strict O(N), preserving git SSH, mailto, and URLs."""
    if "@" not in text:
        return text
    n = len(text)
    out: list[str] = []
    last_emit = 0
    scan_floor = 0
    pos = 0
    while pos < n:
        at = text.find("@", pos)
        if at == -1:
            break
        # Verify right side looks like a hostname, IP, or redaction marker.
        m_host = _BARE_HOST_RE.match(text, at + 1)
        if m_host is None:
            # Keep scan_floor before `@/` so `alice@/<S>@example.com` can scan back across `@/`.
            if not (at + 1 < n and text[at + 1] == "/"):
                scan_floor = at + 1
            pos = at + 1
            continue

        floor = last_emit if last_emit > scan_floor else scan_floor
        seg_start = at
        while seg_start > floor and text[seg_start - 1] not in _BARE_STOP:
            seg_start -= 1
        if seg_start >= floor + len(_REDACTED) and text[seg_start - len(_REDACTED) : seg_start] == _REDACTED:
            seg_start -= len(_REDACTED)

        # Skip authorities already handled by URI pass (`scheme://...`), but redact bare `://<S>@host`.
        if seg_start >= 4 and text[seg_start - 3 : seg_start] == "://":
            s_pos = seg_start - 3
            s_beg = s_pos
            while s_beg > 0 and s_pos - s_beg < 16 and text[s_beg - 1] in _SCHEME_CHARS:
                s_beg -= 1
            if s_beg < s_pos and text[s_beg].isalpha():
                scan_floor = at + 1
                pos = at + 1
                continue

        seg = text[seg_start:at]
        red_start = -1

        if ":" in seg and seg != _REDACTED:
            colon_idx = seg.find(":")
            user_part = seg[:colon_idx]
            if user_part.lower() not in _BARE_USER_SKIP_SCHEMES:
                if user_part or seg_start == floor or text[seg_start - 1] in " \t\r\n\"'<>()[]{}`|,;=":
                    red_start = seg_start
        elif seg_start > floor and text[seg_start - 1] == "/":
            slash_start = seg_start
            while slash_start > floor and text[slash_start - 1] == "/":
                slash_start -= 1

            if slash_start > floor and text[slash_start - 1] == "@":
                # Bare `alice@/<S>@example.com` / `[REDACTED]@/<S>@example.com`.
                tok_start = slash_start - 1
                while tok_start > floor and text[tok_start - 1] not in _BARE_STOP:
                    tok_start -= 1
                if tok_start >= floor + len(_REDACTED) and text[tok_start - len(_REDACTED) : tok_start] == _REDACTED:
                    tok_start -= len(_REDACTED)
                red_start = tok_start
            elif slash_start > floor and text[slash_start - 1] == ":":
                # Bare `alice:/<S>@example.com`, `:/<S>@example.com`, `://<S>@example.com`, `<S>:/@example.com`.
                tok_start = slash_start - 1
                while tok_start > floor and text[tok_start - 1] not in _BARE_STOP:
                    tok_start -= 1
                if tok_start >= floor + len(_REDACTED) and text[tok_start - len(_REDACTED) : tok_start] == _REDACTED:
                    tok_start -= len(_REDACTED)
                user_part = text[tok_start : slash_start - 1]
                if user_part.lower() not in _BARE_USER_SKIP_SCHEMES:
                    red_start = tok_start
            elif slash_start >= floor + len(_REDACTED) and text[slash_start - len(_REDACTED) : slash_start] == _REDACTED:
                # Bare `[REDACTED]/<S>@example.com`.
                red_start = slash_start - len(_REDACTED)
            else:
                # Inspect the single segment before `/` (never crossing earlier `/` or `://` in URL paths).
                prev_start = slash_start
                while prev_start > floor and text[prev_start - 1] not in _BARE_STOP:
                    prev_start -= 1
                if prev_start >= floor + len(_REDACTED) and text[prev_start - len(_REDACTED) : prev_start] == _REDACTED:
                    prev_start -= len(_REDACTED)
                preceded_by_path_or_scheme = (
                    (prev_start > floor and text[prev_start - 1] == "/")
                    or (prev_start >= 3 and text[prev_start - 3 : prev_start] == "://")
                )
                if not preceded_by_path_or_scheme:
                    prev_seg = text[prev_start:slash_start]
                    prev_low = prev_seg.lower()
                    if ":" in prev_seg:
                        u_part, p_part = prev_seg.split(":", 1)
                        host_port = ("." in u_part or u_part.lower() == "localhost") and _is_port_digits(p_part)
                        if u_part.lower() not in _BARE_USER_SKIP_SCHEMES and not host_port:
                            red_start = prev_start
                    elif prev_low.endswith(("%40", "%3a")):
                        red_start = prev_start
                    elif prev_seg == "":
                        # Bare `/<S>@example.com` or `//<S>@example.com` at boundary (preserve `foo=//[REDACTED]@host`).
                        if seg and seg != _REDACTED:
                            red_start = seg_start if (seg_start - slash_start >= 2) else slash_start
                    elif seg == "" and "." not in prev_seg and prev_low != "localhost":
                        # Bare `<S>/@example.com`.
                        red_start = prev_start

        if red_start != -1 and text[red_start:at] != _REDACTED:
            out.append(text[last_emit:red_start])
            out.append(_REDACTED)
            last_emit = at
        scan_floor = at + 1
        pos = at + 1
    if last_emit == 0:
        return text
    out.append(text[last_emit:])
    return "".join(out)


def _redact_dbl_slash_redacted_tail(text: str) -> str:
    """Redact `// [REDACTED] <S>`, `//[REDACTED] <S>`, and `=// [REDACTED]` smuggling in O(N)."""
    if "//" not in text or _REDACTED_WORD not in text:
        return text
    n = len(text)
    out: list[str] = []
    last_emit = 0
    pos = 0
    stop_chars = " \t\r\n&;?#\"'<>()[]}`|,"
    while pos < n:
        idx = text.find("//", pos)
        if idx == -1:
            break
        after_slashes = idx + 2
        while after_slashes < n and text[after_slashes] == "/":
            after_slashes += 1
        j = after_slashes
        while j < n and text[j] in (" ", "\t"):
            j += 1
        if not text.startswith(_REDACTED, j):
            pos = j if j > after_slashes else after_slashes
            continue
        had_space = j > after_slashes
        red_end = j + len(_REDACTED)
        if not had_space and red_end < n and text[red_end] == "@":
            pos = red_end + 1
            continue
        glued_end = red_end
        if glued_end < n and text[glued_end] not in stop_chars and text[glued_end] not in "@/?#&%":
            while glued_end < n and text[glued_end] not in stop_chars and text[glued_end] not in "@/?#&":
                glued_end += 1
        had_glued = glued_end > red_end
        tail_end, consumed_tail = _consume_smuggled_tails(text, glued_end, stop_chars)
        preceded_by_eq_or_scheme = idx > 0 and text[idx - 1] in ("=", ":")
        if consumed_tail or had_glued or (had_space and preceded_by_eq_or_scheme):
            out.append(text[last_emit:after_slashes])
            out.append(_REDACTED)
            last_emit = tail_end
            pos = tail_end
            continue
        pos = red_end
    if last_emit == 0:
        return text
    out.append(text[last_emit:])
    return "".join(out)


def _redact_params(text: str) -> str:
    """Redact query/matrix/fragment/bare and 1x/2x pct-encoded secret params in O(N)."""
    has_eq = "=" in text
    has_pct = "%" in text
    if not has_eq and not has_pct:
        return text
    low = text.lower() if has_pct else ""
    has_enc = has_pct and ("%3d" in low or "%253d" in low)
    if not has_eq and not has_enc:
        return text

    n = len(text)
    if not low and has_pct:
        low = text.lower()
    pat = _PARAM_ENC_EQ_RE if has_enc else _PARAM_RAW_EQ_RE
    tail_stop = " \t\r\n&;?#\"'<>()[]}`|,"
    out: list[str] = []
    last_emit = 0
    pos = 0

    for m in pat.finditer(text):
        k_start = m.start(1)
        if k_start < pos:
            continue
        raw_key = m.group(1)
        if has_pct:
            if k_start >= 2 and text[k_start - 2] == "%" and low[k_start - 2 : k_start + 1] in ("%3f", "%3b"):
                k_start += 1
                raw_key = raw_key[1:]
            elif k_start >= 4 and text[k_start - 4] == "%" and low[k_start - 4 : k_start + 1] in ("%253f", "%253b"):
                k_start += 1
                raw_key = raw_key[1:]
        key_low = raw_key.lower()
        if "." in key_low:
            key_check = key_low.replace(".", "_")
        else:
            key_check = key_low
        if key_check not in _PARAM_FAST_KEYS:
            continue

        val_start = m.end()
        eq_tok = m.group(2) if has_enc else "="

        # Verify valid boundary immediately before parameter name.
        prev_is_url_delim = False
        if k_start == 0:
            boundary_ok = True
        else:
            prev_ch = text[k_start - 1]
            if prev_ch in ("?", "&", ";", "#"):
                boundary_ok = True
                prev_is_url_delim = True
            elif prev_ch in " \t\r\n\"'([,{<|":
                boundary_ok = True
            elif has_pct and k_start >= 3 and low[k_start - 3 : k_start] in ("%3f", "%26", "%3b", "%23"):
                boundary_ok = True
                prev_is_url_delim = True
            elif has_pct and k_start >= 5 and low[k_start - 5 : k_start] in ("%253f", "%2526", "%253b", "%2523"):
                boundary_ok = True
                prev_is_url_delim = True
            else:
                boundary_ok = False

        if not boundary_ok:
            continue

        key_norm = key_check.replace("-", "_")
        is_next = key_norm == "next"
        if key_norm in _URL_ONLY_PARAM_KEYS and not prev_is_url_delim:
            continue

        # Determine value end based on encoding level of `=` (`=`, `%3d`, `%253d`).
        eq_low = eq_tok.lower()
        if eq_low == "=" and val_start < n and text[val_start] in ('"', "'"):
            q = text[val_start]
            after = _scan_quoted_string_end(text, val_start, q, False)
            inner_start = val_start + 1
            inner_end = after - 1 if (after > val_start + 1 and text[after - 1] == q) else after
            inner = text[inner_start:inner_end]
            if is_next and not inner.startswith("//") and not inner.lower().startswith(("%2f%2f", "%252f%252f")):
                pos = after
                continue
            if inner == _REDACTED or inner == "":
                pos = after
                continue
            out.append(text[last_emit:inner_start])
            out.append(_REDACTED)
            if inner_end < after:
                out.append(text[inner_end:after])
            last_emit = after
            pos = after
            continue

        i = val_start
        while i < n:
            ch = text[i]
            if ch in " \t\r\n&;?#\"'<>()}`|,":
                break
            if ch in ("]", "}"):
                # Allow `[REDACTED]` itself to be consumed intact as part of the value.
                if not (ch == "]" and i >= 9 and text[i - 9 : i + 1] == _REDACTED):
                    break
            if eq_low == "%3d" and ch == "%" and low[i : i + 3] in ("%26", "%23", "%3b", "%3f", "%20", "%0a", "%0d"):
                break
            if eq_low == "%253d" and ch == "%" and (
                low[i : i + 5] in ("%2526", "%2523", "%253b", "%253f", "%2520")
                or low[i : i + 3] in ("%26", "%23", "%3b", "%3f", "%20")
            ):
                break
            i += 1
        val_end = i
        raw_val = text[val_start:val_end]

        if is_next:
            if not (
                raw_val.startswith("//")
                or raw_val.lower().startswith(("%2f%2f", "%252f%252f"))
            ):
                pos = val_end
                continue

        if raw_val == "":
            pos = val_end
            continue

        pct_lvl = 0 if eq_low == "=" else (1 if eq_low == "%3d" else 2)
        tail_end, consumed_tail = _consume_smuggled_tails(
            text, val_end, tail_stop, low=low, pct_level=pct_lvl
        )
        if raw_val == _REDACTED and not consumed_tail:
            pos = val_end
            continue
        out.append(text[last_emit:val_start])
        out.append(_REDACTED)
        last_emit = tail_end
        pos = tail_end

    if last_emit == 0:
        return text
    out.append(text[last_emit:])
    return "".join(out)


def _redact_auth_schemes(text: str) -> str:
    """Redact standalone auth schemes without `.*`, preserving trailing prose idempotently."""
    low = text.lower()
    has_single = (
        ("bear" in low)
        or ("basi" in low)
        or ("oaut" in low)
        or ("apik" in low)
        or ("api-k" in low)
        or ("auth-tok" in low)
        or ("private-tok" in low)
    )
    has_struct = ("dige" in low) or ("hawk" in low) or ("aws4" in low)
    if not has_single and not has_struct:
        return text

    tail_stop = " \t\r\n\"'<>()[]{}`|,;"

    # 1. Single-token schemes: Bearer / Basic / OAuth / Apikey / no-colon API key headers.
    if has_single:
        n = len(text)
        out: list[str] = []
        last_emit = 0
        pos = 0
        while pos < n:
            m = _SINGLE_AUTH_SCHEME_RE.search(text, pos)
            if m is None:
                break
            tok_start = m.end()
            if tok_start >= n:
                break
            i = tok_start
            if text.startswith(_REDACTED, i):
                i += len(_REDACTED)
                # Consume any smuggled suffix glued onto `[REDACTED]`.
                while i < n and text[i] not in tail_stop:
                    i += 1
                tail_end, consumed_tail = _consume_smuggled_tails(text, i, tail_stop)
                if text[tok_start:i] == _REDACTED and not consumed_tail:
                    pos = i
                    continue
                out.append(text[last_emit:tok_start])
                out.append(_REDACTED)
                last_emit = tail_end
                pos = tail_end
                continue
            if text[i] in ('"', "'"):
                q = text[i]
                q_after = _scan_quoted_string_end(text, i, q, False)
                if q_after > i + 1 and text[q_after - 1] == q and "\n" not in text[i:q_after]:
                    inner = text[i + 1 : q_after - 1]
                    tail_end, consumed_tail = _consume_smuggled_tails(text, q_after, tail_stop)
                    if inner == _REDACTED and not consumed_tail:
                        pos = q_after
                        continue
                    out.append(text[last_emit:tok_start])
                    out.append(f"{q}{_REDACTED}{q}")
                    last_emit = tail_end
                    pos = tail_end
                    continue
                pos = tok_start + 1
                continue
            while i < n and text[i] not in tail_stop:
                i += 1
            if i == tok_start:
                pos = tok_start + 1
                continue
            tail_end, _ = _consume_smuggled_tails(text, i, tail_stop)
            out.append(text[last_emit:tok_start])
            out.append(_REDACTED)
            last_emit = tail_end
            pos = tail_end
        if last_emit:
            out.append(text[last_emit:])
            text = "".join(out)

    # 2. Structured schemes: Digest / Hawk / AWS4-HMAC-SHA256 (linear comma-separated k=v scan).
    if has_struct:
        n = len(text)
        out2: list[str] = []
        last_emit = 0
        pos = 0
        while pos < n:
            m = _STRUCTURED_AUTH_SCHEME_RE.search(text, pos)
            if m is None:
                break
            val_start = m.end()
            if val_start >= n:
                break
            if text.startswith(_REDACTED, val_start):
                end_red = val_start + len(_REDACTED)
                while end_red < n and text[end_red] not in tail_stop:
                    end_red += 1
                tail_end, consumed_tail = _consume_smuggled_tails(text, end_red, tail_stop)
                if text[val_start:end_red] == _REDACTED and not consumed_tail:
                    pos = end_red
                    continue
                out2.append(text[last_emit:val_start])
                out2.append(_REDACTED)
                last_emit = tail_end
                pos = tail_end
                continue
            # Scan contiguous comma-separated `key=val` pairs strictly linearly.
            i = val_start
            matched_any = False
            while i < n:
                pm = _STRUCTURED_KV_PAIR_RE.match(text, i)
                if pm is None:
                    break
                matched_any = True
                i = pm.end()
                j = i
                while j < n and text[j] in " \t":
                    j += 1
                if j < n and text[j] == ",":
                    j += 1
                    while j < n and text[j] in " \t":
                        j += 1
                    i = j
                    continue
                break
            if not matched_any:
                pos = val_start
                continue
            tail_end, _ = _consume_smuggled_tails(text, i, tail_stop)
            out2.append(text[last_emit:val_start])
            out2.append(_REDACTED)
            last_emit = tail_end
            pos = tail_end
        if last_emit:
            out2.append(text[last_emit:])
            text = "".join(out2)
    return text


def _cmd_basename(token: str) -> str:
    base = token.rsplit("/", 1)[-1].lower()
    if base.startswith(("python3.", "python2.")):
        return "python3"
    return base


def _split_cli_segments(text: str) -> list[str]:
    """Split text into command segments on unquoted shell separators in O(N)."""
    if '"' not in text and "'" not in text:
        return _CLI_SEG_SPLIT_RE.split(text)
    segs: list[str] = []
    n = len(text)
    start = 0
    i = 0
    while i < n:
        ch = text[i]
        if ch in ('"', "'"):
            i = _scan_quoted_string_end(text, i, ch, False)
            continue
        if ch in "\n;|&()":
            segs.append(text[start:i])
            j = i + 1
            while j < n and text[j] in "\n;|&()":
                j += 1
            segs.append(text[i:j])
            start = j
            i = j
            continue
        i += 1
    segs.append(text[start:])
    return segs


def _extract_cmd_head(seg: str) -> str:
    """Extract the leading command basename of a shell segment in O(1)."""
    for m in _CLI_HEAD_TOK_RE.finditer(seg):
        tok = m.group(0)
        if tok[0] in ('"', "'"):
            inner = tok[1:-1] if len(tok) >= 2 and tok[-1] == tok[0] else tok[1:]
            base = _cmd_basename(inner)
            if base not in _WRAPPER_COMMANDS:
                return base
            continue
        if _ENV_ASSIGN_RE.match(tok):
            continue
        if tok[0] == "-":
            return ""
        base = _cmd_basename(tok)
        if base in _WRAPPER_COMMANDS:
            continue
        return base
    return ""


def _redact_cli_flags(text: str) -> str:
    """Redact CLI credential flags in O(N) with monotonic forward command-head tracking."""
    if "--" not in text and "-u" not in text and "-U" not in text:
        return text

    segs = _split_cli_segments(text)
    changed = False
    out_segs: list[str] = []
    tail_stop = " \t\r\n;|&()\"'<>[]{}`,"

    for idx_seg, seg in enumerate(segs):
        # Odd indices are separator chunks from split.
        if idx_seg % 2 == 1:
            out_segs.append(seg)
            continue
        if "--" not in seg and "-u" not in seg and "-U" not in seg:
            out_segs.append(seg)
            continue

        cmd_head = _extract_cmd_head(seg)
        if cmd_head not in _CRED_USER_COMMANDS:
            if "--" not in seg and ":" not in seg and "-U" not in seg and _REDACTED_WORD not in seg:
                out_segs.append(seg)
                continue

        seg_out: list[str] = []
        last_emit = 0
        pos = 0
        for m in _CLI_FLAG_MATCH_RE.finditer(seg):
            if m.start() < pos:
                continue
            long_flag = m.group(1)
            short_flag = m.group(3)
            flag = long_flag if long_flag is not None else short_flag
            sep = m.group(2) if long_flag is not None else m.group(4)
            raw_val = m.group(5)
            quoted = len(raw_val) >= 2 and raw_val[0] in ('"', "'") and raw_val[-1] == raw_val[0]
            inner = raw_val[1:-1] if quoted else raw_val
            flag_low = flag.lower()

            should_redact = False
            if flag_low in _ALWAYS_SECRET_CLI_FLAGS:
                should_redact = True
            elif flag_low == "--user":
                if ":" in inner or cmd_head in _CRED_USER_COMMANDS:
                    should_redact = True
                elif cmd_head in _NONCRED_USER_COMMANDS:
                    should_redact = False
                else:
                    should_redact = _REDACTED_WORD in inner
            elif flag == "-U":
                if ":" in inner or cmd_head in _CRED_USER_COMMANDS or (cmd_head == "" and not raw_val.startswith("-")):
                    should_redact = True
            elif flag == "-u":
                if cmd_head in _NONCRED_SHORT_U_COMMANDS and ":" not in inner:
                    should_redact = False
                elif raw_val.startswith("-") and sep and cmd_head not in _CRED_USER_COMMANDS:
                    should_redact = False
                elif ":" in inner or cmd_head in _CRED_USER_COMMANDS:
                    should_redact = True
                else:
                    should_redact = _REDACTED_WORD in inner

            if not should_redact or not inner:
                continue
            tail_end, consumed_tail = _consume_smuggled_tails(seg, m.end(), tail_stop)
            if inner == _REDACTED and not consumed_tail:
                pos = m.end()
                continue
            seg_out.append(seg[last_emit : m.start()])
            if quoted:
                q = raw_val[0]
                seg_out.append(f"{flag}{sep}{q}{_REDACTED}{q}")
            else:
                seg_out.append(f"{flag}{sep}{_REDACTED}")
            last_emit = tail_end
            pos = tail_end

        if last_emit:
            seg_out.append(seg[last_emit:])
            out_segs.append("".join(seg_out))
            changed = True
        else:
            out_segs.append(seg)

    return "".join(out_segs) if changed else text


def sanitize_diagnostic(text: Any) -> str:
    """Linear O(N), idempotent diagnostic sanitizer for error messages and paths."""
    raw = text if type(text) is str else str(text)
    if not raw:
        return ""
    s = _strip_controls_and_ansi(raw)
    s = _collapse_redacted_brackets(s)
    s = _redact_pem_and_ppk(s)
    s = _redact_http_headers(s)
    s = _redact_json_and_yaml_secrets(s)
    s = _redact_raw_and_eq_uri_userinfo(s)
    s = _redact_encoded_uri_userinfo(s, 1)
    s = _redact_encoded_uri_userinfo(s, 2)
    s = _redact_bare_user_pass_at_host(s)
    s = _redact_dbl_slash_redacted_tail(s)
    s = _redact_params(s)
    s = _redact_auth_schemes(s)
    s = _redact_cli_flags(s)
    if "://" in s and ("slack.com" in s or "discord" in s or "telegram.org" in s):
        s = _WEBHOOK_URL_RE.sub(_REDACTED, s)
    s = _TOKEN_PREFIX_RE.sub(_REDACTED, s)
    s = _collapse_redacted_brackets(s)
    return s


def _sanitize_single_line(text: Any) -> str:
    return " ".join(sanitize_diagnostic(text).split())


# ---- Strict validation & safe path helpers -------------------------------------------------


def _has_forbidden_control_or_unicode(text: str) -> bool:
    """Return True if text contains NUL, ASCII controls (incl. TAB/LF/CR/DEL), C1, or Cc/Cf/Cs/Zl/Zp."""
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or code == 0x7F or (0x80 <= code <= 0x9F):
            return True
        if code > 0x7F and unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            return True
    return False


def _has_lone_surrogate(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            return True
    return False


def _has_parent_traversal(raw: str) -> bool:
    """Reject any `..` path segment across `/` or `\\`, while accepting names like `a..b`."""
    for part in raw.replace("\\", "/").split("/"):
        if part == "..":
            return True
    return False


def _validate_home_str(raw: Any) -> Path:
    if type(raw) is not str:
        raise ValueError("HOME must be a string")
    if not raw or len(raw) > _MAX_HOME_LEN or raw != raw.strip():
        raise ValueError("HOME must be non-empty, trimmed, and within length limit")
    if _has_forbidden_control_or_unicode(raw):
        raise ValueError("HOME must not contain control or invisible Unicode characters")
    if len(raw.encode("utf-8")) > _MAX_HOME_LEN:
        raise ValueError(f"HOME exceeds {_MAX_HOME_LEN} byte limit")
    if not raw.startswith("/"):
        raise ValueError("HOME must be an absolute path")
    if _has_parent_traversal(raw):
        raise ValueError("HOME must not contain '..' path segments")
    return Path(raw)


def _validated_home() -> Path:
    if "HOME" not in os.environ:
        raise ValueError("HOME environment variable is not set")
    return _validate_home_str(os.environ["HOME"])


def _require_concrete_path(value: Any, name: str) -> Path:
    if type(value) is not _CONCRETE_PATH_TYPE:
        raise TypeError(f"{name} must be a Path, got {type(value).__name__}")
    return value


def _validate_label(label: Any) -> str:
    if type(label) is not str:
        raise TypeError(f"label must be str, got {type(label).__name__}")
    if not label or len(label) > _MAX_LABEL_LEN or label != label.strip():
        raise ValueError("label must be a non-empty trimmed string within length limit")
    if _has_forbidden_control_or_unicode(label):
        raise ValueError("label must not contain control or invisible Unicode characters")
    return label


def _validate_and_expand_path(path: Path, label: str) -> Path:
    raw = os.fspath(path)
    if type(raw) is not str or not raw:
        raise ValueError(f"{label} path must be non-empty")
    if _has_forbidden_control_or_unicode(raw):
        raise ValueError(f"{label} path must not contain control or invisible Unicode characters")
    if _has_parent_traversal(raw):
        raise ValueError(f"{label} path must not contain '..' segments")
    if raw == "~":
        return _validated_home()
    if raw.startswith("~/"):
        return _validated_home() / raw[2:]
    if raw.startswith("~"):
        raise ValueError(f"{label} path must not use foreign '~user' expansion")
    return path


def _canonicalize_trusted_darwin_prefix(abs_path: str) -> str:
    if sys.platform != "darwin":
        return abs_path
    for alias, target in _TRUSTED_DARWIN_ROOT_ALIASES.items():
        if abs_path == alias or abs_path.startswith(alias + "/"):
            try:
                st = os.lstat(alias)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode) and os.path.realpath(alias) == os.path.realpath(target):
                return target + abs_path[len(alias) :]
    return abs_path


def _fsync_fd(fd: int, *, is_dir: bool = False) -> None:
    try:
        os.fsync(fd)
    except OSError as exc:
        if is_dir and exc.errno in _FSYNC_IGNORED_ERRNOS:
            return
        raise


def _open_parent_dir_fd(
    path: Path,
    *,
    create: bool = False,
    dir_mode: int = 0o700,
) -> tuple[int, str, str]:
    """Open parent directory component-by-component with O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC.

    Returns ``(parent_fd, leaf_name, parent_path_str)``.
    """
    raw = os.fspath(path)
    if raw.endswith("/"):
        raise OSError(errno.EISDIR, _sanitize_single_line(f"refusing directory path target: {raw}"))
    name = path.name
    if not name or name in (".", ".."):
        raise OSError(errno.EINVAL, _sanitize_single_line(f"invalid file name in path: {raw}"))

    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    root_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC

    if path.is_absolute():
        parent_str = _canonicalize_trusted_darwin_prefix(os.fspath(path.parent))
        parts = [p for p in parent_str.split("/") if p and p != "."]
        cur_fd = os.open("/", root_flags)
        acc = "/"
    else:
        parent_raw = os.fspath(path.parent)
        parts = [p for p in parent_raw.split("/") if p and p != "."]
        cur_fd = os.open(".", root_flags)
        acc = "."

    try:
        for part in parts:
            if part in ("", ".", ".."):
                raise OSError(errno.EINVAL, f"unsafe directory segment: {part!r}")
            acc = f"/{part}" if acc == "/" else (part if acc == "." else f"{acc}/{part}")
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, dir_mode, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise OSError(
                        errno.ELOOP,
                        _sanitize_single_line(f"refusing symlink or non-directory parent: {acc}"),
                    ) from exc
                raise
            try:
                st = os.fstat(next_fd)
                if not stat.S_ISDIR(st.st_mode):
                    raise OSError(
                        errno.ENOTDIR,
                        _sanitize_single_line(f"refusing non-directory parent: {acc}"),
                    )
            except BaseException:
                os.close(next_fd)
                raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd, name, acc
    except BaseException:
        os.close(cur_fd)
        raise


# ---- Strict iterative O(N) JSON & TOML pre-parsers and tree validators ---------------------


def _check_json_str_literal(text: str, start: int) -> int:
    """Scan an RFC 8259 JSON string literal at `start`; reject controls & lone surrogates."""
    n = len(text)
    i = start + 1
    while i < n:
        m = _JSON_STR_SAFE_RE.match(text, i)
        if m is not None:
            i = m.end()
            if i >= n:
                break
        ch = text[i]
        if ch == '"':
            return i + 1
        if ord(ch) < 0x20:
            raise ValueError("JSON string contains unescaped control character")
        if ch == "\\":
            if i + 1 >= n:
                raise ValueError("unterminated JSON escape sequence")
            esc = text[i + 1]
            if esc in ('"', "\\", "/", "b", "f", "n", "r", "t"):
                i += 2
                continue
            if esc == "u":
                hex4 = text[i + 2 : i + 6]
                if len(hex4) != 4 or _HEX4_RE.fullmatch(hex4) is None:
                    raise ValueError("invalid JSON \\uXXXX escape")
                cp = int(hex4, 16)
                if 0xD800 <= cp <= 0xDBFF:
                    # High surrogate must pair immediately with a low surrogate.
                    if text[i + 6 : i + 8] != "\\u":
                        raise ValueError("JSON contains lone UTF-16 high surrogate escape")
                    hex4_low = text[i + 8 : i + 12]
                    if len(hex4_low) != 4 or _HEX4_RE.fullmatch(hex4_low) is None:
                        raise ValueError("invalid JSON \\uXXXX low surrogate escape")
                    cp2 = int(hex4_low, 16)
                    if not (0xDC00 <= cp2 <= 0xDFFF):
                        raise ValueError("JSON contains unpaired UTF-16 high surrogate escape")
                    i += 12
                    continue
                if 0xDC00 <= cp <= 0xDFFF:
                    raise ValueError("JSON contains lone UTF-16 low surrogate escape")
                i += 6
                continue
            raise ValueError("invalid JSON escape character")
        i += 1
    raise ValueError("unterminated JSON string")


def _check_json_number(text: str, start: int) -> int:
    """Scan an RFC 8259 JSON number at `start`; bound digits and reject non-finite floats."""
    n = len(text)
    i = start
    if i < n and text[i] == "-":
        i += 1
    if i >= n or not ("0" <= text[i] <= "9"):
        raise ValueError("invalid JSON number")
    int_start = i
    if text[i] == "0":
        i += 1
        if i < n and "0" <= text[i] <= "9":
            raise ValueError("JSON number must not have leading zeros")
    else:
        while i < n and "0" <= text[i] <= "9":
            i += 1
    int_digits = i - int_start
    if int_digits > MAX_INT_DIGITS:
        raise ValueError(f"JSON integer exceeds {MAX_INT_DIGITS} digits")

    is_float = False
    frac_digits = 0
    if i < n and text[i] == ".":
        is_float = True
        i += 1
        f_start = i
        while i < n and "0" <= text[i] <= "9":
            i += 1
        frac_digits = i - f_start
        if frac_digits == 0:
            raise ValueError("JSON number missing fractional digits")
        if int_digits + frac_digits > MAX_INT_DIGITS:
            raise ValueError(f"JSON number exceeds {MAX_INT_DIGITS} digits")

    if i < n and text[i] in ("e", "E"):
        is_float = True
        i += 1
        if i < n and text[i] in ("+", "-"):
            i += 1
        e_start = i
        while i < n and "0" <= text[i] <= "9":
            i += 1
        exp_digits = i - e_start
        if exp_digits == 0:
            raise ValueError("JSON number missing exponent digits")
        if exp_digits > 16:
            raise ValueError("JSON float exponent out of bounds")

    if is_float:
        val = float(text[start:i])
        if not math.isfinite(val):
            raise ValueError("JSON float must be finite")
    return i


def _preparse_json(text: str) -> None:
    """Single-pass iterative O(N) JSON validator enforcing size, depth, node, digit, and surrogate bounds."""
    if type(text) is not str:
        raise TypeError(f"JSON text must be str, got {type(text).__name__}")
    if len(text) > MAX_TEXT_BYTES:
        raise ValueError(f"JSON text exceeds {MAX_TEXT_BYTES} byte limit")
    if _has_lone_surrogate(text):
        raise ValueError("JSON text contains lone UTF-16 surrogate")
    if len(text.encode("utf-8")) > MAX_TEXT_BYTES:
        raise ValueError(f"JSON text exceeds {MAX_TEXT_BYTES} byte limit")

    n = len(text)
    i = 0
    nodes = 0
    # Stack frames: "obj_key", "obj_colon", "obj_val", "obj_next", "arr_val", "arr_next"
    # We track active container expectations iteratively with zero recursion.
    stack: list[str] = ["root_val"]

    while i < n:
        while i < n and text[i] in (" ", "\t", "\n", "\r"):
            i += 1
        if i >= n:
            break
        if not stack:
            raise ValueError("unexpected trailing data after JSON value")
        state = stack[-1]
        ch = text[i]

        if state == "obj_first_or_end":
            if ch == "}":
                stack.pop()
                i += 1
                continue
            if ch != '"':
                raise ValueError("expected JSON object key string")
            nodes += 1
            if nodes > MAX_NODES:
                raise ValueError(f"JSON exceeds {MAX_NODES} node limit")
            i = _check_json_str_literal(text, i)
            stack[-1] = "obj_colon"
            continue

        if state == "obj_key":
            if ch != '"':
                raise ValueError("expected JSON object key string")
            nodes += 1
            if nodes > MAX_NODES:
                raise ValueError(f"JSON exceeds {MAX_NODES} node limit")
            i = _check_json_str_literal(text, i)
            stack[-1] = "obj_colon"
            continue

        if state == "obj_colon":
            if ch != ":":
                raise ValueError("expected ':' after JSON object key")
            i += 1
            stack[-1] = "obj_next"
            stack.append("value")
            continue

        if state == "obj_next":
            if ch == ",":
                i += 1
                stack[-1] = "obj_key"
                continue
            if ch == "}":
                i += 1
                stack.pop()
                continue
            raise ValueError("expected ',' or '}' in JSON object")

        if state == "arr_first_or_end":
            if ch == "]":
                i += 1
                stack.pop()
                continue
            stack[-1] = "arr_next"
            stack.append("value")
            continue

        if state == "arr_next":
            if ch == ",":
                i += 1
                stack[-1] = "arr_next"
                stack.append("value")
                continue
            if ch == "]":
                i += 1
                stack.pop()
                continue
            raise ValueError("expected ',' or ']' in JSON array")

        # state in ("root_val", "value"): consume one JSON value.
        stack.pop()
        nodes += 1
        if nodes > MAX_NODES:
            raise ValueError(f"JSON exceeds {MAX_NODES} node limit")

        if ch == "{":
            if len(stack) + 1 > MAX_DEPTH:
                raise ValueError(f"JSON nesting depth exceeds {MAX_DEPTH}")
            stack.append("obj_first_or_end")
            i += 1
            continue
        if ch == "[":
            if len(stack) + 1 > MAX_DEPTH:
                raise ValueError(f"JSON nesting depth exceeds {MAX_DEPTH}")
            stack.append("arr_first_or_end")
            i += 1
            continue
        if ch == '"':
            i = _check_json_str_literal(text, i)
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            i = _check_json_number(text, i)
            continue
        if text.startswith("true", i):
            i += 4
            continue
        if text.startswith("false", i):
            i += 5
            continue
        if text.startswith("null", i):
            i += 4
            continue
        if text.startswith(("NaN", "Infinity", "-Infinity"), i):
            raise ValueError("JSON non-finite numeric constants are forbidden")
        raise ValueError("invalid JSON token")

    if stack:
        raise ValueError("incomplete JSON document")


def _reject_dup_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("JSON object contains duplicate key")
        out[key] = value
    return out


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"JSON constant not allowed: {_sanitize_single_line(token)}")


def _parse_finite_json_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("JSON float must be finite")
    return val


def _scan_toml_basic_str(text: str, start: int, multiline: bool) -> int:
    """Scan TOML basic (`\"...\"`) or multiline basic (`\"\"\"...\"\"\"`) string in O(N)."""
    n = len(text)
    i = start + (3 if multiline else 1)
    safe_re = _TOML_ML_BASIC_SAFE_RE if multiline else _TOML_BASIC_SAFE_RE
    while i < n:
        m = safe_re.match(text, i)
        if m is not None:
            i = m.end()
            if i >= n:
                break
        ch = text[i]
        if ch == "\\":
            if i + 1 >= n:
                raise ValueError("unterminated TOML escape sequence")
            esc = text[i + 1]
            if esc in ('"', "\\", "b", "f", "n", "r", "t"):
                i += 2
                continue
            if multiline and esc in (" ", "\t", "\r", "\n"):
                # Line-ending backslash trims whitespace and newlines in multiline basic strings.
                j = i + 1
                while j < n and text[j] in (" ", "\t"):
                    j += 1
                if j < n and text[j] == "\r":
                    j += 1
                if j >= n or text[j] != "\n":
                    raise ValueError("invalid TOML multiline line-ending escape")
                j += 1
                while j < n and text[j] in (" ", "\t", "\r", "\n"):
                    j += 1
                i = j
                continue
            if esc == "u":
                hex4 = text[i + 2 : i + 6]
                if len(hex4) != 4 or _HEX4_RE.fullmatch(hex4) is None:
                    raise ValueError("invalid TOML \\uXXXX escape")
                cp = int(hex4, 16)
                if 0xD800 <= cp <= 0xDFFF:
                    raise ValueError("TOML contains forbidden UTF-16 surrogate escape")
                i += 6
                continue
            if esc == "U":
                hex8 = text[i + 2 : i + 10]
                if len(hex8) != 8 or _HEX8_RE.fullmatch(hex8) is None:
                    raise ValueError("invalid TOML \\UXXXXXXXX escape")
                cp = int(hex8, 16)
                if cp > 0x10FFFF or (0xD800 <= cp <= 0xDFFF):
                    raise ValueError("TOML contains invalid Unicode scalar escape")
                i += 10
                continue
            raise ValueError("invalid TOML escape sequence")
        if ch == '"':
            if not multiline:
                return i + 1
            if text.startswith('"""', i):
                run = 3
                while i + run < n and text[i + run] == '"':
                    run += 1
                if run <= 5:
                    return i + run
                raise ValueError("invalid TOML multiline basic string delimiter")
            i += 1
            continue
        if not multiline and ch in ("\n", "\r"):
            raise ValueError("unterminated TOML basic string")
        i += 1
    raise ValueError("unterminated TOML basic string")


def _scan_toml_literal_str(text: str, start: int, multiline: bool) -> int:
    """Scan TOML literal (`'...'`) or multiline literal (`'''...'''`) string in O(N)."""
    n = len(text)
    i = start + (3 if multiline else 1)
    safe_re = _TOML_ML_LIT_SAFE_RE if multiline else _TOML_LIT_SAFE_RE
    while i < n:
        m = safe_re.match(text, i)
        if m is not None:
            i = m.end()
            if i >= n:
                break
        ch = text[i]
        if ch == "'":
            if not multiline:
                return i + 1
            if text.startswith("'''", i):
                run = 3
                while i + run < n and text[i + run] == "'":
                    run += 1
                if run <= 5:
                    return i + run
                raise ValueError("invalid TOML multiline literal string delimiter")
            i += 1
            continue
        if not multiline and ch in ("\n", "\r"):
            raise ValueError("unterminated TOML literal string")
        i += 1
    raise ValueError("unterminated TOML literal string")


def _check_toml_scalar_token(tok: str) -> None:
    """Validate TOML bare value token: reject nan/inf, huge digit counts, and float overflow."""
    low = tok.lower()
    if low in ("true", "false"):
        return
    if low in ("nan", "+nan", "-nan", "inf", "+inf", "-inf"):
        raise ValueError("TOML non-finite float constants are forbidden")
    if _TOML_DATE_LIKE_RE.match(tok):
        if len(tok) > 64:
            raise ValueError("TOML datetime token exceeds length bound")
        return
    # Numeric literal (decimal/hex/oct/bin int or float).
    core = low[1:] if low.startswith(("+", "-")) else low
    if core.startswith(("0x", "0o", "0b")):
        digits = core[2:].replace("_", "")
        if len(digits) > MAX_INT_DIGITS:
            raise ValueError(f"TOML integer exceeds {MAX_INT_DIGITS} digits")
        return
    if core and (core[0].isdigit() or core[0] == "."):
        clean = low.replace("_", "")
        digit_count = sum(1 for c in clean if "0" <= c <= "9")
        if digit_count > MAX_INT_DIGITS:
            raise ValueError(f"TOML numeric token exceeds {MAX_INT_DIGITS} digits")
        if "." in clean or "e" in clean:
            try:
                val = float(clean)
            except ValueError:
                return
            if not math.isfinite(val):
                raise ValueError("TOML float must be finite")


def _preparse_toml(text: str) -> None:
    """Single-pass iterative O(N) TOML pre-parser enforcing size, depth, node, digit, and surrogate bounds."""
    if type(text) is not str:
        raise TypeError(f"TOML text must be str, got {type(text).__name__}")
    if len(text) > MAX_TEXT_BYTES:
        raise ValueError(f"TOML text exceeds {MAX_TEXT_BYTES} byte limit")
    if _has_lone_surrogate(text):
        raise ValueError("TOML text contains lone UTF-16 surrogate")
    if len(text.encode("utf-8")) > MAX_TEXT_BYTES:
        raise ValueError(f"TOML text exceeds {MAX_TEXT_BYTES} byte limit")

    # Reject disallowed TOML control characters (U+0000-U+0008, U+000B-U+000C, U+000E-U+001F, U+007F).
    for ch in text:
        code = ord(ch)
        if code <= 0x1F and ch not in ("\t", "\n", "\r"):
            raise ValueError("TOML text contains disallowed control character")
        if code == 0x7F:
            raise ValueError("TOML text contains disallowed DEL character")

    n = len(text)
    i = 0
    nodes = 0
    current_table_depth = 0
    # Container stack entries: ("arr", None) or ("tbl", in_key_pos)
    stack: list[list[Any]] = []
    # Top-level line state: "key" or "val"
    top_state = "key"
    key_segs = 0

    while i < n:
        ch = text[i]
        if ch in (" ", "\t"):
            i += 1
            continue
        if ch == "#":
            nl = text.find("\n", i)
            i = n if nl == -1 else nl
            continue
        if ch in ("\n", "\r"):
            if not stack:
                top_state = "key"
                key_segs = 0
            i += 1
            continue

        # Table header `[a.b]` or `[[a.b]]` at top-level key position.
        if not stack and top_state == "key" and ch == "[":
            is_aot = text.startswith("[[", i)
            i += 2 if is_aot else 1
            segs = 0
            while i < n:
                while i < n and text[i] in (" ", "\t"):
                    i += 1
                if i >= n:
                    raise ValueError("unterminated TOML table header")
                c2 = text[i]
                if c2 == '"':
                    i = _scan_toml_basic_str(text, i, False)
                    segs += 1
                elif c2 == "'":
                    i = _scan_toml_literal_str(text, i, False)
                    segs += 1
                elif c2 in _TOML_BARE_KEY_CHARS:
                    while i < n and text[i] in _TOML_BARE_KEY_CHARS:
                        i += 1
                    segs += 1
                elif c2 == ".":
                    i += 1
                    continue
                elif c2 == "]":
                    i += 2 if (is_aot and text.startswith("]]", i)) else 1
                    break
                else:
                    raise ValueError("invalid TOML table header")
            if segs > MAX_DEPTH:
                raise ValueError(f"TOML table nesting depth exceeds {MAX_DEPTH}")
            current_table_depth = segs
            nodes += segs
            if nodes > MAX_NODES:
                raise ValueError(f"TOML exceeds {MAX_NODES} node limit")
            continue

        # Determine whether we are currently scanning a key or a value.
        in_key = (not stack and top_state == "key") or (bool(stack) and stack[-1][0] == "tbl" and stack[-1][1])

        if in_key:
            if stack and stack[-1][0] == "tbl" and ch == "}":
                stack.pop()
                i += 1
                continue
            if ch == "=":
                if not stack:
                    if current_table_depth + key_segs > MAX_DEPTH:
                        raise ValueError(f"TOML key nesting depth exceeds {MAX_DEPTH}")
                    top_state = "val"
                else:
                    if current_table_depth + len(stack) + stack[-1][2] > MAX_DEPTH:
                        raise ValueError(f"TOML inline table nesting depth exceeds {MAX_DEPTH}")
                    stack[-1][1] = False
                    stack[-1][2] = 0
                i += 1
                continue
            if ch == ".":
                i += 1
                continue
            if ch == '"':
                i = _scan_toml_basic_str(text, i, False)
            elif ch == "'":
                i = _scan_toml_literal_str(text, i, False)
            elif ch in _TOML_BARE_KEY_CHARS:
                while i < n and text[i] in _TOML_BARE_KEY_CHARS:
                    i += 1
            else:
                raise ValueError("invalid TOML key character")
            nodes += 1
            if nodes > MAX_NODES:
                raise ValueError(f"TOML exceeds {MAX_NODES} node limit")
            if not stack:
                key_segs += 1
                if current_table_depth + key_segs > MAX_DEPTH:
                    raise ValueError(f"TOML key nesting depth exceeds {MAX_DEPTH}")
            else:
                stack[-1][2] += 1
                if current_table_depth + len(stack) + stack[-1][2] > MAX_DEPTH:
                    raise ValueError(f"TOML inline table nesting depth exceeds {MAX_DEPTH}")
            continue

        # Value position.
        if ch == "[":
            if current_table_depth + len(stack) + 1 > MAX_DEPTH:
                raise ValueError(f"TOML nesting depth exceeds {MAX_DEPTH}")
            stack.append(["arr", False, 0])
            nodes += 1
            if nodes > MAX_NODES:
                raise ValueError(f"TOML exceeds {MAX_NODES} node limit")
            i += 1
            continue
        if ch == "{":
            if current_table_depth + len(stack) + 1 > MAX_DEPTH:
                raise ValueError(f"TOML nesting depth exceeds {MAX_DEPTH}")
            stack.append(["tbl", True, 0])
            nodes += 1
            if nodes > MAX_NODES:
                raise ValueError(f"TOML exceeds {MAX_NODES} node limit")
            i += 1
            continue
        if ch == "]":
            if not stack or stack[-1][0] != "arr":
                raise ValueError("unmatched ']' in TOML")
            stack.pop()
            i += 1
            continue
        if ch == "}":
            if not stack or stack[-1][0] != "tbl":
                raise ValueError("unmatched '}' in TOML")
            stack.pop()
            i += 1
            continue
        if ch == ",":
            if stack and stack[-1][0] == "tbl":
                stack[-1][1] = True
                stack[-1][2] = 0
            i += 1
            continue
        if ch == '"':
            ml = text.startswith('"""', i)
            i = _scan_toml_basic_str(text, i, ml)
            nodes += 1
            if nodes > MAX_NODES:
                raise ValueError(f"TOML exceeds {MAX_NODES} node limit")
            continue
        if ch == "'":
            ml = text.startswith("'''", i)
            i = _scan_toml_literal_str(text, i, ml)
            nodes += 1
            if nodes > MAX_NODES:
                raise ValueError(f"TOML exceeds {MAX_NODES} node limit")
            continue

        m_tok = _TOML_VAL_TOKEN_RE.match(text, i)
        if m_tok is None:
            raise ValueError("invalid TOML value token")
        _check_toml_scalar_token(m_tok.group(0))
        nodes += 1
        if nodes > MAX_NODES:
            raise ValueError(f"TOML exceeds {MAX_NODES} node limit")
        i = m_tok.end()

    if stack:
        raise ValueError("unterminated TOML array or inline table")


def _validate_tree_bounds(
    root: Any,
    *,
    allow_none: bool,
    allow_dates: bool,
    label: str,
) -> None:
    """Iteratively validate exact types, depth, node count, cycles, finite floats, and surrogates."""
    # Explicit DFS stack: (value, depth, entered)
    stack: list[tuple[Any, int, bool]] = [(root, 0, False)]
    active_ids: set[int] = set()
    nodes = 0

    while stack:
        val, depth, entered = stack.pop()
        if entered:
            active_ids.discard(id(val))
            continue

        nodes += 1
        if nodes > MAX_NODES:
            raise ValueError(f"{label} exceeds {MAX_NODES} node limit")
        if depth > MAX_DEPTH:
            raise ValueError(f"{label} nesting depth exceeds {MAX_DEPTH}")

        t = type(val)
        if t is dict:
            vid = id(val)
            if vid in active_ids:
                raise ValueError(f"{label} contains cyclic dict reference")
            active_ids.add(vid)
            stack.append((val, depth, True))
            for k, child in val.items():
                if type(k) is not str:
                    raise TypeError(f"{label} keys must be str, got {type(k).__name__}")
                if _has_lone_surrogate(k):
                    raise ValueError(f"{label} key contains lone UTF-16 surrogate")
                stack.append((child, depth + 1, False))
            continue
        if t is list:
            vid = id(val)
            if vid in active_ids:
                raise ValueError(f"{label} contains cyclic list reference")
            active_ids.add(vid)
            stack.append((val, depth, True))
            for child in val:
                stack.append((child, depth + 1, False))
            continue
        if t is str:
            if _has_lone_surrogate(val):
                raise ValueError(f"{label} string contains lone UTF-16 surrogate")
            continue
        if t is bool:
            continue
        if t is int:
            if abs(val) >= _MAX_INT_ABS:
                raise ValueError(f"{label} integer exceeds {MAX_INT_DIGITS} digits")
            continue
        if t is float:
            if not math.isfinite(val):
                raise ValueError(f"{label} float must be finite")
            continue
        if allow_none and val is None:
            continue
        if allow_dates and t in (datetime.datetime, datetime.date, datetime.time):
            continue
        raise TypeError(f"unsupported {label} value type: {t.__name__}")


def _deep_copy_bounded(root: Any) -> Any:
    """Iterative deep copy for validated JSON/TOML values with cycle/depth/node bounds."""
    _validate_tree_bounds(root, allow_none=True, allow_dates=True, label="value")
    # Iterative clone using post-order frame stack.
    t_root = type(root)
    if t_root not in (dict, list):
        return root

    placeholder = object()
    result_holder: list[Any] = [placeholder]
    # Frame: (source, parent_container, key_or_index)
    work: list[tuple[Any, Any, Any]] = [(root, result_holder, 0)]
    while work:
        src, parent, slot = work.pop()
        ts = type(src)
        if ts is dict:
            cloned_dict: dict[str, Any] = {}
            parent[slot] = cloned_dict
            for k, v in reversed(list(src.items())):
                work.append((v, cloned_dict, k))
        elif ts is list:
            cloned_list: list[Any] = [None] * len(src)
            parent[slot] = cloned_list
            for idx in range(len(src) - 1, -1, -1):
                work.append((src[idx], cloned_list, idx))
        else:
            parent[slot] = src
    return result_holder[0]


def _canonical_entry_key(entry: Any) -> Any:
    """Build a hashable structural key for O(N) deep-equality list deduplication."""
    out_slot: list[Any] = [None]
    # Frame: (op, payload, target_list, target_idx)
    stack: list[tuple[str, Any, list[Any], int]] = [("visit", entry, out_slot, 0)]
    while stack:
        op, val, target, tidx = stack.pop()
        if op == "finish_dict":
            items, buf = val
            target[tidx] = ("dict", tuple((items[j][0], buf[j]) for j in range(len(items))))
            continue
        if op == "finish_list":
            target[tidx] = ("list", tuple(val))
            continue
        tv = type(val)
        if tv is dict:
            items = sorted(val.items(), key=lambda kv: kv[0])
            buf: list[Any] = [None] * len(items)
            stack.append(("finish_dict", (items, buf), target, tidx))
            for j, (_, v) in enumerate(items):
                stack.append(("visit", v, buf, j))
        elif tv is list:
            buf_l: list[Any] = [None] * len(val)
            stack.append(("finish_list", buf_l, target, tidx))
            for j, item in enumerate(val):
                stack.append(("visit", item, buf_l, j))
        elif tv is bool:
            target[tidx] = ("bool", val)
        elif tv is int:
            target[tidx] = ("int", val)
        elif tv is float:
            # Normalize -0.0 to 0.0 to match Python equality while keeping float distinct from bool.
            target[tidx] = ("float", 0.0 if val == 0.0 else val)
        elif tv is str:
            target[tidx] = ("str", val)
        elif val is None:
            target[tidx] = ("none", None)
        else:
            target[tidx] = (tv.__name__, val)
    return out_slot[0]


# ---- Public API ----------------------------------------------------------------------------


def merge_owned(live: Any, desired: Any) -> Any:
    """Keep unowned live keys; apply owned desired keys.

    Desired dicts recurse and keep live-only keys when live is a dict. Ordinary
    lists retain the first occurrence of each deeply equal entry in desired then
    live order. Entries are opaque whole values: compare and deep-copy their
    original content without normalizing nested dicts/lists or merging by
    identity. For ordinary collection lists, an empty desired list preserves live
    entries; deletion requires removing entries explicitly outside this helper.
    Dictionary `args` lists (e.g., `mcp_servers.<name>.args`) are atomic
    positional argv vectors like Codex top-level `notify`: when owned, desired
    replaces live whole (preserving repeated flags and allowing `[]` to clear
    live args); when unowned, live `args` stays intact. New/type-changing desired
    dictionaries recurse by key until each list boundary; new/type-changing
    ordinary lists deduplicate outer entries on the first merge, too. Otherwise
    desired replaces live. Results are deep copies, so changing them never
    changes either input.
    """
    _validate_tree_bounds(live, allow_none=True, allow_dates=True, label="live")
    _validate_tree_bounds(desired, allow_none=True, allow_dates=True, label="desired")

    result_holder: list[Any] = [None]
    # Iterative work stack: (live_val, desired_val, target_container, target_slot, depth)
    work: list[tuple[Any, Any, Any, Any, int]] = [(live, desired, result_holder, 0, 0)]
    nodes = 0

    while work:
        cur_live, cur_desired, parent, slot, depth = work.pop()
        if depth > MAX_DEPTH:
            raise ValueError(f"merge nesting depth exceeds {MAX_DEPTH}")
        nodes += 1
        if nodes > MAX_NODES:
            raise ValueError(f"merge exceeds {MAX_NODES} node limit")

        if type(cur_desired) is dict:
            out_dict: dict[str, Any] = _deep_copy_bounded(cur_live) if type(cur_live) is dict else {}
            parent[slot] = out_dict
            for key, value in cur_desired.items():
                # `args` is an executable's positional argv, like `notify`: repeated flags are meaningful
                # and the whole vector is replaced, never unioned or deduped (Codex review on #771).
                if key == "args" and type(value) is list:
                    out_dict[key] = _deep_copy_bounded(value)
                elif key in out_dict:
                    work.append((out_dict[key], value, out_dict, key, depth + 1))
                else:
                    work.append((None, value, out_dict, key, depth + 1))
            continue

        if type(cur_desired) is list:
            out_list: list[Any] = []
            seen_keys: set[Any] = set()
            combined = list(cur_desired)
            if type(cur_live) is list:
                combined.extend(cur_live)
            for entry in combined:
                ck = _canonical_entry_key(entry)
                if ck not in seen_keys:
                    seen_keys.add(ck)
                    out_list.append(_deep_copy_bounded(entry))
            parent[slot] = out_list
            continue

        parent[slot] = _deep_copy_bounded(cur_desired)

    return result_holder[0]


def refuse_live_home(path: Path, home: Path | None = None) -> str | None:
    """Return a refusal message if path is the operator's live Claude/Codex config."""
    _require_concrete_path(path, "path")
    if home is not None:
        _require_concrete_path(home, "home")

    try:
        home_base = _validated_home() if home is None else _validate_and_expand_path(home, "home")
    except ValueError as exc:
        return _sanitize_single_line(f"refusing to write: {exc}")

    try:
        path_expanded = _validate_and_expand_path(path, "write target")
    except ValueError as exc:
        return _sanitize_single_line(f"refusing to write: {exc}")

    try:
        home_resolved = home_base.resolve(strict=False)
    except OSError as exc:
        return _sanitize_single_line(f"refusing to write: cannot resolve home ({exc.strerror})")

    try:
        path_resolved = path_expanded.resolve(strict=False)
    except OSError as exc:
        return _sanitize_single_line(f"refusing to write: cannot resolve target ({exc.strerror})")

    path_lexical = path_expanded if path_expanded.is_absolute() else (Path(os.getcwd()) / path_expanded)
    path_candidates = {
        path_lexical,
        path_resolved,
        Path(_canonicalize_trusted_darwin_prefix(os.fspath(path_lexical))),
        Path(_canonicalize_trusted_darwin_prefix(os.fspath(path_resolved))),
    }

    for rel in _LIVE_REFUSE:
        target_lex = home_base / rel
        target_from_res = home_resolved / rel
        try:
            target_res = target_from_res.resolve(strict=False)
        except OSError:
            target_res = target_from_res
        target_candidates = {
            target_lex,
            target_from_res,
            target_res,
            Path(_canonicalize_trusted_darwin_prefix(os.fspath(target_lex))),
            Path(_canonicalize_trusted_darwin_prefix(os.fspath(target_res))),
        }
        if path_candidates & target_candidates:
            return f"refusing to write live {rel} (order 11); pass a temp or fixture path"
        # Detect hardlinks or symlink aliases when both exist on disk.
        for tc in (target_lex, target_res):
            try:
                if os.path.samefile(path_expanded, tc):
                    return f"refusing to write live {rel} (order 11); pass a temp or fixture path"
            except OSError:
                pass
    return None


def load_json(text: str) -> dict[str, Any]:
    _preparse_json(text)
    try:
        data = json.loads(
            text,
            object_pairs_hook=_reject_dup_json_pairs,
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_json_float,
            strict=True,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"invalid JSON (at line {exc.lineno}, column {exc.colno}): {_sanitize_single_line(exc.msg)}"
        ) from None
    if type(data) is not dict:
        raise ValueError("JSON root must be an object")
    return data


def dump_json(data: dict[str, Any]) -> str:
    if type(data) is not dict:
        raise TypeError(f"JSON root must be a dict, got {type(data).__name__}")
    _validate_tree_bounds(data, allow_none=True, allow_dates=False, label="JSON")
    return json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False) + "\n"


def load_toml(text: str) -> dict[str, Any]:
    _preparse_toml(text)
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        loc_m = _TOML_LOC_RE.search(str(exc))
        loc = f" {loc_m.group(0)}" if loc_m else ""
        raise ValueError(f"invalid TOML{loc}: parse failed (text withheld)") from None
    if type(data) is not dict:
        raise ValueError("TOML root must be a table")
    _validate_tree_bounds(data, allow_none=False, allow_dates=True, label="TOML")
    return data


def _toml_escape_basic_string(value: str) -> str:
    """Escape a Python str as a valid TOML 1.0 basic string (incl. all controls and DEL)."""
    if _has_lone_surrogate(value):
        raise ValueError("TOML string contains lone UTF-16 surrogate")
    out: list[str] = ['"']
    append = out.append
    for ch in value:
        code = ord(ch)
        if ch == "\\":
            append("\\\\")
        elif ch == '"':
            append('\\"')
        elif ch == "\b":
            append("\\b")
        elif ch == "\t":
            append("\\t")
        elif ch == "\n":
            append("\\n")
        elif ch == "\f":
            append("\\f")
        elif ch == "\r":
            append("\\r")
        elif code < 0x20 or code == 0x7F:
            append(f"\\u{code:04x}")
        else:
            append(ch)
    append('"')
    return "".join(out)


def _toml_key(key: str) -> str:
    if type(key) is not str:
        raise TypeError(f"TOML key must be str, got {type(key).__name__}")
    if _BARE_KEY.fullmatch(key):
        return key
    return _toml_escape_basic_string(key)


def _toml_scalar(value: Any) -> str:
    tv = type(value)
    if tv is bool:
        return "true" if value else "false"
    if tv is int:
        if abs(value) >= _MAX_INT_ABS:
            raise ValueError(f"TOML integer exceeds {MAX_INT_DIGITS} digits")
        return str(value)
    if tv is float:
        if not math.isfinite(value):
            raise ValueError("TOML float must be finite")
        return repr(value)
    if tv is str:
        return _toml_escape_basic_string(value)
    raise TypeError(f"unsupported TOML scalar type: {tv.__name__}")


def _toml_array(value: list[Any], *, _depth: int = 0, _budget: list[int] | None = None, _active: set[int] | None = None) -> str:
    if type(value) is not list:
        raise TypeError(f"TOML array must be list, got {type(value).__name__}")
    if _depth > MAX_DEPTH:
        raise ValueError(f"TOML array nesting depth exceeds {MAX_DEPTH}")
    budget = [0] if _budget is None else _budget
    active = set() if _active is None else _active
    vid = id(value)
    if vid in active:
        raise ValueError("TOML array contains cyclic reference")
    budget[0] += 1
    if budget[0] > MAX_NODES:
        raise ValueError(f"TOML exceeds {MAX_NODES} node limit")
    if not value:
        return "[]"
    active.add(vid)
    try:
        parts: list[str] = []
        for item in value:
            ti = type(item)
            if ti is list:
                parts.append(_toml_array(item, _depth=_depth + 1, _budget=budget, _active=active))
            elif ti is dict:
                raise TypeError("array of tables is not supported by this encoder")
            else:
                budget[0] += 1
                if budget[0] > MAX_NODES:
                    raise ValueError(f"TOML exceeds {MAX_NODES} node limit")
                parts.append(_toml_scalar(item))
        return "[ " + ", ".join(parts) + ",]"
    finally:
        active.discard(vid)


def _dump_toml_impl(
    data: dict[str, Any],
    prefix: tuple[str, ...],
    budget: list[int],
    active: set[int],
) -> str:
    if len(prefix) > MAX_DEPTH:
        raise ValueError(f"TOML table nesting depth exceeds {MAX_DEPTH}")
    did = id(data)
    if did in active:
        raise ValueError("TOML table contains cyclic reference")
    budget[0] += 1
    if budget[0] > MAX_NODES:
        raise ValueError(f"TOML exceeds {MAX_NODES} node limit")

    active.add(did)
    try:
        lines: list[str] = []
        scalars: list[tuple[str, Any]] = []
        tables: list[tuple[str, dict[str, Any]]] = []
        for key, value in data.items():
            if type(key) is not str:
                raise TypeError(f"TOML key must be str, got {type(key).__name__}")
            if type(value) is dict:
                tables.append((key, value))
            else:
                scalars.append((key, value))
        for key, value in scalars:
            k = _toml_key(key)
            if type(value) is list:
                lines.append(
                    f"{k} = {_toml_array(value, _depth=len(prefix) + 1, _budget=budget, _active=active)}"
                )
            else:
                budget[0] += 1
                if budget[0] > MAX_NODES:
                    raise ValueError(f"TOML exceeds {MAX_NODES} node limit")
                lines.append(f"{k} = {_toml_scalar(value)}")
        if scalars and tables and prefix == ():
            lines.append("")
        for key, value in tables:
            path = prefix + (key,)
            header = ".".join(_toml_key(p) for p in path)
            # Emit header even for empty tables so round-trips keep the key.
            lines.append(f"[{header}]")
            body = _dump_toml_impl(value, path, budget, active)
            if body:
                lines.append(body.rstrip("\n"))
            lines.append("")
        return "\n".join(lines).rstrip() + ("\n" if lines else "")
    finally:
        active.discard(did)


def dump_toml(data: dict[str, Any], prefix: tuple[str, ...] = ()) -> str:
    """Minimal TOML encoder for merge output (dicts -> tables; lists/scalars inline)."""
    if type(data) is not dict:
        raise TypeError(f"TOML root must be a dict, got {type(data).__name__}")
    if type(prefix) is not tuple:
        raise TypeError(f"TOML prefix must be a tuple, got {type(prefix).__name__}")
    for part in prefix:
        if type(part) is not str:
            raise TypeError(f"TOML prefix entries must be str, got {type(part).__name__}")
    return _dump_toml_impl(data, prefix, [0], set())


def atomic_write(path: Path, text: str, mode: int | None = None) -> None:
    """Write text beside path via mkstemp + fchmod(0o600) + fsync + os.replace + dir fsync."""
    _require_concrete_path(path, "path")
    if type(text) is not str:
        raise TypeError(f"text must be str, got {type(text).__name__}")
    if _has_lone_surrogate(text):
        raise ValueError("text contains lone UTF-16 surrogate")
    encoded = text.encode("utf-8", errors="strict")
    if len(encoded) > MAX_TEXT_BYTES:
        raise ValueError(f"text exceeds {MAX_TEXT_BYTES} byte limit")

    if mode is not None:
        if type(mode) is not int:
            raise TypeError(f"mode must be int or None, got {type(mode).__name__}")
        if mode < 0 or mode > 0o777:
            raise ValueError("mode must be within 0o000..0o777")

    try:
        clean_path = _validate_and_expand_path(path, "write target")
    except ValueError as exc:
        raise OSError(errno.EINVAL, _sanitize_single_line(str(exc))) from exc

    parent_fd, leaf_name, parent_dir_str = _open_parent_dir_fd(clean_path, create=True)
    tmp_name = ""
    tmp_path = ""
    fd: int | None = None
    replaced = False

    try:
        # Reject existing symlink, non-regular, or hardlinked target before creating temp file.
        target_mode = 0o600 if mode is None else mode
        try:
            existing_st = os.stat(leaf_name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            existing_st = None
        if existing_st is not None:
            if stat.S_ISLNK(existing_st.st_mode):
                raise OSError(
                    errno.ELOOP,
                    _sanitize_single_line(f"refusing symlink target: {clean_path}"),
                )
            if not stat.S_ISREG(existing_st.st_mode):
                raise OSError(
                    errno.EINVAL,
                    _sanitize_single_line(f"refusing non-regular target: {clean_path}"),
                )
            if existing_st.st_nlink != 1:
                raise OSError(
                    errno.EMLINK,
                    _sanitize_single_line(f"refusing hardlinked target: {clean_path}"),
                )
            if mode is None:
                target_mode = stat.S_IMODE(existing_st.st_mode) & 0o777

        safe_stem = leaf_name[:80]
        fd, tmp_path = tempfile.mkstemp(prefix=f".{safe_stem}.", suffix=".tmp", dir=parent_dir_str)
        tmp_name = os.path.basename(tmp_path)

        # Verify temp file lives in the exact verified parent_fd inode (no parent-swap TOCTOU).
        tmp_fd_st = os.fstat(fd)
        tmp_dir_st = os.stat(tmp_name, dir_fd=parent_fd, follow_symlinks=False)
        if (
            not stat.S_ISREG(tmp_fd_st.st_mode)
            or tmp_fd_st.st_nlink != 1
            or tmp_fd_st.st_dev != tmp_dir_st.st_dev
            or tmp_fd_st.st_ino != tmp_dir_st.st_ino
        ):
            raise OSError(
                errno.ELOOP,
                _sanitize_single_line(f"temp file parent verification failed: {clean_path}"),
            )

        os.fchmod(fd, 0o600)
        fh = os.fdopen(fd, "wb")
        fd = None  # Ownership transferred to fh.
        with fh:
            fh.write(encoded)
            fh.flush()
            _fsync_fd(fh.fileno(), is_dir=False)
            if target_mode != 0o600:
                os.fchmod(fh.fileno(), target_mode)

        # Re-verify target right before anchored renameat.
        try:
            recheck_st = os.stat(leaf_name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            recheck_st = None
        if recheck_st is not None:
            if stat.S_ISLNK(recheck_st.st_mode):
                raise OSError(
                    errno.ELOOP,
                    _sanitize_single_line(f"refusing symlink target: {clean_path}"),
                )
            if not stat.S_ISREG(recheck_st.st_mode):
                raise OSError(
                    errno.EINVAL,
                    _sanitize_single_line(f"refusing non-regular target: {clean_path}"),
                )
            if recheck_st.st_nlink != 1:
                raise OSError(
                    errno.EMLINK,
                    _sanitize_single_line(f"refusing hardlinked target: {clean_path}"),
                )

        os.replace(tmp_name, leaf_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        replaced = True
        _fsync_fd(parent_fd, is_dir=True)
    except BaseException:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if not replaced and tmp_name:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                if tmp_path:
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass
        raise
    finally:
        os.close(parent_fd)


def _read_bounded_stdin(label: str) -> str:
    chunks: list[str] = []
    total_bytes = 0
    while True:
        chunk = sys.stdin.read(_READ_CHUNK_BYTES)
        if not chunk:
            break
        if "\x00" in chunk:
            raise SystemExit(
                f"modify_merge: cannot read {_sanitize_single_line(label)} stdin: contains NUL byte"
            )
        if _has_lone_surrogate(chunk):
            raise SystemExit(
                f"modify_merge: cannot read {_sanitize_single_line(label)} stdin: invalid UTF-8 surrogate"
            )
        total_bytes += len(chunk.encode("utf-8"))
        if total_bytes > MAX_TEXT_BYTES:
            raise SystemExit(
                f"modify_merge: cannot read {_sanitize_single_line(label)} stdin: exceeds {MAX_TEXT_BYTES} byte limit"
            )
        chunks.append(chunk)
    return "".join(chunks)


def read_text(path: Path | None, label: str) -> str:
    safe_label = _sanitize_single_line(_validate_label(label))
    if path is None:
        return _read_bounded_stdin(safe_label)

    _require_concrete_path(path, "path")
    safe_path = _sanitize_single_line(os.fspath(path))
    try:
        clean_path = _validate_and_expand_path(path, safe_label)
    except ValueError as exc:
        raise SystemExit(
            f"modify_merge: cannot read {safe_label} {safe_path}: {_sanitize_single_line(str(exc))}"
        ) from exc

    parent_fd: int | None = None
    fd: int | None = None
    try:
        parent_fd, leaf_name, _ = _open_parent_dir_fd(clean_path, create=False)
        open_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        fd = os.open(leaf_name, open_flags, dir_fd=parent_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        if st.st_nlink != 1:
            raise OSError(errno.EMLINK, "refusing hardlinked file")
        if st.st_size > MAX_TEXT_BYTES:
            raise OSError(errno.EFBIG, f"file exceeds {MAX_TEXT_BYTES} byte limit")

        buf = bytearray()
        while True:
            remaining = (MAX_TEXT_BYTES + 1) - len(buf)
            chunk = os.read(fd, min(_READ_CHUNK_BYTES, remaining))
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > MAX_TEXT_BYTES:
                raise OSError(errno.EFBIG, f"file exceeds {MAX_TEXT_BYTES} byte limit")
        if b"\x00" in buf:
            raise OSError(errno.EINVAL, "file contains NUL byte")
        try:
            return bytes(buf).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise SystemExit(
                f"modify_merge: cannot read {safe_label} {safe_path}: invalid UTF-8"
            ) from exc
    except OSError as exc:
        reason = _sanitize_single_line(exc.strerror or str(exc))
        raise SystemExit(
            f"modify_merge: cannot read {safe_label} {safe_path}: {reason}"
        ) from exc
    finally:
        if fd is not None:
            os.close(fd)
        if parent_fd is not None:
            os.close(parent_fd)
