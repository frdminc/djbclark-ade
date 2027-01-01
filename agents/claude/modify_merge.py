#!/usr/bin/env python3
"""Merge owned Claude settings.json keys into a live document (chezmoi modify_ helper).

    agents/claude/modify_merge.py --desired RENDERED.json [--live LIVE.json] [--write OUT.json]

Reads the live JSON object from --live or stdin, merges owned keys from the rendered
template (--desired), keeps unowned live keys, and writes the result to --write or
stdout. Refuses the operator's live ~/.claude/settings.json (order 11).

Exit: 0 ok, 1 refused/failed, 2 usage.
"""
from __future__ import annotations

import argparse
import errno
import importlib.util
import json
import math
import os
import re
import stat
import sys
import tempfile
import unicodedata
from pathlib import Path
from typing import Any, NoReturn

MAX_JSON_BYTES = 2 * 1024 * 1024  # 2 MiB upper bound for settings JSON and stdin
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 100_000
MAX_JSON_INT_DIGITS = 64
MAX_JSON_FRAC_DIGITS = 128
MAX_JSON_EXP_DIGITS = 10
MAX_DIAG_LEN = 4096

_READ_CHUNK_BYTES = 65_536
_READ_CHUNK_CHARS = 16_384
_MAX_LABEL_LEN = 64
_MAX_HOME_LEN = 4096
_CONCRETE_PATH_TYPE = type(Path("."))

_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_DIR_OPEN_FLAGS = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
_ROOT_DIR_OPEN_FLAGS = os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC
_FILE_READ_FLAGS = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC

_DIR_FSYNC_IGNORED_ERRNOS = frozenset(
    {
        errno.EINVAL,
        errno.EROFS,
        errno.EBADF,
        errno.ENOTSUP,
        errno.EOPNOTSUPP,
    }
)

_TRUSTED_DARWIN_ROOT_ALIASES = {
    "/tmp": "/private/tmp",
    "/var": "/private/var",
    "/etc": "/private/etc",
}

_LIVE_REFUSE_RELS = (
    Path(".claude") / "settings.json",
    Path(".codex") / "config.toml",
)

_REDACTED = "[REDACTED]"
_REDACTED_WORD = "REDACTED"


def _cat(*parts: str) -> str:
    return "".join(parts)


# ---------------------------------------------------------------------------
# Strict control-character, surrogate, path, and HOME validation helpers
# ---------------------------------------------------------------------------

# Rejects ALL ASCII C0 (including NUL, TAB, LF, CR, ESC), DEL, and C1 (\x80-\x9f).
_STRICT_FORBIDDEN_ASCII_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_FORBIDDEN_UNICODE_CATS = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def _has_forbidden_control(text: str) -> bool:
    """Return True if ``text`` contains NUL, ASCII controls (incl. TAB/LF/CR), C1, or Cc/Cf/Cs/Zl/Zp."""
    if _STRICT_FORBIDDEN_ASCII_RE.search(text) is not None:
        return True
    if text.isascii():
        return False
    for ch in text:
        if unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATS:
            return True
    return False


def _has_lone_surrogate(text: str) -> bool:
    if text.isascii():
        return False
    return _SURROGATE_RE.search(text) is not None


def _has_parent_traversal(raw: str) -> bool:
    """Reject any ``..`` path segment across ``/`` or ``\\``, while accepting names like ``a..b``."""
    for part in raw.replace("\\", "/").split("/"):
        if part == "..":
            return True
    return False


def _validate_home_str(raw: Any) -> Path:
    """Validate HOME as exact str, bounded, absolute, trimmed, control-free, with no '..' segments."""
    if type(raw) is not str:
        raise ValueError("HOME must be a string")
    if not raw or raw != raw.strip():
        raise ValueError("HOME must be non-empty and trimmed")
    if len(raw) > _MAX_HOME_LEN:
        raise ValueError(f"HOME must be at most {_MAX_HOME_LEN} characters")
    if _has_forbidden_control(raw):
        raise ValueError("HOME must not contain control or invisible Unicode characters")
    if len(raw.encode("utf-8")) > _MAX_HOME_LEN:
        raise ValueError(f"HOME must be at most {_MAX_HOME_LEN} UTF-8 bytes")
    if not raw.startswith("/"):
        raise ValueError("HOME must be an absolute path")
    if _has_parent_traversal(raw):
        raise ValueError("HOME must not contain '..' path segments")
    return Path(raw)


def _validated_home() -> Path:
    if "HOME" not in os.environ:
        raise ValueError("HOME environment variable is not set")
    return _validate_home_str(os.environ["HOME"])


def _validate_label(label: Any) -> str:
    if type(label) is not str:
        raise TypeError(f"label must be str, got {type(label).__name__}")
    if not label or len(label) > _MAX_LABEL_LEN or label != label.strip():
        raise ValueError("label must be a non-empty trimmed string within length limit")
    if _has_forbidden_control(label):
        raise ValueError("label must not contain control or invisible Unicode characters")
    return label


def _validate_and_expand_path(raw_or_path: Any, label: str) -> Path:
    """Validate a path string or concrete Path and expand leading '~' via validated HOME."""
    safe_label = _validate_label(label)
    if type(raw_or_path) is str:
        raw = raw_or_path
    elif type(raw_or_path) is _CONCRETE_PATH_TYPE:
        raw = os.fspath(raw_or_path)
        if type(raw) is not str:
            raise TypeError(f"{safe_label} path must be string-backed")
    else:
        raise TypeError(f"{safe_label} path must be str or Path, got {type(raw_or_path).__name__}")

    if not raw or not raw.strip():
        raise ValueError(f"{safe_label} path must be non-empty")
    if _has_forbidden_control(raw):
        raise ValueError(f"{safe_label} path must not contain control or invisible Unicode characters")
    if _has_parent_traversal(raw):
        raise ValueError(f"{safe_label} path must not contain '..' segments")
    if raw.endswith("/"):
        raise ValueError(f"{safe_label} path must name a file, not a directory")

    if raw == "~":
        raise ValueError(f"{safe_label} path must name a file, not a home directory")
    if raw.startswith("~/"):
        expanded = _validated_home() / raw[2:]
    elif raw.startswith("~"):
        raise ValueError(f"{safe_label} path must not use foreign '~user' expansion")
    else:
        expanded = Path(raw)

    leaf = expanded.name
    if not leaf or leaf in (".", ".."):
        raise ValueError(f"{safe_label} path must name a regular file")
    return expanded


# ---------------------------------------------------------------------------
# Linear O(N) idempotent diagnostic sanitizer (errors / argparse / stderr)
# ---------------------------------------------------------------------------

_ANSI_TRIGGERS = ("\x1b", "\x9b", "\x9d", "\x90", "\x98", "\x9e", "\x9f")
_ANSI_ESC_RE = re.compile(
    r"(?:"
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)"
    r"|\x9d[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)"
    r"|\x1b[PX\^_][^\x1b\x9c]*(?:\x1b\\|\x9c|$)"
    r"|[\x90\x98\x9e\x9f][^\x1b\x9c]*(?:\x1b\\|\x9c|$)"
    r"|\x1b[ -/]+[0-~]"
    r"|\x1b[@-Z\\-_]"
    r"|\x1b[0-9=><}~|clmno]"
    r"|\x1b"
    r")"
)
# Preserves \t (0x09) and \n (0x0a) for HTTP obs-fold & YAML block folding; strips bare \r and all other C0/DEL/C1.
_DIAG_ASCII_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]+")

# PEM (label width {0,64} covers PKCS#8 `BEGIN PRIVATE KEY` through PGP/SSH2) and PuTTY PPK.
_PEM_BEGIN_MARKER = _cat("-----", "BEGIN ")
_PEM_HEADER_RE = re.compile(
    _cat(
        r"-----BEGIN [A-Z0-9 _-]{0,64}(?:PRI",
        r"VATE KEY|PGP PRI",
        r"VATE KEY BLOCK|SSH2 ENCRYPTED PRI",
        r"VATE KEY)[A-Z0-9 _-]{0,32}-----",
    )
)
_PEM_END_RE = re.compile(
    _cat(
        r"-----END [A-Z0-9 _-]{0,64}(?:PRI",
        r"VATE KEY|PGP PRI",
        r"VATE KEY BLOCK|SSH2 ENCRYPTED PRI",
        r"VATE KEY)[A-Z0-9 _-]{0,32}-----",
    )
)
_PEM_META_LINE_RE = re.compile(
    r"^(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset|Cipher):[^\n]*$"
)
_PEM_BODY_LINE_RE = re.compile(r"^(?:[A-Za-z0-9+/=_-]{8,}|=[A-Za-z0-9+/]{4})$")

_PUTTY_MARKER_LOW = _cat("putty-", "user-key-", "file-")
_PUTTY_HEADER_RE = re.compile(_cat(r"(?i)putty-", r"user-key-", r"file-\d+:[^\n]*"))
_PUTTY_META_PREFIXES = (
    "encryption:",
    "comment:",
    "public-lines:",
    "private-lines:",
    "private-mac:",
    "private-hash:",
    "key-derivation:",
    "argon2-",
)

# HTTP headers (incl. x-goog-*, x-amz-*, private-token, multi-space `API  Key:`, quoted -H, obs-fold, CRLF, JSON-escaped).
_HTTP_HEADER_SET = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "www-authenticate",
        "proxy-authenticate",
        "cookie",
        "set-cookie",
        "api-key",
        "apikey",
        "api-token",
        "api-secret",
        "secret-key",
        "secret-token",
        "access-key",
        "access-token",
        "private-key",
        "private-token",
        "auth-key",
        "auth-token",
        "session-key",
        "session-token",
        "csrf-token",
        "client-secret",
        "client-key",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-refresh-token",
        "x-secret-key",
        "x-session-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-private-token",
        "x-vault-token",
        "x-github-token",
        "x-gitlab-token",
        "x-slack-signature",
        "x-hub-signature",
        "x-hub-signature-256",
        "x-hmac-signature",
        "x-signature",
        "x-functions-key",
        "x-supabase-api-key",
        "x-client-secret",
        "x-webhook-secret",
        "x-aws-ec2-metadata-token",
        "x-token",
        "ocp-apim-subscription-key",
        "anthropic-api-key",
        "openai-api-key",
    }
)
_HTTP_HEADER_CLI_PAT = (
    r"(?:proxy-)?authori[sz]ation"
    r"|(?:www|proxy)-authenticate"
    r"|(?:set-)?cookie"
    r"|x-goog-[a-z0-9-]{1,40}"
    r"|x-amz-[a-z0-9-]{1,40}"
    r"|x-(?:api|auth|access|refresh|secret|session|csrf|xsrf|private|vault|github|gitlab|slack|hub|hmac|functions|supabase|client|webhook|aws-ec2-metadata)[ \t-]+(?:key|token|secret|signature(?:-256)?)"
    r"|x-(?:token|signature)"
    r"|ocp-apim-subscription-key"
    r"|(?:anthropic|openai)-api-key"
    r"|(?:api|secret|access|private|auth|session|csrf|client)[ \t-]+(?:key|token|secret)"
    r"|apikey"
)
_CLI_HEADER_QUOTED_RE = re.compile(
    r"""((?:^|[\s;|&(`])(?:-H|--header)(?:[ \t]+|=)(["']))("""
    + _HTTP_HEADER_CLI_PAT
    + r""")([ \t]*:[ \t]*)([^\n"']*)(\2)""",
    re.IGNORECASE,
)
_HTTP_TOKEN_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-")
_HTTP_MULTIWORD_LAST = frozenset({"key", "token", "secret"})
_HTTP_HEADER_VAL_UNQUOTED_RE = re.compile(r"(?:[^\n\\]+|\\(?![rn]))*")
_HTTP_HEADER_VAL_DQUOTE_RE = re.compile(r'(?:[^\n\\"]+|\\(?![rn"\\]))*')
_HTTP_HEADER_VAL_SQUOTE_RE = re.compile(r"[^\n']*")
_HTTP_HEADER_VAL_ESCAPED_RE = re.compile(r'(?:[^\n\\"]+|\\(?![rn"]))*')
_HTTP_OBSFOLD_LINE_RE = re.compile(r"\n[ \t]+[^\n]+")

# JSON & YAML secret keys.
_SECRET_KEY_PAT = (
    r"(?:api|access|refresh|id|auth|bearer|session|csrf|xsrf|private|oauth|github|gitlab|bot|slack|discord|vault|personal[_-]access)[_-]token"
    r"|(?:api|access|private|signing|encryption|master|auth|service|consumer|subscription|license|secret|aws[_-]secret[_-]access|aws[_-]access|x[_-]goog[_-]api|x[_-]api)[_-]key(?:[_-]id)?"
    r"|(?:client|app|signing|webhook|jwt|session|shared|consumer)[_-]secret"
    r"|apikey|password|passwd|pwd|passphrase|password[_-]hash|secret|token|authorization|proxy[_-]authorization"
    r"|cookie|set[_-]cookie|credential|credentials|otp|totp|hotp|auth[_-]code|authorization[_-]code|oauth[_-]code|mfa[_-]code|hmac|signature"
    r"|x[_-]goog[_-][a-z0-9_-]{1,32}|x[_-]amz[_-][a-z0-9_-]{1,32}"
    r"|jsessionid|session[_-]?id|phpsessid"
)
_JSON_SECRET_KEY_RE = re.compile(
    r'(\\?")(' + _SECRET_KEY_PAT + r')\1([ \t]*:[ \t]*)(\1)',
    re.IGNORECASE,
)
_JSON_RAW_STR_RE = re.compile(r'(?:[^"\\\n]+|\\.)*')
_YAML_SECRET_LINE_RE = re.compile(
    r"""^([ \t]*(?:-[ \t]+)?)(["']?)("""
    + _SECRET_KEY_PAT
    + r""")(\2)([ \t]*:[ \t]*)(.*)$""",
    re.IGNORECASE,
)
_YAML_BLOCK_SCALAR_RE = re.compile(r"^[|>](?:[+-]?\d?|\d?[+-]?)[ \t]*(?:#.*)?$")

# CLI flags with monotonic O(N) command-head tracking.
_CLI_LONG_ALWAYS_SECRET = frozenset(
    {
        "--token",
        "--access-token",
        "--auth-token",
        "--refresh-token",
        "--api-token",
        "--private-token",
        "--bearer",
        "--oauth2-bearer",
        "--api-key",
        "--apikey",
        "--secret",
        "--secret-key",
        "--client-secret",
        "--signing-key",
        "--private-key",
        "--password",
        "--passwd",
        "--pass",
        "--passphrase",
        "--proxy-pass",
        "--proxy-password",
        "--http-password",
        "--ftp-password",
        "--proxy-user",
        "--proxy-auth",
    }
)
_CLI_ALL_TRACKED_FLAGS = _CLI_LONG_ALWAYS_SECRET | frozenset({"--user", "-u"})
_CLI_CRED_COMMANDS = frozenset(
    {
        "curl",
        "wget",
        "psql",
        "mysql",
        "mariadb",
        "mongosh",
        "mongo",
        "redis-cli",
        "ftp",
        "lftp",
        "http",
        "httpie",
        "https",
        "xh",
        "gh",
        "docker",
        "podman",
        "skopeo",
        "helm",
        "svn",
        "p4",
        "smbclient",
        "rpcclient",
        "ncftp",
        "aria2c",
        "htpasswd",
        "mosquitto_pub",
        "mosquitto_sub",
    }
)
_CLI_SAFE_U_COMMANDS = frozenset(
    {
        "python",
        "python2",
        "python3",
        "pypy",
        "pypy3",
        "git",
        "diff",
        "sort",
        "uniq",
        "rm",
        "cp",
        "mv",
        "ls",
        "ln",
        "id",
        "ps",
        "date",
        "cut",
        "pytest",
        "uv",
        "tar",
        "zip",
        "unzip",
        "grep",
        "rg",
        "sed",
        "awk",
        "perl",
        "ruby",
        "chown",
        "chmod",
        "mkdir",
        "env",
        "xargs",
        "systemctl",
        "journalctl",
        "mount",
        "umount",
        "adb",
    }
)
_CLI_SAFE_USER_COMMANDS = frozenset(
    {
        "adb",
        "sudo",
        "su",
        "runuser",
        "docker",
        "podman",
        "systemctl",
        "journalctl",
        "pip",
        "pip3",
        "useradd",
        "usermod",
        "userdel",
        "chown",
        "ps",
        "id",
        "pkill",
        "pgrep",
        "killall",
        "ssh",
        "scp",
        "rsync",
        "crontab",
    }
)
_CLI_WRAPPERS = frozenset(
    {"env", "sudo", "command", "time", "nice", "nohup", "timeout", "xargs", "exec"}
)
_CLI_SEP_CHARS = frozenset("\n;|&`()")
_CLI_SEP_SPLIT_RE = re.compile(r"(\n|&&|\|\||[;|&`()])")
_CLI_LEAD_CHARS = frozenset(" \t\n;|&`(")
_CLI_VAL_PAT = r"""(?:"(?:[^"\\\n]+|\\.)*"|'(?:[^'\n])*'|(?:\[REDACTED\]|[^\s;|&`()"']+)+)"""
_CLI_FLAG_SUB_RE = re.compile(
    r"(-(?:-[A-Za-z][A-Za-z0-9-]{2,20}|[uU]))"
    r"(?:(=)(" + _CLI_VAL_PAT + r")"
    r"|([ \t]+)(" + _CLI_VAL_PAT + r")"
    r"|([^\s;|&`()]+))?"
)
_CLI_FAST_CRED_U_RE = re.compile(r"(^|[\s;|&(`])(-[uU])([ \t]+|=)[^\s;|&`()\"']+")
_CLI_FAST_CRED_U_ATT_RE = re.compile(r"(^|[\s;|&(`])(-[uU])[^\s;|&`()\"'=:]+:(?!//)[^\s;|&`()\"']*")
_CLI_FAST_CRED_U_SAFE_RE = re.compile(
    r"[A-Za-z0-9._/+-]+(?:[ \t]+-[uU][ \t]+\[REDACTED\])+[ \t]*"
)
_CLI_WS_RE = re.compile(r"[ \t]+")
_CLI_WORD_RE = re.compile(r"""[^\s;|&`()'"]+""")
_CLI_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_CLI_PYTHON_NAME_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?$")

# URI userinfo scanners (raw/backslash/proto-rel/=//, 1x pct, 2x pct, bare cred-at-host).
_URI_DBL_SLASH_PREV = frozenset(":= \t\n\"'([{")
_URI_AUTH_REV_STOP = frozenset(" \t\n\r\"'<>(){},;?#/\\")
_URI_SCHEME_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+.-")
_URI_SSH_SCHEMES = frozenset({"ssh", "git+ssh"})
_URI_RAW_BSLASH_PREFIX_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{1,15}:\\\\?/\\\\?/")
_URI_RAW_AUTH_RE = re.compile(r'(?:[^\s"\'<>(){},;?#/\\]+|\\[^/])*')
_URI_RAW_NONDELIM_RE = re.compile(r'[^\s"\'<>(){},;?#\\]*')
_URI_SLASHES_RE = re.compile(r"/+")
_URI_ENC1_PREFIX_RE = re.compile(
    r"(?:[A-Za-z][A-Za-z0-9+.-]{1,15}(?:%3[Aa]%2[Ff]%2[Ff]|://)|(?:=|%3[Dd])%2[Ff]%2[Ff]|%2[Ff]%2[Ff])"
)
_URI_ENC1_AUTH_RE = re.compile(
    r'(?:[^\s"\'<>(){},;?#/\\&=%]+|%(?!(?:2[Ff]|3[Ff]|23|26|20|0[AaDd9])))*'
)
_URI_ENC1_SLASHES_RE = re.compile(r"(?:%2[Ff]|/)+")
_URI_ENC2_PREFIX_RE = re.compile(
    r"(?:[A-Za-z][A-Za-z0-9+.-]{1,15}%253[Aa]%252[Ff]%252[Ff]|(?:=|%253[Dd])%252[Ff]%252[Ff]|%252[Ff]%252[Ff])"
)
_URI_ENC2_AUTH_RE = re.compile(
    r'(?:[^\s"\'<>(){},;?#/\\&=%]+|%(?!(?:25(?:2[Ff]|3[Ff]|23|26|20|0[AaDd9])|2[Ff]|3[Ff]|23|26|20|0[AaDd9])))*'
)
_URI_ENC2_SLASHES_RE = re.compile(r"(?:%252[Ff]|%2[Ff]|/)+")
_BARE_SPAN_DELIMS = frozenset(" \t\n\r\"'<>(){},;")
_BARE_EXCLUDED_SCHEMES = frozenset(
    {
        "mailto",
        "xmpp",
        "sip",
        "sips",
        "acct",
        "http",
        "https",
        "ftp",
        "ftps",
        "ssh",
        "git",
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

_URI_KNOWN_SCHEMES = frozenset(
    {"http", "https", "ftp", "ftps", "ssh", "git+ssh", "ws", "wss", "postgres", "postgresql", "mysql", "redis", "rediss", "mongodb", "amqp", "amqps", "ldap", "ldaps"}
)

# Standalone HTTP auth schemes (zero `.*`; strictly linear, preserves trailing prose idempotently).
_AUTH_TOKEN_PREFIX_RE = re.compile(
    _cat(
        r"(?i)(?<![A-Za-z0-9_.-])(Bear",
        r"er|Bas",
        r"ic|OAu",
        r"th|Api",
        r"key)([ \t]+)",
    )
)
_HDR_API_KEY_NOCOLON_RE = re.compile(
    _cat(
        r"(?i)(?<![A-Za-z0-9_.-])(x(?:-|[ \t]+))?api(?:-|[ \t]+)key([ \t]+)",
    )
)
_AUTH_STOP_CHARS = frozenset(" \t\r\n\"'<>(){}`|,;")
_CLI_STOP_CHARS = frozenset(" \t\r\n;|&`()'\"")
_SMUG_STOP_CHARS = frozenset(" \t\r\n\"'<>(){}`|,;&")
_PARAM_SMUG_STOP_CHARS = frozenset(" \t\r\n&;#\"'<>(){}`|,[]")
_SMUG_LEAD_PREV = frozenset(" \t\n\r=\"'([{|;&,")
_BENIGN_UPPER_WORDS = frozenset(
    {
        "OK",
        "HTTP",
        "HTTPS",
        "API",
        "URL",
        "URI",
        "TLS",
        "SSL",
        "DNS",
        "EOF",
        "TCP",
        "UDP",
        "SSH",
        "CLI",
        "JSON",
        "YAML",
        "TOML",
        "HTML",
        "XML",
        "UTF",
        "ASCII",
        "GET",
        "PUT",
        "POST",
        "HEAD",
        "PATCH",
        "DELETE",
        "OPTIONS",
        "ERROR",
        "WARN",
        "INFO",
        "DEBUG",
        "FAIL",
        "FAILED",
        "TRUE",
        "FALSE",
        "NULL",
        "NONE",
        "REDACTED",
    }
)
_STRUCTURED_AUTH_SCHEME_RE = re.compile(
    _cat(r"(?i)(?<![A-Za-z0-9_.-])(Digest|Hawk|AWS4", r"-HMAC-", r"SHA256)([ \t]+)")
)
_STRUCTURED_KV_PAIR_RE = re.compile(
    r'[A-Za-z][A-Za-z0-9_-]{0,31}=(?:(?:"[^"\n\r]{0,512}")|(?:[^\s,"\'\n\r]{1,512}))'
)

# Query / matrix / fragment / bare params (raw `=`, 1x `%3D`, 2x `%253D`).
_BARE_PARAM_NAMES = frozenset(
    {
        "api_token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "bearer_token",
        "session_token",
        "csrf_token",
        "xsrf_token",
        "private_token",
        "oauth_token",
        "secret_token",
        "api_key",
        "access_key",
        "private_key",
        "signing_key",
        "encryption_key",
        "master_key",
        "auth_key",
        "secret_key",
        "client_key",
        "x_goog_api_key",
        "x_api_key",
        "x_auth_token",
        "client_secret",
        "app_secret",
        "api_secret",
        "signing_secret",
        "webhook_secret",
        "jwt_secret",
        "session_secret",
        "shared_secret",
        "apikey",
        "password",
        "passwd",
        "pwd",
        "pass",
        "passphrase",
        "password_hash",
        "db_password",
        "proxy_password",
        "user_pass",
        "secret",
        "token",
        "key",
        "authorization",
        "proxy_authorization",
        "jsessionid",
        "session_id",
        "sessionid",
        "sid",
        "phpsessid",
        "cookie",
        "set_cookie",
        "otp",
        "totp",
        "hotp",
        "auth_code",
        "oauth_code",
        "authorization_code",
        "mfa_code",
        "hmac",
        "x_goog_sig",
        "x_goog_signature",
        "x_amz_signature",
        "x_amz_security_token",
        "x_amz_credential",
        "sig",
        "signature",
        "next",
        "credential",
        "credentials",
        "jwt",
    }
)
_DELIM_ONLY_PARAM_NAMES = frozenset({"code"})
_SPACED_PARAM_NAMES = frozenset(
    {
        "api_token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "bearer_token",
        "session_token",
        "private_token",
        "oauth_token",
        "api_key",
        "access_key",
        "private_key",
        "signing_key",
        "secret_key",
        "client_secret",
        "app_secret",
        "signing_secret",
        "webhook_secret",
        "jwt_secret",
        "apikey",
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "authorization",
        "auth_code",
        "x_goog_sig",
    }
)
_PARAM_KEY_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")
_PARAM_DELIMS = frozenset("?&;#")
_PARAM_BOUNDARY_PREV = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")
_PARAM_AUTH_PREFIX_RE = re.compile(_cat(r"(?i)(?:Bear", r"er|Bas", r"ic|OAu", r"th|Api", r"key)[ \t]+"))
_AUTH_TOKEN_VAL_RE = re.compile(
    r"(?:\[REDACTED\]|[A-Za-z0-9_~+/=:%-]+|\.(?=[A-Za-z0-9_~+/=:%-]))+"
)
_PARAM_VAL_RAW_RE = re.compile(r'(?:\[REDACTED\]|[^\s&;#"\'<>(){}`|,\[\]]+|\[+(?!REDACTED\]))+')
_PARAM_VAL_ENC1_RE = re.compile(
    r'(?:\[REDACTED\]|[^\s&;#"\'<>(){}`|,\[\]%]+|%(?!(?:26|23|3[Bb]|3[Ff]|20|0[AaDd]))|\[+(?!REDACTED\]))+'
)
_PARAM_VAL_ENC2_RE = re.compile(
    r'(?:\[REDACTED\]|[^\s&;#"\'<>(){}`|,\[\]%]+|%(?!(?:25(?:26|23|3[Bb]|3[Ff]|20)|26|23|3[Bb]|3[Ff]|20))|\[+(?!REDACTED\]))+'
)

# Webhooks, JWTs, DER PKCS#8 base64 (incl. after '='), and vendor token prefixes.
_SLACK_WEBHOOK_RE = re.compile(
    _cat(r"(https?://hooks", r"\.slack\.com/(?:services|workflows|triggers)/)[A-Za-z0-9/_-]{10,}")
)
_DISCORD_WEBHOOK_RE = re.compile(
    _cat(
        r"(https?://(?:(?:ptb|canary)\.)?(?:discord",
        r"\.com|discordapp\.com)/api/(?:v\d+/)?web",
        r"hooks/)\d{15,25}/[A-Za-z0-9._-]{20,}",
    )
)
_TELEGRAM_WEBHOOK_RE = re.compile(
    _cat(r"(https?://api\.telegram\.org/bot)\d{6,15}:[A-Za-z0-9_-]{20,}")
)
_DER_B64_RE = re.compile(
    _cat(
        r"(?<![A-Za-z0-9+/_-])(?:",
        r"MI",
        r"[ICDEFGHIJK][A-Za-z0-9+/_-]{36,}={0,2}|",
        r"MHc",
        r"CAQEE[A-Za-z0-9+/_-]{24,}={0,2}|",
        r"MC4",
        r"CAQAw[A-Za-z0-9+/_-]{24,}={0,2}|",
        r"LS0tLS1CRUdJTi[A-Za-z0-9+/_-]{16,}={0,2}",
        r")(?![A-Za-z0-9+/_-])",
    )
)
_JWT_RE = re.compile(
    _cat(
        r"\bey",
        r"J[A-Za-z0-9_-]{6,}\.ey",
        r"J[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b",
    )
)
_TOKEN_UNDERSCORE_NEEDLES = (
    _cat("github", "_pat_"),
    _cat("gh", "p_"),
    _cat("gh", "o_"),
    _cat("gh", "u_"),
    _cat("gh", "s_"),
    _cat("gh", "r_"),
    "hf_",
    "npm_",
    "gsk_",
    "dop_v1_",
    _cat("sk_", "live_"),
    _cat("sk_", "test_"),
    _cat("rk_", "live_"),
    _cat("rk_", "test_"),
    "whsec_",
)
_TOKEN_UNDERSCORE_RE = re.compile(
    _cat(
        r"\b(?:",
        r"gh",
        r"[pousr]_[A-Za-z0-9]{20,}",
        r"|github",
        r"_pat_[A-Za-z0-9_]{20,}",
        r"|hf_[A-Za-z0-9]{20,}",
        r"|npm_[A-Za-z0-9]{20,}",
        r"|gsk_[A-Za-z0-9]{20,}",
        r"|dop_v1_[a-f0-9]{32,}",
        r"|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}",
        r"|whsec_[A-Za-z0-9]{16,}",
        r")\b",
    )
)
_TOKEN_HYPHEN_NEEDLES = (
    _cat("py", "pi-"),
    "gl",
    _cat("xo", "x"),
    _cat("xa", "pp-"),
    "AGE-",
    "sq0",
    _cat("s", "k-"),
    "pplx-",
    "xai-",
)
_TOKEN_HYPHEN_RE = re.compile(
    _cat(
        r"\b(?:",
        r"py",
        r"pi-[A-Za-z0-9_-]{16,}",
        r"|gl(?:pat|ptt|o|rt|dct|ft|imt|agent)-[A-Za-z0-9_-]{16,}",
        r"|xo",
        r"x[abprsec]-[A-Za-z0-9-]{10,}",
        r"|xa",
        r"pp-\d-[A-Za-z0-9-]{10,}",
        r"|AGE-SECRET-KEY-1[A-Z0-9]{30,}",
        r"|sq0(?:atp|csp)-[A-Za-z0-9_-]{20,}",
        r"|s",
        r"k-(?:ant-|proj-|svcacct-|live-|test-)?[A-Za-z0-9_-]{16,}",
        r"|pplx-[A-Za-z0-9]{20,}",
        r"|xai-[A-Za-z0-9]{20,}",
        r")\b",
    )
)
_TOKEN_AWS_NEEDLES = (
    _cat("A", "KIA"),
    _cat("A", "SIA"),
    _cat("A", "IDA"),
    _cat("A", "ROA"),
    _cat("A", "NPA"),
    _cat("A", "NVA"),
    _cat("A", "BIA"),
    _cat("A", "CCA"),
)
_TOKEN_AWS_RE = re.compile(_cat(r"\bA(?:KIA|SIA|IDA|ROA|NPA|NVA|BIA|CCA)[A-Z0-9]{16}\b"))
_TOKEN_GOOGLE_RE = re.compile(
    _cat(r"\b(?:AI", r"za[0-9A-Za-z_-]{30,}|ya", r"29\.[0-9A-Za-z._-]{20,})\b")
)
_TOKEN_DAPI_RE = re.compile(r"\bdapi[a-f0-9]{32}\b")
_DOT_TOKEN_PREFIX_RE = re.compile(
    _cat(
        r"\b(?:",
        r"S",
        r"G\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}",
        r"|[MNO][A-Za-z0-9_-]{17,32}\.[A-Za-z0-9_-]{5,8}\.[A-Za-z0-9_-]{24,48}",
        r"|mfa\.[A-Za-z0-9_-]{20,}",
        r"|hvs\.[A-Za-z0-9_-]{20,}",
        r")\b",
    )
)
_TOKEN_PREV_BLOCK = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_TOKEN_HYPHEN_PREV_BLOCK = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")
_DOT_PREV_BLOCK = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")


def _strip_ansi_and_controls(text: str) -> str:
    """Strip ECMA-48 ANSI/C1 escapes (incl. 8-bit OSC/DCS/SOS/PM/APC & index-0) and controls."""
    if "\r" in text:
        text = text.replace("\r\n", "\n")
    if any(ch in text for ch in _ANSI_TRIGGERS):
        text = _ANSI_ESC_RE.sub("", text)
    text = _DIAG_ASCII_CTRL_RE.sub("", text)
    if text.isascii():
        return text
    out: list[str] = []
    append = out.append
    for ch in text:
        if ch in ("\n", "\t"):
            append(ch)
        elif unicodedata.category(ch) not in _FORBIDDEN_UNICODE_CATS:
            append(ch)
    return "".join(out)


def _collapse_redacted_brackets(text: str) -> str:
    """Collapse nested ``[[REDACTED]]`` pairs in strict O(N) without eating enclosing brackets."""
    if _REDACTED_WORD not in text or ("[[" not in text and "]]" not in text):
        return text
    n = len(text)
    word_len = len(_REDACTED_WORD)
    out: list[str] = []
    last_emit = 0
    pos = 0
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


def _match_redacted_bracket_span(text: str, start: int) -> tuple[int, int]:
    """Match ``[REDACTED]`` or balanced ``[[...REDACTED...]]`` at ``start`` without eating outer ``]``."""
    n = len(text)
    if start >= n or text[start] != "[":
        return (start, 0)
    j = start
    while j < n and text[j] == "[":
        j += 1
    l_cnt = j - start
    if not text.startswith(_REDACTED_WORD, j):
        return (start, 0)
    k = j + len(_REDACTED_WORD)
    r_cnt = 0
    while k < n and text[k] == "]" and r_cnt < l_cnt:
        k += 1
        r_cnt += 1
    if r_cnt < l_cnt:
        return (start, 0)
    return (k, l_cnt)


def _is_clean_url_without_userinfo(tok: str) -> bool:
    """Return True if ``tok`` is a clean URL (no raw/encoded secret userinfo) to preserve."""
    low = tok.lower()
    if low.startswith("mailto:"):
        return True
    if not low.startswith(("http://", "https://", "ftp://", "ftps://", "ssh://", "git+ssh://")):
        return False
    if "@" not in tok and "%40" not in low and "%2540" not in low:
        return True
    scheme_end = low.find("://")
    if scheme_end == -1:
        return False
    rest = tok[scheme_end + 3 :]
    slash = rest.find("/")
    auth = rest if slash == -1 else rest[:slash]
    auth_low = auth.lower()
    if "@" not in auth and "%40" not in auth_low and "%2540" not in auth_low:
        return True
    if auth.startswith(f"{_REDACTED}@") and auth.count("@") == 1 and "%40" not in auth_low:
        return True
    return low.startswith(("ssh://", "git+ssh://")) and auth.count("@") == 1 and ":" not in auth.split("@", 1)[0]


def _looks_like_smuggled_secret(tok: str) -> bool:
    """Heuristically detect secret-shaped tokens following ``[REDACTED]`` while sparing prose/URLs."""
    if _is_clean_url_without_userinfo(tok):
        return False
    core = tok.rstrip(".,;:!?")
    if not core or core.startswith("HTTP/"):
        return False
    if _REDACTED_WORD in core:
        return True
    if core.startswith("//"):
        return True
    if core.startswith("-") and len(core) <= 3:
        return False
    if core.startswith("--") and "=" not in core and not any("0" <= c <= "9" for c in core):
        return False
    if len(core) < 2:
        return False
    has_digit = False
    has_upper = False
    has_lower = False
    has_nonfirst_upper = False
    has_sym = False
    has_slash = False
    hyphen_count = 0
    for idx, ch in enumerate(core):
        if "0" <= ch <= "9":
            has_digit = True
        elif "A" <= ch <= "Z":
            has_upper = True
            if idx > 0:
                has_nonfirst_upper = True
        elif "a" <= ch <= "z":
            has_lower = True
        elif ch == "-":
            hyphen_count += 1
        elif ch == "/":
            has_slash = True
        elif ch in "_=+~@%$!#*^":
            has_sym = True
    if has_sym:
        return True
    if has_slash and (has_digit or has_upper or len(core) >= 8):
        return True
    if has_digit:
        if core.isdigit():
            return len(core) >= 4
        if len(core) <= 3 and core[0] in ("v", "V"):
            return False
        return True
    if has_nonfirst_upper:
        return core not in _BENIGN_UPPER_WORDS
    if hyphen_count >= 2:
        return True
    if hyphen_count == 1 and len(core) >= 16:
        return True
    return len(core) >= 20 and has_lower


def _scan_glued_redacted_tail(
    text: str,
    start: int,
    stop_chars: frozenset[str],
) -> tuple[int, bool]:
    """Consume chars or ``[REDACTED]`` spans glued directly after a redacted marker."""
    n = len(text)
    cur = start
    had_glued = False
    while cur < n:
        ch = text[cur]
        if ch == "[":
            red_end, b_depth = _match_redacted_bracket_span(text, cur)
            if b_depth >= 1:
                cur = red_end
                had_glued = True
                continue
            break
        if ch in stop_chars or ch == "]":
            break
        cur += 1
        had_glued = True
    return (cur, had_glued)


def _scan_smuggled_tail(
    text: str,
    start: int,
    *,
    hard_marker: bool,
    stop_chars: frozenset[str],
    preserve_kv_redacted: bool = False,
) -> int:
    """Monotonically consume smuggled ``[REDACTED]`` chains and trailing secret tokens in O(N)."""
    n = len(text)
    cur = start
    active_hard = hard_marker
    consumed_hard_tok = False
    while cur < n:
        ws_end = cur
        while ws_end < n and text[ws_end] in (" ", "\t"):
            ws_end += 1
        if ws_end == cur or ws_end >= n:
            break
        if text[ws_end] == "[":
            red_end, b_depth = _match_redacted_bracket_span(text, ws_end)
            if b_depth >= 1:
                glued_end, had_glued = _scan_glued_redacted_tail(text, red_end, stop_chars)
                active_hard = True
                consumed_hard_tok = False
                cur = glued_end if had_glued else red_end
                continue
            break
        if text[ws_end] in stop_chars:
            break
        tok_end = ws_end
        while tok_end < n and text[tok_end] not in stop_chars and text[tok_end] != "]":
            tok_end += 1
        if tok_end == ws_end:
            break
        tok = text[ws_end:tok_end]
        if _is_clean_url_without_userinfo(tok):
            break
        if preserve_kv_redacted and tok.endswith(f"={_REDACTED}"):
            break
        if active_hard:
            core = tok.rstrip(".,;:!?")
            core_low = core.lower()
            if consumed_hard_tok and core_low in ("ok", "done", "end", "err", "fail", "failed", "for"):
                break
            if not consumed_hard_tok and core_low in ("ok", "done"):
                break
            if (
                consumed_hard_tok
                and core.startswith("-")
                and (len(core) <= 3 or (core.startswith("--") and "=" not in core))
            ):
                break
            consumed_hard_tok = True
            cur = tok_end
            continue
        if preserve_kv_redacted and "=" in tok:
            k_part, _, v_part = tok.partition("=")
            if k_part and k_part.replace("_", "").islower() and not _looks_like_smuggled_secret(v_part):
                break
        if _looks_like_smuggled_secret(tok):
            cur = tok_end
            continue
        break
    return cur


def _redact_pem_blocks(text: str) -> str:
    if _PEM_BEGIN_MARKER not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        idx = text.find(_PEM_BEGIN_MARKER, pos)
        if idx == -1:
            break
        m = _PEM_HEADER_RE.match(text, idx)
        if m is None:
            out.append(text[pos : idx + len(_PEM_BEGIN_MARKER)])
            pos = idx + len(_PEM_BEGIN_MARKER)
            continue
        out.append(text[pos:idx])
        cur = m.end()
        if text.startswith("\\r\\n", cur):
            sep = "\\r\\n"
        elif text.startswith("\\n", cur):
            sep = "\\n"
        else:
            sep = "\n"
        sep_len = len(sep)
        while cur < n:
            if text.startswith(sep, cur):
                cur += sep_len
            elif sep == "\n" and text[cur] in " \t":
                cur += 1
                continue
            elif sep != "\n":
                break
            next_sep = text.find(sep, cur)
            if sep != "\n":
                q_pos = text.find('"', cur)
                if q_pos != -1 and (next_sep == -1 or q_pos < next_sep):
                    line_end = q_pos
                    next_sep = -1
                else:
                    line_end = n if next_sep == -1 else next_sep
            else:
                line_end = n if next_sep == -1 else next_sep
            line = text[cur:line_end].strip()
            if _PEM_END_RE.search(line) is not None:
                raw_line = text[cur:line_end]
                raw_end_m = _PEM_END_RE.search(raw_line)
                cur = cur + (raw_end_m.end() if raw_end_m is not None else len(raw_line))
                break
            if line == "":
                if next_sep == -1:
                    break
                look_start = next_sep + sep_len
                look_end = text.find(sep, look_start)
                look_line = text[look_start : (n if look_end == -1 else look_end)].strip()
                if _PEM_BODY_LINE_RE.match(look_line) or _PEM_END_RE.search(look_line):
                    cur = line_end
                    continue
                break
            if _PEM_META_LINE_RE.match(line) or _PEM_BODY_LINE_RE.match(line):
                cur = line_end
                if next_sep == -1:
                    break
                continue
            break
        out.append(_REDACTED)
        pos = cur
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _redact_putty_ppk(text: str) -> str:
    low = text.lower()
    if _PUTTY_MARKER_LOW not in low:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        idx = low.find(_PUTTY_MARKER_LOW, pos)
        if idx == -1:
            break
        m = _PUTTY_HEADER_RE.match(text, idx)
        if m is None:
            out.append(text[pos : idx + len(_PUTTY_MARKER_LOW)])
            pos = idx + len(_PUTTY_MARKER_LOW)
            continue
        out.append(text[pos:idx])
        cur = m.end()
        esc_rn = text.find("\\r\\n", idx, cur)
        esc_n = text.find("\\n", idx, cur)
        if esc_rn != -1 and (esc_n == -1 or esc_rn < esc_n):
            sep = "\\r\\n"
            cur = esc_rn
        elif esc_n != -1:
            sep = "\\n"
            cur = esc_n
        else:
            sep = "\n"
        sep_len = len(sep)
        while cur < n and text.startswith(sep, cur):
            line_start = cur + sep_len
            next_sep = text.find(sep, line_start)
            if sep != "\n":
                q_pos = text.find('"', line_start)
                if q_pos != -1 and (next_sep == -1 or q_pos < next_sep):
                    line_end = q_pos
                    next_sep = -1
                else:
                    line_end = n if next_sep == -1 else next_sep
            else:
                line_end = n if next_sep == -1 else next_sep
            line_raw = text[line_start:line_end].strip()
            line_low = line_raw.lower()
            if line_low.startswith(_PUTTY_META_PREFIXES) or _PEM_BODY_LINE_RE.match(line_raw):
                cur = line_end
                if line_low.startswith(("private-mac:", "private-hash:")):
                    break
                continue
            break
        out.append(_REDACTED)
        pos = cur
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _is_secret_http_header(norm_name: str) -> bool:
    if norm_name in _HTTP_HEADER_SET:
        return True
    return norm_name.startswith(("x-goog-", "x-amz-")) and len(norm_name) > 7


def _redact_http_headers(text: str) -> str:
    if ":" not in text:
        return text
    if "-H" in text or "--header" in text or "-h" in text:
        text = _CLI_HEADER_QUOTED_RE.sub(
            lambda m: f"{m.group(1)}{m.group(3)}{m.group(4)}{_REDACTED}{m.group(6)}",
            text,
        )
    out: list[str] = []
    pos = 0
    scan_pos = 0
    n = len(text)
    while scan_pos < n:
        col = text.find(":", scan_pos)
        if col == -1:
            break
        if col + 2 <= n and text[col + 1 : col + 3] == "//":
            scan_pos = col + 3
            continue
        name_end = col
        while name_end > pos and text[name_end - 1] in (" ", "\t"):
            name_end -= 1
        if (
            name_end - pos < 3
            or text[name_end - 1] not in _HTTP_TOKEN_CHARS
            or text[name_end - 2] not in _HTTP_TOKEN_CHARS
            or text[name_end - 3] not in _HTTP_TOKEN_CHARS
            or not text[name_end - 1].isalnum()
        ):
            scan_pos = col + 1
            continue
        min_tok = max(pos, name_end - 44)
        tok_start = name_end
        while tok_start > min_tok and text[tok_start - 1] in _HTTP_TOKEN_CHARS:
            tok_start -= 1
        tok_len = name_end - tok_start
        if tok_len >= 6 and _is_secret_http_header(text[tok_start:name_end].lower()):
            name_start = tok_start
        elif tok_len in (3, 5, 6) and text[tok_start:name_end].lower() in _HTTP_MULTIWORD_LAST:
            ws_pos = tok_start
            while ws_pos > pos and text[ws_pos - 1] in (" ", "\t"):
                ws_pos -= 1
            if ws_pos == tok_start:
                scan_pos = col + 1
                continue
            w1_end = ws_pos
            min_w1 = max(pos, w1_end - 24)
            w1_start = w1_end
            while w1_start > min_w1 and text[w1_start - 1] in _HTTP_TOKEN_CHARS:
                w1_start -= 1
            if w1_start == w1_end:
                scan_pos = col + 1
                continue
            cand_norm = f"{text[w1_start:w1_end].lower()}-{text[tok_start:name_end].lower()}"
            if not _is_secret_http_header(cand_norm):
                scan_pos = col + 1
                continue
            name_start = w1_start
        else:
            scan_pos = col + 1
            continue
        start = name_start
        is_escaped_quote = start >= 2 and text[start - 2 : start] == '\\"'
        is_escaped_nl = start >= 2 and text[start - 2 : start] in ("\\n", "\\r")
        if start > 0:
            prev = text[start - 1]
            if prev not in ("\n", "\t", " ", '"', "'", ";") and not is_escaped_nl:
                scan_pos = col + 1
                continue
        val_start = col + 1
        while val_start < n and text[val_start] in (" ", "\t"):
            val_start += 1
        if text.startswith("//", val_start):
            scan_pos = val_start + 2
            continue
        if is_escaped_quote or is_escaped_nl:
            val_re = _HTTP_HEADER_VAL_ESCAPED_RE
            allow_obsfold = False
        elif start > 0 and text[start - 1] == '"':
            val_re = _HTTP_HEADER_VAL_DQUOTE_RE
            allow_obsfold = False
        elif start > 0 and text[start - 1] == "'":
            val_re = _HTTP_HEADER_VAL_SQUOTE_RE
            allow_obsfold = False
        else:
            val_re = _HTTP_HEADER_VAL_UNQUOTED_RE
            allow_obsfold = True
        vm = val_re.match(text, val_start)
        val_end = val_start if vm is None else vm.end()
        if allow_obsfold and (val_end == n or text[val_end] == "\n"):
            while val_end < n:
                fm = _HTTP_OBSFOLD_LINE_RE.match(text, val_end)
                if fm is None:
                    break
                val_end = fm.end()
        out.append(text[pos:val_start])
        out.append(_REDACTED)
        pos = val_end
        scan_pos = val_end
    if pos < n:
        out.append(text[pos:])
    return "".join(out) if out else text


def _find_escaped_json_str_end(text: str, start: int) -> int:
    """Find the index of the closing ``\\"`` for a 1x JSON-escaped string in strict O(N) via C str.find."""
    n = len(text)
    nl = text.find("\n", start)
    limit = n if nl == -1 else nl
    i = start
    while i < limit:
        q = text.find('"', i, limit)
        if q == -1:
            return -1
        # Count contiguous backslashes immediately preceding the quote.
        bs = 0
        k = q - 1
        while k >= start and text[k] == "\\":
            bs += 1
            k -= 1
        if bs == 1:
            return q - 1
        if bs % 2 == 0:
            return -1
        i = q + 1
    return -1


def _redact_json_secrets(text: str) -> str:
    if '"' not in text or ":" not in text:
        return text
    out: list[str] = []
    pos = 0
    scan_pos = 0
    n = len(text)
    while scan_pos < n:
        m = _JSON_SECRET_KEY_RE.search(text, scan_pos)
        if m is None:
            break
        quote = m.group(1)
        val_start = m.end()
        if quote == '"':
            vm = _JSON_RAW_STR_RE.match(text, val_start)
            val_end = val_start if vm is None else vm.end()
            if val_end < n and text[val_end] == '"':
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                out.append('"')
                pos = val_end + 1
                scan_pos = pos
                continue
        else:
            close_pos = _find_escaped_json_str_end(text, val_start)
            if close_pos != -1:
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                out.append('\\"')
                pos = close_pos + 2
                scan_pos = pos
                continue
        scan_pos = val_start
    if pos < n:
        out.append(text[pos:])
    return "".join(out) if out else text


def _redact_yaml_secrets(text: str) -> str:
    if ":" not in text:
        return text
    lines = text.split("\n")
    out_lines: list[str] = []
    i = 0
    total = len(lines)
    while i < total:
        line = lines[i]
        m = _YAML_SECRET_LINE_RE.match(line)
        if m is None:
            out_lines.append(line)
            i += 1
            continue
        prefix, quote, key, end_q, sep, val = m.groups()
        val_stripped = val.strip()
        if not val_stripped or val_stripped.startswith("//"):
            out_lines.append(line)
            i += 1
            continue
        if _YAML_BLOCK_SCALAR_RE.match(val_stripped):
            key_indent = len(prefix.replace("\t", "  "))
            out_lines.append(f"{prefix}{quote}{key}{end_q}: {_REDACTED}")
            i += 1
            trailing_blanks: list[str] = []
            while i < total:
                nxt = lines[i]
                if not nxt.strip():
                    trailing_blanks.append(nxt)
                    i += 1
                    continue
                nxt_indent = len(nxt) - len(nxt.lstrip(" \t"))
                if nxt_indent > key_indent:
                    trailing_blanks.clear()
                    i += 1
                    continue
                break
            out_lines.extend(trailing_blanks)
            continue
        if val_stripped.startswith("{") or (
            val_stripped.startswith("[") and _match_redacted_bracket_span(val_stripped, 0)[1] == 0
        ):
            out_lines.append(line)
            i += 1
            continue
        if (
            val_stripped.startswith('"') and val_stripped.endswith('"') and len(val_stripped) >= 2
        ) or (
            val_stripped.startswith("'") and val_stripped.endswith("'") and len(val_stripped) >= 2
        ):
            q = val_stripped[0]
            out_lines.append(f"{prefix}{quote}{key}{end_q}{sep}{q}{_REDACTED}{q}")
        else:
            out_lines.append(f"{prefix}{quote}{key}{end_q}{sep}{_REDACTED}")
        i += 1
    return "\n".join(out_lines)


def _extract_cmd_head(text: str, start: int, end: int) -> str:
    """Scan forward monotonically from a command start to find the real command basename."""
    pos = start
    while pos < end:
        wm = _CLI_WS_RE.match(text, pos)
        if wm is not None:
            pos = wm.end()
        if pos >= end:
            return ""
        tm = _CLI_WORD_RE.match(text, pos)
        if tm is None:
            return ""
        word = tm.group(0)
        pos = tm.end()
        if _CLI_ENV_ASSIGN_RE.match(word):
            continue
        base = word.rsplit("/", 1)[-1].lower()
        if base in _CLI_WRAPPERS:
            while pos < end:
                wm2 = _CLI_WS_RE.match(text, pos)
                if wm2 is not None:
                    pos = wm2.end()
                if pos >= end:
                    return ""
                tm2 = _CLI_WORD_RE.match(text, pos)
                if tm2 is None:
                    return ""
                w2 = tm2.group(0)
                if (
                    w2.startswith("-")
                    or _CLI_ENV_ASSIGN_RE.match(w2)
                    or (base == "timeout" and w2[0].isdigit())
                ):
                    pos = tm2.end()
                    continue
                break
            continue
        return base
    return ""


def _is_safe_short_u_cmd(cmd_head: str) -> bool:
    return cmd_head in _CLI_SAFE_U_COMMANDS or _CLI_PYTHON_NAME_RE.match(cmd_head) is not None


def _redact_cli_chunk(chunk: str) -> str:
    if "-" not in chunk:
        return chunk
    cmd_head = _extract_cmd_head(chunk, 0, len(chunk))
    is_cred_cmd = cmd_head in _CLI_CRED_COMMANDS
    if not is_cred_cmd and "--" not in chunk and ":" not in chunk and "-U" not in chunk and _REDACTED_WORD not in chunk:
        return chunk
    if (
        is_cred_cmd
        and "--" not in chunk
        and '"' not in chunk
        and "'" not in chunk
        and _REDACTED_WORD not in chunk
        and "//" not in chunk
    ):
        chunk = _CLI_FAST_CRED_U_RE.sub(rf"\1\2\3{_REDACTED}", chunk)
        if ":" in chunk:
            chunk = _CLI_FAST_CRED_U_ATT_RE.sub(rf"\1\2{_REDACTED}", chunk)
        return chunk
    if (
        is_cred_cmd
        and "--" not in chunk
        and '"' not in chunk
        and "'" not in chunk
        and "//" not in chunk
        and "[[" not in chunk
        and _CLI_FAST_CRED_U_SAFE_RE.fullmatch(chunk) is not None
    ):
        return chunk
    is_safe_u = _is_safe_short_u_cmd(cmd_head)
    is_safe_user = cmd_head in _CLI_SAFE_USER_COMMANDS
    has_red_word = _REDACTED_WORD in chunk

    n = len(chunk)
    out: list[str] = []
    pos = 0
    scan_pos = 0
    while scan_pos < n:
        m = _CLI_FLAG_SUB_RE.search(chunk, scan_pos)
        if m is None:
            break
        start = m.start()
        if start > 0 and chunk[start - 1] not in _CLI_LEAD_CHARS:
            scan_pos = start + 1
            continue
        flag, eq, eqval, ws, wsval, att = m.groups()
        flag_low = flag.lower()
        if flag_low not in _CLI_ALL_TRACKED_FLAGS:
            scan_pos = m.end()
            continue
        if att is not None:
            if (
                flag_low == "-u"
                and ":" in att
                and "://" not in att
                and "=" not in att.split(":", 1)[0]
                and not is_safe_u
            ):
                out.append(chunk[pos:start])
                out.append(f"{flag}{_REDACTED}")
                pos = m.end()
                scan_pos = pos
                continue
            scan_pos = m.end()
            continue
        if eqval is not None:
            sep = eq
            val = eqval
            val_start = m.start(3)
            is_eq = True
        elif wsval is not None:
            sep = ws
            val = wsval
            val_start = m.start(5)
            is_eq = False
        else:
            scan_pos = m.end()
            continue

        is_quoted = len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'")
        unquoted = val[1:-1] if is_quoted else val
        if flag_low in _CLI_LONG_ALWAYS_SECRET or (is_cred_cmd and flag_low in ("-u", "--user")):
            should_redact = True
        elif flag == "-U":
            should_redact = ":" in unquoted or (cmd_head == "" and not val.startswith("-"))
        elif flag_low == "--user":
            if is_safe_user and ":" not in unquoted:
                should_redact = False
            else:
                should_redact = (":" in unquoted and not unquoted.replace(":", "").isdigit()) or (
                    _REDACTED_WORD in unquoted and unquoted != _REDACTED
                )
        else:
            should_redact = (
                not is_safe_u
                and (
                    (":" in unquoted and (is_eq or "://" not in unquoted))
                    or (_REDACTED_WORD in unquoted and unquoted != _REDACTED)
                )
            )
        if not should_redact or not unquoted:
            scan_pos = m.end()
            continue
        if is_quoted:
            if unquoted == _REDACTED:
                scan_pos = m.end()
                continue
            out.append(chunk[pos:start])
            out.append(f"{flag}{sep}{val[0]}{_REDACTED}{val[0]}")
            pos = m.end()
            scan_pos = pos
            continue

        saw_dbl_slash = chunk.startswith("//", val_start)
        cur_start = val_start + 2 if saw_dbl_slash else val_start
        if has_red_word and cur_start < n and chunk[cur_start] == "[":
            red_end, b_depth = _match_redacted_bracket_span(chunk, cur_start)
            if b_depth >= 1:
                glued_end, had_glued = _scan_glued_redacted_tail(chunk, red_end, _CLI_STOP_CHARS)
                base_end = glued_end if had_glued else red_end
                tail_end = _scan_smuggled_tail(
                    chunk,
                    base_end,
                    hard_marker=(saw_dbl_slash or b_depth >= 2 or had_glued),
                    stop_chars=_CLI_STOP_CHARS,
                )
                if b_depth == 1 and not saw_dbl_slash and not had_glued and tail_end == red_end:
                    scan_pos = red_end
                    continue
                out.append(chunk[pos:start])
                out.append(f"{flag}{sep}{_REDACTED}")
                pos = tail_end
                scan_pos = tail_end
                continue
        if saw_dbl_slash:
            tail_end = _scan_smuggled_tail(
                chunk,
                m.end(),
                hard_marker=(val == "//"),
                stop_chars=_CLI_STOP_CHARS,
            )
            out.append(chunk[pos:start])
            out.append(f"{flag}{sep}{_REDACTED}")
            pos = tail_end
            scan_pos = tail_end
            continue
        if unquoted == _REDACTED:
            scan_pos = m.end()
            continue
        out.append(chunk[pos:start])
        out.append(f"{flag}{sep}{_REDACTED}")
        pos = m.end()
        scan_pos = m.end()

    if pos < n:
        out.append(chunk[pos:])
    return "".join(out) if out else chunk


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text
    if not any(ch in text for ch in _CLI_SEP_CHARS):
        return _redact_cli_chunk(text)
    parts = _CLI_SEP_SPLIT_RE.split(text)
    for idx in range(0, len(parts), 2):
        parts[idx] = _redact_cli_chunk(parts[idx])
    return "".join(parts)


def _uri_scheme_before_dbl_slash(text: str, dbl: int) -> str:
    if dbl < 2 or text[dbl - 1] != ":":
        return ""
    s_end = dbl - 1
    s_start = s_end
    limit = max(0, s_end - 16)
    while s_start > limit and text[s_start - 1] in _URI_SCHEME_CHARS:
        s_start -= 1
    return text[s_start:s_end].lower()


def _find_uri_auth_start_before_at(text: str, at_pos: int, floor: int) -> int:
    """Walk left from ``at_pos`` (bounded by ``floor``) to find a valid ``//`` authority start, or -1."""
    i = at_pos
    while i > floor:
        ch = text[i - 1]
        if ch not in _URI_AUTH_REV_STOP:
            i -= 1
            continue
        if ch in (" ", "\t"):
            sp = i
            while sp > floor and text[sp - 1] in (" ", "\t"):
                sp -= 1
            if sp == floor:
                return -1
            if sp - len(_REDACTED) >= floor and text[sp - len(_REDACTED) : sp] == _REDACTED:
                i = sp - len(_REDACTED)
                continue
            if (
                sp - len(_REDACTED) - 1 >= floor
                and text[sp - len(_REDACTED) - 1 : sp] == f"{_REDACTED}@"
            ):
                i = sp - len(_REDACTED) - 1
                continue
            if text[sp - 1] == "]":
                rb = sp
                while rb > floor and text[rb - 1] == "]":
                    rb -= 1
                wlen = len(_REDACTED_WORD)
                if rb - wlen >= floor and text[rb - wlen : rb] == _REDACTED_WORD:
                    lb = rb - wlen
                    while lb > floor and text[lb - 1] == "[":
                        lb -= 1
                    if rb - wlen - lb >= 1 and sp - rb >= 1:
                        i = lb
                        continue
            return -1
        if ch == "\\" and i - 2 >= floor and text[i - 2] != "/":
            i -= 1
            continue
        if ch == "/":
            if i - 2 >= floor and text[i - 2] == "/":
                dbl = i - 2
                if dbl == 0 or text[dbl - 1] in _URI_DBL_SLASH_PREV:
                    if i == at_pos and dbl > floor and text[dbl - 1] == ":":
                        k = dbl - 1
                        while k > floor and text[k - 1] not in _URI_AUTH_REV_STOP:
                            k -= 1
                        if (
                            k - 2 >= floor
                            and text[k - 2 : k] == "//"
                            and (k - 2 == 0 or text[k - 3] in _URI_DBL_SLASH_PREV)
                        ):
                            return k
                    return i
            s = i
            while s > floor and text[s - 1] == "/":
                s -= 1
            if s > floor and text[s - 1] == ":":
                i = s - 1
                continue
            if s - len(_REDACTED) >= floor and text[s - len(_REDACTED) : s] == _REDACTED:
                i = s - len(_REDACTED)
                continue
            if (
                s - len(_REDACTED) - 1 >= floor
                and text[s - len(_REDACTED) - 1 : s] == f"{_REDACTED}@"
            ):
                i = s - len(_REDACTED) - 1
                continue
            return -1
        return -1
    return -1


def _redact_uri_raw(text: str) -> str:
    """Redact raw, backslash-escaped, proto-rel, and ``=//`` URI userinfo in strict O(N)."""
    next_at = text.find("@")
    has_raw = "//" in text
    has_bslash = r"\/" in text
    if next_at == -1 or (not has_raw and not has_bslash):
        return text

    if has_bslash:
        out_bs: list[str] = []
        pos_bs = 0
        scan_bs = 0
        n_bs = len(text)
        at_bs = next_at
        while scan_bs < n_bs:
            m_bs = _URI_RAW_BSLASH_PREFIX_RE.search(text, scan_bs)
            if m_bs is None:
                break
            a_start = m_bs.end()
            if at_bs < a_start:
                at_bs = text.find("@", a_start)
                if at_bs == -1:
                    break
            am_bs = _URI_RAW_AUTH_RE.match(text, a_start)
            a_stop = a_start if am_bs is None else am_bs.end()
            if at_bs < a_stop:
                auth_bs = text[a_start:a_stop]
                la = auth_bs.rfind("@")
                if la != -1:
                    cut = la - 1 if la > 0 and auth_bs[la - 1] == "\\" else la
                    out_bs.append(text[pos_bs:a_start])
                    out_bs.append(_REDACTED)
                    pos_bs = a_start + cut
            scan_bs = a_stop if a_stop > a_start else a_start + 1
        if out_bs:
            if pos_bs < n_bs:
                out_bs.append(text[pos_bs:])
            text = "".join(out_bs)
            if not has_raw:
                return text
            next_at = text.find("@")
            if next_at == -1:
                return text
        elif not has_raw:
            return text

    out: list[str] = []
    pos = 0
    scan_pos = 0
    n = len(text)
    while scan_pos < n:
        if next_at < scan_pos:
            next_at = text.find("@", scan_pos)
            if next_at == -1:
                break
        auth_start = _find_uri_auth_start_before_at(text, next_at, scan_pos)
        if auth_start == -1:
            scan_pos = next_at + 1
            continue
        am = _URI_RAW_AUTH_RE.match(text, auth_start)
        stop = auth_start if am is None else am.end()
        if stop <= next_at:
            am_tail = _URI_RAW_AUTH_RE.match(text, next_at)
            stop = next_at + 1 if am_tail is None else max(next_at + 1, am_tail.end())
        while stop < n and text[stop] in ("/", " ", "\t"):
            tail_start = auth_start if stop - auth_start <= 32 else stop - 32
            tail_seg = text[tail_start:stop]
            tail_low = tail_seg.lower() if "%" in tail_seg else ""
            is_exact_red = (stop - auth_start == len(_REDACTED)) and tail_seg == _REDACTED
            is_red_end = tail_seg.endswith(_REDACTED)
            is_at_pfx = tail_seg.endswith("@") or (
                tail_low != "" and tail_low.endswith(("%40", "%2540"))
            )
            if text[stop] in (" ", "\t"):
                if is_exact_red or is_at_pfx or (
                    tail_seg.endswith("]]") and _REDACTED_WORD in tail_seg
                ):
                    ws_after = stop
                    while ws_after < n and text[ws_after] in (" ", "\t"):
                        ws_after += 1
                    am_sp = _URI_RAW_AUTH_RE.match(text, ws_after)
                    cand_end = ws_after if am_sp is None else am_sp.end()
                    if text.find("@", ws_after, cand_end) != -1:
                        stop = cand_end
                        continue
                break
            if tail_seg.endswith(":") or is_red_end:
                sm = _URI_SLASHES_RE.match(text, stop)
                after_slashes = stop if sm is None else sm.end()
                if after_slashes < n and text[after_slashes] == "@":
                    am2 = _URI_RAW_AUTH_RE.match(text, after_slashes)
                    stop = after_slashes if am2 is None else am2.end()
                    continue
            if is_exact_red or is_at_pfx:
                nm = _URI_RAW_NONDELIM_RE.match(text, stop)
                cand_end = stop if nm is None else nm.end()
                if text.find("@", stop, cand_end) != -1:
                    sm = _URI_SLASHES_RE.match(text, stop)
                    seg_pos = stop if sm is None else sm.end()
                    best_stop = -1
                    while seg_pos < cand_end:
                        sl = text.find("/", seg_pos, cand_end)
                        seg_end = cand_end if sl == -1 else sl
                        if text.find("@", seg_pos, seg_end) != -1:
                            best_stop = seg_end
                            if sl == -1:
                                break
                            if text[seg_end - 1] == "@":
                                sm2 = _URI_SLASHES_RE.match(text, seg_end)
                                seg_pos = seg_end if sm2 is None else sm2.end()
                                continue
                            seg_txt = text[seg_pos:seg_end]
                            if seg_txt == _REDACTED or seg_txt == f"{_REDACTED}@":
                                sm2 = _URI_SLASHES_RE.match(text, seg_end)
                                seg_pos = seg_end if sm2 is None else sm2.end()
                                continue
                            break
                        break
                    if best_stop != -1:
                        stop = best_stop
                        break
            break
        auth = text[auth_start:stop]
        last_at = auth.rfind("@")
        if last_at != -1:
            cut = last_at - 1 if last_at > 0 and auth[last_at - 1] == "\\" else last_at
            userinfo = auth[:cut]
            scheme = _uri_scheme_before_dbl_slash(text, auth_start - 2)
            if (
                scheme in _URI_SSH_SCHEMES
                and ":" not in userinfo
                and _REDACTED_WORD not in userinfo
            ):
                scan_pos = stop if stop > next_at else next_at + 1
                continue
            at_pos = auth_start + cut
            out.append(text[pos:auth_start])
            out.append(_REDACTED)
            pos = at_pos
        scan_pos = stop if stop > next_at else next_at + 1
    if pos < n:
        out.append(text[pos:])
    return "".join(out) if out else text


def _redact_uri_encoded(
    text: str,
    prefix_re: re.Pattern[str],
    auth_re: re.Pattern[str],
    at_needles: tuple[str, ...],
    slashes_re: re.Pattern[str],
) -> str:
    """Monotonic O(N) scanner for 1x and 2x percent-encoded URI userinfo."""
    if "%" not in text:
        return text
    next_hits = [text.find(nd) for nd in at_needles]
    if all(h == -1 for h in next_hits):
        return text
    out: list[str] = []
    pos = 0
    scan_pos = 0
    n = len(text)
    while scan_pos < n:
        m = prefix_re.search(text, scan_pos)
        if m is None:
            break
        auth_start = m.end()
        min_hit = n
        for k, nd in enumerate(at_needles):
            h = next_hits[k]
            if h != -1 and h < auth_start:
                h = text.find(nd, auth_start)
                next_hits[k] = h
            if h != -1 and h < min_hit:
                min_hit = h
        if min_hit == n:
            break
        am = auth_re.match(text, auth_start)
        stop = auth_start if am is None else am.end()
        while stop < n:
            sm = slashes_re.match(text, stop)
            if sm is None:
                break
            prefix_seg = text[auth_start:stop]
            prefix_low = prefix_seg.lower()
            is_red_prefix = prefix_seg == _REDACTED or prefix_seg.endswith(_REDACTED)
            is_at_prefix = (
                prefix_seg.endswith("@")
                or prefix_low.endswith("%40")
                or prefix_low.endswith("%2540")
            )
            is_colon_prefix = (
                prefix_seg.endswith(":")
                or prefix_low.endswith("%3a")
                or prefix_low.endswith("%253a")
            )
            if is_colon_prefix:
                stem = (
                    prefix_low[:-5]
                    if prefix_low.endswith("%253a")
                    else (prefix_low[:-3] if prefix_low.endswith("%3a") else prefix_low[:-1])
                )
                if stem in _URI_KNOWN_SCHEMES:
                    break
            if is_red_prefix or is_at_prefix or is_colon_prefix:
                after_slashes = sm.end()
                if is_red_prefix or is_at_prefix:
                    am2 = auth_re.match(text, after_slashes)
                    cand_end = after_slashes if am2 is None else am2.end()
                    if any(text.find(nd, after_slashes, cand_end) != -1 for nd in at_needles):
                        stop = cand_end
                        continue
                elif any(text.startswith(nd, after_slashes) for nd in at_needles):
                    am2 = auth_re.match(text, after_slashes)
                    stop = after_slashes if am2 is None else am2.end()
                    continue
            break
        if min_hit < stop:
            auth = text[auth_start:stop]
            last_at = -1
            for nd in at_needles:
                idx = auth.rfind(nd)
                if idx > last_at:
                    last_at = idx
            if last_at > 0:
                out.append(text[pos:auth_start])
                out.append(_REDACTED)
                pos = auth_start + last_at
        scan_pos = stop if stop > auth_start else auth_start + 1
    if pos < n:
        out.append(text[pos:])
    return "".join(out) if out else text


def _redact_bare_userinfo(text: str) -> str:
    """Redact bare ``user:pass@host``, ``user:pass@/``, and ``user@/sec@host`` in strict O(N)."""
    i_raw = text.find("@")
    has_pct = "%" in text
    i_pct = text.find("%40") if has_pct else -1
    i_pct2 = text.find("%2540") if has_pct else -1
    if i_raw == -1 and i_pct == -1 and i_pct2 == -1:
        return text
    has_colon = ":" in text
    has_at_slash_hint = "@/" in text or (
        has_pct and ("%40/" in text or "%2f" in text.lower() or "%252f" in text.lower())
    )
    if not has_colon and not has_at_slash_hint:
        return text

    out: list[str] = []
    pos = 0
    scan_pos = 0
    n = len(text)
    while scan_pos < n:
        if i_raw != -1 and i_raw < scan_pos:
            i_raw = text.find("@", scan_pos)
        if i_pct != -1 and i_pct < scan_pos:
            i_pct = text.find("%40", scan_pos)
        if i_pct2 != -1 and i_pct2 < scan_pos:
            i_pct2 = text.find("%2540", scan_pos)
        hit = -1
        for cand in (i_raw, i_pct, i_pct2):
            if cand != -1 and (hit == -1 or cand < hit):
                hit = cand
        if hit == -1:
            break
        span_start = hit
        while span_start > pos and text[span_start - 1] not in _BARE_SPAN_DELIMS:
            span_start -= 1
        span_end = hit + 1
        while span_end < n and text[span_end] not in _BARE_SPAN_DELIMS:
            span_end += 1
        span = text[span_start:span_end]
        span_has_pct = has_pct and "%" in span
        span_low = span.lower() if span_has_pct else ""
        cs = span.find("://")
        has_scheme_dbl_slash = False
        if cs != -1:
            if (cs + 3 < len(span) and span[cs + 3] != "/") or (
                span[:cs].lower() in _BARE_EXCLUDED_SCHEMES
            ):
                has_scheme_dbl_slash = True
        if has_scheme_dbl_slash or (
            span_has_pct and ("%2f%2f" in span_low or "%252f%252f" in span_low)
        ):
            scan_pos = span_end
            continue
        r_raw = span.rfind("@") if (i_raw != -1 and i_raw < span_end) else -1
        r_pct = span.rfind("%40") if (i_pct != -1 and i_pct < span_end) else -1
        r_pct2 = span.rfind("%2540") if (i_pct2 != -1 and i_pct2 < span_end) else -1
        at_idx = -1
        at_len = 0
        for r_pos, r_len in ((r_raw, 1), (r_pct, 3), (r_pct2, 5)):
            if r_pos > at_idx:
                at_idx = r_pos
                at_len = r_len
        lhs = span[:at_idx]
        rhs = span[at_idx + at_len :]
        lhs_has_pct = span_has_pct and "%" in lhs
        lhs_low = lhs.lower() if lhs_has_pct else ""
        has_at_slash_lhs = "@/" in lhs or (
            lhs_has_pct
            and ("%40/" in lhs or "@%2f" in lhs_low or "%40%2f" in lhs_low or "%2540%252f" in lhs_low)
        )
        colon_idx = lhs.find(":")
        rhs_ok = bool(rhs) and (
            rhs[0].isalnum() or rhs[0] in "._/-" or rhs.startswith(_REDACTED)
        )
        if has_at_slash_lhs and rhs_ok:
            out.append(text[pos:span_start])
            out.append(_REDACTED)
            pos = span_start + at_idx
        elif colon_idx > 0 and colon_idx < len(lhs) - 1 and rhs_ok:
            user_part = lhs[:colon_idx]
            if user_part.lower() not in _BARE_EXCLUDED_SCHEMES:
                out.append(text[pos:span_start])
                out.append(_REDACTED)
                pos = span_start + at_idx
        elif at_len == 1 and rhs.startswith("/") and len(rhs) > 1 and not span.startswith("//"):
            seg_end = rhs.find("/", 1)
            seg = rhs[1:] if seg_end == -1 else rhs[1:seg_end]
            if _looks_like_smuggled_secret(seg):
                seg_abs = span_start + at_idx + 2
                out.append(text[pos:seg_abs])
                out.append(_REDACTED)
                pos = seg_abs + len(seg)
        scan_pos = span_end
    if pos < n:
        out.append(text[pos:])
    return "".join(out) if out else text


def _redact_auth_schemes(text: str) -> str:
    """Redact standalone HTTP auth schemes and nocolon API-key headers in O(N), preserving prose."""
    low = text.lower()
    if "bear" in low or "basi" in low or "oaut" in low or "apik" in low:
        has_red_word = _REDACTED_WORD in text
        n = len(text)
        out_t: list[str] = []
        last_t = 0
        pos_t = 0
        while pos_t < n:
            m = _AUTH_TOKEN_PREFIX_RE.search(text, pos_t)
            if m is None:
                break
            val_start = m.end()
            if val_start >= n:
                break
            ch0 = text[val_start]
            if ch0 in ('"', "'"):
                end_q = text.find(ch0, val_start + 1)
                nl_q = text.find("\n", val_start + 1)
                if end_q != -1 and (nl_q == -1 or end_q < nl_q):
                    if text[val_start + 1 : end_q] != _REDACTED:
                        out_t.append(text[last_t:val_start])
                        out_t.append(f"{ch0}{_REDACTED}{ch0}")
                        last_t = end_q + 1
                    pos_t = end_q + 1
                    continue
                pos_t = val_start + 1
                continue
            saw_dbl_slash = text.startswith("//", val_start)
            cur_start = val_start
            if saw_dbl_slash:
                ws_after = val_start + 2
                while ws_after < n and text[ws_after] in (" ", "\t"):
                    ws_after += 1
                if has_red_word and ws_after < n and text[ws_after] == "[":
                    cur_start = ws_after
                else:
                    cur_start = val_start + 2
            if has_red_word and cur_start < n and text[cur_start] == "[":
                red_end, b_depth = _match_redacted_bracket_span(text, cur_start)
                if b_depth >= 1:
                    glued_end, had_glued = _scan_glued_redacted_tail(text, red_end, _AUTH_STOP_CHARS)
                    base_end = glued_end if had_glued else red_end
                    tail_end = _scan_smuggled_tail(
                        text,
                        base_end,
                        hard_marker=(saw_dbl_slash or b_depth >= 2 or had_glued),
                        stop_chars=_AUTH_STOP_CHARS,
                    )
                    if b_depth == 1 and not saw_dbl_slash and not had_glued and tail_end == red_end:
                        pos_t = red_end
                        continue
                    out_t.append(text[last_t:val_start])
                    out_t.append(_REDACTED)
                    last_t = tail_end
                    pos_t = tail_end
                    continue
            if saw_dbl_slash:
                tok_end = val_start + 2
                while tok_end < n and text[tok_end] not in _AUTH_STOP_CHARS and text[tok_end] != "]":
                    tok_end += 1
                tail_end = _scan_smuggled_tail(
                    text,
                    tok_end,
                    hard_marker=(tok_end == val_start + 2),
                    stop_chars=_AUTH_STOP_CHARS,
                )
                out_t.append(text[last_t:val_start])
                out_t.append(_REDACTED)
                last_t = tail_end
                pos_t = tail_end
                continue
            vm = _AUTH_TOKEN_VAL_RE.match(text, val_start)
            if vm is None or vm.end() == val_start:
                pos_t = val_start
                continue
            tok_end = vm.end()
            out_t.append(text[last_t:val_start])
            out_t.append(_REDACTED)
            last_t = tok_end
            pos_t = tok_end
        if last_t:
            out_t.append(text[last_t:])
            text = "".join(out_t)
            low = text.lower()

    if "digest" in low or "hawk" in low or "aws4" in low:
        has_red_word = _REDACTED_WORD in text
        n = len(text)
        out: list[str] = []
        last_emit = 0
        pos = 0
        while pos < n:
            m = _STRUCTURED_AUTH_SCHEME_RE.search(text, pos)
            if m is None:
                break
            val_start = m.end()
            if val_start >= n:
                break
            saw_dbl_slash = text.startswith("//", val_start)
            cur_start = val_start
            if saw_dbl_slash:
                ws_after = val_start + 2
                while ws_after < n and text[ws_after] in (" ", "\t"):
                    ws_after += 1
                cur_start = ws_after if (has_red_word and ws_after < n and text[ws_after] == "[") else val_start + 2
            if has_red_word and cur_start < n and text[cur_start] == "[":
                red_end, b_depth = _match_redacted_bracket_span(text, cur_start)
                if b_depth >= 1:
                    glued_end, had_glued = _scan_glued_redacted_tail(text, red_end, _AUTH_STOP_CHARS)
                    base_end = glued_end if had_glued else red_end
                    tail_end = _scan_smuggled_tail(
                        text,
                        base_end,
                        hard_marker=(saw_dbl_slash or b_depth >= 2 or had_glued),
                        stop_chars=_AUTH_STOP_CHARS,
                    )
                    if b_depth == 1 and not saw_dbl_slash and not had_glued and tail_end == red_end:
                        pos = red_end
                        continue
                    out.append(text[last_emit:val_start])
                    out.append(_REDACTED)
                    last_emit = tail_end
                    pos = tail_end
                    continue
            if saw_dbl_slash:
                tok_end = val_start + 2
                while tok_end < n and text[tok_end] not in _AUTH_STOP_CHARS and text[tok_end] != "]":
                    tok_end += 1
                tail_end = _scan_smuggled_tail(
                    text,
                    tok_end,
                    hard_marker=(tok_end == val_start + 2),
                    stop_chars=_AUTH_STOP_CHARS,
                )
                out.append(text[last_emit:val_start])
                out.append(_REDACTED)
                last_emit = tail_end
                pos = tail_end
                continue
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
            out.append(text[last_emit:val_start])
            out.append(_REDACTED)
            last_emit = i
            pos = i
        if last_emit:
            out.append(text[last_emit:])
            text = "".join(out)
            low = text.lower()

    if "key" in low and "api" in low:
        has_red_word = _REDACTED_WORD in text
        n = len(text)
        out_k: list[str] = []
        last_k = 0
        pos_k = 0
        while pos_k < n:
            m = _HDR_API_KEY_NOCOLON_RE.search(text, pos_k)
            if m is None:
                break
            val_start = m.end()
            if val_start >= n:
                break
            ch0 = text[val_start]
            if ch0 in (":", "="):
                pos_k = val_start + 1
                continue
            if ch0 in ('"', "'"):
                end_q = text.find(ch0, val_start + 1)
                nl_q = text.find("\n", val_start + 1)
                if end_q != -1 and (nl_q == -1 or end_q < nl_q):
                    if text[val_start + 1 : end_q] != _REDACTED:
                        out_k.append(text[last_k:val_start])
                        out_k.append(f"{ch0}{_REDACTED}{ch0}")
                        last_k = end_q + 1
                    pos_k = end_q + 1
                    continue
                pos_k = val_start + 1
                continue
            saw_dbl_slash = text.startswith("//", val_start)
            cur_start = val_start
            if saw_dbl_slash:
                ws_after = val_start + 2
                while ws_after < n and text[ws_after] in (" ", "\t"):
                    ws_after += 1
                cur_start = ws_after if (has_red_word and ws_after < n and text[ws_after] == "[") else val_start + 2
            if has_red_word and cur_start < n and text[cur_start] == "[":
                red_end, b_depth = _match_redacted_bracket_span(text, cur_start)
                if b_depth >= 1:
                    glued_end, had_glued = _scan_glued_redacted_tail(text, red_end, _AUTH_STOP_CHARS)
                    base_end = glued_end if had_glued else red_end
                    tail_end = _scan_smuggled_tail(
                        text,
                        base_end,
                        hard_marker=(saw_dbl_slash or b_depth >= 2 or had_glued),
                        stop_chars=_AUTH_STOP_CHARS,
                    )
                    if b_depth == 1 and not saw_dbl_slash and not had_glued and tail_end == red_end:
                        pos_k = red_end
                        continue
                    out_k.append(text[last_k:val_start])
                    out_k.append(_REDACTED)
                    last_k = tail_end
                    pos_k = tail_end
                    continue
            if saw_dbl_slash:
                tok_end = val_start + 2
                while tok_end < n and text[tok_end] not in _AUTH_STOP_CHARS and text[tok_end] != "]":
                    tok_end += 1
                tail_end = _scan_smuggled_tail(
                    text,
                    tok_end,
                    hard_marker=(tok_end == val_start + 2),
                    stop_chars=_AUTH_STOP_CHARS,
                )
                out_k.append(text[last_k:val_start])
                out_k.append(_REDACTED)
                last_k = tail_end
                pos_k = tail_end
                continue
            tok_end = val_start
            while tok_end < n and text[tok_end] not in _AUTH_STOP_CHARS and text[tok_end] != "]":
                tok_end += 1
            if tok_end == val_start:
                pos_k = val_start + 1
                continue
            tok = text[val_start:tok_end]
            if not _looks_like_smuggled_secret(tok):
                pos_k = tok_end
                continue
            out_k.append(text[last_k:val_start])
            out_k.append(_REDACTED)
            last_k = tok_end
            pos_k = tok_end
        if last_k:
            out_k.append(text[last_k:])
            text = "".join(out_k)
    return text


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
    out: list[str] = []
    pos = 0
    scan_pos = 0
    next_eq = text.find("=") if has_eq else -1
    next_e1 = low.find("%3d") if has_enc else -1
    next_e2 = low.find("%253d") if has_enc else -1

    while scan_pos < n:
        if next_eq != -1 and next_eq < scan_pos:
            next_eq = text.find("=", scan_pos)
        if next_e1 != -1 and next_e1 < scan_pos:
            next_e1 = low.find("%3d", scan_pos)
        if next_e2 != -1 and next_e2 < scan_pos:
            next_e2 = low.find("%253d", scan_pos)

        eq_pos = -1
        eq_len = 0
        eq_kind = 0  # 0=raw '=', 1='%3d', 2='%253d'
        for cand, clen, ckind in ((next_eq, 1, 0), (next_e1, 3, 1), (next_e2, 5, 2)):
            if cand != -1 and (eq_pos == -1 or cand < eq_pos):
                eq_pos = cand
                eq_len = clen
                eq_kind = ckind
        if eq_pos == -1:
            break

        key_end = eq_pos
        if eq_kind == 0:
            while key_end > pos and text[key_end - 1] in (" ", "\t"):
                key_end -= 1
        val_start = eq_pos + eq_len
        if eq_kind == 0:
            while val_start < n and text[val_start] in (" ", "\t"):
                val_start += 1
        has_spaces = eq_kind == 0 and ((key_end < eq_pos) or (val_start > eq_pos + 1))

        min_start = max(pos, key_end - 40)
        key_start = key_end
        while key_start > min_start and text[key_start - 1] in _PARAM_KEY_CHARS:
            if has_pct and key_start >= 3 and text[key_start - 3] == "%" and low[key_start - 3 : key_start] in (
                "%3f",
                "%26",
                "%3b",
                "%23",
                "%20",
                "%0a",
                "%0d",
                "%2f",
            ):
                break
            if has_pct and key_start >= 5 and text[key_start - 5] == "%" and low[key_start - 5 : key_start] in (
                "%253f",
                "%2526",
                "%253b",
                "%2523",
                "%2520",
                "%250a",
                "%250d",
                "%252f",
            ):
                break
            key_start -= 1
        key_len = key_end - key_start
        if key_len < 3:
            scan_pos = val_start
            continue

        key_norm = text[key_start:key_end].lower().replace("-", "_").replace(".", "_")
        prev_is_url_delim = False
        if key_start == 0:
            boundary_ok = True
        else:
            prev_ch = text[key_start - 1]
            if prev_ch in _PARAM_DELIMS:
                boundary_ok = True
                prev_is_url_delim = True
            elif prev_ch not in _PARAM_BOUNDARY_PREV:
                boundary_ok = True
            elif has_pct and key_start >= 3 and low[key_start - 3 : key_start] in ("%3f", "%26", "%3b", "%23"):
                boundary_ok = True
                prev_is_url_delim = True
            elif has_pct and key_start >= 5 and low[key_start - 5 : key_start] in (
                "%253f",
                "%2526",
                "%253b",
                "%2523",
            ):
                boundary_ok = True
                prev_is_url_delim = True
            else:
                boundary_ok = False

        if not boundary_ok:
            scan_pos = val_start
            continue

        if has_spaces:
            if prev_is_url_delim or key_norm not in _SPACED_PARAM_NAMES:
                scan_pos = val_start
                continue
        elif prev_is_url_delim:
            if key_norm not in _BARE_PARAM_NAMES and key_norm not in _DELIM_ONLY_PARAM_NAMES:
                scan_pos = val_start
                continue
        else:
            if key_norm not in _BARE_PARAM_NAMES:
                scan_pos = val_start
                continue

        if eq_kind == 0 and val_start < n and text[val_start] in ('"', "'"):
            q = text[val_start]
            end_q = text.find(q, val_start + 1)
            nl_q = text.find("\n", val_start + 1)
            if end_q != -1 and (nl_q == -1 or end_q < nl_q):
                out.append(text[pos:val_start])
                out.append(f"{q}{_REDACTED}{q}")
                pos = end_q + 1
                scan_pos = pos
                continue

        i = val_start
        has_red_word = _REDACTED_WORD in text
        if eq_kind == 0:
            am = _PARAM_AUTH_PREFIX_RE.match(text, i)
            if am is not None:
                i = am.end()
            saw_dbl_slash = text.startswith("//", i)
            has_dbl_slash_key_pfx = (
                (key_start >= 2 and text[key_start - 2 : key_start] == "//")
                or (key_start >= 3 and text[key_start - 3 : key_start] == "// ")
            )
            cur_i = i
            if saw_dbl_slash:
                ws_after = i + 2
                while ws_after < n and text[ws_after] in (" ", "\t"):
                    ws_after += 1
                cur_i = ws_after if (has_red_word and ws_after < n and text[ws_after] == "[") else i + 2
            if has_red_word and cur_i < n and text[cur_i] == "[":
                red_end, b_depth = _match_redacted_bracket_span(text, cur_i)
                if b_depth >= 1:
                    glued_end, had_glued = _scan_glued_redacted_tail(
                        text, red_end, _PARAM_SMUG_STOP_CHARS
                    )
                    base_end = glued_end if had_glued else red_end
                    tail_end = _scan_smuggled_tail(
                        text,
                        base_end,
                        hard_marker=(
                            saw_dbl_slash or b_depth >= 2 or had_glued or has_dbl_slash_key_pfx
                        ),
                        stop_chars=_PARAM_SMUG_STOP_CHARS,
                    )
                    if (
                        i == val_start
                        and b_depth == 1
                        and not saw_dbl_slash
                        and not had_glued
                        and tail_end == red_end
                    ):
                        scan_pos = red_end
                        continue
                    out.append(text[pos:val_start])
                    out.append(_REDACTED)
                    pos = tail_end
                    scan_pos = tail_end
                    continue
            if saw_dbl_slash:
                vm = _PARAM_VAL_RAW_RE.match(text, i + 2)
                val_end = (i + 2) if vm is None else vm.end()
                tail_end = _scan_smuggled_tail(
                    text,
                    val_end,
                    hard_marker=(val_end == i + 2),
                    stop_chars=_PARAM_SMUG_STOP_CHARS,
                )
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                pos = tail_end
                scan_pos = tail_end
                continue
            val_re = _PARAM_VAL_RAW_RE
        elif eq_kind == 1:
            val_re = _PARAM_VAL_ENC1_RE
        else:
            val_re = _PARAM_VAL_ENC2_RE

        if eq_kind != 0 and has_red_word and i < n and text[i] == "[":
            red_end, b_depth = _match_redacted_bracket_span(text, i)
            if b_depth >= 2:
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                pos = red_end
                scan_pos = red_end
                continue

        vm = val_re.match(text, i)
        val_end = i if vm is None else vm.end()
        raw_val = text[val_start:val_end]
        if not raw_val:
            scan_pos = val_start
            continue

        if raw_val == _REDACTED:
            scan_pos = val_end
            continue

        out.append(text[pos:val_start])
        out.append(_REDACTED)
        pos = val_end
        scan_pos = val_end

    if pos < n:
        out.append(text[pos:])
    return "".join(out) if out else text


def _redact_bare_smuggling_markers(text: str) -> str:
    """Redact bare ``// [REDACTED] <S>``, ``//[REDACTED] <S>``, and ``[[REDACTED]] <S>`` in O(N)."""
    if _REDACTED_WORD not in text:
        return text
    if (
        "//" not in text
        and "[[" not in text
        and (
            (f"{_REDACTED} " not in text and f"{_REDACTED}\t" not in text)
            or _CLI_FAST_CRED_U_SAFE_RE.fullmatch(text) is not None
        )
    ):
        return text
    if "//" in text:
        n = len(text)
        out: list[str] = []
        pos = 0
        scan_pos = 0
        while scan_pos < n:
            idx = text.find("//", scan_pos)
            if idx == -1:
                break
            if idx > 0 and text[idx - 1] not in _SMUG_LEAD_PREV:
                scan_pos = idx + 2
                continue
            cur = idx + 2
            while cur < n and text[cur] in (" ", "\t"):
                cur += 1
            if cur < n and text[cur] == "=":
                cur += 1
                while cur < n and text[cur] in (" ", "\t"):
                    cur += 1
            if cur < n and text[cur] == "[":
                red_end, b_depth = _match_redacted_bracket_span(text, cur)
                if b_depth >= 1:
                    glued_end, had_glued = _scan_glued_redacted_tail(
                        text, red_end, _SMUG_STOP_CHARS
                    )
                    base_end = glued_end if had_glued else red_end
                    tail_end = _scan_smuggled_tail(
                        text,
                        base_end,
                        hard_marker=True,
                        stop_chars=_SMUG_STOP_CHARS,
                        preserve_kv_redacted=True,
                    )
                    if tail_end > red_end or b_depth >= 2:
                        out.append(text[pos:idx])
                        out.append(_REDACTED)
                        pos = tail_end
                        scan_pos = tail_end
                        continue
            scan_pos = idx + 2
        if pos:
            if pos < n:
                out.append(text[pos:])
            text = "".join(out)

    if _REDACTED_WORD in text:
        n = len(text)
        wlen = len(_REDACTED_WORD)
        out2: list[str] = []
        pos2 = 0
        scan_pos2 = 0
        while scan_pos2 < n:
            idx = text.find(_REDACTED_WORD, scan_pos2)
            if idx == -1:
                break
            left = idx
            while left > pos2 and text[left - 1] == "[":
                left -= 1
            right = idx + wlen
            while right < n and text[right] == "]":
                right += 1
            l_cnt = idx - left
            r_cnt = right - (idx + wlen)
            min_pair = l_cnt if l_cnt < r_cnt else r_cnt
            if min_pair >= 1:
                keep_left = l_cnt - min_pair
                keep_right = r_cnt - min_pair
                red_end = right - keep_right
                if keep_right == 0:
                    if min_pair >= 2:
                        glued_end, had_glued = _scan_glued_redacted_tail(
                            text, red_end, _SMUG_STOP_CHARS
                        )
                        base_end = glued_end if had_glued else red_end
                    else:
                        if red_end < n and text[red_end] not in (" ", "\t"):
                            scan_pos2 = idx + wlen
                            continue
                        if (
                            red_end + 3 <= n
                            and text[red_end] == " "
                            and text[red_end + 1] == "-"
                            and text[red_end + 2].isalpha()
                            and (red_end + 3 == n or text[red_end + 3] in (" ", "\t"))
                        ):
                            scan_pos2 = idx + wlen
                            continue
                        had_glued = False
                        base_end = red_end
                    tail_end = _scan_smuggled_tail(
                        text,
                        base_end,
                        hard_marker=(min_pair >= 2 or had_glued),
                        stop_chars=_SMUG_STOP_CHARS,
                        preserve_kv_redacted=True,
                    )
                    if tail_end > red_end:
                        out2.append(text[pos2 : left + keep_left])
                        out2.append(_REDACTED)
                        pos2 = tail_end
                        scan_pos2 = tail_end
                        continue
            scan_pos2 = idx + wlen
        if pos2:
            if pos2 < n:
                out2.append(text[pos2:])
            text = "".join(out2)
    return text


def _sub_guarded(
    text: str,
    pattern: re.Pattern[str],
    prev_block: frozenset[str],
) -> str:
    def _repl(m: re.Match[str]) -> str:
        s = m.start()
        if s > 0 and text[s - 1] in prev_block:
            return m.group(0)
        e = m.end()
        if e < len(text) and text[e] in _TOKEN_PREV_BLOCK:
            return m.group(0)
        return _REDACTED

    return pattern.sub(_repl, text)


def _redact_tokens_and_webhooks(text: str) -> str:
    if "hooks." in text or "webhooks/" in text or "api.telegram.org/" in text:
        text = _SLACK_WEBHOOK_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
        text = _DISCORD_WEBHOOK_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
        text = _TELEGRAM_WEBHOOK_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
    if "eyJ" in text:
        text = _sub_guarded(text, _JWT_RE, _TOKEN_HYPHEN_PREV_BLOCK)
    if "MI" in text or "MHc" in text or "MC4" in text or "LS0tLS1" in text:
        text = _DER_B64_RE.sub(_REDACTED, text)
    if "_" in text and any(nd in text for nd in _TOKEN_UNDERSCORE_NEEDLES):
        text = _sub_guarded(text, _TOKEN_UNDERSCORE_RE, _TOKEN_HYPHEN_PREV_BLOCK)
    if "-" in text and any(nd in text for nd in _TOKEN_HYPHEN_NEEDLES):
        text = _sub_guarded(text, _TOKEN_HYPHEN_RE, _TOKEN_HYPHEN_PREV_BLOCK)
    if "A" in text and any(nd in text for nd in _TOKEN_AWS_NEEDLES):
        text = _sub_guarded(text, _TOKEN_AWS_RE, _TOKEN_HYPHEN_PREV_BLOCK)
    if "AI" in text or "ya29." in text:
        text = _sub_guarded(text, _TOKEN_GOOGLE_RE, _TOKEN_HYPHEN_PREV_BLOCK)
    if "dapi" in text:
        text = _sub_guarded(text, _TOKEN_DAPI_RE, _TOKEN_HYPHEN_PREV_BLOCK)
    if "." in text:
        text = _sub_guarded(text, _DOT_TOKEN_PREFIX_RE, _DOT_PREV_BLOCK)
    return text


def _sanitize_diag(text: Any) -> str:
    """Linear O(N), idempotent sanitizer for CLI/error diagnostics (never applied to JSON stdout)."""
    raw = text if type(text) is str else str(text)
    if not raw:
        return ""
    s = _strip_ansi_and_controls(raw)
    s = _redact_pem_blocks(s)
    s = _redact_putty_ppk(s)
    s = _redact_http_headers(s)
    s = _redact_json_secrets(s)
    s = _redact_yaml_secrets(s)
    s = _redact_cli_flags(s)
    s = _redact_uri_raw(s)
    s = _redact_uri_encoded(
        s,
        _URI_ENC1_PREFIX_RE,
        _URI_ENC1_AUTH_RE,
        ("@", "%40"),
        _URI_ENC1_SLASHES_RE,
    )
    s = _redact_uri_encoded(
        s,
        _URI_ENC2_PREFIX_RE,
        _URI_ENC2_AUTH_RE,
        ("@", "%40", "%2540"),
        _URI_ENC2_SLASHES_RE,
    )
    s = _redact_bare_userinfo(s)
    s = _redact_auth_schemes(s)
    s = _redact_params(s)
    s = _redact_tokens_and_webhooks(s)
    s = _redact_bare_smuggling_markers(s)
    s = _collapse_redacted_brackets(s)
    return s


def _sanitize_single_line(text: Any) -> str:
    safe = " ".join(_sanitize_diag(text).split())
    if len(safe) > MAX_DIAG_LEN:
        safe = safe[:MAX_DIAG_LEN] + "..."
    return safe


def _emit_error(msg: str) -> None:
    print(f"modify_merge: {_sanitize_single_line(msg)}", file=sys.stderr)


class _SanitizingArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that routes all usage/flag errors through ``_sanitize_single_line``."""

    def error(self, message: str) -> NoReturn:
        _emit_error(message)
        raise SystemExit(2)


# ---------------------------------------------------------------------------
# Safe dir_fd file I/O, bounded stdin, live-home guard, and atomic write
# ---------------------------------------------------------------------------


def _canonicalize_trusted_darwin_prefix(abs_path: str) -> str:
    """Resolve only verified root-owned macOS ``/tmp``, ``/var``, ``/etc`` symlinks on Darwin."""
    if sys.platform != "darwin":
        return abs_path
    for alias, target in _TRUSTED_DARWIN_ROOT_ALIASES.items():
        if abs_path == alias or abs_path.startswith(alias + "/"):
            try:
                st = os.lstat(alias)
                link_target = os.readlink(alias)
            except OSError:
                continue
            if (
                stat.S_ISLNK(st.st_mode)
                and st.st_uid == 0
                and link_target in (target, target.lstrip("/"))
                and os.path.realpath(alias) == os.path.realpath(target)
            ):
                return target + abs_path[len(alias) :]
    return abs_path


def _fsync_fd(fd: int, *, is_dir: bool = False) -> None:
    try:
        os.fsync(fd)
    except OSError as exc:
        if is_dir and exc.errno in _DIR_FSYNC_IGNORED_ERRNOS:
            return
        raise


def _open_parent_dir_fd(
    path: Path,
    *,
    create: bool = False,
    dir_mode: int = 0o700,
) -> tuple[int, str, str]:
    """Traverse parent directories component-by-component with O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC."""
    raw = os.fspath(path)
    if raw.endswith("/"):
        raise OSError(errno.EISDIR, _sanitize_single_line(f"refusing directory path target: {raw}"))
    name = path.name
    if not name or name in (".", ".."):
        raise OSError(errno.EINVAL, _sanitize_single_line(f"invalid file name in path: {raw}"))

    if path.is_absolute():
        parent_str = _canonicalize_trusted_darwin_prefix(os.fspath(path.parent))
        parts = [p for p in parent_str.split("/") if p and p != "."]
        cur_fd = os.open("/", _ROOT_DIR_OPEN_FLAGS)
        acc = "/"
    else:
        parent_raw = os.fspath(path.parent)
        parts = [p for p in parent_raw.split("/") if p and p != "."]
        cur_fd = os.open(".", _ROOT_DIR_OPEN_FLAGS)
        acc = "."

    try:
        for part in parts:
            if part in ("", ".", ".."):
                raise OSError(errno.EINVAL, f"unsafe directory segment: {part!r}")
            acc = f"/{part}" if acc == "/" else (part if acc == "." else f"{acc}/{part}")
            try:
                next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, dir_mode, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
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


def _read_bounded_file(path: Path, label: str, *, limit: int = MAX_JSON_BYTES) -> str:
    """Safely read a regular, single-link UTF-8 file with O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC."""
    safe_label = _validate_label(label)
    if type(limit) is not int or limit <= 0 or limit > MAX_JSON_BYTES:
        raise ValueError(f"invalid read limit: {limit!r}")
    clean_path = _validate_and_expand_path(path, safe_label)

    parent_fd: int | None = None
    fd: int | None = None
    try:
        parent_fd, leaf_name, _ = _open_parent_dir_fd(clean_path, create=False)
        fd = os.open(leaf_name, _FILE_READ_FLAGS, dir_fd=parent_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        if st.st_nlink != 1:
            raise OSError(errno.EMLINK, "refusing hardlinked file")
        if st.st_size > limit:
            raise OSError(errno.EFBIG, f"file exceeds {limit} byte limit")

        buf = bytearray()
        while True:
            remaining = (limit + 1) - len(buf)
            chunk = os.read(fd, min(_READ_CHUNK_BYTES, remaining))
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > limit:
                raise OSError(errno.EFBIG, f"file exceeds {limit} byte limit")
        if b"\x00" in buf:
            raise OSError(errno.EINVAL, "file contains NUL byte")
        try:
            return bytes(buf).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("invalid UTF-8 encoding") from exc
    finally:
        if fd is not None:
            os.close(fd)
        if parent_fd is not None:
            os.close(parent_fd)


def _read_bounded_stdin(*, limit: int = MAX_JSON_BYTES) -> str:
    """Read stdin with strict UTF-8 decoding, NUL/surrogate rejection, and byte bound."""
    if type(limit) is not int or limit <= 0 or limit > MAX_JSON_BYTES:
        raise ValueError(f"invalid stdin limit: {limit!r}")
    raw_stream = getattr(sys.stdin, "buffer", None)
    if raw_stream is not None:
        buf = bytearray()
        while True:
            remaining = (limit + 1) - len(buf)
            chunk = raw_stream.read(min(_READ_CHUNK_BYTES, remaining))
            if not chunk:
                break
            if type(chunk) is not bytes:
                raise ValueError("stdin binary buffer returned non-bytes")
            buf.extend(chunk)
            if len(buf) > limit:
                raise ValueError(f"stdin exceeds {limit} byte limit")
        if b"\x00" in buf:
            raise ValueError("stdin contains NUL byte")
        try:
            return bytes(buf).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("stdin contains invalid UTF-8") from exc

    chunks: list[str] = []
    total_bytes = 0
    while True:
        chunk_text = sys.stdin.read(_READ_CHUNK_CHARS)
        if not chunk_text:
            break
        if type(chunk_text) is not str:
            raise ValueError("stdin text stream returned non-str")
        if "\x00" in chunk_text:
            raise ValueError("stdin contains NUL byte")
        if _has_lone_surrogate(chunk_text):
            raise ValueError("stdin contains lone UTF-16 surrogate")
        total_bytes += len(chunk_text.encode("utf-8", errors="strict"))
        if total_bytes > limit:
            raise ValueError(f"stdin exceeds {limit} byte limit")
        chunks.append(chunk_text)
    return "".join(chunks)


def _refuse_live_home(path: Path, home: Path | None = None) -> str | None:
    """Fail closed on invalid HOME/path or any lexical/resolved/hardlink alias of live configs."""
    try:
        home_base = _validated_home() if home is None else _validate_home_str(os.fspath(home))
    except (TypeError, ValueError) as exc:
        return f"refusing to write: {exc}"

    try:
        path_expanded = _validate_and_expand_path(path, "write target")
    except (TypeError, ValueError) as exc:
        return f"refusing to write: {exc}"

    try:
        home_resolved = home_base.resolve(strict=False)
    except OSError as exc:
        return f"refusing to write: cannot resolve home ({exc.strerror})"

    try:
        path_resolved = path_expanded.resolve(strict=False)
    except OSError as exc:
        return f"refusing to write: cannot resolve target ({exc.strerror})"

    if path_expanded.is_absolute():
        path_lexical = path_expanded
    else:
        try:
            path_lexical = Path(os.getcwd()) / path_expanded
        except OSError as exc:
            return f"refusing to write: cannot determine current directory ({exc.strerror})"

    path_candidates = {
        path_lexical,
        path_resolved,
        Path(_canonicalize_trusted_darwin_prefix(os.fspath(path_lexical))),
        Path(_canonicalize_trusted_darwin_prefix(os.fspath(path_resolved))),
    }

    for rel in _LIVE_REFUSE_RELS:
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
        for tc in (target_lex, target_res):
            try:
                if os.path.samefile(path_expanded, tc):
                    return f"refusing to write live {rel} (order 11); pass a temp or fixture path"
            except OSError:
                pass
    return None


def _check_write_leaf_safe(parent_fd: int, leaf_name: str, clean_path: Path) -> None:
    try:
        st = os.stat(leaf_name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise OSError(errno.ELOOP, _sanitize_single_line(f"refusing symlink target: {clean_path}"))
    if not stat.S_ISREG(st.st_mode):
        raise OSError(
            errno.EINVAL,
            _sanitize_single_line(f"refusing non-regular target: {clean_path}"),
        )
    if st.st_nlink != 1:
        raise OSError(
            errno.EMLINK,
            _sanitize_single_line(f"refusing hardlinked target: {clean_path}"),
        )


def _atomic_write_text(path: Path, text: str) -> None:
    """Atomic write: verified dir_fd + mkstemp + fchmod(0o600) + fsync + os.replace + dir fsync."""
    if type(text) is not str:
        raise TypeError(f"text must be str, got {type(text).__name__}")
    if "\x00" in text:
        raise ValueError("text contains NUL byte")
    if _has_lone_surrogate(text):
        raise ValueError("text contains lone UTF-16 surrogate")
    encoded = text.encode("utf-8", errors="strict")
    if len(encoded) > MAX_JSON_BYTES:
        raise ValueError(f"output exceeds {MAX_JSON_BYTES} byte limit")

    try:
        clean_path = _validate_and_expand_path(path, "write target")
    except (TypeError, ValueError) as exc:
        raise OSError(errno.EINVAL, _sanitize_single_line(str(exc))) from exc

    parent_fd, leaf_name, parent_dir_str = _open_parent_dir_fd(clean_path, create=True)
    tmp_name = ""
    tmp_path = ""
    tmp_fd: int | None = None
    replaced = False

    try:
        _check_write_leaf_safe(parent_fd, leaf_name, clean_path)
        safe_stem = leaf_name[:80]
        tmp_fd, tmp_path = tempfile.mkstemp(
            prefix=f".{safe_stem}.",
            suffix=".tmp",
            dir=parent_dir_str,
        )
        tmp_name = os.path.basename(tmp_path)

        # Verify temp file lives in the exact verified parent_fd inode (no parent-swap TOCTOU).
        tmp_fd_st = os.fstat(tmp_fd)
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

        os.fchmod(tmp_fd, 0o600)
        view = memoryview(encoded)
        written = 0
        while written < len(view):
            n_written = os.write(tmp_fd, view[written:])
            if n_written <= 0:
                raise OSError(errno.EIO, "short write to temporary file")
            written += n_written
        _fsync_fd(tmp_fd, is_dir=False)
        os.close(tmp_fd)
        tmp_fd = None

        _check_write_leaf_safe(parent_fd, leaf_name, clean_path)
        os.replace(tmp_name, leaf_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        replaced = True
        _fsync_fd(parent_fd, is_dir=True)
    except BaseException:
        if tmp_fd is not None:
            try:
                os.close(tmp_fd)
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


# ---------------------------------------------------------------------------
# Strict iterative O(N) JSON pre-parse, load, tree validation, and dump
# ---------------------------------------------------------------------------

_JSON_STR_SAFE_RE = re.compile(r'[^"\\\x00-\x1f]+')
_HEX4_RE = re.compile(r"[0-9A-Fa-f]{4}")


def _scan_json_string(text: str, start: int) -> int:
    """Scan an RFC 8259 string literal at ``start``; reject raw controls & lone UTF-16 surrogates."""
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


def _scan_json_number(text: str, start: int) -> int:
    """Scan an RFC 8259 JSON number at ``start``; bound int/frac/exp digits and reject non-finite floats."""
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
    if int_digits > MAX_JSON_INT_DIGITS:
        raise ValueError(f"JSON integer exceeds {MAX_JSON_INT_DIGITS} digits")

    is_float = False
    if i < n and text[i] == ".":
        is_float = True
        i += 1
        frac_start = i
        while i < n and "0" <= text[i] <= "9":
            i += 1
        frac_digits = i - frac_start
        if frac_digits == 0:
            raise ValueError("JSON number missing fractional digits")
        if frac_digits > MAX_JSON_FRAC_DIGITS:
            raise ValueError(f"JSON fractional part exceeds {MAX_JSON_FRAC_DIGITS} digits")

    if i < n and text[i] in ("e", "E"):
        is_float = True
        i += 1
        if i < n and text[i] in ("+", "-"):
            i += 1
        exp_start = i
        while i < n and "0" <= text[i] <= "9":
            i += 1
        exp_digits = i - exp_start
        if exp_digits == 0:
            raise ValueError("JSON number missing exponent digits")
        if exp_digits > MAX_JSON_EXP_DIGITS:
            raise ValueError(f"JSON exponent exceeds {MAX_JSON_EXP_DIGITS} digits")

    if is_float:
        val = float(text[start:i])
        if not math.isfinite(val):
            raise ValueError("JSON float must be finite")
    return i


def _preparse_json(text: str) -> None:
    """Single-pass iterative O(N) JSON validator enforcing byte, depth, node, digit, and surrogate bounds."""
    if type(text) is not str:
        raise TypeError(f"JSON text must be str, got {type(text).__name__}")
    if len(text) > MAX_JSON_BYTES:
        raise ValueError(f"JSON text exceeds {MAX_JSON_BYTES} byte limit")
    if "\x00" in text:
        raise ValueError("JSON text contains NUL byte")
    if _has_lone_surrogate(text):
        raise ValueError("JSON text contains lone UTF-16 surrogate")
    if len(text.encode("utf-8", errors="strict")) > MAX_JSON_BYTES:
        raise ValueError(f"JSON text exceeds {MAX_JSON_BYTES} byte limit")

    n = len(text)
    i = 0
    nodes = 0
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
            if nodes > MAX_JSON_NODES:
                raise ValueError(f"JSON exceeds {MAX_JSON_NODES} node limit")
            i = _scan_json_string(text, i)
            stack[-1] = "obj_colon"
            continue

        if state == "obj_key":
            if ch != '"':
                raise ValueError("expected JSON object key string")
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError(f"JSON exceeds {MAX_JSON_NODES} node limit")
            i = _scan_json_string(text, i)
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

        # state in ("root_val", "value")
        stack.pop()
        nodes += 1
        if nodes > MAX_JSON_NODES:
            raise ValueError(f"JSON exceeds {MAX_JSON_NODES} node limit")

        if ch == "{":
            if len(stack) + 1 > MAX_JSON_DEPTH:
                raise ValueError(f"JSON nesting depth exceeds {MAX_JSON_DEPTH}")
            stack.append("obj_first_or_end")
            i += 1
            continue
        if ch == "[":
            if len(stack) + 1 > MAX_JSON_DEPTH:
                raise ValueError(f"JSON nesting depth exceeds {MAX_JSON_DEPTH}")
            stack.append("arr_first_or_end")
            i += 1
            continue
        if ch == '"':
            i = _scan_json_string(text, i)
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            i = _scan_json_number(text, i)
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
        if type(key) is not str:
            raise ValueError("JSON object key must be str")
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


def _validate_json_tree(root: Any) -> dict[str, Any]:
    """Iteratively validate exact JSON types, finite floats, surrogate safety, depth, and node budget."""
    if type(root) is not dict:
        raise ValueError("JSON root must be an object")
    work: list[tuple[Any, int]] = [(root, 0)]
    active: set[int] = set()
    nodes = 0
    while work:
        item, depth = work.pop()
        if depth == -1:
            active.discard(item)
            continue
        if depth > MAX_JSON_DEPTH:
            raise ValueError(f"JSON nesting depth exceeds {MAX_JSON_DEPTH}")
        nodes += 1
        if nodes > MAX_JSON_NODES:
            raise ValueError(f"JSON exceeds {MAX_JSON_NODES} node limit")
        t = type(item)
        if t is dict:
            obj_id = id(item)
            if obj_id in active:
                raise ValueError("JSON structure contains cycle")
            active.add(obj_id)
            work.append((obj_id, -1))
            for k, v in item.items():
                if type(k) is not str:
                    raise TypeError(f"JSON object key must be str, got {type(k).__name__}")
                if _has_lone_surrogate(k):
                    raise ValueError("JSON object key contains lone UTF-16 surrogate")
                work.append((v, depth + 1))
        elif t is list:
            obj_id = id(item)
            if obj_id in active:
                raise ValueError("JSON structure contains cycle")
            active.add(obj_id)
            work.append((obj_id, -1))
            for elem in item:
                work.append((elem, depth + 1))
        elif t is str:
            if _has_lone_surrogate(item):
                raise ValueError("JSON string contains lone UTF-16 surrogate")
        elif t is float:
            if not math.isfinite(item):
                raise ValueError("JSON float must be finite")
        elif t is int or t is bool or item is None:
            pass
        else:
            raise TypeError(f"unsupported JSON value type: {t.__name__}")
    return root


def _parse_json_strict(text: str) -> dict[str, Any]:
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
    return _validate_json_tree(data)


def _dump_json_strict(data: dict[str, Any]) -> str:
    validated = _validate_json_tree(data)
    out = json.dumps(validated, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    if len(out.encode("utf-8", errors="strict")) > MAX_JSON_BYTES:
        raise ValueError(f"serialized JSON exceeds {MAX_JSON_BYTES} byte limit")
    return out


# ---------------------------------------------------------------------------
# Load shared merge library (agents/modify_merge_lib.py)
# ---------------------------------------------------------------------------


def _load_merge_lib() -> Any:
    lib_path = Path(__file__).resolve().parent.parent / "modify_merge_lib.py"
    try:
        st = os.lstat(lib_path)
    except OSError as exc:
        raise SystemExit(
            f"modify_merge: cannot load agents/modify_merge_lib.py: {_sanitize_single_line(exc.strerror or str(exc))}"
        ) from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise SystemExit("modify_merge: refusing non-regular agents/modify_merge_lib.py")
    spec = importlib.util.spec_from_file_location("agents_modify_merge_lib", lib_path)
    if spec is None or spec.loader is None:
        raise SystemExit("modify_merge: cannot load agents/modify_merge_lib.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


lib = _load_merge_lib()


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    if argv is not None:
        if type(argv) is not list:
            raise TypeError(f"argv must be list[str] or None, got {type(argv).__name__}")
        for idx, item in enumerate(argv):
            if type(item) is not str:
                raise TypeError(f"argv[{idx}] must be str, got {type(item).__name__}")

    ap = _SanitizingArgumentParser(
        prog="agents/claude/modify_merge.py",
        description="Owned-key merge for Claude ~/.claude/settings.json (no live home apply).",
    )
    ap.add_argument(
        "--desired",
        required=True,
        type=str,
        help="rendered template JSON (owned keys)",
    )
    ap.add_argument(
        "--live",
        type=str,
        help="live settings.json (default: stdin)",
    )
    ap.add_argument(
        "--write",
        type=str,
        help="write merged JSON here (default: stdout); refuses ~/.claude/settings.json",
    )
    args = ap.parse_args(argv)

    try:
        desired_path = _validate_and_expand_path(args.desired, "desired")
    except (TypeError, ValueError) as exc:
        _emit_error(f"cannot read desired {args.desired}: {exc}")
        return 1

    try:
        desired_text = _read_bounded_file(desired_path, "desired")
    except (OSError, ValueError, TypeError) as exc:
        detail = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
        _emit_error(f"cannot read desired {args.desired}: {detail}")
        return 1

    if args.live is not None:
        try:
            live_path = _validate_and_expand_path(args.live, "live")
        except (TypeError, ValueError) as exc:
            _emit_error(f"cannot read live {args.live}: {exc}")
            return 1
        try:
            live_text = _read_bounded_file(live_path, "live")
        except (OSError, ValueError, TypeError) as exc:
            detail = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
            _emit_error(f"cannot read live {args.live}: {detail}")
            return 1
    else:
        try:
            live_text = _read_bounded_stdin()
        except (OSError, ValueError, TypeError) as exc:
            detail = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
            _emit_error(f"cannot read live stdin: {detail}")
            return 1

    try:
        desired = _parse_json_strict(desired_text)
        live = _parse_json_strict(live_text) if live_text.strip(" \t\n\r") else {}
    except (ValueError, TypeError) as exc:
        _emit_error(str(exc))
        return 1

    try:
        merged = lib.merge_owned(live, desired)
        out = _dump_json_strict(merged)
    except (ValueError, TypeError, RecursionError) as exc:
        _emit_error(str(exc))
        return 1

    if args.write is None:
        try:
            sys.stdout.write(out)
        except OSError as exc:
            detail = exc.strerror or str(exc)
            _emit_error(f"cannot write stdout: {detail}")
            return 1
        return 0

    try:
        write_path = _validate_and_expand_path(args.write, "write")
    except (TypeError, ValueError) as exc:
        _emit_error(f"cannot write {args.write}: {exc}")
        return 1

    reason = _refuse_live_home(write_path)
    if reason:
        _emit_error(reason)
        return 1
    try:
        validated_home = _validated_home()
        lib_reason = lib.refuse_live_home(write_path, home=validated_home)
    except (OSError, ValueError, TypeError) as exc:
        _emit_error(f"refusing to write: {exc}")
        return 1
    if lib_reason:
        _emit_error(lib_reason)
        return 1

    try:
        _atomic_write_text(write_path, out)
    except (OSError, ValueError, TypeError) as exc:
        detail = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
        _emit_error(f"cannot write {args.write}: {detail}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
