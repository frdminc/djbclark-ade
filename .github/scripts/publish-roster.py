#!/usr/bin/env python3
"""Publish a standalone roster from trusted master to generated-roster (2026-11-12).

Run only in the master-only Roster workflow. Git plumbing leaves the checkout and
master ref unchanged; the sole remote write is refs/heads/generated-roster.
"""
from __future__ import annotations

import argparse
import math
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import time


def _join(*parts: str) -> str:
    """Assemble literal fragments dynamically."""
    return "".join(parts)


MAX_HOME_LEN = 4096
MAX_PATH_LEN = 4096
MAX_SCRIPT_BYTES = 1024 * 1024
MAX_ROSTER_BYTES = 8 * 1024 * 1024
MAX_GIT_INPUT_BYTES = MAX_ROSTER_BYTES + 65536
MAX_GIT_OUTPUT_BYTES = 64 * 1024
MAX_STDERR_BYTES = 64 * 1024
MAX_DIAG_CHARS = 2048
GIT_TIMEOUT_S = 120.0
ROSTER_TIMEOUT_S = 60.0
REAP_WAIT_S = 2.0
_IO_CHUNK_BYTES = 65536

_REPO_URL = "https://github.com/djbclark/djbclark-ade"
_GIT_BOT_NAME = "github-actions[bot]"
_GIT_BOT_EMAIL = "41898282+github-actions[bot]@users.noreply.github.com"
_GIT_SAFE = (
    "-c",
    "core.fsmonitor=",
    "-c",
    "core.fsmonitorHook=",
    "-c",
    f"core.hooksPath={os.devnull}",
)
_GIT_STRIPPED_ENV_KEYS = frozenset(
    {
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_PREFIX",
        "GIT_EXTERNAL_DIFF",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
    }
)
_ROSTER_STRIPPED_ENV_KEYS = frozenset(
    {
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONINSPECT",
        "PYTHONHOME",
        "PYTHONUSERBASE",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
    }
)
_OID_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_RED = _join("[", "REDAC", "TED", "]")
_RED_BODY = _join("REDAC", "TED", "]")

_SENSITIVE_KEY_WORDS = (
    _join("pass", "word"),
    _join("pass", "wd"),
    _join("pass", "phrase"),
    _join("sec", "ret"),
    _join("tok", "en"),
    _join("api", "_", "key"),
    _join("api", "-", "key"),
    _join("api", "key"),
    _join("auth", "_", "tok", "en"),
    _join("auth", "-", "tok", "en"),
    _join("access", "_", "tok", "en"),
    _join("access", "-", "tok", "en"),
    _join("access", "_", "key"),
    _join("refresh", "_", "tok", "en"),
    _join("client", "_", "sec", "ret"),
    _join("private", "_", "key"),
    _join("signing", "_", "key"),
    _join("bea", "rer", "_", "tok", "en"),
    _join("auth", "orization"),
    _join("cred", "ential"),
    _join("cred", "entials"),
)
_SENSITIVE_KEY_ALT = "|".join(_SENSITIVE_KEY_WORDS)
_KEY_HINTS = ("pass", "sec", "tok", "key", "auth", "cred")
_HDR_HINTS = ("auth", "cook", "key", "tok", "sig", "sec", "ovh")
_NOCOLON_HINTS = ("auth", "ovh")
_BEARER_WORD = _join("bea", "rer")
_DIGEST_WORD = _join("di", "gest")
_PPK_HINTS = ("putty", "pri", "pub", "en", "argon2")
_NONSECRET_KEY_EXACT = frozenset(
    {
        "max_tokens",
        "min_tokens",
        "num_tokens",
        "input_tokens",
        "output_tokens",
        "prompt_tokens",
        "completion_tokens",
        "total_tokens",
        "cached_tokens",
        "reasoning_tokens",
        "tokens_used",
        "tokens_remaining",
        "tokens_per_second",
        "token_count",
        "token_ttl",
        "token_limit",
        "token_budget",
        "token_timeout",
        "token_lifetime",
        "token_expiry",
        "token_expires_in",
        "token_len",
        "token_length",
        "token_size",
        "token_type",
        "token_scope",
    }
)
_NONSECRET_KEY_SUFFIX_RE = re.compile(
    r"(?i)(?:^|[_.-])(?:ttl|count|limit|limits|budget|size|len|length|timeout|lifetime|expiry|expires_in|age)$"
)
_NONSECRET_NUMERIC_VALUE_RE = re.compile(
    r"^(?:[0-9]+(?:\.[0-9]+)?(?:ms|s|m|h|d)?|true|false|none|null)$", re.IGNORECASE
)
_NONSECRET_TYPE_VALUE_RE = re.compile(r"^(?:bearer|basic|jwt|opaque|oauth2?)$", re.IGNORECASE)
_KEY_TRAIL_SEP_RE = re.compile(r"[ \t]*[:=][ \t]*$")
_KEY_TRAIL_VERB_RE = re.compile(r"[ \t]+(?:is|was)$", re.IGNORECASE)

_HEADER_NAME_ALT = "|".join(
    (
        _join("auth", "orization"),
        _join("proxy", "-", "auth", "orization"),
        _join("coo", "kie"),
        _join("set", "-", "coo", "kie"),
        _join("x", "-", "api", "-", "key"),
        _join("x", "-", "auth", "-", "tok", "en"),
        _join("x", "-", "access", "-", "tok", "en"),
        _join("x", "-", "gitlab", "-", "tok", "en"),
        _join("x", "-", "hub", "-", "sig", "nature(?:", "-", "256)?"),
        _join("x", "-", "web", "hook", "-", "sec", "ret"),
        _join("pri", "vate", "-", "tok", "en"),
        _join("job", "-", "tok", "en"),
        _join("x", "-", "ov", "h", "-", "app", "lication"),
        _join("x", "-", "ov", "h", "-", "con", "sumer"),
        _join("x", "-", "ov", "h", "-", "sig", "nature"),
    )
)

_NOCOLON_HDR_ALT = "|".join(
    (
        _join("x", "-", "auth", "-", "tok", "en"),
        _join("x", "-", "ov", "h", "-", "app", "lication"),
        _join("x", "-", "ov", "h", "-", "con", "sumer"),
        _join("x", "-", "ov", "h", "-", "sig", "nature"),
    )
)

_PEM_BEGIN_RE = re.compile(
    _join(
        r"-----BEGIN [A-Z0-9 ]*(?:",
        "PRI",
        "VATE",
        " ",
        "KEY",
        "|",
        "OPEN",
        "SSH",
        "|",
        "PGP",
        " ",
        "PRI",
        "VATE",
        ")",
        r"[A-Z0-9 ]*-----",
    )
)
_PEM_END_RE = re.compile(
    _join(r"-----END [A-Z0-9 ]*(?:KEY|BLOCK|OPEN", "SSH|PGP)[A-Z0-9 ]*-----")
)
_UNSAFE_CHAR_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ud800-\udfff"
    r"\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]"
)
_LINE_END_OR_ESC_RE = re.compile(r"\r|\n|\\r|\\n")
_PPK_HEADER_RE = re.compile(
    _join(r"(?i)(?<![A-Za-z0-9_-])Pu", r"TTY-User-Key-File-[23]:")
)
_PPK_MAC_PREFIX = _join("pri", "vate", "-", "mac:")
_PPK_PRIVATE_LINES_PREFIX = _join("pri", "vate", "-", "lines:")
_PPK_PUBLIC_LINES_PREFIX = _join("pub", "lic", "-", "lines:")
_PPK_SENSITIVE_FIELD_RE = re.compile(
    _join(
        r"(?i)(?:^|(?<=[\r\n])|(?<=\\r\\n)|(?<=\\n)|(?<=\\r))(",
        "(?:",
        "Pri",
        "vate",
        "-(?:Lines|MAC|Hash)",
        "|",
        "Pub",
        "lic-Lines",
        "|",
        "En",
        "cryption",
        "|",
        "Argon2-Salt",
        ")",
        r":[ \t]*)((?:\\(?![rn])|[^\r\n\\])*)",
    )
)
_DER_B64_PKCS8_80_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])(?:MII[A-Za-z0-9+/=_-]{77,}|MC4CAQAw[A-Za-z0-9+/=_-]{72,})(?![A-Za-z0-9+/=_-])"
)
_URL_BREAK_RE = re.compile(r"""[ \t\r\n"'<>()\[\]{};,]""")
_SLACK_WH_SHORT_RE = re.compile(
    _join(
        r"(?i)(https?://hooks\.",
        "sla",
        r"ck(?:-gov)?\.com/services/)",
        r"[A-Za-z0-9_-]{6,}/[A-Za-z0-9_-]{6,}/[A-Za-z0-9_-]{12,}",
    )
)
_DISCORD_WH_RE = re.compile(
    _join(
        r"(?i)(https?://(?:(?:ptb|canary)\.)?dis",
        r"cord(?:app)?\.com/api/(?:v[0-9]+/)?web",
        "hooks/)[0-9]+/[A-Za-z0-9_.-]+",
    )
)
_DISCORD_WH_REL_RE = re.compile(
    _join(
        r"(?i)((?:/api)?/(?:v[0-9]+/)?web",
        "hooks/)[0-9]+/[A-Za-z0-9_.-]{8,}",
    )
)
_URI_SCHEME_ALT = "|".join(
    (
        "https",
        "http",
        "ssh",
        "git",
        "ftp",
        "ftps",
        _join("post", "gres"),
        _join("post", "gresql"),
        _join("my", "sql"),
        _join("re", "dis"),
        _join("re", "diss"),
        _join("mon", "godb"),
        _join("mon", "godb", r"\+srv"),
        "amqp",
        "amqps",
        "nats",
    )
)
_HTTPS_SP_AT_RE = re.compile(
    _join(
        r"(?i)\b((?:",
        _URI_SCHEME_ALT,
        r")://)([ \t]+)([^\r\n/@ \t]+)[ \t]*(?=@|%40|%2540)",
    )
)
_SCHEME_RED_SP_AT_RE = re.compile(
    _join(
        r"(?i)\b((?:",
        _URI_SCHEME_ALT,
        r")://[ \t]*)(?:[^\r\n/@ \t\"'<>()]*\[+REDAC",
        r"TED\]+[ \t]+)+([^\r\n/@ \t\"'<>()]+)[ \t]*(?=@|%40|%2540)",
    )
)
_URI_USERINFO_RE = re.compile(
    _join(
        r"(?i)\b((?:",
        _URI_SCHEME_ALT,
        r")://)([^\r\n/@ \t\"'<>()]+)(?=@|%40|%2540)",
    )
)
_KNOWN_TOKEN_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_])(?:",
        "gh", r"[pousr]_[A-Za-z0-9_]{16,}",
        "|", "git", "hub_pat_[A-Za-z0-9_]{16,}",
        "|", "sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{16,}",
        "|", "xox", r"[aboprs]-[A-Za-z0-9-]{10,}",
        "|", "(?:AK|AS)", r"IA[0-9A-Z]{16}",
        "|", "AI", r"za[0-9A-Za-z_-]{20,}",
        "|", "gl", r"pat-[A-Za-z0-9_-]{16,}",
        "|", "np", r"m_[A-Za-z0-9]{16,}",
        "|", "py", r"pi-[A-Za-z0-9_-]{20,}",
        "|", "h", r"f_[A-Za-z0-9]{16,}",
        "|", "(?i:", "AGE", "-", "SEC", "RET", "-", "KEY", "-)", r"[0-9A-Za-z]{16,}",
        "|", r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
        r")(?![A-Za-z0-9_-])",
    )
)
_DIGEST_PARAM_NAME = (
    r"(?:username\*?|realm|nonce|uri|algorithm|response|opaque|qop|nc|cnonce|"
    r"userhash|domain|stale|nextnonce|rspauth|charset)"
)
_DIGEST_VALUE = (
    r'(?:"(?:\\.|[^"\\\r\n])*"'
    r"|'(?:\\.|[^'\\\r\n])*'"
    r'|\\+"(?:[^"\\\r\n]|\\+(?!"))*\\+"'
    r"|\[\[[^\]\r\n]*\]\]"
    r"|[^\r\n,;\s\"'<>\]\)]+)"
)
_DIGEST_PAIR = _DIGEST_PARAM_NAME + r"[ \t]*=[ \t]*" + _DIGEST_VALUE
_DIGEST_ANY_PAIR = r"[A-Za-z][A-Za-z0-9_-]*\*?[ \t]*=[ \t]*" + _DIGEST_VALUE
_DIGEST_RED_ITEM = _join(
    r"\[*", "REDAC", "TED", r'\]+(?:"(?:\\.|[^"\\\r\n])*"|[^\r\n,;\s"\'<>\]\)]*)'
)
_DIGEST_AUTH_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_])(di",
        "gest",
        r"[ \t]+)",
        r"(?:(?:",
        _DIGEST_RED_ITEM,
        r"(?:[ \t]*,[ \t]*|[ \t]*))+)?",
        r"(?:\[{1,16}[ \t]*)?",
        r"(?:",
        _DIGEST_PAIR,
        r"(?:[ \t]*,[ \t]*(?:",
        _DIGEST_ANY_PAIR,
        "|",
        _DIGEST_RED_ITEM,
        r")|[ \t]+(?:",
        _DIGEST_PAIR,
        r"))*)",
    )
)
_INLINE_AUTH_DIGEST_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_])((?:proxy-)?",
        "auth",
        "orization",
        r"[ \t]*:[ \t]*di",
        "gest",
        r"[ \t]+)(\[\[[^\]\r\n]*\]\]|[^\r\n\]\"'<>]+)",
    )
)
_CRLF_HDR_RE = re.compile(
    _join(
        r"(?i)(?:^|(?<=[\r\n])|(?<=\\r\\n)|(?<=\\n))([ \t]*(?:",
        _HEADER_NAME_ALT,
        r")[ \t]*:[ \t]*)((?:\\(?!r\\n|n)|[^\r\n\\])*)",
    )
)
_HDR_NOCOLON_RE = re.compile(
    _join(
        r"(?i)(?:^|(?<=[\r\n])|(?<=\\r\\n)|(?<=\\n)|(?<=[ \t]))((?:",
        _NOCOLON_HDR_ALT,
        r")[ \t]+)([^\r\n \t;,\"'<>]+)",
    )
)
_ENV_TOK_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_.-])((?:export[ \t]+)?[A-Z0-9_.-]*(?:",
        _SENSITIVE_KEY_ALT,
        r")[A-Z0-9_]*[ \t]*=[ \t]*)",
        r"(\"[^\r\n\"]*\"|'[^\r\n']*'|[^\r\n \t;&|\"'<>]+)",
    )
)
_YAML_PW_RE = re.compile(
    _join(
        r"(?i)(?:^|(?<=[\r\n]))([ \t]*(?:-[ \t]+)?[A-Za-z0-9_.-]*(?:",
        _SENSITIVE_KEY_ALT,
        r")[A-Za-z0-9_.-]*[ \t]*:[ \t]*)",
        r"(\"[^\r\n\"]*\"|'[^\r\n']*'|[^\r\n#]+)",
    )
)
_JSON_ESC_KV_RE = re.compile(
    _join(
        r'(?i)(\\"(?:[A-Za-z0-9_.-]*(?:',
        _SENSITIVE_KEY_ALT,
        r')[A-Za-z0-9_.-]*)\\"[ \t]*:[ \t]*\\")',
        r'((?:\\\\|\\[^"\\]|[^"\\\r\n])*)(\\")',
    )
)
_JSON_KV_RE = re.compile(
    _join(
        r'(?i)("(?:[A-Za-z0-9_.-]*(?:',
        _SENSITIVE_KEY_ALT,
        r')[A-Za-z0-9_.-]*)"[ \t]*:[ \t]*")',
        r'((?:\\.|[^"\\\r\n])*)(")',
    )
)
_CLI_U_QUOTED_PAIR = r"(?:\"(?:\\.|[^\"\\\r\n])*\"|'[^'\r\n]*')"
_CLI_U_PART = r"(?:" + _CLI_U_QUOTED_PAIR + r"|[^\r\n \t\"';&:]+)"
_CLI_U_PASS_OPT = r"(?:" + _CLI_U_QUOTED_PAIR + r"|[^\r\n \t\"';&]+)*"
_CLI_U_CRED_CORE = (
    r"(?:"
    r"\"(?!https?://|ssh://|git://|ftps?://)(?:\\.|[^\"\\\r\n])*:[^\r\n\"]*\""
    r"|'(?!https?://|ssh://|git://|ftps?://)[^'\r\n]*:[^'\r\n]*'"
    r"|(?!(?:https?|ssh|git|ftps?)://)"
    r"(?:" + _CLI_U_PART + r")?"
    r"(?:[ \t]*:[ \t]+(?!(?:-|(?:https?|ssh|git|ftps?)://))" + _CLI_U_PART
    + r"|[ \t]*:" + _CLI_U_PASS_OPT + r")"
    r")"
)
_CLI_U_EQ_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(--",
        "us",
        r"er[ \t]*=[ \t]*)",
        r"(",
        _CLI_U_QUOTED_PAIR,
        r"|[^\r\n \t\"';&]+)",
    )
)
_CLI_U_SPACED_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(--",
        "us",
        r"er[ \t]+)",
        r"(",
        _CLI_U_CRED_CORE,
        r")",
    )
)
_CLI_U_SHORT_SPACED_RE = re.compile(
    _join(r"(?<![A-Za-z0-9_-])(-u[ \t]+)(", _CLI_U_CRED_CORE, r")")
)
_CLI_U_SHORT_GLUED_RE = re.compile(
    _join(r"(?<![A-Za-z0-9_-])(-u=?)(?![ \t])(", _CLI_U_CRED_CORE, r")")
)
_CLI_SECRET_FLAG_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(--(?:(?:",
        _SENSITIVE_KEY_ALT.replace("_", "-"),
        "|",
        _SENSITIVE_KEY_ALT,
        "|",
        _join("oauth2", "-", "bea", "rer"),
        "|",
        _join("oauth2", "_", "bea", "rer"),
        r"))(?:[ \t]*=[ \t]*|[ \t]+))(\"[^\r\n\"]*\"|'[^\r\n']*'|[^\r\n \t;&|\"']+)",
    )
)
_PROSE_BEARER_RE = re.compile(
    _join(
        r"(?i)\b(bea",
        r"rer[ \t]+)([^\r\n \t;,\"'<>]+)",
    )
)
_PROSE_TOK_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]*(?:",
        _SENSITIVE_KEY_ALT,
        r")(?:[ \t]+(?:is|was)|[ \t]*[:=])[ \t]*)",
        r"(\"[^\r\n\"]+\"|'[^\r\n']+'|[^\r\n \t;,&\"'<>]+)",
    )
)
_RED_AT_SLASH_RE = re.compile(
    _join(
        r"(",
        re.escape(_RED),
        r"(?:@|%40|%2540)(?:/|%2[fF]|%252[fF])+)([^\r\n \t;,\"'<>()&|\[\]{}]+)",
    )
)
_ALL_RED_SEPS_RE = re.compile(
    _join(r"^", re.escape(_RED), r"(?:(?:@|%40|%2540)", re.escape(_RED), r")*$")
)
_RED_AT_BARE_TOK_RE = re.compile(
    _join(
        re.escape(_RED),
        r"@([A-Za-z0-9_=-]{12,})(?![./A-Za-z0-9_=-])",
    )
)
_DBL_SLASH_EQ_RED_SP_RE = re.compile(
    _join(
        r"((?://[A-Za-z0-9_.-]*=|[A-Za-z0-9_.-]*=//|(?<!:)//|=)[ \t]*",
        re.escape(_RED),
        r"(?:(?:[ \t]+|//)+",
        re.escape(_RED),
        r")*)(?:[ \t]|%20|%2520)+([^\r\n \t;,\"'<>()&|\[\]{}]+)",
    )
)
_RED_SMUG_TOK_SP_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_.-])((?:(?:--oauth2[-_])?bea",
        "rer",
        r"(?:[ \t]*=[ \t]*|[ \t]+)|[A-Za-z0-9_.-]*(?:",
        _SENSITIVE_KEY_ALT,
        r")[A-Za-z0-9_.-]*(?:[ \t]*[:=][ \t]*|[ \t]+))(?://)?",
        re.escape(_RED),
        r"(?:(?:[ \t]+|%20|%2520|//)+",
        re.escape(_RED),
        r")*)(?:[ \t]|%20|%2520)+([^\r\n \t;,\"'<>()&|\[\]{}]+)",
    )
)
_RED_SMUG_SEP_RED_RE = re.compile(
    _join(r"(?:[ \t]+|%20|%2520|//)+", re.escape(_RED))
)
_RED_SMUG_MORE_RE = re.compile(
    r"(?:[ \t]|%20|%2520)+([^\r\n \t;,\"'<>()&|\[\]{}]+)"
)
_STOPWORDS = frozenset(
    {
        "missing",
        "empty",
        "unset",
        "required",
        "invalid",
        "expired",
        "revoked",
        "denied",
        "refused",
        "rejected",
        "failed",
        "disabled",
        "enabled",
        "found",
        "present",
        "absent",
        "needed",
        "null",
        "none",
        "true",
        "false",
    }
)
_BIDI_AND_ZW = frozenset(
    {
        "\u061c",
        "\u200b",
        "\u200c",
        "\u200d",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2060",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
        "\ufeff",
    }
)
_C1_STRING_INTRO = frozenset({"\x90", "\x98", "\x9d", "\x9e", "\x9f"})
_ESC_STRING_INTRO = frozenset({"P", "X", "]", "^", "_"})
_URL_BREAK_CHARS = frozenset(" \t\r\n\"'<>()[]{};,")
_COLON_MARKERS = (":", "%3A", "%3a", "%253A", "%253a")
_SLASH_MARKERS = ("/", "%2F", "%2f", "%252F", "%252f")


class PublishError(RuntimeError):
    """Raised when roster validation or publication fails."""


def _is_control_char(ch: str, *, allow_ws: bool = False) -> bool:
    code = ord(ch)
    if allow_ws and ch in ("\t", "\n", "\r"):
        return False
    return code < 0x20 or 0x7F <= code <= 0x9F


def _validate_clean_text(
    value: str,
    label: str,
    *,
    max_chars: int,
    max_bytes: int | None = None,
    allow_empty: bool = False,
    allow_ws: bool = False,
) -> str:
    if not isinstance(value, str):
        raise PublishError(f"{label} must be a string")
    if not value and not allow_empty:
        raise PublishError(f"{label} must not be empty")
    if len(value) > max_chars:
        raise PublishError(f"{label} exceeds maximum length ({max_chars} chars)")
    for ch in value:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise PublishError(f"{label} contains a surrogate character")
        if ch == "\x00" or _is_control_char(ch, allow_ws=allow_ws):
            raise PublishError(f"{label} contains a disallowed control character")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise PublishError(f"{label} is not valid UTF-8") from exc
    if max_bytes is not None and len(encoded) > max_bytes:
        raise PublishError(f"{label} exceeds maximum size ({max_bytes} bytes)")
    return value


def _validate_home(env: dict[str, str]) -> None:
    if "HOME" not in env:
        return
    _validate_clean_text(
        env["HOME"],
        "HOME",
        max_chars=MAX_HOME_LEN,
        max_bytes=MAX_HOME_LEN,
        allow_empty=True,
        allow_ws=False,
    )


def _validate_oid(value: str, label: str) -> str:
    if not _OID_RE.fullmatch(value):
        raise PublishError(f"invalid git object id for {label}")
    return value


def _consume_line_sep(text: str, pos: int) -> int:
    """Advance past a single LF, CR, or CRLF line separator at pos."""
    n = len(text)
    if pos < n and text[pos] == "\r":
        pos += 1
        if pos < n and text[pos] == "\n":
            pos += 1
    elif pos < n and text[pos] == "\n":
        pos += 1
    return pos


def _strip_unsafe_chars(text: str) -> str:
    """Strip ANSI/OSC/CSI/DCS/APC/PM/SOS escapes, bidi, controls, and surrogates in O(N)."""
    first = _UNSAFE_CHAR_RE.search(text)
    if first is None:
        return text
    out: list[str] = [text[: first.start()]]
    n = len(text)
    i = first.start()
    while i < n:
        ch = text[i]
        if ch == "\x1b":
            i += 1
            if i >= n:
                break
            nxt = text[i]
            if nxt == "[":
                i += 1
                while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                    i += 1
                while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                    i += 1
                if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                    i += 1
            elif nxt in _ESC_STRING_INTRO:
                i += 1
                while i < n:
                    c = text[i]
                    if nxt == "]" and c == "\x07":
                        i += 1
                        break
                    if c == "\x9c":
                        i += 1
                        break
                    if c == "\x1b":
                        if i + 1 < n and text[i + 1] == "\\":
                            i += 2
                        break
                    i += 1
            elif 0x20 <= ord(nxt) <= 0x2F:
                i += 1
                while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                    i += 1
                if i < n and 0x30 <= ord(text[i]) <= 0x7E:
                    i += 1
            elif 0x40 <= ord(nxt) <= 0x5F:
                i += 1
            continue
        if ch == "\x9b":
            i += 1
            while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                i += 1
            while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                i += 1
            if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                i += 1
            continue
        if ch in _C1_STRING_INTRO:
            i += 1
            while i < n:
                c = text[i]
                if ch == "\x9d" and c == "\x07":
                    i += 1
                    break
                if c == "\x9c":
                    i += 1
                    break
                if c == "\x1b":
                    if i + 1 < n and text[i + 1] == "\\":
                        i += 2
                    break
                i += 1
            continue
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF or ch in _BIDI_AND_ZW or _is_control_char(ch, allow_ws=True):
            i += 1
            continue
        nxt_bad = _UNSAFE_CHAR_RE.search(text, i)
        if nxt_bad is None:
            out.append(text[i:])
            break
        out.append(text[i : nxt_bad.start()])
        i = nxt_bad.start()
    return "".join(out)


def _redacted_marker_len(text: str, pos: int) -> int:
    """Return length of a redacted marker (with optional balanced brackets) at pos, else 0."""
    n = len(text)
    if pos >= n or text[pos] != "[":
        return 0
    if text.startswith(_RED, pos):
        return len(_RED)
    j = pos
    while j < n and text[j] == "[":
        j += 1
    if text.startswith(_RED_BODY, j):
        opens = j - pos
        end = j + len(_RED_BODY)
        closes = 1
        while end < n and closes < opens and text[end] == "]":
            end += 1
            closes += 1
        if closes == opens:
            return end - pos
    return 0


def _is_already_redacted(value: str) -> bool:
    if value and value[0] not in "[ '\"\t":
        return False
    stripped = value.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in ("'", '"'):
        stripped = stripped[1:-1].strip()
    if not stripped:
        return True
    mlen = _redacted_marker_len(stripped, 0)
    return mlen == len(stripped)


def _split_trailing_punct(value: str) -> tuple[str, str]:
    """Keep trailing sentence punctuation outside a redacted value."""
    idx = len(value)
    while idx > 0 and value[idx - 1] in ".,;?!":
        idx -= 1
    return value[:idx], value[idx:]


def _consume_line_sep_or_esc(text: str, pos: int) -> int:
    """Advance past a single raw (CRLF/CR/LF) or escaped (\\r\\n/\\r/\\n) line separator."""
    n = len(text)
    if pos >= n:
        return pos
    ch = text[pos]
    if ch == "\r":
        return pos + 2 if pos + 1 < n and text[pos + 1] == "\n" else pos + 1
    if ch == "\n":
        return pos + 1
    if ch == "\\" and pos + 1 < n:
        nxt = text[pos + 1]
        if nxt == "r":
            if pos + 3 < n and text[pos + 2] == "\\" and text[pos + 3] == "n":
                return pos + 4
            return pos + 2
        if nxt == "n":
            return pos + 2
    return pos


def _extract_key_name(prefix: str) -> str:
    key = prefix.strip()
    key = _KEY_TRAIL_SEP_RE.sub("", key)
    key = _KEY_TRAIL_VERB_RE.sub("", key)
    key = key.strip()
    low = key.lower()
    if low.startswith(("export ", "export\t")):
        key = key[6:].strip()
    if key.startswith(("- ", "-\t")):
        key = key[1:].strip()
    if key.startswith('\\"') and key.endswith('\\"') and len(key) >= 4:
        key = key[2:-2]
    elif len(key) >= 2 and key[0] == key[-1] and key[0] in ('"', "'"):
        key = key[1:-1]
    return key.lower().replace("-", "_")


def _is_nonsecret_kv(prefix: str, value: str) -> bool:
    val = value.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
        val = val[1:-1].strip()
    if not val:
        return False
    if val[-1] in ".,;?!":
        val = val.rstrip(".,;?!").strip()
        if not val:
            return False
    ch0 = val[0]
    if ch0 not in "0123456789tTfFnNbBjJoO":
        return False
    is_num = bool(_NONSECRET_NUMERIC_VALUE_RE.fullmatch(val))
    is_type = False if is_num else bool(_NONSECRET_TYPE_VALUE_RE.fullmatch(val))
    if not is_num and not is_type:
        return False
    key = _extract_key_name(prefix)
    if not key:
        return False
    leaf = key.rsplit(".", 1)[-1]
    if is_type:
        return leaf in ("token_type", "token_scope")
    return leaf in _NONSECRET_KEY_EXACT or _NONSECRET_KEY_SUFFIX_RE.search(leaf) is not None


def _looks_like_secret_tail(core: str) -> bool:
    if not core or core.lower() in _STOPWORDS:
        return False
    if core.startswith(("http://", "https://", "ssh://", "git://", "ftp://")):
        return False
    if len(core) >= 8:
        return True
    if any(ch in core for ch in "0123456789+/=_-!@#$%^*:~"):
        return True
    return len(core) >= 4 and any(c.isupper() for c in core[1:]) and any(c.islower() for c in core)


def _redact_red_smug_sp(text: str, pattern: re.Pattern[str]) -> str:
    """Strip one or more secret-like tokens smuggled after redacted markers in O(N)."""
    red_len = len(_RED)
    out: list[str] = []
    cursor = 0
    search_floor = 0
    changed = False
    red_pos = text.find(_RED, 0)
    sep_red_match = _RED_SMUG_SEP_RED_RE.match
    more_match = _RED_SMUG_MORE_RE.match
    while red_pos != -1:
        if red_pos < search_floor:
            red_pos = text.find(_RED, search_floor)
            continue
        win_start = max(search_floor, red_pos - 256)
        scan = red_pos + red_len
        win_end = scan
        while True:
            sep_red = sep_red_match(text, win_end)
            if sep_red is None:
                break
            win_end = sep_red.end()
        nxt_tok = more_match(text, win_end)
        if nxt_tok is not None:
            win_end = nxt_tok.end()
        match = pattern.search(text, win_start, win_end)
        if match is None or match.start() < cursor:
            search_floor = max(scan, win_end)
            red_pos = text.find(_RED, search_floor)
            continue
        raw_tok = match.group(2)
        if raw_tok.startswith("#") or (
            raw_tok.endswith(("=", ":")) and text.startswith(_RED, match.end())
        ):
            search_floor = match.end()
            red_pos = text.find(_RED, search_floor)
            continue
        core, trailing = _split_trailing_punct(raw_tok)
        if not _looks_like_secret_tail(core):
            search_floor = match.end()
            red_pos = text.find(_RED, search_floor)
            continue
        changed = True
        out.append(text[cursor : match.start()])
        out.append(match.group(1))
        end = match.end()
        if trailing:
            out.append(trailing)
            cursor = end
            search_floor = end
            red_pos = text.find(_RED, search_floor)
            continue
        while True:
            nxt = more_match(text, end)
            if nxt is None:
                break
            nxt_raw = nxt.group(1)
            if nxt_raw.startswith("#") or (
                nxt_raw.endswith(("=", ":")) and text.startswith(_RED, nxt.end())
            ):
                break
            nxt_core, nxt_trailing = _split_trailing_punct(nxt_raw)
            if not _looks_like_secret_tail(nxt_core):
                break
            end = nxt.end()
            if nxt_trailing:
                out.append(nxt_trailing)
                break
        cursor = end
        search_floor = end
        red_pos = text.find(_RED, search_floor)
    if not changed:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _redact_ppk_blocks(stage: str) -> str:
    """Redact full PuTTY-User-Key-File-[23] blocks with raw or escaped line separators in O(N)."""
    n = len(stage)
    out: list[str] = []
    cursor = 0
    changed = False
    line_sep_search = _LINE_END_OR_ESC_RE.search
    for match in _PPK_HEADER_RE.finditer(stage):
        if match.start() < cursor:
            continue
        start = match.start()
        end_quote = ""
        if start > 0 and stage[start - 1] in ('"', "'"):
            if start >= 2 and stage[start - 2] == "\\" and stage[start - 1] == '"':
                end_quote = '\\"'
            else:
                end_quote = stage[start - 1]
        scan = start
        block_end = n
        prev_line_end = start
        while scan <= n:
            sep_match = line_sep_search(stage, scan)
            line_end = n if sep_match is None else sep_match.start()
            if end_quote:
                qpos = stage.find(end_quote, scan, line_end)
                if qpos != -1:
                    block_end = qpos
                    break
            if scan > start and scan == line_end:
                block_end = prev_line_end
                break
            line_stripped = stage[scan:line_end].lstrip(" \t").lower()
            if line_stripped.startswith(_PPK_MAC_PREFIX):
                block_end = line_end
                break
            prev_line_end = line_end
            if sep_match is None:
                block_end = n
                break
            next_scan = _consume_line_sep_or_esc(stage, line_end)
            if next_scan <= line_end:
                block_end = line_end
                break
            scan = next_scan
        changed = True
        out.append(stage[cursor:start])
        out.append(_RED)
        cursor = block_end
    if not changed:
        return stage
    out.append(stage[cursor:])
    return "".join(out)


def _redact_pem_and_ppk(text: str) -> str:
    """Redact PEM key blocks and PPK headers/fields (raw or escaped separators) in O(N)."""
    if "-----BEGIN " not in text:
        stage = text
    else:
        out: list[str] = []
        n = len(text)
        pos = 0
        while pos < n:
            match = _PEM_BEGIN_RE.search(text, pos)
            if not match:
                out.append(text[pos:])
                break
            out.append(text[pos : match.start()])
            out.append(match.group(0))
            body_start = _consume_line_sep(text, match.end())
            if body_start > match.end():
                out.append(text[match.end() : body_start])
            end_match = _PEM_END_RE.search(text, body_start)
            out.append(_RED)
            if not end_match:
                break
            sep_before_end = end_match.start()
            if sep_before_end > body_start and text[sep_before_end - 1] in ("\n", "\r"):
                out.append(text[sep_before_end - 1])
            out.append(end_match.group(0))
            pos = end_match.end()
        stage = "".join(out)

    if ":" not in stage:
        return stage
    stage_lower = stage.lower()
    if not any(hint in stage_lower for hint in _PPK_HINTS):
        return stage
    if _join("pu", "tty-user-key-file-") in stage_lower:
        stage = _redact_ppk_blocks(stage)
        if ":" not in stage:
            return stage

    ppk_out: list[str] = []
    cursor = 0
    line_sep_search = _LINE_END_OR_ESC_RE.search
    for match in _PPK_SENSITIVE_FIELD_RE.finditer(stage):
        if match.start() < cursor:
            continue
        ppk_out.append(stage[cursor : match.start()])
        prefix = match.group(1)
        raw_val = match.group(2)
        if _is_already_redacted(raw_val):
            ppk_out.append(prefix)
            ppk_out.append(raw_val)
            cursor = match.end()
            continue
        ppk_out.append(prefix)
        ppk_out.append(_RED)
        cursor = match.end()
        prefix_low = prefix.lower()
        if prefix_low.startswith(_PPK_PRIVATE_LINES_PREFIX) or prefix_low.startswith(
            _PPK_PUBLIC_LINES_PREFIX
        ):
            raw_stripped = raw_val.strip()
            line_count = (
                int(raw_stripped)
                if raw_stripped.isascii() and raw_stripped.isdigit() and len(raw_stripped) <= 8
                else 0
            )
            line_count = min(max(line_count, 0), 256)
            next_pos = _consume_line_sep_or_esc(stage, cursor)
            if line_count > 0 and next_pos > cursor:
                ppk_out.append(stage[cursor:next_pos])
                cursor = next_pos
                for _ in range(line_count):
                    sep_match = line_sep_search(stage, cursor)
                    line_end = len(stage) if sep_match is None else sep_match.start()
                    after = _consume_line_sep_or_esc(stage, line_end)
                    if line_end == cursor and after == cursor:
                        break
                    ppk_out.append(_RED)
                    if after > line_end:
                        ppk_out.append(stage[line_end:after])
                    cursor = after
    ppk_out.append(stage[cursor:])
    return "".join(ppk_out)


def _contains_any(segment: str, markers: tuple[str, ...]) -> bool:
    return any(marker in segment for marker in markers)


def _find_next_marker(
    text: str,
    pos: int,
    markers: tuple[str, ...],
    cache: list[int],
) -> int:
    """Return earliest occurrence of any marker at or after pos using cached -1 sentinels."""
    best = -1
    for idx, marker in enumerate(markers):
        cur = cache[idx]
        if cur != -1 and cur < pos:
            cur = text.find(marker, pos)
            cache[idx] = cur
        if cur != -1 and (best == -1 or cur < best):
            best = cur
    return best


def _lhs_after_red_at_has_dotless_slash(lhs: str) -> bool:
    first_slash = -1
    for marker in _SLASH_MARKERS:
        pos = lhs.find(marker)
        if pos != -1 and (first_slash == -1 or pos < first_slash):
            first_slash = pos
    return first_slash != -1 and "." not in lhs[:first_slash]


def _redact_bare_at_slash(text: str) -> str:
    """Redact bare/percent-mixed credential@host/path spans in O(N) with monotonic floor."""
    n = len(text)
    if n == 0:
        return text
    next_at = text.find("@", 0)
    next_p40 = text.find("%40", 0)
    next_p2540 = text.find("%2540", 0)
    if next_at == -1 and next_p40 == -1 and next_p2540 == -1:
        return text

    slash_cache = [text.find(marker, 0) for marker in _SLASH_MARKERS]
    next_slash = min((p for p in slash_cache if p != -1), default=-1)
    find = text.find
    brk_search = _URL_BREAK_RE.search
    out: list[str] = []
    append = out.append
    floor = 0
    prev_sep_end = 0
    prev_red_at_end = -1
    tok_end = -1
    scan_pos = 0
    while scan_pos < n:
        if next_at != -1 and next_at < scan_pos:
            next_at = find("@", scan_pos)
        if next_p40 != -1 and next_p40 < scan_pos:
            next_p40 = find("%40", scan_pos)
        if next_p2540 != -1 and next_p2540 < scan_pos:
            next_p2540 = find("%2540", scan_pos)
        sep_pos = next_at
        sep_len = 1
        if next_p40 != -1 and (sep_pos == -1 or next_p40 < sep_pos):
            sep_pos = next_p40
            sep_len = 3
        if next_p2540 != -1 and (sep_pos == -1 or next_p2540 < sep_pos):
            sep_pos = next_p2540
            sep_len = 5
        if sep_pos == -1:
            break
        sep_end = sep_pos + sep_len
        scan_floor = floor if floor > prev_sep_end else prev_sep_end
        if sep_pos <= scan_floor:
            if sep_len == 1:
                while sep_end < n and text[sep_end] == "@":
                    sep_end += 1
            prev_sep_end = sep_end
            scan_pos = sep_end
            continue
        start = sep_pos
        while start > scan_floor and text[start - 1] not in _URL_BREAK_CHARS:
            start -= 1
        # If there is an unmatched '[' run immediately before start, skip non-marker '['.
        if start < sep_pos and text[start] == "[":
            if _redacted_marker_len(text, start) == 0:
                while start < sep_pos and text[start] == "[":
                    start += 1
        if start >= sep_pos:
            if sep_pos >= len(_RED) and text.startswith(_RED, sep_pos - len(_RED)):
                prev_red_at_end = sep_end
            prev_sep_end = sep_end
            scan_pos = sep_end
            continue
        if sep_end >= tok_end:
            brk = brk_search(text, sep_end)
            tok_end = n if brk is None else brk.start()
        if sep_end >= tok_end:
            prev_sep_end = sep_end
            scan_pos = sep_end
            continue
        if next_slash != -1 and next_slash < sep_end:
            next_slash = _find_next_marker(text, sep_end, _SLASH_MARKERS, slash_cache)
        has_slash = next_slash != -1 and next_slash < tok_end
        lhs = text[start:sep_pos]
        already_red = lhs[0] in "[ '\"" and _is_already_redacted(lhs)
        if already_red:
            prev_red_at_end = sep_end
        has_colon = (
            False
            if has_slash
            else (":" in lhs or ("%" in lhs and _contains_any(lhs, _COLON_MARKERS)))
        )
        red_slash_lhs = (
            False
            if (has_slash or has_colon or already_red)
            else (
                start >= len(_RED)
                and lhs[0] in "/%"
                and text.startswith(_RED, start - len(_RED))
                and any(lhs.startswith(m) for m in _SLASH_MARKERS)
            )
        )
        after_red_slash = (
            False
            if (has_slash or has_colon or already_red or red_slash_lhs)
            else (start == prev_red_at_end and _lhs_after_red_at_has_dotless_slash(lhs))
        )
        if has_slash or has_colon or red_slash_lhs or after_red_slash:
            if not already_red:
                append(text[floor:start])
                append(_RED)
                append(text[sep_pos:sep_end])
                floor = sep_end
                prev_red_at_end = sep_end
        prev_sep_end = sep_end
        scan_pos = sep_end
    if floor == 0:
        return text
    append(text[floor:])
    return "".join(out)


def _collapse_redacted_brackets(text: str) -> str:
    """Collapse redundant nested brackets and adjacent redacted markers in O(N)."""
    if f"[{_RED}" not in text and f"{_RED}{_RED}" not in text:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        if text[i] != "[":
            j = text.find("[", i)
            if j == -1:
                out.append(text[i:])
                break
            out.append(text[i:j])
            i = j
            continue
        mlen = _redacted_marker_len(text, i)
        if mlen == 0:
            j = i
            while j < n and text[j] == "[":
                j += 1
            out.append(text[i:j])
            i = j
            continue
        if out and out[-1] == _RED:
            i += mlen
            continue
        out.append(_RED)
        i += mlen
    return "".join(out)


def _replace_kv_value(match: re.Match[str], *, preserve_quotes: bool) -> str:
    prefix = match.group(1)
    value = match.group(2)
    if _is_already_redacted(value) or _is_nonsecret_kv(prefix, value):
        return match.group(0)
    if preserve_quotes and len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return f"{prefix}{value[0]}{_RED}{value[-1]}"
    trimmed = value.rstrip(" \t")
    ws_tail = value[len(trimmed) :]
    core, trailing = _split_trailing_punct(trimmed)
    if _is_already_redacted(core):
        return match.group(0)
    return f"{prefix}{_RED}{trailing}{ws_tail}"


def _replace_prose_tok(match: re.Match[str]) -> str:
    prefix = match.group(1)
    value = match.group(2)
    if _is_already_redacted(value) or _is_nonsecret_kv(prefix, value):
        return match.group(0)
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return f"{prefix}{value[0]}{_RED}{value[-1]}"
    core, trailing = _split_trailing_punct(value)
    if not core or core.lower() in _STOPWORDS:
        return match.group(0)
    has_sep = ":" in prefix or "=" in prefix
    looks_secret = has_sep or len(core) >= 12 or any(not c.isalpha() for c in core)
    if not looks_secret:
        return match.group(0)
    return f"{prefix}{_RED}{trailing}"


def _replace_delimited_secret(match: re.Match[str]) -> str:
    prefix = match.group(1)
    value = match.group(2)
    if _is_already_redacted(value):
        return match.group(0)
    core, trailing = _split_trailing_punct(value)
    if not core or _is_already_redacted(core):
        return match.group(0)
    return f"{prefix}{_RED}{trailing}"


def _replace_json_kv(match: re.Match[str]) -> str:
    prefix, value, suffix = match.group(1), match.group(2), match.group(3)
    if _is_already_redacted(value) or _is_nonsecret_kv(prefix, value):
        return match.group(0)
    return f"{prefix}{_RED}{suffix}"


def _replace_uri_userinfo(match: re.Match[str]) -> str:
    scheme = match.group(1)
    creds = match.group(2)
    if _is_already_redacted(creds) or (_RED in creds and _ALL_RED_SEPS_RE.fullmatch(creds)):
        return match.group(0)
    return f"{scheme}{_RED}"


def _replace_https_sp_at(match: re.Match[str]) -> str:
    scheme, spaces, creds = match.group(1), match.group(2), match.group(3)
    if _is_already_redacted(creds):
        return match.group(0)
    return f"{scheme}{spaces}{_RED}"


def _replace_scheme_red_sp_at(match: re.Match[str]) -> str:
    return f"{match.group(1)}{_RED}"


def _replace_crlf_hdr(match: re.Match[str]) -> str:
    prefix, value = match.group(1), match.group(2)
    if _is_already_redacted(value):
        return match.group(0)
    stripped = value.lstrip(" \t")
    if stripped.lower().startswith(_join("bea", "rer ")):
        return f"{prefix}{_join('Bea', 'rer')} {_RED}"
    return f"{prefix}{_RED}"


def _redact_patterns(text: str) -> str:
    text = _redact_pem_and_ppk(text)
    if "MII" in text or "MC4CAQAw" in text:
        text = _DER_B64_PKCS8_80_RE.sub(_RED, text)
    if "://" in text:
        text = _SLACK_WH_SHORT_RE.sub(lambda m: f"{m.group(1)}{_RED}", text)
        text = _DISCORD_WH_RE.sub(lambda m: f"{m.group(1)}{_RED}", text)
    lower = text.lower()
    if "/" in text and _join("web", "hooks/") in lower:
        text = _DISCORD_WH_REL_RE.sub(lambda m: f"{m.group(1)}{_RED}", text)
    if "--" in text:
        text = _CLI_U_EQ_RE.sub(lambda m: _replace_kv_value(m, preserve_quotes=True), text)
        text = _CLI_U_SPACED_RE.sub(lambda m: _replace_kv_value(m, preserve_quotes=True), text)
        text = _CLI_SECRET_FLAG_RE.sub(lambda m: _replace_kv_value(m, preserve_quotes=True), text)
    if "-u" in text:
        text = _CLI_U_SHORT_SPACED_RE.sub(lambda m: _replace_kv_value(m, preserve_quotes=True), text)
        text = _CLI_U_SHORT_GLUED_RE.sub(lambda m: _replace_kv_value(m, preserve_quotes=True), text)
    has_at_or_pct = "@" in text or "%" in text
    if "://" in text and has_at_or_pct:
        text = _HTTPS_SP_AT_RE.sub(_replace_https_sp_at, text)
        if _RED in text:
            text = _SCHEME_RED_SP_AT_RE.sub(_replace_scheme_red_sp_at, text)
        text = _URI_USERINFO_RE.sub(_replace_uri_userinfo, text)
    has_space_or_tab = " " in text or "\t" in text
    has_colon = ":" in text
    has_eq = "=" in text
    has_key_hint = any(hint in lower for hint in _KEY_HINTS)
    has_hdr_hint = any(hint in lower for hint in _HDR_HINTS)
    has_bearer = _BEARER_WORD in lower
    has_digest = _DIGEST_WORD in lower
    if "_" in text or "-" in text or "IA" in text or "AI" in text or "eyJ" in text:
        text = _KNOWN_TOKEN_RE.sub(_RED, text)
    if has_colon and has_hdr_hint:
        text = _CRLF_HDR_RE.sub(_replace_crlf_hdr, text)
    if has_digest:
        if has_colon and "auth" in lower:
            text = _INLINE_AUTH_DIGEST_RE.sub(_replace_delimited_secret, text)
        if has_eq and has_space_or_tab:
            text = _DIGEST_AUTH_RE.sub(lambda m: f"{m.group(1)}{_RED}", text)
    if "-" in text and has_space_or_tab and any(hint in lower for hint in _NOCOLON_HINTS):
        text = _HDR_NOCOLON_RE.sub(_replace_delimited_secret, text)
    if has_key_hint:
        if has_colon and '\\"' in text:
            text = _JSON_ESC_KV_RE.sub(_replace_json_kv, text)
        if has_colon and '"' in text:
            text = _JSON_KV_RE.sub(_replace_json_kv, text)
        if has_eq:
            text = _ENV_TOK_RE.sub(lambda m: _replace_kv_value(m, preserve_quotes=True), text)
        if has_colon:
            text = _YAML_PW_RE.sub(lambda m: _replace_kv_value(m, preserve_quotes=True), text)
    if has_space_or_tab and has_bearer:
        text = _PROSE_BEARER_RE.sub(_replace_delimited_secret, text)
    if has_key_hint and (has_colon or has_eq or has_space_or_tab):
        text = _PROSE_TOK_RE.sub(_replace_prose_tok, text)
    if has_at_or_pct:
        if _RED in text:
            text = _collapse_redacted_brackets(text)
        text = _redact_bare_at_slash(text)
    if _RED in text:
        text = _collapse_redacted_brackets(text)
        if "@" in text or "%40" in text or "%2540" in text:
            text = _RED_AT_SLASH_RE.sub(_replace_delimited_secret, text)
            if "@" in text:
                text = _RED_AT_BARE_TOK_RE.sub(f"{_RED}@{_RED}", text)
        has_smug_sep = has_space_or_tab or "%20" in text or "%2520" in text
        if ("//" in text or "=" in text) and has_smug_sep:
            text = _redact_red_smug_sp(text, _DBL_SLASH_EQ_RED_SP_RE)
        if (has_key_hint or has_bearer) and has_smug_sep:
            text = _redact_red_smug_sp(text, _RED_SMUG_TOK_SP_RE)
    return text


def _truncate_safe(text: str, max_chars: int) -> str:
    """Truncate text without splitting code points or redacted markers."""
    if max_chars <= 0:
        return ""
    if len(text) <= max_chars:
        return text
    ellipsis = "..." if max_chars >= 3 else ""
    limit = max_chars - len(ellipsis)
    if limit <= 0:
        return "." * max_chars
    cut = limit
    # Avoid cutting inside a [_RED] marker.
    search_from = max(0, cut - len(_RED) + 1)
    idx = text.rfind("[", search_from, cut)
    if idx != -1 and idx + len(_RED) > cut and text.startswith(_RED, idx):
        cut = idx
    return f"{text[:cut]}{ellipsis}"


def sanitize_text(text: str, *, max_chars: int | None = None) -> str:
    """Strip unsafe terminal/bidi/control/surrogate chars and redact secret classes."""
    cleaned = _strip_unsafe_chars(text)
    redacted = _redact_patterns(cleaned)
    normalized = redacted.replace("\r\n", "\n").replace("\r", "\n")
    collapsed = _collapse_redacted_brackets(normalized)
    if max_chars is not None:
        return _truncate_safe(collapsed, max_chars)
    return collapsed


def _validate_root(root: str | Path) -> Path:
    raw = os.fspath(root)
    _validate_clean_text(
        raw,
        "--root",
        max_chars=MAX_PATH_LEN,
        max_bytes=MAX_PATH_LEN,
        allow_empty=False,
        allow_ws=False,
    )
    resolved_str = os.path.realpath(raw)
    _validate_clean_text(
        resolved_str,
        "--root",
        max_chars=MAX_PATH_LEN,
        max_bytes=MAX_PATH_LEN,
        allow_empty=False,
        allow_ws=False,
    )
    resolved = Path(resolved_str)
    try:
        st = os.lstat(resolved)
    except OSError as exc:
        raise PublishError(f"cannot access root directory: {exc}") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise PublishError("root path is not a directory")
    for sub in ("bin", "skills"):
        sub_path = resolved / sub
        try:
            sub_st = os.lstat(sub_path)
        except OSError as exc:
            raise PublishError(f"cannot access {sub}/ under root: {exc}") from exc
        if stat.S_ISLNK(sub_st.st_mode) or not stat.S_ISDIR(sub_st.st_mode):
            raise PublishError(f"{sub}/ under root must be a real directory")
    return resolved


def _open_and_read_regular(path: Path, *, max_bytes: int, label: str) -> bytes:
    """Read a regular non-symlink file with O_NOFOLLOW | O_NONBLOCK and a strict byte cap."""
    raw_path = os.fspath(path)
    _validate_clean_text(
        raw_path,
        label,
        max_chars=MAX_PATH_LEN,
        max_bytes=MAX_PATH_LEN,
        allow_empty=False,
        allow_ws=False,
    )
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(raw_path, flags)
    except OSError as exc:
        raise PublishError(f"cannot open {label}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PublishError(f"{label} must be a regular file")
        if st.st_size > max_bytes:
            raise PublishError(f"{label} exceeds maximum size ({max_bytes} bytes)")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, _IO_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise PublishError(f"{label} exceeds maximum size ({max_bytes} bytes)")
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as exc:
        raise PublishError(f"cannot read {label}: {exc}") from exc
    finally:
        os.close(fd)


def _build_git_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    src = os.environ if base_env is None else base_env
    env = {k: v for k, v in src.items() if k not in _GIT_STRIPPED_ENV_KEYS}
    _validate_home(env)
    env.update(
        {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_PAGER": "cat",
            "GIT_AUTHOR_NAME": _GIT_BOT_NAME,
            "GIT_AUTHOR_EMAIL": _GIT_BOT_EMAIL,
            "GIT_COMMITTER_NAME": _GIT_BOT_NAME,
            "GIT_COMMITTER_EMAIL": _GIT_BOT_EMAIL,
        }
    )
    return env


def _build_roster_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    src = os.environ if base_env is None else base_env
    env = {k: v for k, v in src.items() if k not in _ROSTER_STRIPPED_ENV_KEYS}
    _validate_home(env)
    return env


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    pgid = proc.pid
    if pgid > 0:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        except OSError:
            pass
    try:
        proc.wait(timeout=REAP_WAIT_S)
    except subprocess.TimeoutExpired:
        pass


def _close_fd_quiet(file_obj: object) -> None:
    if file_obj is None:
        return
    close = getattr(file_obj, "close", None)
    if callable(close):
        try:
            close()
        except OSError:
            pass


def _run_subprocess(
    argv: list[str],
    *,
    env: dict[str, str],
    timeout: float,
    input_bytes: bytes | None = None,
    max_input_bytes: int = MAX_GIT_INPUT_BYTES,
    max_stdout_bytes: int = MAX_GIT_OUTPUT_BYTES,
    max_stderr_bytes: int = MAX_STDERR_BYTES,
    label: str = "subprocess",
) -> tuple[int, str, str]:
    """Run argv in a new session with bounded pipes, explicit timeout, and killpg reap."""
    if not math.isfinite(timeout) or timeout <= 0:
        raise PublishError(f"{label} timeout must be positive and finite")
    if input_bytes is not None and len(input_bytes) > max_input_bytes:
        raise PublishError(f"{label} stdin exceeds maximum size ({max_input_bytes} bytes)")

    stdin_mode = subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL
    try:
        proc = subprocess.Popen(
            argv,
            stdin=stdin_mode,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            close_fds=True,
            start_new_session=True,
        )
    except OSError as exc:
        raise PublishError(f"failed to start {label}: {exc}") from exc

    sel = selectors.DefaultSelector()
    stdout_buf = bytearray()
    stderr_buf = bytearray()
    in_view = memoryview(input_bytes) if input_bytes is not None else None
    in_offset = 0
    deadline = time.monotonic() + timeout
    normal_exit = False

    try:
        if proc.stdin is not None and in_view is not None:
            if len(in_view) == 0:
                _close_fd_quiet(proc.stdin)
            else:
                os.set_blocking(proc.stdin.fileno(), False)
                sel.register(proc.stdin, selectors.EVENT_WRITE, "stdin")
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, "stdout")
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(proc.stderr, selectors.EVENT_READ, "stderr")

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _kill_process_group(proc)
                raise PublishError(f"{label} timed out after {timeout:.0f}s")
            events = sel.select(timeout=remaining)
            if not events:
                _kill_process_group(proc)
                raise PublishError(f"{label} timed out after {timeout:.0f}s")
            for key, _mask in events:
                stream = key.fileobj
                tag = key.data
                if tag == "stdin" and in_view is not None:
                    fd = stream.fileno()
                    try:
                        chunk_end = min(in_offset + _IO_CHUNK_BYTES, len(in_view))
                        written = os.write(fd, in_view[in_offset:chunk_end])
                        in_offset += written
                    except BlockingIOError:
                        continue
                    except (BrokenPipeError, OSError):
                        sel.unregister(stream)
                        _close_fd_quiet(stream)
                        continue
                    if in_offset >= len(in_view):
                        sel.unregister(stream)
                        _close_fd_quiet(stream)
                else:
                    fd = stream.fileno()
                    try:
                        chunk = os.read(fd, _IO_CHUNK_BYTES)
                    except BlockingIOError:
                        continue
                    except OSError:
                        sel.unregister(stream)
                        _close_fd_quiet(stream)
                        continue
                    if not chunk:
                        sel.unregister(stream)
                        _close_fd_quiet(stream)
                        continue
                    if tag == "stdout":
                        if len(stdout_buf) + len(chunk) > max_stdout_bytes:
                            _kill_process_group(proc)
                            raise PublishError(
                                f"{label} stdout exceeded maximum size ({max_stdout_bytes} bytes)"
                            )
                        stdout_buf.extend(chunk)
                    else:
                        if len(stderr_buf) + len(chunk) > max_stderr_bytes:
                            _kill_process_group(proc)
                            raise PublishError(
                                f"{label} stderr exceeded maximum size ({max_stderr_bytes} bytes)"
                            )
                        stderr_buf.extend(chunk)

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _kill_process_group(proc)
            raise PublishError(f"{label} timed out after {timeout:.0f}s")
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            _kill_process_group(proc)
            raise PublishError(f"{label} timed out after {timeout:.0f}s") from exc
        normal_exit = True
    finally:
        if not normal_exit:
            _kill_process_group(proc)
        sel.close()
        _close_fd_quiet(proc.stdin)
        _close_fd_quiet(proc.stdout)
        _close_fd_quiet(proc.stderr)

    stdout_text = stdout_buf.decode("utf-8", errors="replace")
    stderr_text = stderr_buf.decode("utf-8", errors="replace")
    return rc, stdout_text, stderr_text


def _encode_utf8_checked(text: str, label: str) -> bytes:
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise PublishError(f"{label} contains non-UTF-8 surrogate characters") from exc


def publish(root: str | Path) -> str:
    resolved_root = _validate_root(root)
    roster_script = resolved_root / "bin" / "ade-roster"
    script_bytes = _open_and_read_regular(
        roster_script,
        max_bytes=MAX_SCRIPT_BYTES,
        label="bin/ade-roster",
    )
    if not script_bytes or b"\x00" in script_bytes:
        raise PublishError("bin/ade-roster is empty or contains NUL bytes")

    git_env = _build_git_env()
    roster_env = _build_roster_env()

    def git(*args: str, data: str | None = None) -> str:
        subcmd = args[0] if args else "git"
        payload = None if data is None else _encode_utf8_checked(data, f"git {subcmd} stdin")
        rc, out, err = _run_subprocess(
            ["git", *_GIT_SAFE, "-C", str(resolved_root), *args],
            env=git_env,
            timeout=GIT_TIMEOUT_S,
            input_bytes=payload,
            max_input_bytes=MAX_GIT_INPUT_BYTES,
            max_stdout_bytes=MAX_GIT_OUTPUT_BYTES,
            max_stderr_bytes=MAX_STDERR_BYTES,
            label=f"git {subcmd}",
        )
        if rc != 0:
            detail = sanitize_text(err, max_chars=MAX_DIAG_CHARS).strip()
            suffix = f": {detail}" if detail else ""
            raise PublishError(f"git {subcmd} failed (exit {rc}){suffix}")
        return out.strip()

    source = _validate_oid(git("rev-parse", "HEAD"), "HEAD")
    rc, roster, roster_err = _run_subprocess(
        [
            sys.executable,
            "-I",
            str(roster_script),
            "--root",
            str(resolved_root),
            "--link-prefix",
            f"{_REPO_URL}/blob/{source}/",
        ],
        env=roster_env,
        timeout=ROSTER_TIMEOUT_S,
        input_bytes=None,
        max_stdout_bytes=MAX_ROSTER_BYTES,
        max_stderr_bytes=MAX_STDERR_BYTES,
        label="ade-roster",
    )
    if rc != 0:
        detail = sanitize_text(roster_err, max_chars=MAX_DIAG_CHARS).strip()
        suffix = f": {detail}" if detail else ""
        raise PublishError(f"ade-roster failed (exit {rc}){suffix}")
    if "\x00" in roster:
        raise PublishError("ade-roster output contains NUL bytes")

    document = f"# Skill and tool roster\n\nSource: [{source}]({_REPO_URL}/commit/{source})\n\n{roster}"
    blob = _validate_oid(git("hash-object", "-w", "--stdin", data=document), "blob")
    tree = _validate_oid(git("mktree", data=f"100644 blob {blob}\tROSTER.md\n"), "tree")
    commit = _validate_oid(git("commit-tree", tree, data=f"Publish roster for {source}\n"), "commit")
    git("push", "--force", "--", "origin", f"{commit}:refs/heads/generated-roster")
    return source


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=str, default=None)
    args = parser.parse_args(argv)
    target_root: str | Path = Path(__file__).resolve().parents[2] if args.root is None else args.root
    try:
        source = publish(target_root)
    except KeyboardInterrupt:
        return 130
    except (PublishError, OSError) as exc:
        msg = sanitize_text(str(exc), max_chars=MAX_DIAG_CHARS)
        sys.stderr.write(f"publish-roster: {msg}\n")
        return 1
    sys.stdout.write(f"Published roster for {source}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
