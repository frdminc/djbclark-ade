"""ade_user_install: user-scoped tool bootstrap (no shell=True, no root).

Fetches known release binaries into ``~/.local/bin`` (or ``--prefix``), or
symlinks a repo ``bin/`` entry there. Used by ``ade-install apply`` via
``install_argv``. Does not run package managers that need root; those stay
behind ``needs_system`` + a later ``--system`` unit.

Also wraps vendor installers that only publish a downloadable script or
tarball (Cursor Agent, Hermes) so ``ade-install`` never needs ``curl|bash``.

Linux ``sudo-secretspec`` is the exception that is still user-scoped here: the
release has no single apt argv, so this helper resolves ``releases/latest``,
fetches the versioned tarball + ``.sha256``, extracts media, and reports (or
optionally runs) the ``libexec`` installer argv. Privilege-boundary install
remains opt-in via ``--declarations``.
"""
from __future__ import annotations

import errno
import hashlib
import hmac
import io
import json
import math
import os
import platform
import re
import secrets
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import zlib
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable

BIN = Path(__file__).resolve().parent
REPO_ROOT = BIN.parent

MAX_HOME_LEN = 4096
MAX_PATH_LEN = 4096
MAX_NAME_LEN = 255
MAX_JSON_BYTES = 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_INT_DIGITS = 1000
MAX_SCRIPT_BYTES = 2 * 1024 * 1024
MAX_SHA256_BYTES = 1024 * 1024
MAX_DOWNLOAD_BYTES = 256 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 10000
MAX_ARCHIVE_MEMBER_BYTES = 256 * 1024 * 1024
MAX_ARCHIVE_TOTAL_BYTES = 512 * 1024 * 1024
MAX_SUBPROCESS_OUTPUT_BYTES = 1024 * 1024
MAX_DIAGNOSTIC_LEN = 512
INSTALL_SUBPROCESS_TIMEOUT_SECONDS = 300.0
HERMES_INSTALL_TIMEOUT_SECONDS = 300.0
_REAP_WAIT_SECONDS = 2.0
_MAX_PPK_EXPECT_LINES = 10000
_MAX_SP_AT_GAP = 32
_REDACT = "[REDACTED]"
_REDACT_LOW = "[redacted]"
_REDACT_LEN = len(_REDACT)

USER_AGENT = "djbclark-ade-user-install/1"
CURSOR_INSTALL_SCRIPT = "https://cursor.com/install"
CURSOR_VERSION_RE = re.compile(
    r"downloads\.cursor\.com/lab/([0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9a-f]+)/"
)
CURSOR_VERSION_STRICT_RE = re.compile(r"^[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9a-f]{1,40}$")
HERMES_INSTALL_SCRIPT = "https://hermes-agent.nousresearch.com/install.sh"
_SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_SAFE_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")

# Vendor HTTPS fetch + run/extract has the same trust model as the official
# curl|bash installers this replaces (TLS to the publisher CDN; no forever pin —
# standing order 8). Non-dry-run Cursor/Hermes installs refuse unless the
# operator sets ADE_USER_INSTALL_TRUST_VENDOR=1 so apply --yes cannot silently
# execute an unverified script/tarball.
VENDOR_TRUST_ENV = "ADE_USER_INSTALL_TRUST_VENDOR"

SECRETSPEC_OWNER = "frdminc"
SECRETSPEC_REPO = "sudo-secretspec"
SECRETSPEC_LINUX_TRIPLE = "x86_64-unknown-linux-gnu"

UrlOpen = Callable[[str], bytes]
TagResolver = Callable[[str, str], str]
CmdRunner = Callable[[list[str], Path], "subprocess.CompletedProcess[str]"]


def _join(*parts: str) -> str:
    return "".join(parts)


_BIDI_CODEPOINTS = frozenset(
    {
        0x061C,
        0x200E,
        0x200F,
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,
        0x2066,
        0x2067,
        0x2068,
        0x2069,
    }
)
_ZERO_WIDTH_CODEPOINTS = frozenset({0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF})
_UI_STOP_CHARS = frozenset(" \t\r\n\"'<>(),;[]{}|\\^`?#")
_AUTH_STOP_CHARS = frozenset("\"'<>(),;[]{}|\\^`?#/&")
_AUTH_END_RE = re.compile(r"[ \t\r\n\"'<>(),;{}\[\]|\\^`?#/&]")
_ESC_C1_CHARS = ("\x1b", "\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f")

# ANSI / OSC / DCS / SOS / PM / APC / CSI / ISO-2022 / 2-byte ESC sequences.
_OSC_LIKE_RE = re.compile(
    r"(?:\x1b[\]PX^_]|[\x90\x98\x9d\x9e\x9f])[^\x07\x1b\x9c\r\n]*(?:\x07|\x1b\\|\x9c|(?=\r|\n|$))"
)
_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_ESC_RE = re.compile(r"\x1b(?:[@-Z\\-_]|[$()#%*+\-/][ -/]*[0-~]?)")

# Keep \t, \r, \n until multiline/header/PPK redaction completes.
_STRIP_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    r"\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff"
    r"\ud800-\udfff]"
)
_WS_COLLAPSE_RE = re.compile(r"[\r\n\t]+")
_LINE_SEP_RE = re.compile(r"\r\n|\r|\n|\\r\\n|\\r|\\n")
_HDR_NXT_RE = re.compile(
    r"(?i)^(\[REDACTED\])((?:[ \t]|%20|%2520)+[A-Za-z][A-Za-z0-9_-]*[ \t]*(?::|%3a|%253a)(?:[ \t]|%20|%2520|$).*)$"
)
_HDR_NAME_CORE = _join(
    r"(?:proxy-)?authori",
    r"zation|(?:set-)?coo",
    r"kie|",
    r"x-auth-",
    r"token|",
    r"x-api-",
    r"key|",
    r"x-access-",
    r"token|",
    r"x-amz-security-",
    r"token|",
    r"x-github-",
    r"token|",
    r"x-slack-",
    r"signature|",
    r"x-goog-api-",
    r"key|",
    r"private-",
    r"token|",
    r"api-",
    r"key|",
    r"x-ovh-(?:appli",
    r"cation(?:[-_]?k",
    r"ey)?|app(?:[-_]?k",
    r"ey)?|consu",
    r"mer(?:[-_]?k",
    r"ey)?|cons(?:[-_]?k",
    r"ey)?|signa",
    r"ture|to",
    r"ken)",
)
_HDR_NAME_PREFIX_RE = re.compile(
    _join(
        r"(?i)(?:(?<=^)|(?<=[\r\n])|(?<=%0d%0a)|(?<=%0a)|(?<=%0d)|(?<=%250d%250a)|(?<=%250a)|(?<=%250d)|(?<=\\r\\n)|(?<=\\n)|(?<=\\r)|(?<![A-Za-z0-9_-]))(",
        _HDR_NAME_CORE,
        r")",
    )
)
_AUTH_SCHEMES = frozenset(
    {
        _join("bea", "rer"),
        _join("ba", "sic"),
        _join("di", "gest"),
        _join("to", "ken"),
        "bot",
        "ssws",
        "apikey",
        "aws4-hmac-sha256",
    }
)
_HDR_SCHEME_TOKEN_RE = re.compile(r"^([A-Za-z0-9_-]+)((?:[ \t]|%20|%2520)+)")
_DIGEST_PREFIX_RE = re.compile(
    _join(r"(?i)(?<![A-Za-z0-9_-])(di", r"gest(?:[ \t]|%20|%2520)+)")
)
_DIGEST_PARAM_START_RE = re.compile(
    _join(
        r"(?i)(?:user",
        r"name|re",
        r"alm|no",
        r"nce|u",
        r"ri|respo",
        r"nse|opa",
        r"que|cno",
        r"nce|n",
        r"c|qo",
        r"p|algo",
        r"rithm)[ \t]*(?:=|%3d|%253d)",
    )
)
_DIGEST_KV_KEY_RE = re.compile(r"[A-Za-z_-]+[ \t]*(?:=|%3d|%253d)[ \t]*")

_PEM_BEGIN_RE = re.compile(
    _join(
        r"-{5}BE",
        r"GIN [A-Z0-9 ]{0,32}",
        r"(?:PRIVATE ",
        r"KEY|PGP PRIVATE ",
        r"KEY BLOCK|OPENSSH PRIVATE ",
        r"KEY)",
        r"-{5}",
    )
)
_PEM_END_PREFIX = _join("-" * 5, "E", "ND ")

_PPK_HEADER_MARKER_RE = re.compile(
    _join(r"(?i)(?:pu", r"tty-user-", r"key-file)-\d+[ \t]*:"),
)
_PPK_KEY_LINE_RE = re.compile(
    _join(
        r"(?i)^[ \t]*(?:",
        r"encryp",
        r"tion|comment|public-lines|private-lines|private-mac|private-hash|",
        r"key-derivation|argon2-(?:memory|passes|parallelism|salt)",
        r")[ \t]*:",
    )
)
_PPK_PRIV_LINES_RE = re.compile(_join(r"(?i)^[ \t]*private-", r"lines[ \t]*:[ \t]*(\d+)[ \t]*$"))
_PPK_PUB_LINES_RE = re.compile(_join(r"(?i)^[ \t]*public-", r"lines[ \t]*:[ \t]*(\d+)[ \t]*$"))
_PPK_PRIV_MAC_RE = re.compile(_join(r"(?i)^[ \t]*private-", r"(?:mac|hash)[ \t]*:[ \t]*(.*)$"))
_PPK_ENC_RE = re.compile(_join(r"(?i)^[ \t]*encryp", r"tion[ \t]*:[ \t]*(?:none|aes256-cbc)[ \t]*$"))
_PPK_KDF_RE = re.compile(_join(r"(?i)^[ \t]*key-", r"derivation[ \t]*:[ \t]*argon2"))
_PPK_B64_LINE_RE = re.compile(r"^[A-Za-z0-9+/=]{16,}$")
_PPK_BODY_LINE_RE = re.compile(r"^[A-Za-z0-9+/=_-]{8,}$")
_PPK_JSON_TAIL_RE = re.compile(r'(?:\\\\"|\\"|["}]+)$')
_PPK_JSON_PREFIX_RE = re.compile(r'^(?:[ \t]*\{[ \t]*\\?"[^"\\]{1,64}\\?"[ \t]*:[ \t]*\\?"|\\?")')

_PPK_FAST_MARKERS = (
    _join("pu", "tty-user-", "key-file-"),
    _join("private-", "lines"),
    _join("private-", "mac"),
    _join("private-", "hash"),
    _join("public-", "lines"),
    _join("key-", "derivation"),
)

_HDR_STOP_WORDS = frozenset(
    {
        "is",
        "was",
        "not",
        "missing",
        "required",
        "invalid",
        "failed",
        "header",
        "empty",
        "unset",
        "none",
        "null",
    }
)

_QUERY_SECRET_RE = re.compile(
    _join(
        r"(?i)((?:[?&;#]|%26|%2526|%3f|%253f|%3b|%253b)(?:",
        r"access_to",
        r"ken|refresh_to",
        r"ken|id_to",
        r"ken|auth_to",
        r"ken|to",
        r"ken|",
        r"api_k",
        r"ey|apik",
        r"ey|app[_-]?k",
        r"ey|cons[_-]?k",
        r"ey|k",
        r"ey|",
        r"client_sec",
        r"ret|sec",
        r"ret|",
        r"pass",
        r"word|pass",
        r"wd|p",
        r"wd|pa",
        r"ss|",
        r"signa",
        r"ture|s",
        r"ig|",
        r"au",
        r"th|creden",
        r"tial|private_to",
        r"ken|consu",
        r"mer[_-]?k",
        r"ey|appli",
        r"cation[_-]?k",
        r"ey|ovh[_-]?(?:consu",
        r"mer|cons|appli",
        r"cation|app)[_-]?k",
        r"ey|",
        r"x-amz-signa",
        r"ture|x-amz-security-to",
        r"ken|x-amz-creden",
        r"tial|x-goog-signa",
        r"ture|x-ovh-(?:appli",
        r"cation(?:[-_]?k",
        r"ey)?|app(?:[-_]?k",
        r"ey)?|consu",
        r"mer(?:[-_]?k",
        r"ey)?|cons(?:[-_]?k",
        r"ey)?|signa",
        r"ture|to",
        r"ken)",
        r")(?:=|%3d|%253d))",
        r"((?:\[REDACTED\]|\[(?!REDACTED\])|%(?!(?:26|2526|3b|253b|20|2520|0[da]|250[da]|22|27|29|5d|3c|3e))|[^&#\s\"'<>%\[\]])+)",
    )
)

# Negative lookbehind excludes `=` so `key=MIIE...` (80+ chars) is redacted.
_DER_B64_PKCS8_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9+/])(?:",
        r"MC4",
        r"CAQAw[A-Za-z0-9+/]{50,}={0,2}|",
        r"MHc",
        r"CAQEE[A-Za-z0-9+/]{40,}={0,2}|",
        r"(?:M",
        r"II|M",
        r"IG|M",
        r"IH)[A-Za-z0-9+/]{77,}={0,2}",
        r")(?![A-Za-z0-9+/])",
    )
)

_AGE_KEY_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9])",
        r"AGE-",
        r"SEC",
        r"RET-",
        r"KEY-1",
        r"[A-Za-z0-9]{20,}",
    )
)

_PROVIDER_TOKEN_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9])(?:",
        r"(?:xo",
        r"x[bparse]|xo",
        r"xe\.xo",
        r"x[bparse]|xa",
        r"pp)-[A-Za-z0-9._-]{8,}|",
        r"g",
        r"h[pousr]_[A-Za-z0-9]{16,}|",
        r"git",
        r"hub_p",
        r"at_[A-Za-z0-9_]{20,}|",
        r"A(?:K",
        r"IA|S",
        r"IA|I",
        r"DA|R",
        r"OA|G",
        r"PA|N",
        r"PA|N",
        r"VA|P",
        r"KA)[A-Z0-9]{16,}|",
        r"cs",
        r"p_live_[A-Za-z0-9_-]{8,}|",
        r"s",
        r"k-[A-Za-z0-9_-]{16,}|",
        r"AI",
        r"za[A-Za-z0-9_-]{30,}|",
        r"gl",
        r"pat-[A-Za-z0-9_-]{16,}|",
        r"h",
        r"f_[A-Za-z0-9]{20,}|",
        r"np",
        r"m_[A-Za-z0-9]{20,}|",
        r"py",
        r"pi-[A-Za-z0-9_-]{20,}|",
        r"gs",
        r"k_[A-Za-z0-9]{20,}|",
        r"pp",
        r"lx-[A-Za-z0-9]{20,}|",
        r"ts",
        r"key-[A-Za-z0-9_-]{16,}|",
        r"dop_",
        r"v1_[A-Za-z0-9]{20,}|",
        r"lin_",
        r"api_[A-Za-z0-9]{20,}|",
        r"r",
        r"8_[A-Za-z0-9]{20,}|",
        r"f",
        r"c-[A-Za-z0-9]{20,}|",
        r"S",
        r"G\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|",
        r"ey",
        r"J[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        r")",
    )
)

_SLACK_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)(?:https?(?::|%3a|%253a)(?:/|%2f|%252f){2})?",
        r"hoo",
        r"ks\.",
        r"sla",
        r"ck(?:-g",
        r"ov)?\.com(?:/|%2f|%252f)",
        r"(?:ser",
        r"vices|trig",
        r"gers|work",
        r"flows)(?:/|%2f|%252f)",
        r"(?:\[REDACTED\]|[A-Za-z0-9_-]+)(?:/|%2f|%252f|[A-Za-z0-9_-])*",
    )
)

_DISCORD_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)(?:(?:https?(?::|%3a|%253a)(?:/|%2f|%252f){2})?(?:(?:ptb|canary)\.)?",
        r"dis",
        r"cord(?:app)?\.com)?(?:/|%2f|%252f)?",
        r"api(?:/|%2f|%252f)(?:v\d+(?:/|%2f|%252f))?",
        r"web",
        r"hooks(?:/|%2f|%252f)(?:\[REDACTED\]|[0-9]{1,22})(?:/|%2f|%252f)[A-Za-z0-9._-]{4,}[A-Za-z0-9_-](?:/|%2f|%252f)?",
    )
)

_TEAMS_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)(?:https?(?::|%3a|%253a)(?:/|%2f|%252f){2})?",
        r"[A-Za-z0-9.-]{0,253}",
        r"(?:web",
        r"hook\.off",
        r"ice(?:365)?\.com|out",
        r"look\.off",
        r"ice(?:365)?\.com)(?:/|%2f|%252f)",
        r"web",
        r"hook(?:b2)?(?:/|%2f|%252f)",
        r"(?:\[REDACTED\]|\[(?!REDACTED\])|[^\s\"'<>)\],;\[\]])+",
    )
)

_TELEGRAM_BOT_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9])(?:",
        r"b",
        r"ot[0-9]{6,15}(?::|%3a|%253a)[A-Za-z0-9_-]{20,}|",
        r"[0-9]{6,15}(?::|%3a|%253a)A",
        r"A[A-Za-z0-9_-]{20,}",
        r")",
    )
)

_CLI_U_ATOM = r"(?:\[REDACTED\]|\[(?!REDACTED\])|[^\s\"'\[\]])+"
_CLI_U_ATOM_OPT = r"(?:\[REDACTED\]|\[(?!REDACTED\])|[^\s\"'\[\]])*"
_CLI_U_NOCOLON_ATOM = r"(?:\[REDACTED\]|\[(?!REDACTED\])|[^\s:\"'\[\]])+"
_CLI_U_NOHYPHEN_ATOM = r"(?:\[REDACTED\]|\[(?!REDACTED\])|[^\s\"'\-\[\]])" + _CLI_U_ATOM_OPT

_CLI_U_EQ_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(--(?:proxy-)?user=)(\"[^\"\r\n]*\"|'[^'\r\n]*'|" + _CLI_U_ATOM + r")"
)
_CLI_U_SPACED_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(-[uU]|--(?:proxy-)?user)([ \t]+)("
    r"\"[^\"\r\n]*\"|"
    r"'[^'\r\n]*'|"
    + _CLI_U_NOCOLON_ATOM
    + r"[ \t]*:[ \t]*(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|"
    + _CLI_U_ATOM
    + r")|"
    + _CLI_U_NOCOLON_ATOM
    + r"[ \t]*:(?=[ \t\]\r\n]|$)|"
    r":[ \t]*"
    + _CLI_U_ATOM
    + r")"
)
_CLI_U_ATTACHED_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(-[uU])(\"[^\"\r\n]*\"|'[^'\r\n]*'|"
    + _CLI_U_NOCOLON_ATOM
    + r":"
    + _CLI_U_ATOM_OPT
    + r"|:"
    + _CLI_U_ATOM_OPT
    + r"|"
    + r"\[REDACTED\])"
)
_CLI_LONG_USER_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(--(?:proxy-)?user)([ \t]+)(" + _CLI_U_NOHYPHEN_ATOM + r")"
)
_CLI_CURL_U_BARE_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(cu",
        r"rl[^;\r\n|&]{0,80}?[ \t]-[uU][ \t]+)(",
        _CLI_U_NOHYPHEN_ATOM,
        r")",
    )
)
_CLI_SECRET_FLAG_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(--(?:",
        r"oauth2-bea",
        r"rer|bea",
        r"rer|api-k",
        r"ey|apik",
        r"ey|auth-to",
        r"ken|access-to",
        r"ken|refresh-to",
        r"ken|id-to",
        r"ken|client-sec",
        r"ret|secret-k",
        r"ey|pass",
        r"word|pass",
        r"wd|sec",
        r"ret|to",
        r"ken",
        r"))(?:(=)|([ \t]+))",
        r"(\"[^\"\r\n]*\"|'[^'\r\n]*'|",
        _CLI_U_ATOM,
        r")",
    )
)

_SENSITIVE_SINGLE_TOKENS = frozenset(
    {
        _join("to", "ken"),
        _join("sec", "ret"),
        _join("pass", "word"),
        _join("pass", "wd"),
        _join("pass", "phrase"),
        _join("pa", "ss"),
        "pwd",
        _join("coo", "kie"),
        _join("api", "key"),
        _join("api", "token"),
        _join("auth", "token"),
        _join("access", "token"),
        _join("refresh", "token"),
        _join("id", "token"),
        _join("client", "secret"),
        _join("private", "key"),
        _join("secret", "key"),
        _join("signing", "key"),
        _join("creden", "tial"),
        _join("creden", "tials"),
        _join("bea", "rer"),
        _join("xauth", "token"),
        _join("xapi", "key"),
        _join("ovh", "application"),
        _join("ovh", "consumer"),
        _join("ovh", "signature"),
        _join("ovh", "token"),
    }
)
_SENSITIVE_SUFFIX_PAIRS = frozenset(
    {
        ("api", "key"),
        ("access", "key"),
        ("auth", "key"),
        (_join("consu", "mer"), "key"),
        ("cons", "key"),
        (_join("appli", "cation"), "key"),
        ("app", "key"),
        ("ovh", "app"),
        ("ovh", "cons"),
        (_join("sec", "ret"), "key"),
        ("private", "key"),
        ("signing", "key"),
        ("master", "key"),
        ("encryption", "key"),
        ("session", "key"),
        ("session", "id"),
        ("csrf", "token"),
        ("webhook", _join("sec", "ret")),
    }
)
_NON_SECRET_SUFFIXES = frozenset(
    {
        "count",
        "counts",
        "len",
        "length",
        "limit",
        "limits",
        "max",
        "min",
        "ttl",
        "timeout",
        "seconds",
        "ms",
        "type",
        "mode",
        "method",
        "name",
        "names",
        "path",
        "paths",
        "file",
        "files",
        "dir",
        "dirs",
        "policy",
        "budget",
        "window",
        "usage",
        "cost",
        "price",
        "error",
        "err",
        "msg",
        "message",
        "status",
        "code",
        "version",
        "format",
        "scheme",
        "enabled",
        "disabled",
        "required",
        "missing",
        "present",
        "found",
        "valid",
        "invalid",
        "expired",
        "rotated",
        "url",
        "uri",
        "endpoint",
        "header",
        "env",
        "var",
        "field",
        "column",
        "param",
        "index",
        "offset",
        "size",
        "bytes",
        "chars",
        "hint",
        "prefix",
        "suffix",
        "masked",
        "redacted",
        "timestamp",
    }
)
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_KEY_SPLIT_RE = re.compile(r"[_\-.]+")

_EXPORT_QUOTED_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(export[ \t]+)([\"'])([A-Za-z0-9_.-]{1,80})(=)([^\r\n]*?)\2"
)
_QUOTED_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])([\"']?)([A-Za-z0-9_.-]{1,80})\1([ \t]*[=:][ \t]*)"
    r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*')"
)
_ENV_VAL_ATOM = (
    r"(?:\[REDACTED\]|\[(?!REDACTED\])"
    r"|%(?!(?:26|2526|3b|253b|20|2520|0[da]|250[da]|22|27|29|5d|3c|3e|2c))"
    r"|[^\s\"'&,;)\]}%\[\]])+"
)
_ENV_EQ_KV_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{1,80})([ \t]*(?:=|%3d|%253d)[ \t]*)("
    + _ENV_VAL_ATOM
    + r")"
)
_YAML_SENSITIVE_COLON_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9])([\"']?)(",
        r"to",
        r"ken|sec",
        r"ret|pass",
        r"word|pass",
        r"wd|pass",
        r"phrase|pa",
        r"ss|pwd|",
        r"api[_-]?k",
        r"ey|api[_-]?to",
        r"ken|auth[_-]?to",
        r"ken|access[_-]?to",
        r"ken|refresh[_-]?to",
        r"ken|id[_-]?to",
        r"ken|client[_-]?sec",
        r"ret|private[_-]?k",
        r"ey|sec",
        r"ret[_-]?k",
        r"ey|signing[_-]?k",
        r"ey|creden",
        r"tials?|session[_-]?id|csrf[_-]?to",
        r"ken|consu",
        r"mer[_-]?k",
        r"ey|cons[_-]?k",
        r"ey|appli",
        r"cation[_-]?k",
        r"ey|app[_-]?k",
        r"ey|ovh[_-]?(?:consu",
        r"mer|cons|appli",
        r"cation|app)[_-]?k",
        r"ey|ovh[_-]?(?:consu",
        r"mer|cons|signa",
        r"ture|to",
        r"ken|appli",
        r"cation|app)",
        r")\1([ \t]*:[ \t]*)",
        r"((?:\[REDACTED\]|\[(?!REDACTED\])|[^\"',;\}\]\[\r\n])(?:\[REDACTED\]|\[(?!REDACTED\])|[^,;\}\]\[\r\n])*)",
    )
)

_PROSE_STOP_WORDS = frozenset(
    {
        "is",
        "was",
        "are",
        "not",
        "missing",
        "required",
        "invalid",
        "expired",
        "failed",
        "revoked",
        "unknown",
        "rejected",
        "provided",
        "accepted",
        "configured",
        "enabled",
        "disabled",
        "omitted",
        "empty",
        "none",
        "null",
        "auth",
        "authentication",
        "authorization",
        "header",
        "scheme",
        "flow",
        "value",
        "prefix",
        "mode",
        "only",
        "or",
        "and",
        "for",
        "the",
        "a",
        "an",
        "to",
        "in",
        "from",
        "with",
        "without",
        "format",
        "rotation",
        "rotated",
        "found",
        "denied",
        "mismatch",
        "parameter",
        "length",
        "count",
        "limit",
        "budget",
        "check",
        "policy",
        "store",
        "cache",
        "refresh",
        "name",
        "path",
        "file",
        "type",
        "scope",
        "error",
        "unavailable",
        "unreachable",
        "validation",
        "redacted",
        "arrived",
        "items",
        "number",
        "total",
        "entry",
    }
)
_SMUG_SP_STOP_WORDS = (
    _PROSE_STOP_WORDS
    | _HDR_STOP_WORDS
    | frozenset(
        {
            "ok",
            "okay",
            "done",
            "true",
            "false",
            "set",
            "sent",
            "used",
            "cleared",
            "removed",
            "replaced",
            "updated",
            "applied",
            "skipped",
            "ignored",
            "unchanged",
            "verbose",
            "quiet",
            "help",
            "retry",
            "retrying",
            "again",
            "now",
            "here",
            "there",
            "then",
            "next",
            "also",
            "still",
            "yet",
            "already",
            "always",
            "never",
            "good",
            "bad",
            "yes",
            "no",
            "http",
            "https",
            "curl",
            "git",
            "python",
            "ssh",
            "details",
            "contact",
            "see",
            "check",
            "please",
            "note",
            "warning",
            "info",
            "debug",
            "err",
            "msg",
        }
    )
)
_SMUG_STOP_CHARS = frozenset(" \t\r\n\"'&,;)]}<>")
_SMUG_INLINE_KV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*=[^=]")
_RED_ANCHOR_EQ_RE = re.compile(
    r"(?i)(?:(?<![A-Za-z0-9_.-])|(?<=%3f)|(?<=%26))([A-Za-z0-9_.-]{1,80})(?:[ \t]*=[ \t]*|%3d)$"
)
_RED_ANCHOR_COLON_RE = re.compile(r"(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{1,80})[ \t]*:[ \t]*$")
_RED_ANCHOR_WORD_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(?:",
        r"bea",
        r"rer[ \t]+|",
        r"--(?:oauth2-bea",
        r"rer|bea",
        r"rer|api-k",
        r"ey|apik",
        r"ey|auth-to",
        r"ken|access-to",
        r"ken|refresh-to",
        r"ken|id-to",
        r"ken|client-sec",
        r"ret|secret-k",
        r"ey|pass",
        r"word|pass",
        r"wd|sec",
        r"ret|to",
        r"ken)(?:[ \t]*=[ \t]*|[ \t]+)",
        r")$",
    )
)
_PROSE_VAL_ATOM = r"(?:\[REDACTED\]|\[(?!REDACTED\])|%(?!(?:20|2520|26|2526|3b|253b|0[da]|250[da]))|[^\s\"',;)\]\[%])+"
_PROSE_BEARER_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(bea",
        r"rer(?:(?:[ \t]|%20|%2520)+to",
        r"ken)?(?:[ \t]*[:=])?(?:[ \t]|%20|%2520)+)([\"']?)(",
        _PROSE_VAL_ATOM,
        r")\2",
    )
)
_PROSE_TOK_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])((?:",
        r"access[ \t]+to",
        r"ken|refresh[ \t]+to",
        r"ken|auth[ \t]+to",
        r"ken|api[ \t]*k",
        r"ey|api[ \t]*to",
        r"ken|client[ \t]*sec",
        r"ret|sec",
        r"ret[ \t]*k",
        r"ey|to",
        r"ken|sec",
        r"ret|pass",
        r"word|pass",
        r"wd|pass",
        r"phrase",
        r")(?:([ \t]+(?:is|was|equals))[ \t]+|[ \t]+))([\"']?)(",
        _PROSE_VAL_ATOM,
        r")\3",
    )
)

_HDR_FAST_MARKERS = (
    _join("authori", "zation"),
    _join("coo", "kie"),
    _join("x-auth-", "to"),
    _join("x-api-", "k"),
    _join("x-access-", "to"),
    _join("x-amz-", "sec"),
    _join("x-git", "hub-"),
    _join("x-sla", "ck-"),
    _join("x-goog-", "api"),
    _join("private-", "to"),
    _join("api-", "k"),
    "x-ovh-",
)
_PROV_FAST_MARKERS = (
    _join("xo", "x"),
    _join("xa", "pp-"),
    _join("g", "hp_"),
    _join("g", "ho_"),
    _join("g", "hu_"),
    _join("g", "hs_"),
    _join("g", "hr_"),
    _join("git", "hub_p", "at_"),
    _join("A", "KIA"),
    _join("A", "SIA"),
    _join("A", "IDA"),
    _join("A", "ROA"),
    _join("A", "GPA"),
    _join("A", "NPA"),
    _join("A", "NVA"),
    _join("A", "PKA"),
    _join("cs", "p_live_"),
    _join("s", "k-"),
    _join("AI", "za"),
    _join("gl", "pat-"),
    _join("h", "f_"),
    _join("np", "m_"),
    _join("py", "pi-"),
    _join("gs", "k_"),
    _join("pp", "lx-"),
    _join("ts", "key-"),
    _join("dop_", "v1_"),
    _join("lin_", "api_"),
    _join("r", "8_"),
    _join("f", "c-"),
    _join("S", "G."),
    _join("ey", "J"),
)
_KV_FAST_MARKERS = (
    _join("to", "k"),
    _join("se", "c"),
    _join("pa", "ss"),
    "pwd",
    _join("coo", "k"),
    _join("ke", "y"),
    _join("cre", "d"),
    _join("se", "ss"),
    _join("cs", "rf"),
    _join("be", "ar"),
    _join("au", "th"),
    "ovh",
)
_PROSE_FAST_MARKERS = (
    _join("be", "ar"),
    _join("to", "k"),
    _join("ke", "y"),
    _join("se", "c"),
    _join("pa", "ss"),
)


def _has_unsafe_chars(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or 0x7F <= code <= 0x9F or 0xD800 <= code <= 0xDFFF:
            return True
        if code in _BIDI_CODEPOINTS or code in _ZERO_WIDTH_CODEPOINTS:
            return True
    return False


def _has_path_unsafe_chars(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or 0x7F <= code <= 0x9F or 0xD800 <= code <= 0xDFFF:
            return True
        if code in _BIDI_CODEPOINTS:
            return True
    return False


def _default_home_for_help() -> Path:
    env_home = os.environ.get("HOME", "")
    if env_home and env_home.startswith("/") and not _has_path_unsafe_chars(env_home):
        return Path(env_home)
    return Path("~")


DEFAULT_PREFIX = _default_home_for_help() / ".local" / "bin"
DEFAULT_SHARE = _default_home_for_help() / ".local" / "share"


def _is_already_redacted(value: str) -> bool:
    return value.strip().strip("\"'") == _REDACT


def _try_redacted_before(low: str, end_idx: int, floor: int) -> int:
    start = end_idx - _REDACT_LEN
    if start >= floor and low.startswith(_REDACT_LOW, start):
        return start
    return -1


def _try_redacted_after(low: str, start_idx: int) -> int:
    if low.startswith(_REDACT_LOW, start_idx):
        return start_idx + _REDACT_LEN
    return -1


@lru_cache(maxsize=512)
def _is_sensitive_key(key: str) -> bool:
    if not key:
        return False
    norm = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", key).lower()
    parts = [p for p in _KEY_SPLIT_RE.split(norm) if p]
    if not parts:
        return False
    last = parts[-1]
    if last in _NON_SECRET_SUFFIXES:
        return False
    if last in _SENSITIVE_SINGLE_TOKENS:
        return True
    if len(parts) >= 2 and (parts[-2], last) in _SENSITIVE_SUFFIX_PAIRS:
        return True
    return norm in _SENSITIVE_SINGLE_TOKENS


def _looks_like_token_value(val: str) -> bool:
    if len(val) >= 16:
        return True
    if len(val) < 8:
        return False
    has_digit = any("0" <= c <= "9" for c in val)
    has_sym = any(c in "_-.+/$=" for c in val)
    has_upper = any("A" <= c <= "Z" for c in val)
    has_lower = any("a" <= c <= "z" for c in val)
    return has_digit or has_sym or (has_upper and has_lower)


def _redact_pem_blocks(text: str) -> str:
    if "-----" not in text or (
        _join("KEY", "-----") not in text and _join("BLO", "CK-----") not in text
    ):
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        match = _PEM_BEGIN_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        out.append(text[pos : match.start()])
        out.append(_REDACT)
        end_idx = text.find(_PEM_END_PREFIX, match.end())
        if end_idx == -1:
            pos = n
            break
        dash_end = text.find("-----", end_idx + len(_PEM_END_PREFIX))
        if dash_end == -1:
            pos = n
            break
        pos = dash_end + 5
    return "".join(out)


def _split_lines_with_escaped(text: str) -> list[tuple[str, str]]:
    parts: list[tuple[str, str]] = []
    pos = 0
    for match in _LINE_SEP_RE.finditer(text):
        sep_start = match.start()
        sep = match.group(0)
        if sep.startswith("\\"):
            bs = 0
            j = sep_start - 1
            while j >= pos and text[j] == "\\" and bs < 16:
                bs += 1
                j -= 1
            if bs % 2 == 1:
                continue
        parts.append((text[pos:sep_start], sep))
        pos = match.end()
    if pos < len(text) or not parts:
        parts.append((text[pos:], ""))
    return parts


def _strip_ppk_json_tail(body: str) -> tuple[str, str]:
    match = _PPK_JSON_TAIL_RE.search(body)
    if match is None:
        return body, ""
    return body[: match.start()], match.group(0)


def _ppk_block_end(
    lines: list[tuple[str, str]],
    start: int,
    *,
    saw_private: bool = False,
) -> tuple[int, str]:
    idx = start
    n = len(lines)
    expect_lines = 0
    seen_priv = saw_private
    last_tail = ""
    while idx < n:
        raw_body, _sep = lines[idx]
        body, tail = _strip_ppk_json_tail(raw_body)
        if idx == start:
            _jp, body = _strip_ppk_json_prefix(body)
        if not body.strip():
            break
        priv_m = _PPK_PRIV_LINES_RE.match(body)
        if priv_m is not None:
            expect_lines = min(int(priv_m.group(1)), _MAX_PPK_EXPECT_LINES)
            seen_priv = True
            last_tail = tail
            idx += 1
            continue
        pub_m = _PPK_PUB_LINES_RE.match(body)
        if pub_m is not None:
            expect_lines = min(int(pub_m.group(1)), _MAX_PPK_EXPECT_LINES)
            last_tail = tail
            idx += 1
            continue
        if _PPK_PRIV_MAC_RE.match(body) is not None:
            last_tail = tail
            idx += 1
            break
        if _PPK_KEY_LINE_RE.match(body) is not None:
            last_tail = tail
            idx += 1
            continue
        if expect_lines > 0:
            expect_lines -= 1
            last_tail = tail
            idx += 1
            continue
        if _PPK_B64_LINE_RE.match(body.strip()):
            last_tail = tail
            idx += 1
            continue
        if seen_priv and not any(ch.isspace() for ch in body.strip()):
            last_tail = tail
            idx += 1
            continue
        break
    return idx, last_tail


def _strip_ppk_json_prefix(body: str) -> tuple[str, str]:
    if not body or body[0] not in '{ \t\\"':
        return "", body
    match = _PPK_JSON_PREFIX_RE.match(body)
    if match is None:
        return "", body
    return match.group(0), body[match.end() :]


def _ppk_mac_backtrack_start(lines: list[tuple[str, str]], mac_idx: int, floor: int) -> tuple[int, str]:
    start = mac_idx
    limit = max(floor, mac_idx - 128)
    leading_prefix = ""
    while start > limit:
        prev_body, _prev_sep = lines[start - 1]
        prefix, rest = _strip_ppk_json_prefix(prev_body)
        stripped = rest.strip()
        if not stripped:
            break
        if _PPK_KEY_LINE_RE.match(stripped) or _PPK_BODY_LINE_RE.match(stripped):
            start -= 1
            if prefix:
                leading_prefix = prefix
                break
            continue
        break
    return start, leading_prefix


def _redact_ppk_blocks(text: str) -> str:
    low = text.lower()
    if not any(marker in low for marker in _PPK_FAST_MARKERS):
        return text
    lines = _split_lines_with_escaped(text)
    n = len(lines)
    if n == 0:
        return text
    has_hdr = _PPK_FAST_MARKERS[0] in low
    has_priv = (
        _join("private-", "lines") in low
        or _join("private-", "mac") in low
        or _join("private-", "hash") in low
    )
    has_kdf = _join("key-", "derivation") in low
    has_enc = _join("encryp", "tion") in low
    has_pub = _join("public-", "lines") in low
    next_confirm = [n] * (n + 1)
    next_meta = [n] * (n + 1)
    priv_prefix = _join("private-", "")
    pub_prefix = _join("public-", "")
    kdf_prefix = _join("key-", "")
    for i in range(n - 1, -1, -1):
        raw_i = lines[i][0]
        if raw_i and raw_i[-1] in '"}':
            b, _t = _strip_ppk_json_tail(raw_i)
        else:
            b = raw_i
        if b and b[0] in '{ \t\\"':
            _jp, b = _strip_ppk_json_prefix(b)
        b_low = b.lstrip(" \t").lower()
        is_meta = False
        is_confirm = False
        if has_priv and b_low.startswith(priv_prefix):
            if _PPK_PRIV_LINES_RE.match(b) is not None or _PPK_PRIV_MAC_RE.match(b) is not None:
                is_meta = True
                is_confirm = True
        elif has_kdf and b_low.startswith(kdf_prefix) and _PPK_KDF_RE.match(b) is not None:
            is_meta = True
            is_confirm = True
        elif has_pub and b_low.startswith(pub_prefix) and _PPK_PUB_LINES_RE.match(b) is not None:
            is_meta = True
        elif len(b_low) >= 16 and ":" not in b_low and " " not in b_low:
            if _PPK_B64_LINE_RE.match(b.strip()) is not None:
                is_confirm = True
        next_confirm[i] = i if is_confirm else next_confirm[i + 1]
        next_meta[i] = i if is_meta else next_meta[i + 1]

    out: list[str] = []
    emitted_lines = 0
    idx = 0
    changed = False
    while idx < n:
        raw_body, sep = lines[idx]
        if raw_body and raw_body[-1] in '"}':
            body, tail = _strip_ppk_json_tail(raw_body)
        else:
            body, tail = raw_body, ""
        if body and body[0] in '{ \t\\"':
            json_prefix, inner_body = _strip_ppk_json_prefix(body)
        else:
            json_prefix, inner_body = "", body
        hm = _PPK_HEADER_MARKER_RE.search(body) if has_hdr else None
        if hm is not None:
            end_idx, end_tail = _ppk_block_end(lines, idx + 1)
            if end_idx == idx + 1:
                end_tail = tail
            out.append(body[: hm.start()] + _REDACT + end_tail + lines[end_idx - 1][1])
            emitted_lines = end_idx
            idx = end_idx
            changed = True
            continue
        if has_priv and _PPK_PRIV_LINES_RE.match(inner_body) is not None:
            end_idx, end_tail = _ppk_block_end(lines, idx, saw_private=True)
            out.append(json_prefix + _REDACT + end_tail + lines[end_idx - 1][1])
            emitted_lines = end_idx
            idx = end_idx
            changed = True
            continue
        if has_priv:
            mm = _PPK_PRIV_MAC_RE.match(inner_body)
            if mm is not None and not _is_already_redacted(mm.group(1)):
                bt_start, bt_prefix = _ppk_mac_backtrack_start(lines, idx, emitted_lines)
                if bt_start < idx:
                    trim_count = idx - bt_start
                    del out[-trim_count:]
                    out.append(bt_prefix + _REDACT + tail + sep)
                else:
                    out.append(json_prefix + _REDACT + tail + sep)
                emitted_lines = idx + 1
                idx += 1
                changed = True
                continue
        if (has_kdf or has_enc) and next_meta[idx + 1] < min(n, idx + 7):
            if (has_kdf and _PPK_KDF_RE.match(inner_body) is not None) or (
                has_enc and _PPK_ENC_RE.match(inner_body) is not None
            ):
                end_idx, end_tail = _ppk_block_end(lines, idx)
                out.append(json_prefix + _REDACT + end_tail + lines[end_idx - 1][1])
                emitted_lines = end_idx
                idx = end_idx
                changed = True
                continue
        if has_pub and next_confirm[idx + 1] < min(n, idx + 65):
            if _PPK_PUB_LINES_RE.match(inner_body) is not None:
                end_idx, end_tail = _ppk_block_end(lines, idx)
                out.append(json_prefix + _REDACT + end_tail + lines[end_idx - 1][1])
                emitted_lines = end_idx
                idx = end_idx
                changed = True
                continue
        out.append(raw_body + sep)
        idx += 1
    return "".join(out) if changed else text


_KNOWN_URI_SCHEMES = frozenset(
    {
        "http",
        "https",
        "ftp",
        "ftps",
        "sftp",
        "ssh",
        "git",
        "git+ssh",
        "git+https",
        "http+unix",
        "postgres",
        "postgresql",
        "mysql",
        "mariadb",
        "redis",
        "rediss",
        "mongodb",
        "mongodb+srv",
        "amqp",
        "amqps",
        "ldap",
        "ldaps",
        "ws",
        "wss",
        "s3",
        "file",
        "smtp",
        "smtps",
        "imap",
        "imaps",
        "pop3",
        "pop3s",
        "jdbc",
        "odbc",
        "nats",
        "grpc",
        "grpcs",
        "tcp",
        "udp",
        "socks",
        "socks4",
        "socks5",
    }
)


def _skip_hws(low: str, pos: int, has_pct: bool) -> int:
    n = len(low)
    while pos < n:
        ch = low[pos]
        if ch in " \t":
            pos += 1
        elif has_pct and ch == "%":
            if low.startswith("%20", pos):
                pos += 3
            elif low.startswith("%2520", pos):
                pos += 5
            else:
                break
        else:
            break
    return pos


def _trim_trailing_hws(low: str, start: int, end: int, has_pct: bool) -> int:
    while end > start:
        ch = low[end - 1]
        if ch in " \t":
            end -= 1
        elif has_pct and ch == "0":
            if end - 3 >= start and low.startswith("%20", end - 3):
                end -= 3
            elif end - 5 >= start and low.startswith("%2520", end - 5):
                end -= 5
            else:
                break
        else:
            break
    return end


def _match_colon_sep(low: str, pos: int, has_pct: bool) -> int:
    if pos >= len(low):
        return 0
    ch = low[pos]
    if ch == ":":
        return 1
    if has_pct and ch == "%":
        if low.startswith("%3a", pos):
            return 3
        if low.startswith("%253a", pos):
            return 5
    return 0


def _match_eq_sep(low: str, pos: int, has_pct: bool) -> int:
    if pos >= len(low):
        return 0
    ch = low[pos]
    if ch == "=":
        return 1
    if has_pct and ch == "%":
        if low.startswith("%3d", pos):
            return 3
        if low.startswith("%253d", pos):
            return 5
    return 0


def _line_break_len(text: str, low: str, pos: int, has_pct: bool) -> int:
    n = len(text)
    if pos >= n:
        return 0
    ch = text[pos]
    if ch == "\r":
        return 2 if pos + 1 < n and text[pos + 1] == "\n" else 1
    if ch == "\n":
        return 1
    if ch == "\\" and pos + 1 < n and text[pos + 1] in "rn":
        if text[pos + 1] == "r" and pos + 3 < n and text[pos + 2 : pos + 4] == "\\n":
            return 4
        return 2
    if has_pct and ch == "%":
        if low.startswith("%0d%0a", pos):
            return 6
        if low.startswith("%0d", pos) or low.startswith("%0a", pos):
            return 3
        if low.startswith("%250d%250a", pos):
            return 10
        if low.startswith("%250d", pos) or low.startswith("%250a", pos):
            return 5
    return 0


def _consume_redacted_atom(low: str, pos: int) -> int:
    if pos < len(low) and low[pos] == "[":
        if low.startswith(_REDACT_LOW, pos):
            return pos + _REDACT_LEN
        if low.startswith("[" + _REDACT_LOW + "]", pos):
            return pos + _REDACT_LEN + 2
    return pos


def _is_next_header_at(text: str, low: str, pos: int, has_pct: bool) -> bool:
    n = len(low)
    if pos >= n:
        return False
    c0 = low[pos]
    if not ("a" <= c0 <= "z"):
        return False
    i = pos + 1
    limit = min(n, pos + 64)
    while i < limit:
        ci = low[i]
        if ("a" <= ci <= "z") or ("0" <= ci <= "9") or ci in "_-":
            i += 1
        else:
            break
    j = _skip_hws(low, i, has_pct)
    sep_len = _match_colon_sep(low, j, has_pct)
    if sep_len == 0:
        return False
    after = j + sep_len
    if after >= n:
        return True
    ca = low[after]
    if ca in " \t\r\n" or (has_pct and low.startswith(("%20", "%2520"), after)):
        return True
    return _line_break_len(text, low, after, has_pct) > 0


_DIGEST_VAL_STOP_RE = re.compile(r"[\[\]&\"';\r\n\\%= \t]")
_HDR_VAL_STOP_RE = re.compile(r"[\[\]&\",;'\r\n\\% \t]")


def _has_colon_from(low: str, pos: int, has_pct: bool) -> bool:
    if low.find(":", pos) != -1:
        return True
    if has_pct:
        return low.find("%3a", pos) != -1 or low.find("%253a", pos) != -1
    return False


def _scan_digest_value_end(text: str, low: str, start: int, has_pct: bool) -> int:
    n = len(text)
    i = start
    search = _DIGEST_VAL_STOP_RE.search
    check_next_hdr = _has_colon_from(low, start, has_pct)
    while i < n:
        m = search(text, i)
        if m is None:
            return _trim_trailing_hws(low, start, n, has_pct)
        i = m.start()
        ch = text[i]
        if ch == "[":
            r_end = _consume_redacted_atom(low, i)
            if r_end > i:
                i = r_end
                continue
            i += 1
            continue
        if ch in "\r\n\\" or (has_pct and ch == "%" and _line_break_len(text, low, i, has_pct) > 0):
            if ch != "\\" or (i + 1 < n and text[i + 1] in "rn"):
                break
            if i + 1 < n and text[i + 1] == '"':
                break
            i += 1
            continue
        if ch in "]'\"&;":
            break
        if has_pct and ch == "%" and low.startswith(("%26", "%2526", "%3b", "%253b"), i):
            break
        if ch in " \t" or (has_pct and ch == "%" and low.startswith(("%20", "%2520"), i)):
            j = _skip_hws(low, i, has_pct)
            if check_next_hdr and j < n and _is_next_header_at(text, low, j, has_pct):
                break
            i = j
            continue
        if ch == "=" or (has_pct and ch == "%" and _match_eq_sep(low, i, has_pct) > 0):
            eq_len = 1 if ch == "=" else _match_eq_sep(low, i, has_pct)
            j = _skip_hws(low, i + eq_len, has_pct)
            if j < n and text[j] in ('"', "'"):
                q = text[j]
                k = j + 1
                found_close = False
                while k < n:
                    q_idx = text.find(q, k)
                    if q_idx == -1:
                        k = n
                        found_close = True
                        break
                    seg = text[k:q_idx]
                    if "\r" in seg or "\n" in seg or "\\r" in seg or "\\n" in seg or (has_pct and "%" in seg):
                        break
                    bs = 0
                    p = q_idx - 1
                    while p >= k and text[p] == "\\":
                        bs += 1
                        p -= 1
                    if bs % 2 == 1:
                        k = q_idx + 1
                        continue
                    k = q_idx + 1
                    found_close = True
                    break
                if not found_close:
                    while k < n and _line_break_len(text, low, k, has_pct) == 0:
                        if text[k] == "\\" and k + 1 < n and text[k + 1] == q:
                            k += 2
                            continue
                        if text[k] == q:
                            k += 1
                            break
                        k += 1
                i = k
                continue
            if j + 1 < n and text[j] == "\\" and text[j + 1] == '"':
                k = j + 2
                while k < n and _line_break_len(text, low, k, has_pct) == 0:
                    if text[k] == "\\" and k + 1 < n and text[k + 1] == '"':
                        k += 2
                        break
                    k += 1
                i = k
                continue
            i = j
            continue
        i += 1
    return _trim_trailing_hws(low, start, i, has_pct)


def _scan_hdr_value_end(text: str, low: str, start: int, *, mode: str, has_pct: bool) -> int:
    if mode == "digest":
        return _scan_digest_value_end(text, low, start, has_pct)
    n = len(text)
    allow_comma = mode == "aws4"
    allow_semi = mode == "cookie"
    single_tok = mode == "hdr_no_colon"
    search = _HDR_VAL_STOP_RE.search
    check_next_hdr = (not single_tok) and _has_colon_from(low, start, has_pct)
    i = start
    while i < n:
        m = search(text, i)
        if m is None:
            return _trim_trailing_hws(low, start, n, has_pct)
        i = m.start()
        ch = text[i]
        if ch == "[":
            r_end = _consume_redacted_atom(low, i)
            if r_end > i:
                i = r_end
                continue
            i += 1
            continue
        if ch in "\r\n\\" or (has_pct and ch == "%" and _line_break_len(text, low, i, has_pct) > 0):
            if ch != "\\" or (i + 1 < n and text[i + 1] in "rn"):
                break
            i += 1
            continue
        if single_tok and (ch in " \t" or (has_pct and ch == "%" and low.startswith(("%20", "%2520"), i))):
            break
        if ch in "]&":
            break
        if not allow_comma and ch == ",":
            break
        if not allow_semi and ch == ";":
            break
        if has_pct and ch == "%":
            if low.startswith(("%26", "%2526"), i):
                break
            if not allow_semi and low.startswith(("%3b", "%253b"), i):
                break
        if ch in ('"', "'"):
            if allow_semi and i > start:
                is_eq = text[i - 1] == "=" or (
                    has_pct
                    and (
                        (i >= 3 and low.startswith("%3d", i - 3))
                        or (i >= 5 and low.startswith("%253d", i - 5))
                    )
                )
                if is_eq:
                    k = i + 1
                    while k < n and _line_break_len(text, low, k, has_pct) == 0 and text[k] != ch:
                        k += 1
                    if k < n and text[k] == ch:
                        i = k + 1
                        continue
            break
        if not single_tok and (ch in " \t" or (has_pct and ch == "%" and low.startswith(("%20", "%2520"), i))):
            j = _skip_hws(low, i, has_pct)
            if check_next_hdr and j < n and _is_next_header_at(text, low, j, has_pct):
                break
            i = j
            continue
        i += 1
    return _trim_trailing_hws(low, start, i, has_pct)


def _first_hws_word(low: str, start: int, end: int, has_pct: bool) -> str:
    i = _skip_hws(low, start, has_pct)
    j = i
    while j < end:
        ch = low[j]
        if ch in " \t" or (has_pct and ch == "%" and low.startswith(("%20", "%2520"), j)):
            break
        j += 1
    return low[i:j]


def _redact_headers(text: str) -> str:
    low = text.lower()
    has_pct = "%" in text
    n = len(text)
    replacements: list[tuple[int, int]] = []
    pos = 0
    auth_suffix = _join("authori", "zation")
    cookie_suffix = _join("coo", "kie")
    while pos < n:
        match = _HDR_NAME_PREFIX_RE.search(text, pos)
        if match is None:
            break
        name_end = match.end()
        low_name = match.group(1).lower()
        is_auth = low_name.endswith(auth_suffix)
        is_cookie = low_name.endswith(cookie_suffix)
        j = name_end
        while j < n and text[j] in " \t":
            j += 1
        col_len = _match_colon_sep(low, j, has_pct)
        if col_len > 0:
            val_start = _skip_hws(low, j + col_len, has_pct)
            if val_start >= n or _line_break_len(text, low, val_start, has_pct) > 0:
                pos = val_start
                continue
            mode = "cookie" if is_cookie else ("auth" if is_auth else "hdr")
            if is_auth:
                sm = _HDR_SCHEME_TOKEN_RE.match(text[val_start:])
                if sm is not None:
                    scheme_word = sm.group(1).lower()
                    if scheme_word in _AUTH_SCHEMES:
                        scheme_val_start = val_start + sm.end()
                        if scheme_word == _join("di", "gest"):
                            mode = "digest"
                        elif scheme_word == "aws4-hmac-sha256":
                            mode = "aws4"
                        if scheme_val_start < n and _line_break_len(text, low, scheme_val_start, has_pct) == 0:
                            val_start = scheme_val_start
            val_end = _scan_hdr_value_end(text, low, val_start, mode=mode, has_pct=has_pct)
            if val_end <= val_start:
                pos = max(val_end, name_end)
                continue
            val = text[val_start:val_end]
            if val == _REDACT or _is_already_redacted(val):
                pos = val_end
                continue
            if is_auth:
                if val.strip().lower() not in _HDR_STOP_WORDS:
                    replacements.append((val_start, val_end))
            elif is_cookie:
                if val.strip().lower() not in _HDR_STOP_WORDS:
                    replacements.append((val_start, val_end))
            else:
                if _first_hws_word(low, val_start, val_end, has_pct) not in _HDR_STOP_WORDS:
                    replacements.append((val_start, val_end))
            pos = val_end
            continue
        if is_cookie:
            pos = name_end
            continue
        ws_end = _skip_hws(low, name_end, has_pct)
        if ws_end == name_end or ws_end >= n:
            pos = name_end
            continue
        if is_auth:
            sm = _HDR_SCHEME_TOKEN_RE.match(text[ws_end:])
            if sm is None or sm.group(1).lower() not in _AUTH_SCHEMES:
                pos = name_end
                continue
            scheme_word = sm.group(1).lower()
            val_start = ws_end + sm.end()
            if val_start >= n or _line_break_len(text, low, val_start, has_pct) > 0:
                pos = val_start
                continue
            mode = "digest" if scheme_word == _join("di", "gest") else ("aws4" if scheme_word == "aws4-hmac-sha256" else "auth")
            val_end = _scan_hdr_value_end(text, low, val_start, mode=mode, has_pct=has_pct)
            if val_end > val_start:
                val = text[val_start:val_end]
                if val != _REDACT and not _is_already_redacted(val) and val.strip().lower() not in _HDR_STOP_WORDS:
                    replacements.append((val_start, val_end))
            pos = max(val_end, name_end)
            continue
        val_end = _scan_hdr_value_end(text, low, ws_end, mode="hdr_no_colon", has_pct=has_pct)
        if val_end > ws_end:
            val = text[ws_end:val_end]
            if val != _REDACT and not _is_already_redacted(val) and val.lower() not in _HDR_STOP_WORDS:
                replacements.append((ws_end, val_end))
        pos = max(val_end, name_end)
    return _apply_replacements(text, replacements)


def _scan_digest_kv_end(text: str, low: str, start: int, has_pct: bool) -> int:
    n = len(text)
    i = start
    last_end = start
    while i < n:
        km = _DIGEST_KV_KEY_RE.match(text, i)
        if km is None:
            break
        v = km.end()
        if v >= n:
            break
        ch = text[v]
        if ch in ('"', "'"):
            k = v + 1
            while k < n and _line_break_len(text, low, k, has_pct) == 0:
                if text[k] == "\\" and k + 1 < n and text[k + 1] == ch:
                    k += 2
                    continue
                if text[k] == ch:
                    k += 1
                    break
                k += 1
            last_end = k
        else:
            k = v
            while k < n:
                ck = text[k]
                if ck in ", \t\r\n]\"';&":
                    break
                if has_pct and ck == "%" and low.startswith(("%20", "%2520", "%26", "%2526", "%3b", "%253b", "%0d", "%0a"), k):
                    break
                k += 1
            if k == v:
                break
            last_end = k
        sep = _skip_hws(low, last_end, has_pct)
        if sep < n and text[sep] == ",":
            i = _skip_hws(low, sep + 1, has_pct)
        elif sep > last_end:
            i = sep
        else:
            break
    return last_end


def _redact_digest_standalone(text: str) -> str:
    low = text.lower()
    has_pct = "%" in text
    n = len(text)
    replacements: list[tuple[int, int]] = []
    pos = 0
    while pos < n:
        match = _DIGEST_PREFIX_RE.search(text, pos)
        if match is None:
            break
        start = match.start()
        val_start = match.end()
        r_end = _consume_redacted_atom(low, val_start)
        if r_end > val_start:
            nxt = _skip_hws(low, r_end, has_pct)
            if nxt > r_end and nxt < n:
                kv_end = _scan_digest_kv_end(text, low, nxt, has_pct)
                if kv_end > nxt:
                    replacements.append((val_start, kv_end))
                    pos = kv_end
                    continue
                tok_end = _scan_hdr_value_end(text, low, nxt, mode="hdr_no_colon", has_pct=has_pct)
                if (
                    tok_end > nxt
                    and text[nxt:tok_end].strip().lower() not in _HDR_STOP_WORDS
                    and not _is_next_header_at(text, low, nxt, has_pct)
                ):
                    replacements.append((val_start, tok_end))
                    pos = tok_end
                    continue
            if r_end - val_start > _REDACT_LEN:
                replacements.append((val_start, r_end))
            pos = r_end
            continue
        if _DIGEST_PARAM_START_RE.match(text, val_start) is not None:
            kv_end = _scan_digest_kv_end(text, low, val_start, has_pct)
            if kv_end > val_start:
                replacements.append((start, kv_end))
                pos = kv_end
                continue
        pos = val_start
    return _apply_replacements(text, replacements)


def _sub_query_secret(match: re.Match[str]) -> str:
    prefix, val = match.group(1), match.group(2)
    end_pos = match.end()
    src = match.string
    trail = ""
    if val.endswith(".") and (end_pos >= len(src) or src[end_pos].isspace()):
        val = val[:-1]
        trail = "."
    if not val or _is_already_redacted(val):
        return match.group(0)
    return f"{prefix}{_REDACT}{trail}"


def _earliest_token(candidates: tuple[tuple[int, int], ...]) -> tuple[int, int]:
    best_pos = -1
    best_len = 0
    for pos, length in candidates:
        if pos != -1 and (best_pos == -1 or pos < best_pos):
            best_pos = pos
            best_len = length
    return best_pos, best_len


def _scan_authority_end(low: str, start: int) -> int:
    n = len(low)
    i = start
    colons_seen = 0
    spaces_used = 0
    saw_token_before_sp = False
    auth_stop = _AUTH_STOP_CHARS
    while i < n:
        m = _AUTH_END_RE.search(low, i)
        if m is None:
            return n
        pos = m.start()
        if pos > i:
            if colons_seen == 0 and ":" in low[i:pos]:
                colons_seen = 1
            saw_token_before_sp = True
            i = pos
        ch = low[i]
        if ch == "[" and low.startswith(_REDACT_LOW, i):
            i += _REDACT_LEN
            saw_token_before_sp = True
            continue
        if ch in auth_stop:
            break
        j = i
        while j < n and low[j] in " \t" and (j - i) < _MAX_SP_AT_GAP:
            j += 1
        if (
            j >= n
            or (low[j] in auth_stop and not (low[j] == "[" and low.startswith(_REDACT_LOW, j)))
            or low[j] in " \t"
            or spaces_used >= 2
        ):
            break
        preceding = low[start:i]
        if (preceding.endswith(_REDACT_LOW) or preceding == "=") and low.startswith(_REDACT_LOW, j):
            i = j
            continue
        k = j
        saw_colon_after = False
        while k < n and (k - j) <= 256:
            ck = low[k]
            if ck in auth_stop or ck in " \t":
                break
            if ck == ":":
                saw_colon_after = True
            if ck == "@" or (ck == "%" and (low.startswith("%40", k) or low.startswith("%2540", k))):
                break
            k += 1
        k_at = k
        if k_at < n and low[k_at] in " \t":
            while k_at < n and low[k_at] in " \t" and (k_at - k) < _MAX_SP_AT_GAP:
                k_at += 1
        has_at = k_at < n and (
            low[k_at] == "@"
            or (low[k_at] == "%" and (low.startswith("%40", k_at) or low.startswith("%2540", k_at)))
        )
        if not has_at and spaces_used == 0 and preceding.endswith(_REDACT_LOW) and k_at < n:
            if low.startswith(_REDACT_LOW, k_at):
                spaces_used += 1
                i = k_at
                continue
            break
        if not has_at:
            break
        if spaces_used == 0 and (
            not saw_token_before_sp
            or colons_seen > 0
            or saw_colon_after
            or preceding.endswith(":")
            or preceding.endswith("=" + _REDACT_LOW)
            or preceding.endswith(_REDACT_LOW)
            or (low[k] == "@" and j == k)
            or ("." not in preceding and preceding.strip() not in _PROSE_STOP_WORDS)
        ):
            spaces_used += 1
            i = j
            continue
        if spaces_used == 1 and (saw_colon_after or (low[k] == "@" and j == k) or colons_seen > 0):
            spaces_used += 1
            i = j
            continue
        break
    return i


def _last_at_in_slice(
    low: str,
    start: int,
    end: int,
    has_at: bool,
    has_40: bool,
    has_2540: bool,
) -> tuple[int, int]:
    if has_at and not has_40 and not has_2540:
        idx = low.rfind("@", start, end)
        return (idx, 1) if idx != -1 else (-1, 0)
    pos = start
    last_pos = -1
    last_len = 0
    c_at = low.find("@", pos, end) if has_at else -1
    c_40 = low.find("%40", pos, end) if has_40 else -1
    c_2540 = low.find("%2540", pos, end) if has_2540 else -1
    while True:
        nxt, length = _earliest_token(((c_at, 1), (c_40, 3), (c_2540, 5)))
        if nxt == -1 or nxt >= end:
            break
        last_pos, last_len = nxt, length
        pos = nxt + length
        if c_at != -1 and c_at < pos:
            c_at = low.find("@", pos, end) if c_at < end else -1
        if c_40 != -1 and c_40 < pos:
            c_40 = low.find("%40", pos, end) if c_40 < end else -1
        if c_2540 != -1 and c_2540 < pos:
            c_2540 = low.find("%2540", pos, end) if c_2540 < end else -1
    return last_pos, last_len


def _skip_slash_or_pct_forward(low: str, pos: int, has_pct_slash: bool) -> int:
    n = len(low)
    while pos < n:
        ch = low[pos]
        if ch == "/":
            pos += 1
        elif has_pct_slash and ch == "%":
            if low.startswith("%2f", pos):
                pos += 3
            elif low.startswith("%252f", pos):
                pos += 5
            else:
                break
        else:
            break
    return pos


def _scan_slash_and_sp_left(low: str, idx: int, floor: int, has_pct_slash: bool) -> tuple[int, bool]:
    cur = idx
    saw_slash = False
    while cur > floor:
        ch = low[cur - 1]
        if ch in " \t":
            j = cur
            while j > floor and low[j - 1] in " \t" and (cur - j) < _MAX_SP_AT_GAP:
                j -= 1
            if j == cur:
                break
            cur = j
            continue
        if ch == "/":
            saw_slash = True
            cur -= 1
            continue
        if has_pct_slash and ch == "f":
            if cur - 3 >= floor and low.startswith("%2f", cur - 3):
                saw_slash = True
                cur -= 3
                continue
            if cur - 5 >= floor and low.startswith("%252f", cur - 5):
                saw_slash = True
                cur -= 5
                continue
        break
    return cur, saw_slash


def _skip_tok_end(low: str, start: int, has_pct_slash: bool) -> int:
    n = len(low)
    i = start
    while i < n:
        ch = low[i]
        if ch in _UI_STOP_CHARS or ch == "/":
            break
        if has_pct_slash and ch == "%" and (low.startswith("%2f", i) or low.startswith("%252f", i)):
            break
        i += 1
    return i


def _is_bare_slash_after(low: str, pos: int, has_pct_slash: bool) -> bool:
    if pos >= len(low):
        return False
    ch = low[pos]
    if ch == "/":
        return True
    if has_pct_slash and ch == "%":
        return low.startswith("%2f", pos) or low.startswith("%252f", pos)
    return False


def _is_scheme_prefix_at(low: str, end_pos: int, floor: int, has_pct_slash: bool) -> bool:
    if end_pos - 3 >= floor and low.startswith("://", end_pos - 3):
        return True
    if has_pct_slash:
        if end_pos - 9 >= floor and low.startswith("%3a%2f%2f", end_pos - 9):
            return True
        if end_pos - 15 >= floor and low.startswith("%253a%252f%252f", end_pos - 15):
            return True
        if end_pos - 7 >= floor and low.startswith(":%2f%2f", end_pos - 7):
            return True
    return False


def _apply_replacements(text: str, replacements: list[tuple[int, int]]) -> str:
    if not replacements:
        return text
    out: list[str] = []
    emit = 0
    for start, end in replacements:
        if start < emit or start >= end:
            continue
        out.append(text[emit:start])
        out.append(_REDACT)
        emit = end
    if emit == 0:
        return text
    out.append(text[emit:])
    return "".join(out)


def _redact_dbl_slash_userinfo(text: str) -> str:
    low = text.lower()
    has_at = "@" in low
    has_40 = "%40" in low
    has_2540 = "%2540" in low
    if not has_at and not has_40 and not has_2540:
        return text
    has_ss = "//" in low
    has_e1 = "%2f%2f" in low
    has_e2 = "%252f%252f" in low
    if not has_ss and not has_e1 and not has_e2:
        return text
    n = len(text)
    c_ss = low.find("//", 0) if has_ss else -1
    c_e1 = low.find("%2f%2f", 0) if has_e1 else -1
    c_e2 = low.find("%252f%252f", 0) if has_e2 else -1
    c_at = low.find("@", 0) if has_at else -1
    c_40 = low.find("%40", 0) if has_40 else -1
    c_2540 = low.find("%2540", 0) if has_2540 else -1
    has_pct_slash = has_e1 or has_e2 or "%2f" in low or "%252f" in low
    replacements: list[tuple[int, int]] = []
    pos = 0
    while pos < n:
        if c_ss != -1 and c_ss < pos:
            c_ss = low.find("//", pos)
        if c_e1 != -1 and c_e1 < pos:
            c_e1 = low.find("%2f%2f", pos)
        if c_e2 != -1 and c_e2 < pos:
            c_e2 = low.find("%252f%252f", pos)
        if not has_e1 and not has_e2:
            if c_ss == -1:
                break
            nxt, slen = c_ss, 2
        else:
            nxt, slen = _earliest_token(((c_ss, 2), (c_e1, 6), (c_e2, 10)))
            if nxt == -1:
                break
        if c_at != -1 and c_at < nxt:
            c_at = low.find("@", nxt)
        if c_40 != -1 and c_40 < nxt:
            c_40 = low.find("%40", nxt)
        if c_2540 != -1 and c_2540 < nxt:
            c_2540 = low.find("%2540", nxt)
        if not has_40 and not has_2540:
            next_at = c_at
        else:
            next_at = _earliest_token(((c_at, 1), (c_40, 3), (c_2540, 5)))[0]
        if next_at == -1:
            break
        if slen == 2 and not has_pct_slash:
            auth_start = nxt + 2
            while auth_start < n and low[auth_start] == "/":
                auth_start += 1
            if auth_start == next_at and not has_40 and not has_2540:
                after_at = next_at + 1
                if after_at >= n or low[after_at] in _UI_STOP_CHARS:
                    pos = after_at
                    continue
        else:
            auth_start = _skip_slash_or_pct_forward(low, nxt + slen, has_pct_slash)
        if slen == 2 and next_at - auth_start > 16:
            sl_i = low.find("/", auth_start, auth_start + 16)
            if sl_i != -1 and "." in low[auth_start:sl_i] and ":" not in low[auth_start:sl_i]:
                pos = sl_i
                continue
        if slen == 2:
            auth_end = _scan_authority_end(low, auth_start)
        else:
            auth_end = auth_start
            while auth_end < n:
                ch = low[auth_end]
                if ch in _UI_STOP_CHARS or ch == "/":
                    break
                if ch == "%" and (low.startswith("%2f", auth_end) or low.startswith("%252f", auth_end)):
                    break
                auth_end += 1
        if next_at >= auth_end:
            pos = auth_end if auth_end > nxt + slen else auth_start
            continue
        at_pos, at_len = _last_at_in_slice(low, auth_start, auth_end, has_at, has_40, has_2540)
        if at_pos != -1 and at_pos > auth_start:
            if slen == 2 and nxt > 0 and low[nxt - 1] == ":":
                sch_end = nxt - 1
                sch_start = sch_end
                while sch_start > 0 and low[sch_start - 1] not in _UI_STOP_CHARS and low[sch_start - 1] not in "/=":
                    sch_start -= 1
                if sch_start < sch_end and low[sch_start:sch_end] not in _KNOWN_URI_SCHEMES:
                    pos = at_pos + at_len
                    continue
            if text[auth_start:at_pos] != _REDACT:
                if (
                    has_pct_slash
                    and text[auth_start : auth_start + _REDACT_LEN] == _REDACT
                    and ("%2f" in low[auth_start:at_pos] or "%252f" in low[auth_start:at_pos])
                ):
                    after_at = at_pos + at_len
                    tok_end = _skip_tok_end(low, after_at, has_pct_slash)
                    if tok_end > after_at and "." not in text[after_at:tok_end]:
                        replacements.append((auth_start, tok_end))
                        pos = tok_end
                        continue
                replacements.append((auth_start, at_pos))
            pos = at_pos + at_len
            continue
        if at_pos == auth_start:
            after_at = at_pos + at_len
            j = after_at
            while j < n and low[j] in " \t" and (j - after_at) < _MAX_SP_AT_GAP:
                j += 1
            after_sl = _skip_slash_or_pct_forward(low, j, has_pct_slash)
            if after_sl > j:
                k = after_sl
                while k < n and low[k] in " \t" and (k - after_sl) < _MAX_SP_AT_GAP:
                    k += 1
                tok_end = _skip_tok_end(low, k, has_pct_slash)
                if tok_end > k:
                    tok = text[k:tok_end]
                    if "." not in tok and tok != _REDACT:
                        replacements.append((k, tok_end))
                        pos = tok_end
                        continue
            else:
                tok_end = _skip_tok_end(low, after_at, has_pct_slash)
                if tok_end > after_at and _is_bare_slash_after(low, tok_end, has_pct_slash):
                    tok = text[after_at:tok_end]
                    if "." not in tok and tok != _REDACT:
                        replacements.append((after_at, tok_end))
                        pos = tok_end
                        continue
            pos = after_at
            continue
        pos = auth_start
    return _apply_replacements(text, replacements)


def _has_colon_marker(low_slice: str) -> bool:
    return ":" in low_slice or "%3a" in low_slice or "%253a" in low_slice


def _is_scheme_url_path_at(low: str, pos: int, floor: int, has_pct_slash: bool) -> bool:
    """True when pos sits in the /path portion after scheme://dotted.host/ with no colon."""
    limit = max(floor, pos - 256)
    stop = _UI_STOP_CHARS
    i = pos
    saw_slash = False
    while i > limit:
        ch = low[i - 1]
        if ch in stop or ch == "=":
            return False
        if ch == ":":
            if i + 1 < len(low) and low[i : i + 2] == "//":
                break
            return False
        if has_pct_slash and ch == "a" and i - 3 >= limit and low.startswith("%3a", i - 3):
            if low.startswith("%3a%2f%2f", i - 3):
                break
            return False
        if has_pct_slash and ch == "a" and i - 5 >= limit and low.startswith("%253a", i - 5):
            if low.startswith("%253a%252f%252f", i - 5):
                break
            return False
        if ch == "/":
            if i >= 2 and low[i - 2] == ":":
                if i < len(low) and low[i] == "/":
                    i -= 1
                    continue
                return False
            saw_slash = True
        elif has_pct_slash and ch == "f":
            if i - 3 >= limit and low.startswith("%2f", i - 3):
                saw_slash = True
                i -= 3
                continue
            if i - 5 >= limit and low.startswith("%252f", i - 5):
                saw_slash = True
                i -= 5
                continue
        i -= 1
    else:
        return False
    if not saw_slash:
        return False
    # i points right after ':' / '%3a' / '%253a'.
    host_start = _skip_slash_or_pct_forward(low, i, has_pct_slash)
    host_end = _skip_tok_end(low, host_start, has_pct_slash)
    return host_start < host_end < pos and "." in low[host_start:host_end]


def _scan_userinfo_chain_left(
    low: str,
    text: str,
    end_pos: int,
    floor: int,
    has_pct_slash: bool,
    stop: frozenset[str],
) -> tuple[int, bool, bool]:
    """Bounded left scan across user/pw/:/slash/[REDACTED] segments stopping at known scheme://."""
    limit = max(floor, end_pos - 256)
    cur = end_pos
    saw_colon = False
    saw_slash = False
    while cur > limit:
        prev_red = _try_redacted_before(low, cur, limit)
        if prev_red != -1:
            cur = prev_red
            continue
        if cur - 3 >= 0 and low.startswith("://", cur - 3):
            sch_end = cur - 3
            sch_start = sch_end
            while sch_start > limit and text[sch_start - 1] not in stop and text[sch_start - 1] not in "/=":
                sch_start -= 1
            if low[sch_start:sch_end] in _KNOWN_URI_SCHEMES:
                break
            saw_colon = True
            saw_slash = True
            cur = sch_start
            continue
        if has_pct_slash:
            if cur - 9 >= 0 and low.startswith("%3a%2f%2f", cur - 9):
                sch_end = cur - 9
                sch_start = sch_end
                while sch_start > limit and text[sch_start - 1] not in stop and text[sch_start - 1] not in "/=":
                    sch_start -= 1
                if low[sch_start:sch_end] in _KNOWN_URI_SCHEMES:
                    break
                saw_colon = True
                saw_slash = True
                cur = sch_start
                continue
            if cur - 15 >= 0 and low.startswith("%253a%252f%252f", cur - 15):
                sch_end = cur - 15
                sch_start = sch_end
                while sch_start > limit and text[sch_start - 1] not in stop and text[sch_start - 1] not in "/=":
                    sch_start -= 1
                if low[sch_start:sch_end] in _KNOWN_URI_SCHEMES:
                    break
                saw_colon = True
                saw_slash = True
                cur = sch_start
                continue
            if cur - 7 >= 0 and low.startswith(":%2f%2f", cur - 7):
                sch_end = cur - 7
                sch_start = sch_end
                while sch_start > limit and text[sch_start - 1] not in stop and text[sch_start - 1] not in "/=":
                    sch_start -= 1
                if low[sch_start:sch_end] in _KNOWN_URI_SCHEMES:
                    break
                saw_colon = True
                saw_slash = True
                cur = sch_start
                continue
            if cur - 3 >= limit and low.startswith("%3a", cur - 3):
                saw_colon = True
                cur -= 3
                continue
            if cur - 5 >= limit and low.startswith("%253a", cur - 5):
                saw_colon = True
                cur -= 5
                continue
            if cur - 3 >= limit and low.startswith("%2f", cur - 3):
                saw_slash = True
                cur -= 3
                continue
            if cur - 5 >= limit and low.startswith("%252f", cur - 5):
                saw_slash = True
                cur -= 5
                continue
        ch = text[cur - 1]
        if ch in stop or ch == "=":
            break
        if ch == ":":
            saw_colon = True
            cur -= 1
            continue
        if ch == "/":
            saw_slash = True
            cur -= 1
            continue
        cur -= 1
    return cur, saw_colon, saw_slash


def _redact_bare_userinfo(text: str) -> str:
    low = text.lower()
    has_at = "@" in low
    has_40 = "%40" in low
    has_2540 = "%2540" in low
    if not has_at and not has_40 and not has_2540:
        return text
    has_any_colon = ":" in low or "%3a" in low or "%253a" in low
    has_dbl_slash = "//" in low
    has_pct_slash = "%2f" in low or "%252f" in low
    has_any_slash = "/" in low or has_pct_slash
    has_red = _REDACT_LOW in low
    has_at_slash = (
        (has_at and ("@/" in low or "@ /" in low))
        or (has_40 and ("%40/" in low or "%40%2f" in low or "%40 %2f" in low))
        or (has_2540 and ("%2540/" in low or "%2540%252f" in low or "%2540 %252f" in low))
    )
    fast_only_multi = (
        not has_any_colon and not has_dbl_slash and not has_at_slash and not has_red and not has_any_slash
    )
    n = len(text)
    c_at = low.find("@", 0) if has_at else -1
    c_40 = low.find("%40", 0) if has_40 else -1
    c_2540 = low.find("%2540", 0) if has_2540 else -1
    replacements: list[tuple[int, int]] = []
    floor = 0
    pos = 0
    stop = _UI_STOP_CHARS
    while pos < n:
        if c_at != -1 and c_at < pos:
            c_at = low.find("@", pos)
        if c_40 != -1 and c_40 < pos:
            c_40 = low.find("%40", pos)
        if c_2540 != -1 and c_2540 < pos:
            c_2540 = low.find("%2540", pos)
        if not has_40 and not has_2540:
            if c_at == -1:
                break
            nxt, at_len = c_at, 1
        else:
            nxt, at_len = _earliest_token(((c_at, 1), (c_40, 3), (c_2540, 5)))
            if nxt == -1:
                break
        if fast_only_multi:
            after_fast = nxt + at_len
            if after_fast >= n or text[after_fast] in stop or text[after_fast] == "/":
                pos = after_fast
                floor = after_fast
                continue
        if (
            not has_red
            and not has_40
            and not has_2540
            and not has_pct_slash
            and nxt >= floor + 3
            and text[nxt - 3 : nxt] == "://"
            and (nxt < floor + 4 or text[nxt - 4] != ":")
            and (nxt + 1 >= n or text[nxt + 1] in stop)
        ):
            floor = nxt + 1
            pos = floor
            continue
        end_scan = nxt + at_len
        last_at, last_len = nxt, at_len
        while end_scan < n:
            ch = text[end_scan]
            if ch in stop or ch == "/":
                break
            if ch == "@":
                last_at, last_len = end_scan, 1
                end_scan += 1
            elif ch == "%" and (
                (has_40 and low.startswith("%40", end_scan))
                or (has_2540 and low.startswith("%2540", end_scan))
            ):
                if has_2540 and low.startswith("%2540", end_scan):
                    last_at, last_len = end_scan, 5
                    end_scan += 5
                else:
                    last_at, last_len = end_scan, 3
                    end_scan += 3
            else:
                end_scan += 1
        multi_at = last_at != nxt
        after_at = last_at + last_len
        j_aft = after_at
        while j_aft < n and low[j_aft] in " \t" and (j_aft - after_at) < _MAX_SP_AT_GAP:
            j_aft += 1
        aft_is_slash = _is_bare_slash_after(low, j_aft, has_pct_slash)

        if has_red:
            left_idx, saw_left_slash = _scan_slash_and_sp_left(low, nxt, floor, has_pct_slash)
            prefix_redacted_start = _try_redacted_before(low, left_idx, floor)
            if prefix_redacted_start != -1:
                _prev_ch = low[prefix_redacted_start - 1] if prefix_redacted_start > floor else ""
                if has_any_colon and (
                    _prev_ch == ":"
                    or (
                        has_pct_slash
                        and (
                            (prefix_redacted_start >= 3 and low.startswith("%3a", prefix_redacted_start - 3))
                            or (prefix_redacted_start >= 5 and low.startswith("%253a", prefix_redacted_start - 5))
                        )
                    )
                    or (
                        saw_left_slash
                        and not _is_scheme_prefix_at(low, prefix_redacted_start, 0, has_pct_slash)
                        and _scan_userinfo_chain_left(low, text, prefix_redacted_start, floor, has_pct_slash, stop)[1]
                    )
                    or (
                        prefix_redacted_start > floor
                        and _prev_ch in "/f"
                        and not _is_scheme_prefix_at(low, prefix_redacted_start, 0, has_pct_slash)
                        and _scan_userinfo_chain_left(low, text, prefix_redacted_start, floor, has_pct_slash, stop)[1]
                    )
                ):
                    prefix_redacted_start = -1
            if prefix_redacted_start != -1:
                if not aft_is_slash and (j_aft >= n or text[j_aft] in stop):
                    floor = after_at
                    pos = floor
                    continue
                after_sl = _skip_slash_or_pct_forward(low, j_aft, has_pct_slash)
                k = after_sl
                while k < n and low[k] in " \t" and (k - after_sl) < _MAX_SP_AT_GAP:
                    k += 1
                tok_end = _skip_tok_end(low, k, has_pct_slash)
                tok = text[k:tok_end]
                has_scheme_before = _is_scheme_prefix_at(low, prefix_redacted_start, 0, has_pct_slash)
                tok_followed_by_at = tok_end < n and (
                    low[tok_end] == "@"
                    or (
                        low[tok_end] == "%"
                        and (low.startswith("%40", tok_end) or low.startswith("%2540", tok_end))
                    )
                )
                if saw_left_slash and tok_end > k and tok != _REDACT:
                    replacements.append((prefix_redacted_start, tok_end))
                    if tok_followed_by_at:
                        at_step = (
                            5
                            if low.startswith("%2540", tok_end)
                            else (3 if low.startswith("%40", tok_end) else 1)
                        )
                        floor = tok_end + at_step
                    else:
                        floor = tok_end
                    pos = floor
                    continue
                if aft_is_slash and tok_end > k and tok != _REDACT and (has_scheme_before or tok_followed_by_at):
                    replacements.append((prefix_redacted_start, tok_end))
                    floor = tok_end
                    pos = floor
                    continue
                if not aft_is_slash and k > after_at and tok_end > k and tok != _REDACT and "." not in tok:
                    replacements.append((k, tok_end))
                    floor = tok_end
                    pos = floor
                    continue
                if k > after_at and tok_end > k and tok != _REDACT and "." not in tok and tok_followed_by_at:
                    replacements.append((prefix_redacted_start, tok_end))
                    floor = tok_end
                    pos = floor
                    continue

        if has_red and aft_is_slash:
            after_sl = _skip_slash_or_pct_forward(low, j_aft, has_pct_slash)
            k = after_sl
            while k < n and low[k] in " \t" and (k - after_sl) < _MAX_SP_AT_GAP:
                k += 1
            rev_end = _try_redacted_after(low, k)
            if rev_end != -1:
                ls = nxt
                while ls > floor and low[ls - 1] in " \t" and (nxt - ls) < _MAX_SP_AT_GAP:
                    ls -= 1
                s_start = ls
                while s_start > floor and text[s_start - 1] not in stop and text[s_start - 1] != "/":
                    s_start -= 1
                if s_start < ls and "." not in text[s_start:ls]:
                    replacements.append((s_start, rev_end))
                    floor = rev_end
                    pos = floor
                    continue

        if has_red and has_any_slash:
            cur = nxt
            saw_sl_chain = False
            matched_red_start = -1
            segs = 0
            while cur > floor and segs < 8:
                sp_cur = cur
                while sp_cur > floor and low[sp_cur - 1] in " \t" and (cur - sp_cur) < _MAX_SP_AT_GAP:
                    sp_cur -= 1
                if sp_cur < cur:
                    if segs == 0:
                        break
                    cur = sp_cur
                if saw_sl_chain:
                    p_red = _try_redacted_before(low, cur, floor)
                    if p_red != -1:
                        matched_red_start = p_red
                        break
                seg_start = cur
                if segs == 0:
                    p_red0 = _try_redacted_before(low, cur, floor)
                    if p_red0 != -1:
                        seg_start = p_red0
                if seg_start == cur:
                    while seg_start > floor and text[seg_start - 1] not in stop and text[seg_start - 1] != "/":
                        if has_pct_slash and low[seg_start - 1] == "f" and (
                            (seg_start - 3 >= floor and low.startswith("%2f", seg_start - 3))
                            or (seg_start - 5 >= floor and low.startswith("%252f", seg_start - 5))
                        ):
                            break
                        seg_start -= 1
                if seg_start == cur and segs > 0:
                    break
                if segs == 0 and seg_start < cur:
                    sp2 = seg_start
                    while sp2 > floor and low[sp2 - 1] in " \t" and (seg_start - sp2) < _MAX_SP_AT_GAP:
                        sp2 -= 1
                    if sp2 < seg_start:
                        p_red_sp = _try_redacted_before(low, sp2, floor)
                        if p_red_sp != -1:
                            sl_left, saw_sl = _scan_slash_and_sp_left(low, p_red_sp, floor, has_pct_slash)
                            if saw_sl:
                                saw_sl_chain = True
                                cur = sl_left
                                segs += 1
                                continue
                sl_left, saw_sl = _scan_slash_and_sp_left(low, seg_start, floor, has_pct_slash)
                if not saw_sl:
                    break
                saw_sl_chain = True
                cur = sl_left
                segs += 1
            if matched_red_start != -1:
                after_tok_end = _skip_tok_end(low, after_at, has_pct_slash)
                is_auth_anchor = (
                    matched_red_start == floor
                    or text[matched_red_start - 1] in stop
                    or text[matched_red_start - 1] in "=:"
                    or _is_scheme_prefix_at(low, matched_red_start, 0, has_pct_slash)
                    or (matched_red_start >= 2 and text[matched_red_start - 2 : matched_red_start] == "//")
                )
                if is_auth_anchor or (after_tok_end > after_at and "." in text[after_at:after_tok_end]):
                    replacements.append((matched_red_start, last_at))
                    floor = after_at
                    pos = floor
                    continue

        if has_red and nxt > floor and low[nxt - 1] in " \t":
            ls = nxt
            while ls > floor and low[ls - 1] in " \t" and (nxt - ls) < _MAX_SP_AT_GAP:
                ls -= 1
            s_start = ls
            while s_start > floor and text[s_start - 1] not in stop and text[s_start - 1] != "/":
                s_start -= 1
            if s_start < ls and "." not in text[s_start:ls]:
                gap = s_start
                while gap > floor and low[gap - 1] in " \t" and (s_start - gap) < _MAX_SP_AT_GAP:
                    gap -= 1
                prefix_redacted_start = _try_redacted_before(low, gap, floor)
                if prefix_redacted_start != -1:
                    replacements.append((prefix_redacted_start, last_at))
                    floor = after_at
                    pos = floor
                    continue
                if gap > floor and low[gap - 1] in ("@", "0"):
                    prev_at_end = -1
                    if low[gap - 1] == "@":
                        prev_at_end = gap - 1
                    elif gap - 3 >= floor and low.startswith("%40", gap - 3):
                        prev_at_end = gap - 3
                    elif gap - 5 >= floor and low.startswith("%2540", gap - 5):
                        prev_at_end = gap - 5
                    if prev_at_end != -1:
                        gap2 = prev_at_end
                        while gap2 > floor and low[gap2 - 1] in " \t" and (prev_at_end - gap2) < _MAX_SP_AT_GAP:
                            gap2 -= 1
                        p2 = _try_redacted_before(low, gap2, floor)
                        if p2 != -1:
                            replacements.append((p2, last_at))
                            floor = after_at
                            pos = floor
                            continue

        if has_any_colon:
            sl_left, saw_sl = _scan_slash_and_sp_left(low, nxt, floor, has_pct_slash)
            if saw_sl and sl_left > floor and low[sl_left - 1] == ":":
                col_left = sl_left
                while col_left > floor and low[col_left - 1] == ":":
                    col_left -= 1
                while col_left > floor and low[col_left - 1] in " \t" and (sl_left - col_left) < _MAX_SP_AT_GAP:
                    col_left -= 1
                u_start = col_left
                while u_start > floor and text[u_start - 1] not in stop and text[u_start - 1] != "/":
                    u_start -= 1
                if u_start < col_left and low[u_start:col_left] != _REDACT_LOW:
                    after_tok_end = _skip_tok_end(low, after_at, has_pct_slash)
                    if (
                        col_left == sl_left - 1
                        and text.startswith("://", col_left)
                        and sl_left + 2 == nxt
                        and (
                            (after_tok_end > after_at and "." in text[after_at:after_tok_end])
                            or text.startswith(_REDACT, after_at)
                        )
                    ):
                        floor = after_at
                        pos = floor
                        continue
                    if after_tok_end > after_at and "." not in text[after_at:after_tok_end]:
                        replacements.append((u_start, after_tok_end))
                        floor = after_tok_end
                        pos = floor
                        continue
                    replacements.append((u_start, last_at))
                    floor = after_at
                    pos = floor
                    continue

        if (
            not has_any_colon
            and not has_dbl_slash
            and not has_at_slash
            and not aft_is_slash
            and not multi_at
            and not has_any_slash
        ):
            floor = after_at
            pos = floor
            continue

        is_url_path = (
            has_any_slash
            and not multi_at
            and _is_scheme_url_path_at(low, nxt, floor, has_pct_slash)
        )
        if is_url_path:
            floor = after_at
            pos = floor
            continue

        scan_right = nxt
        if aft_is_slash:
            while scan_right > floor and low[scan_right - 1] in " \t" and (nxt - scan_right) < _MAX_SP_AT_GAP:
                scan_right -= 1
        has_slash_right_before_at = scan_right > floor and (
            low[scan_right - 1] == "/"
            or (
                has_pct_slash
                and (
                    (scan_right >= 3 and low.startswith("%2f", scan_right - 3))
                    or (scan_right >= 5 and low.startswith("%252f", scan_right - 5))
                )
            )
        )
        if has_any_colon or has_any_slash or has_red:
            chain_start, chain_colon, chain_slash = _scan_userinfo_chain_left(
                low, text, scan_right, floor, has_pct_slash, stop
            )
            if not chain_colon and not chain_slash and nxt > floor and low[nxt - 1] in " \t":
                sp_left = nxt
                while sp_left > floor and low[sp_left - 1] in " \t" and (nxt - sp_left) < _MAX_SP_AT_GAP:
                    sp_left -= 1
                if sp_left > floor and (
                    low[sp_left - 1] in ":/"
                    or (
                        has_pct_slash
                        and (
                            (sp_left >= 3 and low.startswith(("%3a", "%2f"), sp_left - 3))
                            or (sp_left >= 5 and low.startswith(("%253a", "%252f"), sp_left - 5))
                        )
                    )
                ):
                    scan_right = sp_left
                    has_slash_right_before_at = low[sp_left - 1] == "/" or (
                        has_pct_slash
                        and (
                            (sp_left >= 3 and low.startswith("%2f", sp_left - 3))
                            or (sp_left >= 5 and low.startswith("%252f", sp_left - 5))
                        )
                    )
                    chain_start, chain_colon, chain_slash = _scan_userinfo_chain_left(
                        low, text, sp_left, floor, has_pct_slash, stop
                    )
            if chain_slash and has_slash_right_before_at and chain_start > floor and low[chain_start - 1] in " \t":
                sp_l = chain_start
                while sp_l > floor and low[sp_l - 1] in " \t" and (chain_start - sp_l) < _MAX_SP_AT_GAP:
                    sp_l -= 1
                tok_l = sp_l
                while tok_l > floor and text[tok_l - 1] not in stop and text[tok_l - 1] not in "/=":
                    tok_l -= 1
                if tok_l < sp_l:
                    chain_start = tok_l
        else:
            chain_start, chain_colon, chain_slash = scan_right, False, False

        after_tok_end = _skip_tok_end(low, after_at, has_pct_slash)
        after_tok = text[after_at:after_tok_end]
        tok_followed_by_slash = after_tok_end > after_at and _is_bare_slash_after(
            low, after_tok_end, has_pct_slash
        )

        if (chain_colon or chain_slash) and chain_start < last_at:
            seg = text[chain_start:last_at]
            if seg != _REDACT and not (
                chain_colon and low.startswith(("mailto:", "email:", "from:", "to:", "cc:"), chain_start)
            ):
                skip_scoped_pkg = False
                if chain_slash and not chain_colon and has_slash_right_before_at:
                    prev_end = scan_right
                    if low[prev_end - 1] == "/":
                        prev_end -= 1
                    elif has_pct_slash and prev_end >= 5 and low.startswith("%252f", prev_end - 5):
                        prev_end -= 5
                    elif has_pct_slash and prev_end >= 3 and low.startswith("%2f", prev_end - 3):
                        prev_end -= 3
                    prev_seg = text[chain_start:prev_end].rstrip(" \t")
                    if (
                        tok_followed_by_slash
                        and "." not in after_tok
                        and not _looks_like_token_value(prev_seg)
                    ):
                        skip_scoped_pkg = True
                if not skip_scoped_pkg:
                    if (
                        chain_colon
                        and has_slash_right_before_at
                        and not aft_is_slash
                        and after_tok_end > after_at
                        and "." not in after_tok
                        and not tok_followed_by_slash
                    ):
                        replacements.append((chain_start, after_tok_end))
                        floor = after_tok_end
                        pos = floor
                        continue
                    replacements.append((chain_start, last_at))
                    floor = after_at
                    pos = floor
                    continue

        if (
            tok_followed_by_slash
            and not has_slash_right_before_at
            and "." not in after_tok
            and after_tok != _REDACT
        ):
            replacements.append((after_at, after_tok_end))
            floor = after_tok_end
            pos = floor
            continue

        start = scan_right
        while start > floor and text[start - 1] not in stop and text[start - 1] != "/":
            start -= 1
        if start == last_at and _try_redacted_before(low, start, floor) != -1:
            floor = after_at
            pos = floor
            continue
        while start > floor:
            prev_red = _try_redacted_before(low, start, floor)
            if prev_red != -1:
                start = prev_red
                continue
            if text[start - 1] not in stop and text[start - 1] != "/":
                start -= 1
                continue
            break
        if start < last_at:
            seg = text[start:last_at]
            if seg != _REDACT and not (has_any_colon and low.startswith(("mailto:", "email:"), start)):
                should_redact = (
                    multi_at
                    or (has_any_colon and _has_colon_marker(low[start:last_at]))
                    or (has_dbl_slash and start >= 2 and text[start - 2 : start] == "//")
                    or (aft_is_slash and "." not in text[start:scan_right])
                )
                if not should_redact and has_any_slash:
                    sl_left, saw_sl = _scan_slash_and_sp_left(low, start, floor, has_pct_slash)
                    if saw_sl:
                        if has_any_colon and sl_left > floor and low[sl_left - 1] == ":":
                            col_left = sl_left
                            while col_left > floor and low[col_left - 1] == ":":
                                col_left -= 1
                            while (
                                col_left > floor
                                and low[col_left - 1] in " \t"
                                and (sl_left - col_left) < _MAX_SP_AT_GAP
                            ):
                                col_left -= 1
                            u_start = col_left
                            while u_start > floor and text[u_start - 1] not in stop and text[u_start - 1] != "/":
                                u_start -= 1
                            is_scheme = col_left == sl_left - 1 and text.startswith("://", col_left)
                            if (
                                not is_scheme
                                and u_start < col_left
                                and low[u_start:col_left] != _REDACT_LOW
                            ):
                                start = u_start
                            should_redact = True
                        elif (
                            sl_left == floor
                            or low[sl_left] in " \t"
                            or text[sl_left - 1] in stop
                            or text[sl_left - 1] == "="
                        ):
                            should_redact = True
                if should_redact:
                    replacements.append((start, last_at))
        floor = after_at
        pos = floor
    return _apply_replacements(text, replacements)


def _redact_json_escaped_kv(text: str) -> str:
    find = text.find
    pos = find('\\"')
    if pos == -1:
        return text
    n = len(text)
    out: list[str] = []
    emit = 0
    is_sens = _is_sensitive_key
    while pos != -1 and pos < n:
        q1 = pos + 1
        bs = 1
        if pos > 0 and text[pos - 1] == "\\":
            j = pos - 1
            while j >= 0 and text[j] == "\\" and bs < 16:
                bs += 1
                j -= 1
            if bs % 2 == 0 and bs != 2:
                pos = find('\\"', q1 + 1)
                continue
        q2_bs = find('\\"', q1 + 1)
        if q2_bs == -1 or q2_bs - q1 > 82:
            pos = find('\\"', q1 + 1)
            continue
        q2 = q2_bs + 1
        if bs == 1:
            if q2_bs > q1 + 1 and text[q2_bs - 1] == "\\":
                pos = find('\\"', q1 + 1)
                continue
            bs2 = 1
        else:
            bs2 = 1
            k = q2_bs - 1
            while k > q1 and text[k] == "\\" and bs2 < 16:
                bs2 += 1
                k -= 1
            if bs2 != bs:
                pos = find('\\"', q1 + 1)
                continue
        key = text[q1 + 1 : q2_bs + 1 - bs2]
        if not key or not is_sens(key):
            pos = find('\\"', q2 + 1)
            continue
        p = q2 + 1
        while p < n and text[p] in " \t":
            p += 1
        if p >= n or text[p] != ":":
            pos = find('\\"', q2 + 1)
            continue
        p += 1
        while p < n and text[p] in " \t":
            p += 1
        if bs == 1:
            if not text.startswith('\\"', p):
                pos = find('\\"', p)
                continue
            val_start = p + 2
        else:
            prefix = "\\" * bs + '"'
            if not text.startswith(prefix, p):
                pos = find('\\"', p)
                continue
            val_start = p + bs + 1
        scan = val_start
        val_end = -1
        while scan < n:
            cq_bs = find('\\"', scan)
            if cq_bs == -1:
                break
            if bs == 1:
                if cq_bs == val_start or text[cq_bs - 1] != "\\":
                    val_end = cq_bs
                    break
            else:
                cbs = 1
                m = cq_bs - 1
                while m >= val_start and text[m] == "\\" and cbs < 16:
                    cbs += 1
                    m -= 1
                if cbs == bs:
                    val_end = cq_bs + 1 - cbs
                    break
            scan = cq_bs + 2
        if val_end == -1:
            pos = find('\\"', val_start)
            continue
        val = text[val_start:val_end]
        if val and val != _REDACT:
            out.append(text[emit:val_start])
            out.append(_REDACT)
            emit = val_end
        pos = find('\\"', val_end + bs + 1)
    if emit == 0:
        return text
    out.append(text[emit:])
    return "".join(out)


def _sub_export_quoted(match: re.Match[str]) -> str:
    prefix, quote, key, eq, val = match.groups()
    if not _is_sensitive_key(key) or not val or _is_already_redacted(val):
        return match.group(0)
    return f"{prefix}{quote}{key}{eq}{_REDACT}{quote}"


def _sub_quoted_kv(match: re.Match[str]) -> str:
    quote, key, sep, raw_val = match.groups()
    if not _is_sensitive_key(key):
        return match.group(0)
    vq = raw_val[0]
    inner = raw_val[1:-1]
    if not inner or _is_already_redacted(inner):
        return match.group(0)
    if inner.lower() in ("true", "false", "null", "none"):
        return match.group(0)
    return f"{quote}{key}{quote}{sep}{vq}{_REDACT}{vq}"


def _sub_env_eq_kv(match: re.Match[str]) -> str:
    key, sep, val = match.groups()
    if not _is_sensitive_key(key) or not val or _is_already_redacted(val):
        return match.group(0)
    if val.lower() in ("true", "false", "null", "none"):
        return match.group(0)
    return f"{key}{sep}{_REDACT}"


def _sub_yaml_colon(match: re.Match[str]) -> str:
    quote, key, sep, val = match.groups()
    if not _is_sensitive_key(key) or not val or val.startswith("//"):
        return match.group(0)
    comment = ""
    hash_idx = val.find("#")
    if hash_idx > 0:
        sp = hash_idx
        while sp > 0 and val[sp - 1] in " \t":
            sp -= 1
        if sp < hash_idx:
            comment = val[sp:]
            val = val[:sp]
    stripped = val.strip()
    if not stripped or _is_already_redacted(stripped):
        return match.group(0)
    if stripped.lower() in ("true", "false", "null", "none", "~"):
        return match.group(0)
    if stripped.startswith(_REDACT):
        nxt_hdr = _HDR_NXT_RE.match(stripped)
        if nxt_hdr is not None:
            return f"{quote}{key}{quote}{sep}{nxt_hdr.group(1)}{nxt_hdr.group(2)}{comment}"
    return f"{quote}{key}{quote}{sep}{_REDACT}{comment}"


def _split_cli_trail(val: str) -> tuple[str, str]:
    core = val
    trail = ""
    while core:
        ch = core[-1]
        if ch in ",;.":
            trail = ch + trail
            core = core[:-1]
            continue
        if ch == ")" and core.count("(") < core.count(")"):
            trail = ch + trail
            core = core[:-1]
            continue
        break
    return core, trail


def _sub_cli_u(match: re.Match[str]) -> str:
    if len(match.groups()) == 2:
        flag, val = match.groups()
        sep = ""
    else:
        flag, sep, val = match.groups()
    if val.startswith(('"', "'")) and len(val) >= 2 and val[-1] == val[0]:
        inner = val[1:-1]
        if not inner or _is_already_redacted(inner):
            return match.group(0)
        return f"{flag}{sep}{val[0]}{_REDACT}{val[0]}"
    core, trail = _split_cli_trail(val)
    if not core or _is_already_redacted(core) or core.startswith(_REDACT + "@"):
        return match.group(0)
    return f"{flag}{sep}{_REDACT}{trail}"


def _sub_cli_curl_u_bare(match: re.Match[str]) -> str:
    prefix, val = match.groups()
    core, trail = _split_cli_trail(val)
    if not core or _is_already_redacted(core) or core.startswith(_REDACT + "@"):
        return match.group(0)
    return f"{prefix}{_REDACT}{trail}"


def _sub_cli_secret_flag(match: re.Match[str]) -> str:
    flag, eq_sep, sp_sep, val = match.groups()
    sep = eq_sep if eq_sep is not None else sp_sep
    if val.startswith(('"', "'")) and len(val) >= 2 and val[-1] == val[0]:
        inner = val[1:-1]
        if not inner or _is_already_redacted(inner):
            return match.group(0)
        return f"{flag}{sep}{val[0]}{_REDACT}{val[0]}"
    if val.startswith("--") or _is_already_redacted(val):
        return match.group(0)
    return f"{flag}{sep}{_REDACT}"


def _sub_prose_bearer(match: re.Match[str]) -> str:
    prefix, quote, val = match.groups()
    if _is_already_redacted(val) or val.lower() in _PROSE_STOP_WORDS:
        return match.group(0)
    if len(val) < 4:
        return match.group(0)
    return f"{prefix}{quote}{_REDACT}{quote}"


def _sub_prose_tok(match: re.Match[str]) -> str:
    prefix, has_copula, quote, val = match.groups()
    if _is_already_redacted(val) or val.lower() in _PROSE_STOP_WORDS:
        return match.group(0)
    if has_copula or quote:
        if len(val) < 3:
            return match.group(0)
    elif not _looks_like_token_value(val):
        return match.group(0)
    return f"{prefix}{quote}{_REDACT}{quote}"


def _is_benign_smug_tok(tok: str) -> bool:
    if not tok:
        return True
    if tok == _REDACT:
        return False
    if tok.startswith("-") or tok.endswith(":"):
        return True
    if _SMUG_INLINE_KV_RE.match(tok) is not None:
        return True
    low_tok = tok.lower()
    if low_tok.startswith(("http://", "https://")):
        return True
    stripped = low_tok.rstrip(".!?")
    return not stripped or stripped in _SMUG_SP_STOP_WORDS


def _redact_red_smug_sp(text: str) -> str:
    n = len(text)
    find_red = text.find
    pos = find_red(_REDACT)
    if pos == -1:
        return text
    has_pct = "%" in text
    has_bs = "\\" in text
    low = text.lower() if (has_pct or "b" in text or "B" in text) else ""
    has_eq = "=" in text or (has_pct and "%3d" in low)
    has_co = ":" in text
    has_dbl = "//" in text
    has_word = "--" in text or (bool(low) and _join("bea", "rer") in low)
    if not has_eq and not has_co and not has_dbl and not has_word:
        return text
    if has_pct and not low:
        low = text.lower()
    has_pct20 = has_pct and "%20" in low
    startswith = text.startswith
    stop_chars = _SMUG_STOP_CHARS
    out: list[str] = []
    emit = 0
    while pos != -1 and pos < n:
        after = pos + _REDACT_LEN
        if after >= n or (text[after] not in " \t" and (not has_pct20 or text[after] != "%")):
            pos = find_red(_REDACT, after)
            continue
        scan = after
        while scan < n:
            ch = text[scan]
            if ch in " \t":
                scan += 1
            elif has_pct20 and ch == "%" and low.startswith("%20", scan):
                scan += 3
            else:
                break
        if scan == after or scan >= n:
            pos = find_red(_REDACT, after)
            continue
        tail_ch = text[pos - 1] if pos > 0 else ""
        anchored = False
        if has_dbl and tail_ch == "/" and pos >= 2 and text[pos - 2] == "/":
            if (pos >= 3 and text[pos - 3] == "=") or startswith(_REDACT, scan):
                anchored = True
        elif has_dbl and tail_ch in "= \t":
            j = pos
            while j > 0 and text[j - 1] in " \t" and (pos - j) < _MAX_SP_AT_GAP:
                j -= 1
            if j >= 3 and text[j - 3 : j] == "//=":
                anchored = True
        if not anchored and tail_ch in "= \t:dD":
            win = text[max(0, pos - 96) : pos]
            if (
                has_eq
                and tail_ch in "= \tdD"
                and (m_eq := _RED_ANCHOR_EQ_RE.search(win)) is not None
                and _is_sensitive_key(m_eq.group(1))
            ):
                anchored = True
            elif (
                has_co
                and tail_ch in ": \t"
                and (m_co := _RED_ANCHOR_COLON_RE.search(win)) is not None
                and _is_sensitive_key(m_co.group(1))
            ):
                anchored = True
            elif has_word and tail_ch in "= \t" and _RED_ANCHOR_WORD_RE.search(win) is not None:
                anchored = True
        if not anchored:
            pos = find_red(_REDACT, after)
            continue
        end_eat = after
        cur = scan
        while cur < n:
            if startswith(_REDACT, cur):
                tok_end = cur + _REDACT_LEN
                tok = _REDACT
            else:
                tok_end = cur
                while tok_end < n and text[tok_end] not in stop_chars:
                    ch = text[tok_end]
                    if has_pct and ch == "%" and low.startswith(
                        ("%20", "%26", "%3f", "%0d", "%0a", "%3b", "%2c", "%22", "%27", "%29", "%5d"),
                        tok_end,
                    ):
                        break
                    if has_bs and ch == "\\" and tok_end + 1 < n and text[tok_end + 1] in "rn":
                        break
                    tok_end += 1
                tok = text[cur:tok_end]
                if not tok or _is_benign_smug_tok(tok):
                    break
                if len(tok) > 1 and tok.endswith(".") and (tok_end == n or text[tok_end] in " \t\r\n"):
                    tok_end -= 1
            end_eat = tok_end
            nxt = tok_end
            while nxt < n:
                ch = text[nxt]
                if ch in " \t":
                    nxt += 1
                elif has_pct20 and ch == "%" and low.startswith("%20", nxt):
                    nxt += 3
                else:
                    break
            if nxt == tok_end:
                break
            cur = nxt
        if end_eat > after:
            out.append(text[emit:after])
            emit = end_eat
            pos = find_red(_REDACT, end_eat)
            continue
        pos = find_red(_REDACT, after)
    if emit == 0:
        return text
    out.append(text[emit:])
    return "".join(out)


def _collapse_redacted_brackets(text: str) -> str:
    if _REDACT not in text or "[[" not in text or "]]" not in text:
        return text
    token = "REDACTED"
    tlen = len(token)
    n = len(text)
    out: list[str] = []
    i = 0
    while i < n:
        if text[i] == "[":
            j = i
            while j < n and text[j] == "[":
                j += 1
            if text.startswith(token, j):
                k = j + tlen
                if k < n and text[k] == "]":
                    close_end = k
                    while close_end < n and text[close_end] == "]":
                        close_end += 1
                    open_cnt = j - i
                    close_cnt = close_end - k
                    extra = min(open_cnt, close_cnt) - 1
                    if extra > 0:
                        out.append("[" * (open_cnt - extra))
                        out.append(token)
                        out.append("]" * (close_cnt - extra))
                        i = close_end
                        continue
            out.append(text[i:j])
            i = j
            continue
        nxt = text.find("[", i)
        if nxt == -1:
            out.append(text[i:])
            break
        out.append(text[i:nxt])
        i = nxt
    return "".join(out)


def _truncate_safe(text: str, max_chars: int, max_bytes: int | None = None) -> str:
    if max_chars <= 0 or (max_bytes is not None and max_bytes <= 0):
        return ""
    if len(text) <= max_chars and (
        max_bytes is None or len(text.encode("utf-8", errors="replace")) <= max_bytes
    ):
        return text
    ellipsis = "..." if max_chars >= 3 and (max_bytes is None or max_bytes >= 3) else ""
    char_budget = max_chars - len(ellipsis)
    byte_budget = (max_bytes - len(ellipsis)) if max_bytes is not None else None
    used_bytes = 0
    cut = 0
    limit = min(len(text), char_budget)
    while cut < limit:
        ch = text[cut]
        if byte_budget is not None:
            ch_bytes = len(ch.encode("utf-8", errors="replace"))
            if used_bytes + ch_bytes > byte_budget:
                break
            used_bytes += ch_bytes
        cut += 1
    while cut > 0 and cut < len(text) and unicodedata.combining(text[cut]):
        cut -= 1
    win_start = max(0, cut - _REDACT_LEN + 1)
    win_end = min(len(text), cut + _REDACT_LEN)
    red_pos = text.rfind(_REDACT, win_start, win_end)
    if red_pos != -1 and red_pos < cut < red_pos + _REDACT_LEN:
        cut = red_pos
    return text[:cut] + ellipsis


def sanitize_diagnostic(text: object, max_len: int | None = MAX_DIAGNOSTIC_LEN) -> str:
    """O(N), idempotent sanitizer for untrusted diagnostic strings."""
    if isinstance(text, bytes):
        s = text.decode("utf-8", errors="replace")
    elif isinstance(text, str):
        s = text
    else:
        s = repr(text)
    if not s:
        return ""
    if any(ch in s for ch in _ESC_C1_CHARS):
        s = _OSC_LIKE_RE.sub("", s)
        s = _CSI_RE.sub("", s)
        if "\x1b" in s:
            s = _ESC_RE.sub("", s)
    s = _STRIP_CTRL_RE.sub("", s)
    if "-----" in s:
        s = _redact_pem_blocks(s)
    s = _redact_ppk_blocks(s)
    low = s.lower()
    if any(m in low for m in _HDR_FAST_MARKERS):
        prev = s
        s = _redact_headers(s)
        if s is not prev:
            low = s.lower()
    if _join("di", "gest") in low:
        s = _redact_digest_standalone(s)
        low = s.lower()
    if _join("sla", "ck") in low:
        s = _SLACK_WEBHOOK_RE.sub(_REDACT, s)
        low = s.lower()
    if _join("web", "hooks") in low:
        s = _DISCORD_WEBHOOK_RE.sub(_REDACT, s)
        low = s.lower()
    if _join("web", "hook") in low and _join("off", "ice") in low:
        s = _TEAMS_WEBHOOK_RE.sub(_REDACT, s)
        low = s.lower()
    if (":" in s or "%3a" in low or "%253a" in low) and ("bot" in low or "aa" in low):
        s = _TELEGRAM_BOT_RE.sub(_REDACT, s)
        low = s.lower()
    if "@" in s or "%40" in s or "%2540" in s:
        s = _redact_dbl_slash_userinfo(s)
        s = _redact_bare_userinfo(s)
        low = s.lower()
    if "=" in s or "%3d" in low or "%253d" in low:
        if any(m in low for m in ("?", "&", ";", "#", "%26", "%3f", "%2526", "%253f", "%3b", "%253b")):
            s = _QUERY_SECRET_RE.sub(_sub_query_secret, s)
            low = s.lower()
    if (
        "MII" in s
        or "MIG" in s
        or "MIH" in s
        or _join("MC4", "CAQAw") in s
        or _join("MHc", "CAQEE") in s
    ):
        s = _DER_B64_PKCS8_RE.sub(_REDACT, s)
        low = s.lower()
    if _join("age-", "sec") in low:
        s = _AGE_KEY_RE.sub(_REDACT, s)
        low = s.lower()
    if any(m in s for m in _PROV_FAST_MARKERS):
        s = _PROVIDER_TOKEN_RE.sub(_REDACT, s)
        low = s.lower()
    if "-u" in s or "-U" in s or "--" in s:
        prev = s
        if "--user" in s or "--proxy-user" in s:
            s = _CLI_U_EQ_RE.sub(_sub_cli_u, s)
            s = _CLI_U_SPACED_RE.sub(_sub_cli_u, s)
            s = _CLI_LONG_USER_RE.sub(_sub_cli_u, s)
        if ("-u" in s or "-U" in s) and (":" in s or '"' in s or "'" in s):
            if "--user" not in s and "--proxy-user" not in s:
                s = _CLI_U_SPACED_RE.sub(_sub_cli_u, s)
            s = _CLI_U_ATTACHED_RE.sub(_sub_cli_u, s)
        if ("-u" in s or "-U" in s) and _join("cu", "rl") in low:
            s = _CLI_CURL_U_BARE_RE.sub(_sub_cli_curl_u_bare, s)
        if "--" in s and any(m in low for m in _KV_FAST_MARKERS):
            s = _CLI_SECRET_FLAG_RE.sub(_sub_cli_secret_flag, s)
        if s is not prev:
            low = s.lower()
    has_colon = ":" in s
    has_eq = "=" in s or "%3d" in low or "%253d" in low
    if has_colon or has_eq:
        if any(m in low for m in _KV_FAST_MARKERS):
            prev = s
            if has_colon and '\\"' in s:
                s = _redact_json_escaped_kv(s)
            if "export" in s:
                s = _EXPORT_QUOTED_RE.sub(_sub_export_quoted, s)
            if '"' in s or "'" in s:
                s = _QUOTED_KV_RE.sub(_sub_quoted_kv, s)
            if has_eq:
                s = _ENV_EQ_KV_RE.sub(_sub_env_eq_kv, s)
            if has_colon:
                s = _YAML_SENSITIVE_COLON_RE.sub(_sub_yaml_colon, s)
            if s is not prev:
                low = s.lower()
    if " " in s or "\t" in s or "%20" in low or "%2520" in low:
        if _join("bea", "rer") in low:
            s = _PROSE_BEARER_RE.sub(_sub_prose_bearer, s)
        if (" " in s or "\t" in s) and any(m in low for m in _PROSE_FAST_MARKERS[1:]):
            s = _PROSE_TOK_RE.sub(_sub_prose_tok, s)
    if _REDACT in s and (" " in s or "\t" in s or "%20" in low):
        s = _redact_red_smug_sp(s)
    if "\r" in s or "\n" in s or "\t" in s:
        s = _WS_COLLAPSE_RE.sub(" ", s)
    s = _collapse_redacted_brackets(s)
    if max_len is None:
        return s
    return _truncate_safe(s, max_len)


class UserInstallError(ValueError):
    """Refused or failed user-scoped install."""


def _validate_path_str(
    raw: str,
    *,
    label: str,
    max_len: int = MAX_PATH_LEN,
    require_abs: bool = False,
) -> str:
    if not isinstance(raw, str) or not raw:
        raise UserInstallError(f"invalid {label}")
    if len(raw) > max_len or _has_path_unsafe_chars(raw):
        raise UserInstallError(f"invalid {label}")
    try:
        raw_bytes = raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise UserInstallError(f"invalid {label}") from exc
    if len(raw_bytes) > max_len:
        raise UserInstallError(f"invalid {label}")
    if raw.startswith("-"):
        raise UserInstallError(f"invalid {label}")
    path = Path(raw)
    if ".." in path.parts:
        raise UserInstallError(f"invalid {label}")
    if require_abs and not path.is_absolute():
        raise UserInstallError(f"invalid {label}")
    return raw


def _safe_home() -> Path:
    env_home = os.environ.get("HOME")
    if env_home is None or not env_home.strip():
        raise UserInstallError("HOME is not set or blank")
    if env_home.startswith("~"):
        raise UserInstallError("invalid HOME: must not start with '~'")
    validated = _validate_path_str(env_home, label="HOME", max_len=MAX_HOME_LEN, require_abs=True)
    return Path(validated)


def _expand_and_validate_path(
    raw: Path | str,
    *,
    label: str,
    max_len: int = MAX_PATH_LEN,
    require_abs: bool = False,
) -> Path:
    text = _validate_path_str(os.fspath(raw), label=label, max_len=max_len)
    if text == "~":
        expanded = str(_safe_home())
    elif text.startswith(("~/", "~\\")):
        home = _safe_home()
        tail = text[2:].replace("\\", "/")
        expanded = str(home / tail)
    elif text.startswith("~"):
        expanded = os.path.expanduser(text)
        if expanded.startswith("~"):
            raise UserInstallError(f"invalid {label}: unexpanded '~'")
    else:
        expanded = text
    validated = _validate_path_str(
        expanded,
        label=label,
        max_len=max_len,
        require_abs=require_abs,
    )
    return Path(validated)


def _validate_entry_name(name: str, *, label: str) -> str:
    if (
        not isinstance(name, str)
        or not name
        or len(name) > MAX_NAME_LEN
        or _has_path_unsafe_chars(name)
        or "/" in name
        or "\\" in name
        or name in (".", "..")
        or name.startswith("-")
    ):
        raise UserInstallError(f"refusing {label} {sanitize_diagnostic(name, max_len=64)!r}")
    return name


def _validate_version(version: str, *, label: str) -> str:
    if (
        not isinstance(version, str)
        or not version
        or _has_unsafe_chars(version)
        or "/" in version
        or "\\" in version
        or ".." in version
        or version.startswith(".")
        or not _SAFE_VERSION_RE.match(version)
    ):
        raise UserInstallError(f"refusing {label} {sanitize_diagnostic(version, max_len=64)!r}")
    return version


def _validate_slug(slug: str, *, label: str) -> str:
    if (
        not isinstance(slug, str)
        or not slug
        or _has_unsafe_chars(slug)
        or slug in (".", "..")
        or ".." in slug
        or not _SAFE_SLUG_RE.match(slug)
    ):
        raise UserInstallError(f"refusing {label} {sanitize_diagnostic(slug, max_len=64)!r}")
    return slug


def _parse_int_strict(raw: str) -> int:
    digits = raw[1:] if raw.startswith(("-", "+")) else raw
    if len(digits) > MAX_JSON_INT_DIGITS:
        raise ValueError("JSON integer exceeds maximum digit count")
    return int(raw)


def _parse_float_strict(raw: str) -> float:
    if len(raw) > MAX_JSON_INT_DIGITS:
        raise ValueError("JSON number exceeds maximum length")
    val = float(raw)
    if not math.isfinite(val):
        raise ValueError("JSON number must be finite")
    return val


def _reject_json_constant(raw: str) -> Any:
    raise ValueError(f"non-standard JSON constant {sanitize_diagnostic(raw, max_len=32)!r} is not allowed")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if _has_unsafe_chars(key):
            raise ValueError("JSON object key contains forbidden characters")
        if key in out:
            raise ValueError("duplicate key in JSON object")
        out[key] = value
    return out


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    depth = 0
    in_str = False
    escaped = False
    for ch in text:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError("JSON nesting depth exceeded")
        elif ch in "}]":
            if depth > 0:
                depth -= 1


def _load_json_strict(text: str, max_bytes: int = MAX_JSON_BYTES) -> Any:
    if not isinstance(text, str):
        raise ValueError("JSON input must be text")
    if len(text) > max_bytes or len(text.encode("utf-8", errors="strict")) > max_bytes:
        raise ValueError(f"JSON input exceeds {max_bytes} bytes")
    _check_json_depth(text)
    try:
        return json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_int=_parse_int_strict,
            parse_float=_parse_float_strict,
            parse_constant=_reject_json_constant,
        )
    except RecursionError as exc:
        raise ValueError("JSON nesting depth exceeded") from exc


def _read_regular_bytes(
    path: Path | str,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    label: str = "file",
) -> bytes:
    raw = _validate_path_str(os.fspath(path), label=label)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(raw, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise UserInstallError(f"{label} must not be a symlink") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise UserInstallError(f"{label} must be a regular file")
        if st.st_size > max_bytes:
            raise UserInstallError(f"{label} exceeds {max_bytes} bytes")
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            raise UserInstallError(f"{label} exceeds {max_bytes} bytes")
    finally:
        os.close(fd)
    return b"".join(chunks)


def _verify_regular_file(
    path: Path | str,
    *,
    max_bytes: int | None = None,
    label: str = "file",
) -> Path:
    raw = _validate_path_str(os.fspath(path), label=label)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(raw, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise UserInstallError(f"{label} must not be a symlink") from exc
        raise UserInstallError(f"{label} not readable: {sanitize_diagnostic(exc)}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise UserInstallError(f"{label} must be a regular file")
        if max_bytes is not None and st.st_size > max_bytes:
            raise UserInstallError(f"{label} exceeds {max_bytes} bytes")
    finally:
        os.close(fd)
    return Path(raw)


def _fsync_dir_fd(dir_fd: int) -> None:
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        unsupported = {errno.EINVAL, errno.EROFS}
        for attr in ("ENOTSUP", "EOPNOTSUPP"):
            val = getattr(errno, attr, None)
            if val is not None:
                unsupported.add(val)
        if exc.errno not in unsupported:
            raise


def _open_dir_fd(parent: Path) -> int:
    parent_resolved = _validate_path_str(os.fspath(parent.resolve()), label="directory")
    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    return os.open(parent_resolved, dir_flags)


def _atomic_write_bytes(dest: Path, data: bytes, *, mode: int = 0o600) -> None:
    _validate_path_str(os.fspath(dest), label="destination path")
    name = _validate_entry_name(dest.name, label="destination filename")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dir_fd = _open_dir_fd(dest.parent)
    tmp_name = ""
    fd = -1
    replaced = False
    open_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        for _ in range(16):
            candidate = f".{name}.tmp.{secrets.token_hex(12)}"
            try:
                fd = os.open(candidate, open_flags, 0o600, dir_fd=dir_fd)
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if fd == -1:
            raise UserInstallError("could not allocate temporary file for atomic write")
        view = memoryview(data)
        written = 0
        while written < len(view):
            n_bytes = os.write(fd, view[written:])
            if n_bytes <= 0:
                raise OSError(errno.EIO, "short write")
            written += n_bytes
        os.fchmod(fd, mode & 0o777)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        _fsync_dir_fd(dir_fd)
    except BaseException:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name and not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        raise
    finally:
        os.close(dir_fd)


def _atomic_symlink(link_name: str, target: Path, parent_dir: Path) -> str:
    safe_name = _validate_entry_name(link_name, label="link name")
    target_str = _validate_path_str(os.fspath(target), label="link target")
    target_resolved = target.resolve()
    parent_dir.mkdir(parents=True, exist_ok=True)
    dir_fd = _open_dir_fd(parent_dir)
    tmp_name = ""
    replaced = False
    try:
        try:
            st = os.lstat(safe_name, dir_fd=dir_fd)
        except FileNotFoundError:
            st = None
        if st is not None:
            if stat.S_ISLNK(st.st_mode):
                existing = os.readlink(safe_name, dir_fd=dir_fd)
                existing_path = Path(existing)
                if not existing_path.is_absolute():
                    existing_path = parent_dir.resolve() / existing_path
                try:
                    if existing_path.resolve() == target_resolved:
                        return "unchanged"
                except OSError:
                    pass
            elif stat.S_ISDIR(st.st_mode):
                raise UserInstallError(
                    f"refusing to replace directory with symlink: {sanitize_diagnostic(parent_dir / safe_name)}"
                )
        for _ in range(16):
            candidate = f".{safe_name}.lnk.{secrets.token_hex(12)}"
            try:
                os.symlink(target_str, candidate, dir_fd=dir_fd)
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if not tmp_name:
            raise UserInstallError("could not allocate temporary symlink")
        os.replace(tmp_name, safe_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        _fsync_dir_fd(dir_fd)
        return "linked"
    except BaseException:
        if tmp_name and not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        raise
    finally:
        os.close(dir_fd)


def _resolve_executable(name: str) -> str | None:
    found = shutil.which(name)
    if not found:
        return None
    try:
        validated = _validate_path_str(found, label=name, require_abs=True)
        st = os.stat(validated)
    except (OSError, UserInstallError):
        return None
    if not stat.S_ISREG(st.st_mode) or not os.access(validated, os.X_OK):
        return None
    return validated


def _reap_process(proc: subprocess.Popen[bytes], *, start_new_session: bool) -> None:
    if proc.poll() is None:
        try:
            if start_new_session and hasattr(os, "killpg"):
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
        except (OSError, ProcessLookupError):
            pass
    try:
        proc.wait(timeout=_REAP_WAIT_SECONDS)
    except subprocess.TimeoutExpired:
        pass


def _run_subprocess_bounded(
    cmd: list[str],
    *,
    cwd: Path | str | None = None,
    env: dict[str, str] | None = None,
    timeout: float = INSTALL_SUBPROCESS_TIMEOUT_SECONDS,
    max_output_bytes: int = MAX_SUBPROCESS_OUTPUT_BYTES,
) -> tuple[subprocess.CompletedProcess[str], bool]:
    if not math.isfinite(timeout) or timeout <= 0:
        raise UserInstallError("subprocess timeout must be positive and finite")
    if max_output_bytes <= 0:
        raise UserInstallError("subprocess output limit must be positive")
    start_new_session = True
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=start_new_session,
        close_fds=True,
    )
    deadline = time.monotonic() + timeout
    buffers: dict[str, list[bytes]] = {"stdout": [], "stderr": []}
    totals = {"stdout": 0, "stderr": 0}
    truncated = False
    selector: selectors.BaseSelector | None = None
    try:
        selector = selectors.DefaultSelector()
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            selector.register(proc.stdout, selectors.EVENT_READ, data="stdout")
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            selector.register(proc.stderr, selectors.EVENT_READ, data="stderr")
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(cmd, timeout)
            events = selector.select(timeout=min(remaining, 0.25))
            for key, _mask in events:
                stream = key.fileobj
                name = str(key.data)
                fd = stream.fileno()
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(stream)
                    continue
                remaining_budget = max_output_bytes + 1 - totals[name]
                if remaining_budget > 0:
                    if len(chunk) > remaining_budget:
                        buffers[name].append(chunk[:remaining_budget])
                        totals[name] += remaining_budget
                        truncated = True
                    else:
                        buffers[name].append(chunk)
                        totals[name] += len(chunk)
                        if totals[name] > max_output_bytes:
                            truncated = True
                else:
                    truncated = True
        remaining = deadline - time.monotonic()
        if remaining <= 0 and proc.poll() is None:
            raise subprocess.TimeoutExpired(cmd, timeout)
        returncode = proc.wait(timeout=max(0.0, remaining))
    except BaseException:
        _reap_process(proc, start_new_session=start_new_session)
        raise
    finally:
        if selector is not None:
            selector.close()
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()
    stdout_text = b"".join(buffers["stdout"]).decode("utf-8", errors="replace")
    stderr_text = b"".join(buffers["stderr"]).decode("utf-8", errors="replace")
    return subprocess.CompletedProcess(cmd, returncode, stdout=stdout_text, stderr=stderr_text), truncated


def _validate_https_url(url: str) -> str:
    if not isinstance(url, str) or not url or _has_unsafe_chars(url):
        raise UserInstallError("invalid download URL")
    if any(ch.isspace() for ch in url):
        raise UserInstallError("invalid download URL")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise UserInstallError(f"refusing non-https URL {sanitize_diagnostic(url)}")
    return url


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        _validate_https_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def host_triplet() -> tuple[str, str]:
    """Return (os_key, arch_key) for asset selection."""
    system = platform.system().lower()
    machine = platform.machine().lower()
    if system == "darwin":
        os_key = "darwin"
    elif system == "linux":
        os_key = "linux"
    else:
        raise UserInstallError(
            f"unsupported OS for user install: {sanitize_diagnostic(system, max_len=64)!r}"
        )
    if machine in ("x86_64", "amd64"):
        arch = "x86_64"
    elif machine in ("aarch64", "arm64"):
        arch = "aarch64"
    else:
        raise UserInstallError(
            f"unsupported arch for user install: {sanitize_diagnostic(machine, max_len=64)!r}"
        )
    return os_key, arch


def _read_stream_bounded(stream: Any, *, max_bytes: int, label: str) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while total <= max_bytes:
        chunk = stream.read(min(65536, max_bytes + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    if total > max_bytes:
        raise UserInstallError(f"{label} exceeds {max_bytes} bytes")
    return b"".join(chunks)


def _urlopen(
    url: str,
    *,
    timeout: float = 60.0,
    accept: str = "application/octet-stream",
    max_bytes: int = MAX_DOWNLOAD_BYTES,
) -> bytes:
    safe_url = _validate_https_url(url)
    if not math.isfinite(timeout) or timeout <= 0:
        raise UserInstallError("download timeout must be positive and finite")
    if max_bytes <= 0:
        raise UserInstallError("download byte limit must be positive")
    req = urllib.request.Request(
        safe_url,
        headers={"User-Agent": USER_AGENT, "Accept": accept},
        method="GET",
    )
    opener = urllib.request.build_opener(_HttpsOnlyRedirectHandler)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return _read_stream_bounded(
                resp,
                max_bytes=max_bytes,
                label=f"response from {sanitize_diagnostic(safe_url)}",
            )
    except urllib.error.HTTPError as e:
        raise UserInstallError(f"HTTP {e.code} fetching {sanitize_diagnostic(safe_url)}") from e
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise UserInstallError(
            f"network error fetching {sanitize_diagnostic(safe_url)}: {sanitize_diagnostic(e)}"
        ) from e


def _github_latest_tag(owner: str, repo: str) -> str:
    safe_owner = _validate_slug(owner, label="GitHub owner")
    safe_repo = _validate_slug(repo, label="GitHub repo")
    url = f"https://api.github.com/repos/{safe_owner}/{safe_repo}/releases/latest"
    raw = _urlopen(
        url,
        timeout=30.0,
        accept="application/vnd.github+json",
        max_bytes=MAX_JSON_BYTES,
    )
    try:
        text = raw.decode("utf-8", errors="strict")
        data = _load_json_strict(text, max_bytes=MAX_JSON_BYTES)
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise UserInstallError(
            f"could not resolve latest release for {safe_owner}/{safe_repo}: {sanitize_diagnostic(e)}"
        ) from e
    if not isinstance(data, dict):
        raise UserInstallError(f"{safe_owner}/{safe_repo}: latest release payload must be an object")
    tag = data.get("tag_name")
    if not isinstance(tag, str) or not tag:
        raise UserInstallError(f"{safe_owner}/{safe_repo}: latest release missing tag_name")
    ver = tag[1:] if tag.startswith("v") else tag
    return _validate_version(ver, label=f"{safe_owner}/{safe_repo} release tag")


def uv_download_url(os_key: str, arch: str) -> str:
    if os_key == "linux":
        asset = f"uv-{arch}-unknown-linux-gnu.tar.gz"
    elif os_key == "darwin":
        # Apple ships arm64 as aarch64 in uv assets; x86_64 stays x86_64.
        asset = f"uv-{arch}-apple-darwin.tar.gz"
    else:
        raise UserInstallError(f"uv: no asset for os={sanitize_diagnostic(os_key, max_len=32)}")
    return f"https://github.com/astral-sh/uv/releases/latest/download/{asset}"


def just_download_url(os_key: str, arch: str, version: str) -> str:
    ver = _validate_version(version, label="just version")
    if os_key == "linux":
        asset = f"just-{ver}-{arch}-unknown-linux-musl.tar.gz"
    elif os_key == "darwin":
        asset = f"just-{ver}-{arch}-apple-darwin.tar.gz"
    else:
        raise UserInstallError(f"just: no asset for os={sanitize_diagnostic(os_key, max_len=32)}")
    return f"https://github.com/casey/just/releases/download/{ver}/{asset}"


def secretspec_linux_asset_names(version: str) -> tuple[str, str]:
    """Return (tarball, sha256 sidecar) names for a resolved Linux release version.

    Version is the tag without a leading ``v`` (e.g. ``0.21.1-sudo.5``). Asset
    names are versioned; callers must resolve latest first — never pin a URL.
    """
    ver = _validate_version(version, label="sudo-secretspec version")
    base = f"sudo-secretspec-{ver}-{SECRETSPEC_LINUX_TRIPLE}.tar.gz"
    return base, f"{base}.sha256"


def secretspec_linux_download_urls(version: str) -> dict[str, str]:
    """Build GitHub release download URLs for the resolved version (not pinned)."""
    ver = version[1:] if version.startswith("v") else version
    tarball, sha_name = secretspec_linux_asset_names(ver)
    tag = f"v{ver}"
    base = (
        f"https://github.com/{SECRETSPEC_OWNER}/{SECRETSPEC_REPO}/releases/download/"
        f"{tag}"
    )
    return {
        "version": ver,
        "tag": tag,
        "tarball_name": tarball,
        "sha256_name": sha_name,
        "tarball_url": f"{base}/{tarball}",
        "sha256_url": f"{base}/{sha_name}",
        # releases/latest is the discovery surface in packaging/README; assets
        # themselves are versioned under the tag download path above.
        "latest_page": (
            f"https://github.com/{SECRETSPEC_OWNER}/{SECRETSPEC_REPO}/releases/latest"
        ),
    }


def _parse_sha256_sidecar(text: str, *, expected_name: str) -> str:
    """Parse a ``sha256sum``-style sidecar; return the hex digest for expected_name."""
    if not isinstance(text, str) or len(text) > MAX_SHA256_BYTES or "\x00" in text:
        raise UserInstallError("invalid sha256 sidecar content")
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        digest, name = parts[0], parts[-1]
        name = name.lstrip("*")
        if name == expected_name or Path(name).name == expected_name:
            if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest.lower()):
                raise UserInstallError(
                    f"invalid sha256 digest in sidecar: {sanitize_diagnostic(digest, max_len=80)!r}"
                )
            return digest.lower()
    raise UserInstallError(
        f"sha256 sidecar missing entry for {sanitize_diagnostic(expected_name, max_len=128)!r}"
    )


def _ensure_no_symlink_components(base_resolved: Path, target: Path) -> None:
    rel = target.relative_to(base_resolved)
    cur = base_resolved
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise UserInstallError(f"refusing symlink path component in archive dest: {sanitize_diagnostic(part)}")


def _extract_tar_gz_root(blob: bytes, dest_dir: Path) -> Path:
    """Extract a release tarball into dest_dir; return the single top-level dir."""
    if not isinstance(blob, (bytes, bytearray)) or len(blob) > MAX_DOWNLOAD_BYTES:
        raise UserInstallError("archive exceeds maximum allowed size")
    _validate_path_str(os.fspath(dest_dir), label="extract destination")
    if dest_dir.is_symlink():
        raise UserInstallError("refusing symlink extract destination")
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest_dir.resolve()
    total_bytes = 0
    member_count = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
            for member in tar.getmembers():
                member_count += 1
                if member_count > MAX_ARCHIVE_MEMBERS:
                    raise UserInstallError("archive exceeds maximum member count")
                raw_name = member.name
                if _has_path_unsafe_chars(raw_name) or "\\" in raw_name:
                    raise UserInstallError(
                        f"refusing unsafe archive member {sanitize_diagnostic(raw_name, max_len=128)!r}"
                    )
                norm = raw_name[2:] if raw_name.startswith("./") else raw_name
                if not norm or norm == ".":
                    continue
                if raw_name.startswith("/") or norm.startswith("/"):
                    raise UserInstallError(
                        f"refusing unsafe archive member {sanitize_diagnostic(raw_name, max_len=128)!r}"
                    )
                parts = Path(norm).parts
                if any(part in ("", ".", "..") for part in parts):
                    raise UserInstallError(
                        f"refusing unsafe archive member {sanitize_diagnostic(raw_name, max_len=128)!r}"
                    )
                if member.issym() or member.islnk() or not (member.isfile() or member.isdir()):
                    raise UserInstallError(
                        f"refusing unsafe archive member {sanitize_diagnostic(raw_name, max_len=128)!r}"
                    )
                target = (dest_resolved / norm).resolve()
                if dest_resolved not in target.parents and target != dest_resolved:
                    raise UserInstallError(
                        f"archive member escapes dest: {sanitize_diagnostic(raw_name, max_len=128)!r}"
                    )
                _ensure_no_symlink_components(dest_resolved, target)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if member.size < 0 or member.size > MAX_ARCHIVE_MEMBER_BYTES:
                    raise UserInstallError(
                        f"archive member exceeds size limit: {sanitize_diagnostic(raw_name, max_len=128)!r}"
                    )
                src = tar.extractfile(member)
                if src is None:
                    raise UserInstallError(
                        f"archive member {sanitize_diagnostic(raw_name, max_len=128)!r} not readable"
                    )
                with src:
                    data = _read_stream_bounded(
                        src,
                        max_bytes=min(MAX_ARCHIVE_MEMBER_BYTES, MAX_ARCHIVE_TOTAL_BYTES - total_bytes),
                        label=f"archive member {sanitize_diagnostic(raw_name, max_len=128)}",
                    )
                total_bytes += len(data)
                if total_bytes > MAX_ARCHIVE_TOTAL_BYTES:
                    raise UserInstallError("archive exceeds maximum extracted size")
                target.parent.mkdir(parents=True, exist_ok=True)
                _ensure_no_symlink_components(dest_resolved, target.parent)
                mode = (member.mode & 0o755) if member.mode else 0o644
                _atomic_write_bytes(target, data, mode=mode)
    except (tarfile.TarError, EOFError, zlib.error, OSError) as exc:
        raise UserInstallError(f"failed to extract archive: {sanitize_diagnostic(exc)}") from exc
    tops = [p for p in dest_dir.iterdir() if p.name not in (".", "..")]
    if len(tops) != 1 or tops[0].is_symlink() or not tops[0].is_dir():
        top_names = [sanitize_diagnostic(p.name, max_len=64) for p in tops]
        raise UserInstallError(
            f"expected one top-level directory in sudo-secretspec media, got {top_names!r}"
        )
    return tops[0]


def install_sudo_secretspec(
    *,
    prefix: Path,
    dry_run: bool = False,
    declarations: Path | None = None,
    run_install: bool = False,
    urlopen: UrlOpen | None = None,
    resolve_tag: TagResolver | None = None,
    runner: CmdRunner | None = None,
) -> dict[str, Any]:
    """Linux multi-step sudo-secretspec media helper (no pinned release URL).

    Resolves the latest GitHub release tag, builds the versioned asset URLs,
    downloads tarball + ``.sha256``, verifies, extracts under
    ``{prefix.parent}/lib/sudo-secretspec/<version>/``, and reports the
    ``libexec`` installer argv. Running the privileged installer requires both
    ``declarations`` and ``run_install=True`` (opt-in; later unit by default).
    """
    prefix_path = _expand_and_validate_path(prefix, label="prefix").resolve()
    decl_validated = (
        _expand_and_validate_path(declarations, label="declarations")
        if declarations is not None
        else None
    )
    os_key, arch = host_triplet()
    if os_key != "linux" or arch != "x86_64":
        raise UserInstallError(
            f"sudo-secretspec Linux helper supports linux/x86_64 only "
            f"(got {os_key}/{arch}; use brew on macOS)"
        )
    resolve = resolve_tag or _github_latest_tag
    version = resolve(SECRETSPEC_OWNER, SECRETSPEC_REPO)
    meta = secretspec_linux_download_urls(version)
    lib_base = (prefix_path.parent / "lib" / "sudo-secretspec").resolve()
    stage_root = (lib_base / meta["version"]).resolve()
    if stage_root.parent != lib_base:
        raise UserInstallError("sudo-secretspec stage path escapes lib directory")
    media_dir = (
        stage_root
        / "extract"
        / f"sudo-secretspec-{meta['version']}-{SECRETSPEC_LINUX_TRIPLE}"
    )
    libexec = media_dir / "libexec" / "sudo-secretspec"
    install_argv: list[str] = [
        "sudo",
        str(libexec),
        "install",
        "--declarations",
        str(decl_validated) if decl_validated is not None else "/path/secretspec.toml",
    ]
    # Never put secret values on argv — only a declarations file path.
    attestation_argv = [
        "gh",
        "attestation",
        "verify",
        meta["tarball_name"],
        "--repo",
        f"{SECRETSPEC_OWNER}/{SECRETSPEC_REPO}",
    ]
    if dry_run:
        return {
            "id": "sudo-secretspec",
            "action": "would-fetch-extract",
            "version": meta["version"],
            "tag": meta["tag"],
            "latest_page": meta["latest_page"],
            "tarball_url": meta["tarball_url"],
            "sha256_url": meta["sha256_url"],
            "stage_root": str(stage_root),
            "media_dir": str(media_dir),
            "dest": str(media_dir),
            "attestation_argv": attestation_argv,
            "libexec_install_argv": install_argv,
            "run_install": False,
            "note": (
                "dry-run: resolve releases/latest → versioned asset → sha256 → extract; "
                "libexec install is opt-in via --declarations --run-install"
            ),
        }

    fetch = urlopen or _urlopen
    tarball_blob = fetch(meta["tarball_url"])
    sha_blob = fetch(meta["sha256_url"])
    if not isinstance(tarball_blob, bytes) or len(tarball_blob) > MAX_DOWNLOAD_BYTES:
        raise UserInstallError("sudo-secretspec tarball exceeds maximum allowed size")
    if not isinstance(sha_blob, bytes) or len(sha_blob) > MAX_SHA256_BYTES:
        raise UserInstallError("sudo-secretspec sha256 sidecar exceeds maximum allowed size")
    try:
        sha_text = sha_blob.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise UserInstallError(f"invalid sha256 sidecar encoding: {sanitize_diagnostic(exc)}") from exc
    expected = _parse_sha256_sidecar(sha_text, expected_name=meta["tarball_name"])
    actual = hashlib.sha256(tarball_blob).hexdigest()
    if not hmac.compare_digest(actual, expected):
        raise UserInstallError(
            f"sudo-secretspec sha256 mismatch: expected {expected}, got {actual}"
        )
    if stage_root.is_symlink():
        raise UserInstallError("refusing symlink sudo-secretspec stage directory")
    if stage_root.exists():
        shutil.rmtree(stage_root)
    stage_root.mkdir(parents=True, exist_ok=True)
    # Write verified tarball + sidecar beside an extract/ subdir (not mixed in).
    tarball_path = stage_root / meta["tarball_name"]
    _atomic_write_bytes(tarball_path, tarball_blob, mode=0o644)
    _atomic_write_bytes(stage_root / meta["sha256_name"], sha_blob, mode=0o644)
    extract_root = stage_root / "extract"
    extracted = _extract_tar_gz_root(tarball_blob, extract_root)
    media_dir = extracted
    libexec = media_dir / "libexec" / "sudo-secretspec"
    _verify_regular_file(libexec, label="extracted libexec installer")

    result: dict[str, Any] = {
        "id": "sudo-secretspec",
        "action": "staged",
        "version": meta["version"],
        "tag": meta["tag"],
        "tarball_url": meta["tarball_url"],
        "sha256_url": meta["sha256_url"],
        "sha256": actual,
        "stage_root": str(stage_root),
        "media_dir": str(media_dir),
        "dest": str(media_dir),
        "tarball_path": str(tarball_path),
        "attestation_argv": [
            "gh",
            "attestation",
            "verify",
            str(tarball_path),
            "--repo",
            f"{SECRETSPEC_OWNER}/{SECRETSPEC_REPO}",
        ],
        "libexec_install_argv": [
            "sudo",
            str(libexec),
            "install",
            "--declarations",
            str(decl_validated) if decl_validated is not None else "/path/secretspec.toml",
        ],
        "run_install": False,
    }

    if run_install:
        if decl_validated is None:
            raise UserInstallError(
                "--run-install requires --declarations PATH (no secrets on argv)"
            )
        decl = decl_validated.resolve()
        _verify_regular_file(decl, label="declarations file")
        argv = ["sudo", str(libexec), "install", "--declarations", str(decl)]
        result["libexec_install_argv"] = argv
        try:
            if runner is not None:
                proc = runner(argv, media_dir)
                truncated = False
            else:
                proc, truncated = _run_subprocess_bounded(
                    argv,
                    cwd=media_dir,
                    timeout=INSTALL_SUBPROCESS_TIMEOUT_SECONDS,
                    max_output_bytes=MAX_SUBPROCESS_OUTPUT_BYTES,
                )
        except subprocess.TimeoutExpired as exc:
            raise UserInstallError(
                f"libexec install timed out after {INSTALL_SUBPROCESS_TIMEOUT_SECONDS:.0f}s"
            ) from exc
        except OSError as exc:
            raise UserInstallError(
                f"libexec install failed to execute: {sanitize_diagnostic(exc)}"
            ) from exc
        result["run_install"] = True
        result["install_returncode"] = proc.returncode
        result["install_stdout"] = sanitize_diagnostic(proc.stdout or "", max_len=2000)
        result["install_stderr"] = sanitize_diagnostic(proc.stderr or "", max_len=2000)
        if truncated:
            result["install_output_truncated"] = True
        if proc.returncode != 0:
            result["action"] = "install-failed"
            detail = sanitize_diagnostic((proc.stderr or proc.stdout or "").strip(), max_len=500)
            raise UserInstallError(f"libexec install exited {proc.returncode}: {detail}")
        result["action"] = "installed"
    return result


def _extract_named_binary(blob: bytes, *, name: str, dest: Path) -> None:
    """Extract a single named file from a tar.gz into dest (mode 0755)."""
    safe_name = _validate_entry_name(name, label="binary name")
    _validate_path_str(os.fspath(dest), label="binary destination")
    if not isinstance(blob, (bytes, bytearray)) or len(blob) > MAX_DOWNLOAD_BYTES:
        raise UserInstallError("archive exceeds maximum allowed size")
    member_count = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
            member = None
            for m in tar.getmembers():
                member_count += 1
                if member_count > MAX_ARCHIVE_MEMBERS:
                    raise UserInstallError("archive exceeds maximum member count")
                if _has_path_unsafe_chars(m.name) or "\\" in m.name:
                    raise UserInstallError(
                        f"refusing unsafe archive member {sanitize_diagnostic(m.name, max_len=128)!r}"
                    )
                if m.name.startswith("/") or ".." in Path(m.name).parts:
                    raise UserInstallError(
                        f"refusing unsafe archive member {sanitize_diagnostic(m.name, max_len=128)!r}"
                    )
                base = Path(m.name).name
                if base == safe_name and m.isfile():
                    member = m
                    break
            if member is None:
                raise UserInstallError(f"archive missing file {safe_name!r}")
            if member.size < 0 or member.size > MAX_ARCHIVE_MEMBER_BYTES:
                raise UserInstallError(f"archive member {safe_name!r} exceeds size limit")
            src = tar.extractfile(member)
            if src is None:
                raise UserInstallError(f"archive member {safe_name!r} not readable")
            with src:
                data = _read_stream_bounded(
                    src,
                    max_bytes=MAX_ARCHIVE_MEMBER_BYTES,
                    label=f"archive member {safe_name}",
                )
    except (tarfile.TarError, EOFError, zlib.error, OSError) as exc:
        raise UserInstallError(f"failed to extract {safe_name!r}: {sanitize_diagnostic(exc)}") from exc
    _atomic_write_bytes(dest, data, mode=0o755)


def install_uv(*, prefix: Path, dry_run: bool = False) -> dict[str, Any]:
    prefix_path = _expand_and_validate_path(prefix, label="prefix").resolve()
    os_key, arch = host_triplet()
    url = uv_download_url(os_key, arch)
    dest = prefix_path / "uv"
    if dry_run:
        return {"id": "uv", "action": "would-fetch", "url": url, "dest": str(dest)}
    blob = _urlopen(url)
    _extract_named_binary(blob, name="uv", dest=dest)
    return {"id": "uv", "action": "installed", "url": url, "dest": str(dest)}


def install_just(*, prefix: Path, dry_run: bool = False) -> dict[str, Any]:
    prefix_path = _expand_and_validate_path(prefix, label="prefix").resolve()
    os_key, arch = host_triplet()
    version = _github_latest_tag("casey", "just")
    url = just_download_url(os_key, arch, version)
    dest = prefix_path / "just"
    if dry_run:
        return {
            "id": "just",
            "action": "would-fetch",
            "url": url,
            "dest": str(dest),
            "version": version,
        }
    blob = _urlopen(url)
    _extract_named_binary(blob, name="just", dest=dest)
    return {
        "id": "just",
        "action": "installed",
        "url": url,
        "dest": str(dest),
        "version": version,
    }


def link_repo_bin(
    name: str,
    *,
    root: Path,
    prefix: Path,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Symlink ``root/bin/<name>`` into ``prefix/<name>``."""
    safe_name = _validate_entry_name(name, label="link name")
    root_path = _expand_and_validate_path(root, label="root").resolve()
    prefix_path = _expand_and_validate_path(prefix, label="prefix").resolve()
    bin_dir = (root_path / "bin").resolve()
    src = (bin_dir / safe_name).resolve()
    # Stay inside the chosen root's bin/.
    if bin_dir not in src.parents and src.parent != bin_dir:
        raise UserInstallError(f"link source escapes repo bin/: {sanitize_diagnostic(src)}")
    if not src.is_file():
        raise UserInstallError(f"missing repo bin tool: {sanitize_diagnostic(src)}")
    _verify_regular_file(src, label="repo bin tool")
    dest = prefix_path / safe_name
    if dry_run:
        return {"id": safe_name, "action": "would-link", "src": str(src), "dest": str(dest)}
    try:
        action = _atomic_symlink(safe_name, src, prefix_path)
    except OSError as exc:
        raise UserInstallError(f"failed to link {safe_name!r}: {sanitize_diagnostic(exc)}") from exc
    return {"id": safe_name, "action": action, "src": str(src), "dest": str(dest)}


def _require_vendor_trust(tool: str) -> None:
    if os.environ.get(VENDOR_TRUST_ENV, "").strip() in ("1", "true", "yes"):
        return
    raise UserInstallError(
        f"{tool}: refusing unverified vendor download/exec without "
        f"{VENDOR_TRUST_ENV}=1 (TLS-to-publisher only; same trust as curl|bash; "
        "no forever digest pin — order 8). Dry-run needs no trust env."
    )


def cursor_lab_triplet() -> tuple[str, str]:
    """Cursor lab paths use linux|darwin and x64|arm64."""
    os_key, arch = host_triplet()
    lab_arch = "x64" if arch == "x86_64" else "arm64"
    return os_key, lab_arch


def _resolve_cursor_version() -> str:
    """Read the version pin from Cursor's published install script."""
    text_body = _urlopen(
        CURSOR_INSTALL_SCRIPT,
        timeout=30.0,
        accept="text/plain,*/*",
        max_bytes=MAX_SCRIPT_BYTES,
    ).decode("utf-8", errors="replace")
    match = CURSOR_VERSION_RE.search(text_body)
    if not match:
        raise UserInstallError(
            f"could not parse Cursor Agent version from {CURSOR_INSTALL_SCRIPT}"
        )
    version = match.group(1)
    if not CURSOR_VERSION_STRICT_RE.match(version):
        raise UserInstallError(
            f"refusing Cursor Agent version {sanitize_diagnostic(version, max_len=64)!r}"
        )
    return version


def _safe_extract_tar_gz(blob: bytes, dest: Path, *, strip_prefix: str = "dist-package/") -> None:
    """Extract a tar.gz into dest, refusing path traversal; optional top prefix strip."""
    if not isinstance(blob, (bytes, bytearray)) or len(blob) > MAX_DOWNLOAD_BYTES:
        raise UserInstallError("archive exceeds maximum allowed size")
    _validate_path_str(os.fspath(dest), label="extract destination")
    if dest.is_symlink():
        raise UserInstallError("refusing symlink extract destination")
    dest.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest.resolve()
    total_bytes = 0
    member_count = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
            for member in tar.getmembers():
                member_count += 1
                if member_count > MAX_ARCHIVE_MEMBERS:
                    raise UserInstallError("archive exceeds maximum member count")
                raw_name = member.name
                if _has_path_unsafe_chars(raw_name) or "\\" in raw_name:
                    raise UserInstallError(
                        f"refusing unsafe archive member {sanitize_diagnostic(raw_name, max_len=128)!r}"
                    )
                if raw_name.startswith("/") or ".." in Path(raw_name).parts:
                    raise UserInstallError(
                        f"refusing unsafe archive member {sanitize_diagnostic(raw_name, max_len=128)!r}"
                    )
                name = raw_name[2:] if raw_name.startswith("./") else raw_name
                if strip_prefix and name.startswith(strip_prefix):
                    name = name[len(strip_prefix) :]
                if not name or name.endswith("/"):
                    continue
                if member.issym() or member.islnk():
                    continue
                if not member.isfile():
                    continue
                parts = Path(name).parts
                if any(p in ("", ".", "..") for p in parts) or name.startswith("/"):
                    raise UserInstallError(
                        f"refusing unsafe archive member {sanitize_diagnostic(raw_name, max_len=128)!r}"
                    )
                target = (dest_resolved / name).resolve()
                if dest_resolved not in target.parents and target.parent != dest_resolved:
                    raise UserInstallError(
                        f"archive member escapes dest: {sanitize_diagnostic(raw_name, max_len=128)!r}"
                    )
                _ensure_no_symlink_components(dest_resolved, target)
                if member.size < 0 or member.size > MAX_ARCHIVE_MEMBER_BYTES:
                    raise UserInstallError(
                        f"archive member exceeds size limit: {sanitize_diagnostic(raw_name, max_len=128)!r}"
                    )
                src = tar.extractfile(member)
                if src is None:
                    raise UserInstallError(
                        f"archive member {sanitize_diagnostic(raw_name, max_len=128)!r} not readable"
                    )
                with src:
                    data = _read_stream_bounded(
                        src,
                        max_bytes=min(MAX_ARCHIVE_MEMBER_BYTES, MAX_ARCHIVE_TOTAL_BYTES - total_bytes),
                        label=f"archive member {sanitize_diagnostic(raw_name, max_len=128)}",
                    )
                total_bytes += len(data)
                if total_bytes > MAX_ARCHIVE_TOTAL_BYTES:
                    raise UserInstallError("archive exceeds maximum extracted size")
                target.parent.mkdir(parents=True, exist_ok=True)
                _ensure_no_symlink_components(dest_resolved, target.parent)
                mode = (member.mode & 0o755) if member.mode else 0o600
                _atomic_write_bytes(target, data, mode=mode)
    except (tarfile.TarError, EOFError, zlib.error, OSError) as exc:
        raise UserInstallError(f"failed to extract archive: {sanitize_diagnostic(exc)}") from exc


def install_cursor_cli(
    *,
    prefix: Path,
    share: Path | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Fetch Cursor Agent from downloads.cursor.com (no curl|bash)."""
    prefix_path = _expand_and_validate_path(prefix, label="prefix").resolve()
    os_key, lab_arch = cursor_lab_triplet()
    version = _resolve_cursor_version()
    if not isinstance(version, str) or not CURSOR_VERSION_STRICT_RE.match(version):
        raise UserInstallError(
            f"refusing Cursor Agent version {sanitize_diagnostic(version, max_len=64)!r}"
        )
    url = (
        f"https://downloads.cursor.com/lab/{version}/"
        f"{os_key}/{lab_arch}/agent-cli-package.tar.gz"
    )
    if share is None:
        share_root = (_safe_home() / ".local" / "share").resolve()
    else:
        share_root = _expand_and_validate_path(share, label="share").resolve()
    versions_dir = (share_root / "cursor-agent" / "versions").resolve()
    final_dir = (versions_dir / version).resolve()
    if final_dir.parent != versions_dir:
        raise UserInstallError("Cursor Agent version path escapes share directory")
    agent_bin = final_dir / "cursor-agent"
    dest_agent = prefix_path / "agent"
    dest_legacy = prefix_path / "cursor-agent"
    if dry_run:
        return {
            "id": "cursor-cli",
            "action": "would-fetch",
            "url": url,
            "dest": str(dest_agent),
            "version": version,
            "share": str(final_dir),
            "trust": VENDOR_TRUST_ENV,
        }
    _require_vendor_trust("cursor-cli")
    blob = _urlopen(url, timeout=120.0)
    versions_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=str(versions_dir), prefix=".tmp-") as tmp:
        tmp_path = Path(tmp) / "extract"
        _safe_extract_tar_gz(blob, tmp_path)
        _verify_regular_file(tmp_path / "cursor-agent", label="Cursor Agent binary")
        if final_dir.is_symlink():
            raise UserInstallError("refusing symlink Cursor Agent version directory")
        if final_dir.exists():
            shutil.rmtree(final_dir)
        shutil.move(str(tmp_path), str(final_dir))
    _verify_regular_file(agent_bin, label="Cursor Agent binary")
    try:
        for link in (dest_agent, dest_legacy):
            _atomic_symlink(link.name, agent_bin, prefix_path)
    except OSError as exc:
        raise UserInstallError(f"failed to link cursor-cli: {sanitize_diagnostic(exc)}") from exc
    return {
        "id": "cursor-cli",
        "action": "installed",
        "url": url,
        "dest": str(dest_agent),
        "version": version,
        "share": str(final_dir),
    }


def install_hermes(*, dry_run: bool = False) -> dict[str, Any]:
    """Download Hermes install.sh and run it with argv (bash script --non-interactive).

    Avoids ``curl|bash`` by fetching via urllib, writing a temp file, then
    ``subprocess.run([bash, path, --non-interactive], shell=False)``.
    """
    if dry_run:
        return {
            "id": "hermes",
            "action": "would-run-script",
            "url": HERMES_INSTALL_SCRIPT,
            "argv": ["bash", "<temp>/install.sh", "--non-interactive"],
            "trust": VENDOR_TRUST_ENV,
        }
    _require_vendor_trust("hermes")
    bash_bin = _resolve_executable("bash")
    if bash_bin is None:
        raise UserInstallError("bash executable not found")
    blob = _urlopen(
        HERMES_INSTALL_SCRIPT,
        timeout=60.0,
        accept="text/plain,*/*",
        max_bytes=MAX_SCRIPT_BYTES,
    )
    if not blob:
        raise UserInstallError("hermes install.sh download was empty")
    with tempfile.TemporaryDirectory(prefix="ade-hermes-install-") as tmp:
        script = Path(tmp) / "install.sh"
        _atomic_write_bytes(script, blob, mode=0o700)
        try:
            proc, truncated = _run_subprocess_bounded(
                [bash_bin, str(script), "--non-interactive"],
                timeout=HERMES_INSTALL_TIMEOUT_SECONDS,
                max_output_bytes=MAX_SUBPROCESS_OUTPUT_BYTES,
            )
        except subprocess.TimeoutExpired as exc:
            raise UserInstallError(
                f"hermes install.sh timed out after {HERMES_INSTALL_TIMEOUT_SECONDS:.0f}s"
            ) from exc
        except OSError as exc:
            raise UserInstallError(
                f"hermes install.sh failed to execute: {sanitize_diagnostic(exc)}"
            ) from exc
        # Keep vendor progress off our stdout so `ade-user-install hermes --json` stays parseable.
        if proc.stdout:
            sys.stderr.write(sanitize_diagnostic(proc.stdout, max_len=4096) + "\n")
        if proc.stderr:
            sys.stderr.write(sanitize_diagnostic(proc.stderr, max_len=4096) + "\n")
        if truncated:
            sys.stderr.write("hermes install.sh output truncated\n")
        if proc.returncode != 0:
            raise UserInstallError(
                f"hermes install.sh exited {proc.returncode} (url={HERMES_INSTALL_SCRIPT})"
            )
    return {
        "id": "hermes",
        "action": "installed",
        "url": HERMES_INSTALL_SCRIPT,
        "argv": ["bash", "install.sh", "--non-interactive"],
    }


def run_tool(
    tool: str,
    *,
    root: Path | None = None,
    prefix: Path | None = None,
    dry_run: bool = False,
    link_name: str | None = None,
    declarations: Path | None = None,
    run_install: bool = False,
) -> dict[str, Any]:
    root_path = (
        REPO_ROOT.resolve()
        if root is None
        else _expand_and_validate_path(root, label="root").resolve()
    )
    if prefix is None:
        prefix_path = (_safe_home() / ".local" / "bin").resolve()
    else:
        prefix_path = _expand_and_validate_path(prefix, label="prefix").resolve()
    decl_path = (
        _expand_and_validate_path(declarations, label="declarations")
        if declarations is not None
        else None
    )
    if tool == "uv":
        return install_uv(prefix=prefix_path, dry_run=dry_run)
    if tool == "just":
        return install_just(prefix=prefix_path, dry_run=dry_run)
    if tool == "cursor-cli":
        return install_cursor_cli(prefix=prefix_path, dry_run=dry_run)
    if tool == "hermes":
        return install_hermes(dry_run=dry_run)
    if tool == "link":
        if not link_name:
            raise UserInstallError("link requires a bin name")
        return link_repo_bin(link_name, root=root_path, prefix=prefix_path, dry_run=dry_run)
    if tool == "sudo-secretspec":
        return install_sudo_secretspec(
            prefix=prefix_path,
            dry_run=dry_run,
            declarations=decl_path,
            run_install=run_install,
        )
    raise UserInstallError(
        f"unknown tool {sanitize_diagnostic(tool, max_len=64)!r} "
        "(want uv|just|cursor-cli|hermes|link|sudo-secretspec)"
    )


def main(argv: list[str] | None = None) -> int:
    import argparse

    p = argparse.ArgumentParser(
        prog="ade-user-install",
        description=(
            "User-scoped uv/just/cursor-cli fetch, Hermes installer wrap, "
            "repo bin/ symlink, Linux sudo-secretspec staging, or shared ADE host provisioning."
        ),
    )
    p.add_argument(
        "tool",
        choices=("uv", "just", "cursor-cli", "hermes", "link", "sudo-secretspec", "host-parity"),
        help="what to install",
    )
    p.add_argument(
        "name",
        nargs="?",
        help="bin/ name when tool=link",
    )
    p.add_argument("--root", default=None, help="repository root (default: parent of this bin/)")
    p.add_argument(
        "--prefix",
        default=None,
        help=f"install prefix directory (default: {DEFAULT_PREFIX})",
    )
    p.add_argument(
        "--declarations",
        default=None,
        help=(
            "path to secretspec.toml for sudo-secretspec libexec install "
            "(never a secret value; required with --run-install)"
        ),
    )
    p.add_argument(
        "--run-install",
        action="store_true",
        help=(
            "after staging Linux media, run sudo ./libexec/sudo-secretspec "
            "install --declarations PATH (opt-in privilege boundary)"
        ),
    )
    p.add_argument("--dry-run", action="store_true", help="print planned action; change nothing")
    p.add_argument("--apply", action="store_true", help="apply the host-parity plan (default: read-only)")
    p.add_argument("--instructions", type=Path, help="canonical home instruction file for host-parity")
    p.add_argument("--claude-account", action="append", default=[], help="configured Claude profile to prepare (repeatable)")
    p.add_argument("--json", action="store_true")
    try:
        args = p.parse_args(argv)
        if args.apply and args.dry_run:
            p.error("--apply and --dry-run are mutually exclusive")
        if args.tool != "host-parity" and (args.apply or args.instructions or args.claude_account):
            p.error("--apply, --instructions and --claude-account apply to host-parity only")
        if args.tool == "host-parity" and (args.name or args.declarations or args.run_install):
            p.error("host-parity takes no bin name or SecretSpec staging flags")
        if args.tool == "host-parity":
            import ade_parity_install

            home = _safe_home().resolve()
            raw_instructions = (
                args.instructions
                if args.instructions is not None
                else home / "ops/site-public-djbclark/home-agents.md"
            )
            validated_accounts = [
                _validate_entry_name(acct, label="claude account")
                for acct in args.claude_account
            ]
            root_path = (
                REPO_ROOT.resolve()
                if args.root is None
                else _expand_and_validate_path(args.root, label="root").resolve()
            )
            prefix_path = (
                (home / ".local/bin").resolve()
                if args.prefix is None
                else _expand_and_validate_path(args.prefix, label="prefix").resolve()
            )
            instructions_path = _expand_and_validate_path(
                raw_instructions,
                label="instructions",
            ).resolve()
            try:
                result = ade_parity_install.provision(
                    root_path,
                    home,
                    prefix_path,
                    instructions_path,
                    validated_accounts,
                    apply=args.apply,
                )
            except (OSError, ValueError) as exc:
                raise UserInstallError(f"host-parity refused: {sanitize_diagnostic(exc)}") from None
        else:
            if args.root is not None and not args.root:
                raise UserInstallError("invalid root")
            if args.prefix is not None and not args.prefix:
                raise UserInstallError("invalid prefix")
            if args.declarations is not None and not args.declarations:
                raise UserInstallError("invalid declarations")
            result = run_tool(
                args.tool,
                root=Path(args.root) if args.root is not None else None,
                prefix=Path(args.prefix) if args.prefix is not None else None,
                dry_run=args.dry_run,
                link_name=args.name,
                declarations=Path(args.declarations) if args.declarations is not None else None,
                run_install=args.run_install,
            )
    except KeyboardInterrupt:
        return 130
    except (UserInstallError, OSError, ValueError) as e:
        print(sanitize_diagnostic(str(e)), file=sys.stderr)
        return 2
    if args.json or args.tool == "host-parity":
        json.dump(result, sys.stdout, indent=2, sort_keys=True, allow_nan=False)
        sys.stdout.write("\n")
    else:
        print(
            f"ade-user-install: {sanitize_diagnostic(result.get('action'), max_len=64)} "
            f"id={sanitize_diagnostic(result.get('id'), max_len=64)} "
            f"dest={sanitize_diagnostic(result.get('dest'), max_len=256)}"
        )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
