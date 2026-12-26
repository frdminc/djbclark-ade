#!/usr/bin/env python3
"""Collect the Scholar7 key without echoing it, then notify the requesting agent."""

from __future__ import annotations

import argparse
import errno
from functools import lru_cache
import json
import math
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import time
from typing import Any
import unicodedata
from uuid import UUID


SECRET = "CSPAPER_API_KEY"
DESCRIPTION = "CSPaper Scholar7 personal API key for manuscript review"
REASON = "enroll the CSPaper manuscript review key"
COLLECTOR_RELPATH = Path("src/sudo-secretspec/skills/sudo-secretspec/scripts/secrets-collect.py")
URLS = (
    "CSPaper personal API key: https://cspaper.org/platform/settings",
    "arXiv author registration: https://arxiv.org/user/register",
    "arXiv author sign-in: https://arxiv.org/user",
    "arXiv endorsement: https://info.arxiv.org/help/endorsement.html",
)

MAX_HOME_LEN = 4096
MAX_PATH_LEN = 4096
MAX_UUID_LEN = 64
MAX_COLLECTOR_BYTES = 2 * 1024 * 1024
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_JSON_BYTES = 1024 * 1024
MAX_JSON_INT_DIGITS = 1000
MAX_DIAGNOSTIC_LEN = 512
VERIFY_TIMEOUT_SECONDS = 30.0
COLLECTOR_TIMEOUT_SECONDS = 300.0
NOTIFY_TIMEOUT_SECONDS = 30.0
_REAP_WAIT_SECONDS = 2.0
_MAX_PPK_EXPECT_LINES = 10000
_MAX_SP_AT_GAP = 32
_REDACT = "[REDACTED]"
_REDACT_LOW = "[redacted]"
_REDACT_LEN = len(_REDACT)
_VALID_RECEIPT_STATUSES = ("queued", "sent", "completed")
_STRIPPED_PASEO_ENV = ("PASEO_AGENT_ID", "PASEO_AGENT_CWD", "PASEO_WORKSPACE_ID", SECRET)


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

# ANSI / OSC / DCS / SOS / PM / APC / CSI / 2-byte ESC sequences.
_OSC_LIKE_RE = re.compile(
    r"(?:\x1b[\]PX^_]|[\x90\x98\x9d\x9e\x9f])[^\x07\x1b\x9c\r\n]*(?:\x07|\x1b\\|\x9c|(?=\r|\n|$))"
)
_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_ESC_RE = re.compile(r"\x1b(?:[@-Z\\-_]|[()#%*+\-/][0-~]?)")

# Keep \t, \r, \n until multiline/header/PPK redaction completes.
_STRIP_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    r"\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff"
    r"\ud800-\udfff]"
)
_WS_COLLAPSE_RE = re.compile(r"[\r\n\t]+")
_LINE_SEP_RE = re.compile(r"\r\n|\r|\n|\\r\\n|\\r|\\n")
_ENC_DELIM_LB = (
    r"(?<=[0-9a-fA-F])(?:"
    r"(?<=%0d%0a)|(?<=%0a)|(?<=%0d)|(?<=%250d%250a)|(?<=%250a)|(?<=%250d)"
    r"|(?<=%20)|(?<=%2520)|(?<=%22)|(?<=%2522)|(?<=%27)|(?<=%2527)"
    r"|(?<=%26)|(?<=%2526)|(?<=%3f)|(?<=%253f)|(?<=%3b)|(?<=%253b)"
    r"|(?<=%2c)|(?<=%252c)|(?<=%3d)|(?<=%253d)|(?<=%3a)|(?<=%253a)"
    r"|(?<=%2f)|(?<=%252f)|(?<=%28)|(?<=%2528)|(?<=%5b)|(?<=%255b)|(?<=%7b)|(?<=%257b)"
    r")"
)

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
_PPK_HEX_LINE_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_PPK_PRIV_MAC_INLINE_RE = re.compile(
    _join(
        r"(?i)(?:(?<=^)|",
        _ENC_DELIM_LB,
        r"|(?<![A-Za-z0-9_%-]))(private[-_](?:m",
        r"ac|ha",
        r"sh))",
        r"((?:[\"']|\\\"|\\\\\"|%22|%2522|%27|%2527)?[ \t]*(?::|=|%3a|%253a|%3d|%253d)"
        r"(?:[ \t]|%20|%2520)*(?:[\"']|\\\"|\\\\\"|%22|%2522|%27|%2527)?)",
        r"([A-Za-z0-9+/=_-]+)",
    )
)
_PPK_PRIV_MAC_SP_HEX_RE = re.compile(
    _join(
        r"(?i)(?:(?<=^)|",
        _ENC_DELIM_LB,
        r"|(?<![A-Za-z0-9_%-]))(private[-_](?:m",
        r"ac|ha",
        r"sh))((?:[ \t]|%20|%2520)+)([0-9a-f]{16,})(?![0-9a-f])",
    )
)
_PPK_ENC_RE = re.compile(_join(r"(?i)^[ \t]*encryp", r"tion[ \t]*:[ \t]*(?:none|aes256-cbc)[ \t]*$"))
_PPK_KDF_RE = re.compile(_join(r"(?i)^[ \t]*key-", r"derivation[ \t]*:[ \t]*argon2"))
_PPK_B64_LINE_RE = re.compile(r"^[A-Za-z0-9+/=]{16,}$")
_PPK_BODY_LINE_RE = re.compile(r"^[A-Za-z0-9+/=_-]{8,}$")
_PPK_JSON_TAIL_RE = re.compile(r'(?:\\\\"|\\"|["}]+)$')

_PPK_FAST_MARKERS = (
    _join("pu", "tty-user-", "key-file-"),
    _join("private-", "lines"),
    _join("private-", "mac"),
    _join("private-", "hash"),
    _join("private_", "mac"),
    _join("private_", "hash"),
    _join("public-", "lines"),
    _join("key-", "derivation"),
)
_PPK_MAC_INLINE_MARKERS = (
    _join("private-", "mac"),
    _join("private-", "hash"),
    _join("private_", "mac"),
    _join("private_", "hash"),
)

_SENSITIVE_HDR_COLON_RE = re.compile(
    _join(
        r"(?i)(?:(?<=^)|(?<=[\r\n])|",
        _ENC_DELIM_LB,
        r"|(?<=\\r\\n)|(?<=\\n)|(?<=\\r)|(?<![A-Za-z0-9_%-]))",
        r"(",
        r"authori",
        r"zation|",
        r"proxy-authori",
        r"zation|",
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
        r"ey)?|consu",
        r"mer(?:[-_]?k",
        r"ey)?|signa",
        r"ture|to",
        r"ken)",
        r")",
        r"([ \t]*(?::|%3a|%253a)(?:[ \t]|%20|%2520)*)",
        r"((?:[A-Za-z0-9_-]+(?:[ \t]|%20|%2520)+)?(?:\[\[REDACTED\]\]|\[REDACTED\])(?:(?:@|%40|%2540|/|%2f|%252f)[^\s\"'&,;\]]*)*"
        r"|(?:\[\[REDACTED\]\]|\[REDACTED\]|\[(?!REDACTED\])|%(?!0[da]|250[da]|26|2526|22|2522|27|2527|3b|253b|2c|252c)|\\(?![rn])|[^\r\n\"'&,;\[\]%\\]+)+)",
    )
)

_COOKIE_HDR_RE = re.compile(
    _join(
        r"(?i)(?:(?<=^)|(?<=[\r\n])|",
        _ENC_DELIM_LB,
        r"|(?<=\\r\\n)|(?<=\\n)|(?<=\\r)|(?<![A-Za-z0-9_%-]))",
        r"((?:set-)?coo",
        r"kie)([ \t]*(?::|%3a|%253a)(?:[ \t]|%20|%2520)*)",
        r"((?:\[\[REDACTED\]\]|\[REDACTED\]|\"[^\"\r\n]*\"|'[^'\r\n]*'|%(?!0[da]|250[da]|26|2526)|\\(?![rn])|\[(?!REDACTED\])|[^\r\n\"'\\%\[\]]+)+)",
    )
)

_HDR_NO_COLON_RE = re.compile(
    _join(
        r"(?i)(?:(?<=^)|",
        _ENC_DELIM_LB,
        r"|(?<![A-Za-z0-9_%-]))(",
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
        r"ey)?|consu",
        r"mer(?:[-_]?k",
        r"ey)?|signa",
        r"ture|to",
        r"ken)",
        r")((?:[ \t]|%20|%2520)+)",
        r"((?:\[REDACTED\]|\[(?!REDACTED\])|%(?!0[da]|250[da]|20|2520|26|2526|22|2522|27|2527|3b|253b|2c|252c)|[^\s\r\n\"'&,;\[\]%]+)+)",
    )
)

_AUTH_SCHEME_NO_COLON_RE = re.compile(
    _join(
        r"(?i)(?:(?<=^)|",
        _ENC_DELIM_LB,
        r"|(?<![A-Za-z0-9_%-]))((?:proxy-)?authori",
        r"zation(?:[ \t]|%20|%2520)+",
        r"(?:bea",
        r"rer|ba",
        r"sic|di",
        r"gest|to",
        r"ken|aws4-hmac-sha256|bot|ssws|apikey)(?:[ \t]|%20|%2520)+)",
        r"((?:\[\[REDACTED\]\]|\[REDACTED\]|\[(?!REDACTED\])|%(?!0[da]|250[da]|26|2526|22|2522|27|2527|3b|253b|2c|252c)|\\(?![rn])|[^\r\n\"'&,;\[\]%\\]+)+)",
    )
)

_DIGEST_PARAM = _join(
    r"(?:user",
    r"name|re",
    r"alm|no",
    r"nce|u",
    r"ri|respo",
    r"nse|opa",
    r"que|cno",
    r"nce|n",
    r"c|qo",
    r"p|algo",
    r"rithm)",
)
_DIGEST_KV = (
    r'[A-Za-z_-]+(?:[ \t]|%20|%2520)*(?:=|%3d|%253d)(?:[ \t]|%20|%2520)*'
    r'(?:"[^"\r\n]*"'
    r"|%22(?:%(?!22)|[^%\r\n])*%22"
    r"|%2522(?:%(?!2522)|[^%\r\n])*%2522"
    r"|(?:%(?!20|2520|2c|252c|22|2522|0[da]|250[da]|26|2526)|[^,\s\r\n\]\"%])+)"
)
_DIGEST_STANDALONE_RE = re.compile(
    _join(
        r"(?i)(?:(?<=^)|",
        _ENC_DELIM_LB,
        r"|(?<![A-Za-z0-9_%-]))(di",
        r"gest(?:[ \t]|%20|%2520)+)(?=",
        _DIGEST_PARAM,
        r"(?:[ \t]|%20|%2520)*(?:=|%3d|%253d))",
        _DIGEST_KV,
        r"(?:(?:(?:[ \t]|%20|%2520)*(?:,|%2c|%252c)(?:[ \t]|%20|%2520)*|(?:[ \t]|%20|%2520)+)",
        _DIGEST_KV,
        r")*",
    )
)
_DIGEST_DBL_BRACKET_RE = re.compile(
    _join(
        r"(?i)(?:(?<=^)|",
        _ENC_DELIM_LB,
        r"|(?<![A-Za-z0-9_%-]))(di",
        r"gest(?:[ \t]|%20|%2520)+)(?:\[\[REDACTED\]\]|\[REDACTED\])(?:(?:[ \t]|%20|%2520)+(",
        _DIGEST_KV,
        r"(?:(?:(?:[ \t]|%20|%2520)*(?:,|%2c|%252c)(?:[ \t]|%20|%2520)*|(?:[ \t]|%20|%2520)+)",
        _DIGEST_KV,
        r")*|[^\s\r\n\"'&,;\]]+))?",
    )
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
        r"ey|ovh[_-]?(?:consu",
        r"mer|appli",
        r"cation)[_-]?k",
        r"ey|",
        r"x-amz-signa",
        r"ture|x-amz-security-to",
        r"ken|x-amz-creden",
        r"tial|x-goog-signa",
        r"ture|x-ovh-(?:appli",
        r"cation(?:[-_]?k",
        r"ey)?|consu",
        r"mer(?:[-_]?k",
        r"ey)?|signa",
        r"ture|to",
        r"ken)",
        r")(?:=|%3d|%253d))",
        r"((?:\[REDACTED\]|\[(?!REDACTED\])|%(?!0[da]|250[da]|20|2520|26|2526|22|2522|27|2527|3b|253b|2c|252c)|[^&#\s\"'<>\[\]%]+)+?)",
        r"(?=\.(?:\s|$|%20|%2520)|[&#\s\"'<>\]]|%26|%2526|%20|%2520|%0[da]|%250[da]|%22|%2522|%27|%2527|%3b|%253b|%2c|%252c|$)",
    )
)

# Negative lookbehind excludes `=` so `key=MIIE...` (80+ chars) is redacted.
_DER_B64_PKCS8_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9+/])(?:",
        r"MC4",
        r"CAQAw[A-Za-z0-9+/]{50,}={0,2}|",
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
        r"(?i)(?:https?(?::|%3a)(?:/|%2f){2})?",
        r"hoo",
        r"ks\.",
        r"sla",
        r"ck(?:-g",
        r"ov)?\.com(?:/|%2f)",
        r"(?:ser",
        r"vices|trig",
        r"gers|work",
        r"flows)(?:/|%2f)",
        r"(?:\[REDACTED\]|[A-Za-z0-9_-]+)(?:(?:/|%2f)[A-Za-z0-9_-]+)*(?:/|%2f)?",
    )
)

_DISCORD_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)(?:(?:https?(?::|%3a)(?:/|%2f){2})?(?:(?:ptb|canary)\.)?",
        r"dis",
        r"cord(?:app)?\.com)?(?:/|%2f)?",
        r"api(?:/|%2f)(?:v\d+(?:/|%2f))?",
        r"web",
        r"hooks(?:/|%2f)(?:\[REDACTED\]|\d+)(?:/|%2f)[A-Za-z0-9._-]{4,}[A-Za-z0-9_-](?:/|%2f)?",
    )
)

_CLI_U_ATOM = r"(?:\[REDACTED\]|\[(?!REDACTED\])|[^\s\"'\[\]]+)+"
_CLI_U_NOCOLON_ATOM = r"(?:\[REDACTED\]|\[(?!REDACTED\])|[^\s:\"'\[\]]+)+"
_CLI_U_NOHYPHEN_ATOM = r"(?:\[REDACTED\]|\[(?!REDACTED\])|[^\s\"'\-\[\]])(?:\[REDACTED\]|\[(?!REDACTED\])|[^\s\"'\[\]]+)*"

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
    + r":(?:\[REDACTED\]|\[(?!REDACTED\])|[^\s\"'\[\]]+)*|:(?:\[REDACTED\]|\[(?!REDACTED\])|[^\s\"'\[\]]+)*|"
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
        (_join("appli", "cation"), "key"),
        (_join("sec", "ret"), "key"),
        ("private", "key"),
        ("private", _join("m", "ac")),
        ("private", _join("ha", "sh")),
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
_ENV_VAL_ATOM = r"(?:\[REDACTED\]|\[(?!REDACTED\])|[^\s\"'&,;)\]}\[\]]+)+"
_ENV_EQ_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{1,80})([ \t]*=[ \t]*)"
    r"(\[REDACTED\](?:(?:@|%40|%2540|/|(?:%2f|%252f))" + _ENV_VAL_ATOM + r")*|" + _ENV_VAL_ATOM + r")"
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
        r"ey|ovh[_-]?(?:consu",
        r"mer|appli",
        r"cation)[_-]?k",
        r"ey|ovh[_-]?(?:consu",
        r"mer|signa",
        r"ture|to",
        r"ken|appli",
        r"cation)|private[_-]?(?:m",
        r"ac|ha",
        r"sh)",
        r")\1([ \t]*:[ \t]*)",
        r"((?:\[REDACTED\]|\[(?!REDACTED\])|[^\"',;\}\]\[\r\n])(?:\[REDACTED\]|\[(?!REDACTED\])|[^,;\}\]\[\r\n]+)*?(?=[ \t]+#|$|[,;}\]\r\n]))",
    )
)
_PCT_KV_VAL = (
    r"(?:\[REDACTED\]|\[(?!REDACTED\])|"
    r"%(?!0[da]|250[da]|20|2520|26|2526|22|2522|27|2527|3b|253b|2c|252c|29|2529|5d|255d|7d|257d)|"
    r"[^\s\"'&,;)\]}\[\]%])+"
)
_PCT_KV_RE = re.compile(
    _join(
        r"(?i)(?:(?<=^)|",
        _ENC_DELIM_LB,
        r"|(?<![A-Za-z0-9_.%-]))",
        r"([A-Za-z0-9_.-]{1,80})",
        r"((?:%22|%2522|%27|%2527|[\"'])?(?:%3d|%253d|%3a|%253a)(?:%20|%2520|[ \t])*(?:%22|%2522|%27|%2527|[\"'])?)",
        r"(",
        _PCT_KV_VAL,
        r")",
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
    _join(
        r"(?i)(?:(?<=^)|",
        _ENC_DELIM_LB,
        r"|(?<![A-Za-z0-9_.%-]))([A-Za-z0-9_.-]{1,80})(?:[ \t]*=[ \t]*|(?:%3d|%253d)(?:[ \t]|%20|%2520)*)$",
    )
)
_RED_ANCHOR_COLON_RE = re.compile(
    _join(
        r"(?i)(?:(?<=^)|",
        _ENC_DELIM_LB,
        r"|(?<![A-Za-z0-9_.%-]))([A-Za-z0-9_.-]{1,80})(?:[ \t]*:[ \t]*|(?:%3a|%253a)(?:[ \t]|%20|%2520)*)$",
    )
)
_RED_ANCHOR_WORD_RE = re.compile(
    _join(
        r"(?i)(?:(?<=^)|",
        _ENC_DELIM_LB,
        r"|(?<![A-Za-z0-9_%-]))(?:",
        r"bea",
        r"rer(?:[ \t]|%20|%2520)+|",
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
        r"ken)(?:[ \t]*(?:=|%3d|%253d)(?:[ \t]|%20|%2520)*|(?:[ \t]|%20|%2520)+)",
        r")$",
    )
)
_RED_ANCHOR_EQ_RAW_RE = re.compile(r"(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{1,80})[ \t]*=[ \t]*$")
_RED_ANCHOR_COLON_RAW_RE = re.compile(r"(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{1,80})[ \t]*:[ \t]*$")
_RED_ANCHOR_WORD_RAW_RE = re.compile(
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
_PROSE_BEARER_RE = re.compile(
    _join(
        r"(?i)(?:(?<=^)|",
        _ENC_DELIM_LB,
        r"|(?<![A-Za-z0-9_%-]))(bea",
        r"rer(?:(?:[ \t]|%20|%2520)+to",
        r"ken)?(?:[ \t]*(?::|=|%3a|%253a|%3d|%253d))?(?:[ \t]|%20|%2520)+)",
        r"(\"|'|%22|%2522|%27|%2527|)((?:\[REDACTED\]|\[(?!REDACTED\])|"
        r"%(?!0[da]|250[da]|20|2520|26|2526|22|2522|27|2527|3b|253b|2c|252c|29|2529|5d|255d)|"
        r"[^\s\"',;)\[\]%]+)+)\2",
    )
)
_PROSE_TOK_RE = re.compile(
    _join(
        r"(?i)(?:(?<=^)|",
        _ENC_DELIM_LB,
        r"|(?<![A-Za-z0-9_%-]))((?:",
        r"access(?:[ \t]|%20|%2520)+to",
        r"ken|refresh(?:[ \t]|%20|%2520)+to",
        r"ken|auth(?:[ \t]|%20|%2520)+to",
        r"ken|api(?:[ \t]|%20|%2520)*k",
        r"ey|api(?:[ \t]|%20|%2520)*to",
        r"ken|client(?:[ \t]|%20|%2520)*sec",
        r"ret|sec",
        r"ret(?:[ \t]|%20|%2520)*k",
        r"ey|to",
        r"ken|sec",
        r"ret|pass",
        r"word|pass",
        r"phrase",
        r")(?:((?:[ \t]|%20|%2520)+(?:is|was|equals))(?:[ \t]|%20|%2520)+|(?:[ \t]|%20|%2520)+))",
        r"(\"|'|%22|%2522|%27|%2527|)((?:\[REDACTED\]|\[(?!REDACTED\])|"
        r"%(?!0[da]|250[da]|20|2520|26|2526|22|2522|27|2527|3b|253b|2c|252c|29|2529|5d|255d)|"
        r"[^\s\"',;)\[\]%]+)+)\3",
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
    _join("priv", "ate"),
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


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_already_redacted(value: str) -> bool:
    return value.strip().strip("\"'") == _REDACT


def _try_redacted_before(low: str, end_idx: int, floor: int) -> int:
    """Return anchored `[REDACTED]` start immediately before `end_idx`, else -1."""
    start = end_idx - _REDACT_LEN
    if start >= floor and low.startswith(_REDACT_LOW, start):
        return start
    return -1


def _try_redacted_after(low: str, start_idx: int) -> int:
    """Return end index of `[REDACTED]` anchored at `start_idx`, else -1."""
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
    """Split text on raw and literal backslash-escaped CR/LF boundaries in O(N)."""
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


def _ppk_block_end(lines: list[tuple[str, str]], start: int, *, saw_private: bool = False) -> tuple[int, str]:
    idx = start
    n = len(lines)
    expect_lines = 0
    seen_priv = saw_private
    last_tail = ""
    while idx < n:
        raw_body, _sep = lines[idx]
        body, tail = _strip_ppk_json_tail(raw_body)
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


def _ppk_mac_backtrack_start(lines: list[tuple[str, str]], mac_idx: int, floor: int) -> int:
    start = mac_idx
    limit = max(floor, mac_idx - 128)
    while start > limit:
        prev_body, _prev_sep = lines[start - 1]
        stripped = prev_body.strip()
        if not stripped:
            break
        if _PPK_KEY_LINE_RE.match(stripped) or _PPK_BODY_LINE_RE.match(stripped):
            start -= 1
            continue
        break
    return start


def _redact_ppk_blocks(text: str) -> str:
    low = text.lower()
    if not any(marker in low for marker in _PPK_FAST_MARKERS):
        return text
    lines = _split_lines_with_escaped(text)
    n = len(lines)
    if n == 0:
        return text
    has_hdr = _PPK_FAST_MARKERS[0] in low
    has_priv = _join("private-", "lines") in low or _join("private-", "mac") in low or _join("private-", "hash") in low
    has_mac_inline = any(m in low for m in _PPK_MAC_INLINE_MARKERS)
    has_kdf = _join("key-", "derivation") in low
    has_pub = _join("public-", "lines") in low
    # Single reverse pass with cheap guards so 50k headerless probes stay well under 50ms.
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
        if has_priv and _PPK_PRIV_LINES_RE.match(body) is not None:
            end_idx, end_tail = _ppk_block_end(lines, idx, saw_private=True)
            out.append(_REDACT + end_tail + lines[end_idx - 1][1])
            emitted_lines = end_idx
            idx = end_idx
            changed = True
            continue
        mm = _PPK_PRIV_MAC_RE.match(body)
        if mm is not None and not _is_already_redacted(mm.group(1)):
            bt_start = _ppk_mac_backtrack_start(lines, idx, emitted_lines)
            if bt_start < idx:
                trim_count = idx - bt_start
                del out[-trim_count:]
            if not mm.group(1).strip() and idx + 1 < n:
                nxt_body, nxt_tail = _strip_ppk_json_tail(lines[idx + 1][0])
                if _PPK_HEX_LINE_RE.match(nxt_body.strip()):
                    out.append(_REDACT + nxt_tail + lines[idx + 1][1])
                    emitted_lines = idx + 2
                    idx += 2
                    changed = True
                    continue
            out.append(_REDACT + tail + sep)
            emitted_lines = idx + 1
            idx += 1
            changed = True
            continue
        if (
            (_PPK_KDF_RE.match(body) is not None or _PPK_ENC_RE.match(body) is not None)
            and next_meta[idx + 1] < min(n, idx + 7)
        ):
            end_idx, end_tail = _ppk_block_end(lines, idx)
            out.append(_REDACT + end_tail + lines[end_idx - 1][1])
            emitted_lines = end_idx
            idx = end_idx
            changed = True
            continue
        if _PPK_PUB_LINES_RE.match(body) is not None and next_confirm[idx + 1] < min(n, idx + 65):
            end_idx, end_tail = _ppk_block_end(lines, idx)
            out.append(_REDACT + end_tail + lines[end_idx - 1][1])
            emitted_lines = end_idx
            idx = end_idx
            changed = True
            continue
        if has_mac_inline:
            new_body = _PPK_PRIV_MAC_INLINE_RE.sub(_sub_ppk_mac_inline, body)
            new_body = _PPK_PRIV_MAC_SP_HEX_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{_REDACT}", new_body)
            if new_body != body:
                out.append(new_body + tail + sep)
                idx += 1
                changed = True
                continue
        out.append(raw_body + sep)
        idx += 1
    return "".join(out) if changed else text


def _sub_ppk_mac_inline(match: re.Match[str]) -> str:
    key, sep, val = match.groups()
    if not val or _is_already_redacted(val) or val.lower() in _HDR_STOP_WORDS:
        return match.group(0)
    return f"{key}{sep}{_REDACT}"


def _sub_pct_kv(match: re.Match[str]) -> str:
    key, sep, val = match.groups()
    if not _is_sensitive_key(key) or not val or _is_already_redacted(val):
        return match.group(0)
    low_val = val.lower()
    if low_val in ("true", "false", "null", "none", "~"):
        return match.group(0)
    low_sep = sep.lower()
    if ("%3a" in low_sep or "%253a" in low_sep) and low_val in _HDR_STOP_WORDS:
        return match.group(0)
    trail = ""
    if len(val) > 1 and val.endswith("."):
        end_pos = match.end()
        rest = match.string[end_pos:]
        if not rest or rest[0] in " \t\r\n" or rest.lower().startswith(("%20", "%2520")):
            trail = "."
    return f"{key}{sep}{_REDACT}{trail}"


def _starts_redacted(val: str) -> bool:
    s = val.lstrip(" \t")
    return s == _REDACT or s.startswith((_REDACT + " ", _REDACT + "\t", _REDACT + "%20", _REDACT + "%2520"))


def _sub_hdr_colon(match: re.Match[str]) -> str:
    name, sep, val = match.group(1), match.group(2), match.group(3)
    if not val or _is_already_redacted(val):
        return match.group(0)
    low_name = name.lower()
    if low_name.endswith(_join("authori", "zation")):
        parts = re.match(r"^([A-Za-z0-9_-]+(?:[ \t]|%20|%2520)+)(.+)$", val)
        if parts is not None:
            scheme_part, rest = parts.group(1), parts.group(2)
            scheme_word = re.sub(r"(?:[ \t]|%20|%2520)+$", "", scheme_part).lower()
            if scheme_word in (
                _join("bea", "rer"),
                _join("ba", "sic"),
                _join("di", "gest"),
                _join("to", "ken"),
                "bot",
                "ssws",
                "apikey",
                "aws4-hmac-sha256",
            ):
                if _is_already_redacted(rest):
                    return match.group(0)
                if rest.strip().lower() in _HDR_STOP_WORDS:
                    return match.group(0)
                return f"{name}{sep}{scheme_part}{_REDACT}"
        if _starts_redacted(val):
            return f"{name}{sep}{_REDACT}"
        if val.strip().lower() in _HDR_STOP_WORDS:
            return match.group(0)
        return f"{name}{sep}{_REDACT}"
    if val.startswith(_REDACT):
        nxt_hdr = re.match(
            r"^(\[REDACTED\])((?:[ \t]|%20|%2520)+[A-Za-z][A-Za-z0-9_-]*[ \t]*(?::|%3a|%253a).*)$",
            val,
            re.IGNORECASE,
        )
        if nxt_hdr is not None:
            return f"{name}{sep}{nxt_hdr.group(1)}{nxt_hdr.group(2)}"
    stripped_val = val.strip()
    if " " in stripped_val or "\t" in stripped_val or "%20" in stripped_val.lower() or "%2520" in stripped_val.lower():
        first_word = re.split(r"(?i)[ \t]|%20|%2520", stripped_val, maxsplit=1)[0].lower()
    else:
        first_word = stripped_val.lower()
    if first_word in _HDR_STOP_WORDS:
        return match.group(0)
    return f"{name}{sep}{_REDACT}"


def _sub_hdr_no_colon(match: re.Match[str]) -> str:
    name, sep, val = match.group(1), match.group(2), match.group(3)
    if not val or _is_already_redacted(val) or val.lower() in _HDR_STOP_WORDS:
        return match.group(0)
    return f"{name}{sep}{_REDACT}"


def _sub_auth_no_colon(match: re.Match[str]) -> str:
    prefix, val = match.group(1), match.group(2)
    if not val or _is_already_redacted(val) or val.strip().lower() in _HDR_STOP_WORDS:
        return match.group(0)
    return f"{prefix}{_REDACT}"


def _sub_digest_dbl_bracket(match: re.Match[str]) -> str:
    prefix, trailing = match.group(1), match.group(2)
    if trailing and trailing.strip().lower() in _HDR_STOP_WORDS:
        return f"{prefix}{_REDACT} {trailing}"
    return f"{prefix}{_REDACT}"


def _earliest_token(candidates: tuple[tuple[int, int], ...]) -> tuple[int, int]:
    best_pos = -1
    best_len = 0
    for pos, length in candidates:
        if pos != -1 and (best_pos == -1 or pos < best_pos):
            best_pos = pos
            best_len = length
    return best_pos, best_len


def _scan_authority_end(low: str, start: int) -> int:
    """Scan authority end while allowing bounded spaces only for spaced userinfo@host."""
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
            low[k_at] == "@" or (low[k_at] == "%" and (low.startswith("%40", k_at) or low.startswith("%2540", k_at)))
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
    """Walk left over optional spaces and raw/percent-encoded slashes."""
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
        auth_start = _skip_slash_or_pct_forward(low, nxt + slen, has_pct_slash)
        if slen == 2 and next_at - auth_start > 16:
            sl_i = low.find("/", auth_start, auth_start + 16)
            if sl_i != -1:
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
            # Handle scheme://@sec/ and scheme://@ / sec (at_slash_bare_uri*).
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


def _redact_bare_userinfo(text: str) -> str:
    """Linear O(N) redactor for bare userinfo, smuggling markers, and @/ forms."""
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
        # Coalesce multiple `@` inside the same authority token (e.g. user:p1@p2@host).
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
        # Check optional space + slash right after `@` for `@ /`, `@/`, `%40%2f`.
        j_aft = after_at
        while j_aft < n and low[j_aft] in " \t" and (j_aft - after_at) < _MAX_SP_AT_GAP:
            j_aft += 1
        aft_is_slash = _is_bare_slash_after(low, j_aft, has_pct_slash)

        # Check anchored `[REDACTED]` immediately before `@` (with optional slash/space).
        if has_red:
            left_idx, saw_left_slash = _scan_slash_and_sp_left(low, nxt, floor, has_pct_slash)
            prefix_redacted_start = _try_redacted_before(low, left_idx, floor)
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
                        at_step = 5 if low.startswith("%2540", tok_end) else (3 if low.startswith("%40", tok_end) else 1)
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
                if not aft_is_slash and tok_end > k and tok != _REDACT and "." not in tok:
                    replacements.append((k, tok_end))
                    floor = tok_end
                    pos = floor
                    continue
                if k > after_at and tok_end > k and tok != _REDACT and "." not in tok and tok_followed_by_at:
                    replacements.append((prefix_redacted_start, tok_end))
                    floor = tok_end
                    pos = floor
                    continue

        # Handle `red_smug_at_slash_rev`: `<sec> @/ [REDACTED]`.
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

        # Handle `red_smug_slash` / `red_smug_pct_slash`: `[REDACTED]/<sec>[/x]@host`.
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

        # Handle `red_at_bare_tok_trail_sp` / `red_at_bare_tok_chain`: `[REDACTED] <sec> @`.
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
                # Check `[REDACTED] @ <sec> @host` (another `@` immediately before `<sec>`).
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

        # Handle `slash_only_pw_bare`: `alice :/@db`, `alice:://@host`, `alice: / @db`, `alice:/@sec`.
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
                    if (
                        after_tok_end > after_at
                        and "." not in text[after_at:after_tok_end]
                        and not text.startswith("//", sl_left)
                    ):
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

        # Handle `at_slash_bare_raw_sp`: `<sec> @/`; stop at `/` to preserve URL path @mentions.
        scan_right = nxt
        if aft_is_slash:
            while scan_right > floor and low[scan_right - 1] in " \t" and (nxt - scan_right) < _MAX_SP_AT_GAP:
                scan_right -= 1
        start = scan_right
        while start > floor and text[start - 1] not in stop and text[start - 1] != "/":
            start -= 1
        if start == last_at and (red_start := _try_redacted_before(low, start, floor)) != -1:
            if has_any_colon and has_dbl_slash:
                sl_left, saw_sl = _scan_slash_and_sp_left(low, red_start, floor, has_pct_slash)
                if saw_sl and red_start - sl_left >= 2 and text[sl_left : sl_left + 2] == "//":
                    seg_start = sl_left
                    while seg_start > floor and text[seg_start - 1] not in stop and text[seg_start - 1] != "/":
                        seg_start -= 1
                    seg_low = low[seg_start:sl_left]
                    if (
                        seg_start < sl_left
                        and _has_colon_marker(seg_low)
                        and not seg_low.endswith(":")
                        and not seg_low.startswith(("mailto:", "email:"))
                        and seg_low != _REDACT_LOW
                    ):
                        replacements.append((seg_start, last_at))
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
                        elif has_any_colon:
                            # Walk up to 8 slash segments left for bare `u:<S>/x@host` (slash_only_pw_bare_colon2).
                            cur = sl_left
                            for _ in range(8):
                                if cur <= floor:
                                    break
                                seg_end = cur
                                seg_start = cur
                                while seg_start > floor and text[seg_start - 1] not in stop and text[seg_start - 1] != "/":
                                    if has_pct_slash and low[seg_start - 1] == "f" and (
                                        (seg_start - 3 >= floor and low.startswith("%2f", seg_start - 3))
                                        or (seg_start - 5 >= floor and low.startswith("%252f", seg_start - 5))
                                    ):
                                        break
                                    seg_start -= 1
                                if seg_start == seg_end:
                                    break
                                seg_low = low[seg_start:seg_end]
                                if _has_colon_marker(seg_low):
                                    is_scheme_prefix = _is_scheme_prefix_at(low, seg_start, 0, has_pct_slash)
                                    is_host_port = False
                                    if is_scheme_prefix and ":" in seg_low:
                                        host_p, port_p = seg_low.rsplit(":", 1)
                                        if port_p.isdigit() and ("." in host_p or host_p == "localhost"):
                                            is_host_port = True
                                    if not is_host_port and not seg_low.startswith(("mailto:", "email:")):
                                        if seg_low != _REDACT_LOW:
                                            start = seg_start
                                            should_redact = True
                                    break
                                # Check spaced colon form `u: <S>/x@host`.
                                gap_left = seg_start
                                while (
                                    gap_left > floor
                                    and low[gap_left - 1] in " \t"
                                    and (seg_start - gap_left) < _MAX_SP_AT_GAP
                                ):
                                    gap_left -= 1
                                if gap_left < seg_start and gap_left > floor and low[gap_left - 1] == ":":
                                    col_left = gap_left
                                    while col_left > floor and low[col_left - 1] == ":":
                                        col_left -= 1
                                    while (
                                        col_left > floor
                                        and low[col_left - 1] in " \t"
                                        and (gap_left - col_left) < _MAX_SP_AT_GAP
                                    ):
                                        col_left -= 1
                                    u_start = col_left
                                    while u_start > floor and text[u_start - 1] not in stop and text[u_start - 1] != "/":
                                        u_start -= 1
                                    if (
                                        u_start < col_left
                                        and low[u_start:col_left] not in _SMUG_SP_STOP_WORDS
                                        and low[u_start:col_left] != _REDACT_LOW
                                        and not low.startswith(("mailto:", "email:"), u_start)
                                        and not (col_left == gap_left - 1 and text.startswith("://", col_left))
                                    ):
                                        start = u_start
                                        should_redact = True
                                    break
                                next_sl, saw_next_sl = _scan_slash_and_sp_left(low, seg_start, floor, has_pct_slash)
                                if not saw_next_sl or _is_scheme_prefix_at(low, seg_start, 0, has_pct_slash):
                                    break
                                cur = next_sl
                if should_redact:
                    replacements.append((start, last_at))
        floor = after_at
        pos = floor
    return _apply_replacements(text, replacements)


def _redact_json_escaped_kv(text: str) -> str:
    """Linear O(N) redactor for escaped JSON key-value pairs."""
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
    stripped = val.strip()
    if not stripped or _is_already_redacted(stripped):
        return match.group(0)
    if stripped.lower() in ("true", "false", "null", "none", "~"):
        return match.group(0)
    if key.lower().replace("_", "-") in (_join("private-", "mac"), _join("private-", "hash")):
        if stripped.split(None, 1)[0].lower() in _HDR_STOP_WORDS:
            return match.group(0)
    if stripped.startswith(_REDACT):
        nxt_hdr = re.match(r"^(\[REDACTED\])((?:[ \t]|%20)+[A-Za-z][A-Za-z0-9_-]*[ \t]*:.*)$", stripped)
        if nxt_hdr is not None:
            return f"{quote}{key}{quote}{sep}{nxt_hdr.group(1)}{nxt_hdr.group(2)}"
    return f"{quote}{key}{quote}{sep}{_REDACT}"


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
    low_tok = tok.lower()
    if tok.startswith("-") or tok.endswith(":") or low_tok.endswith(("%3a", "%253a")):
        return True
    if _SMUG_INLINE_KV_RE.match(tok) is not None:
        return True
    if ("%3d" in low_tok or "%253d" in low_tok) and re.match(
        r"(?i)^[A-Za-z_][A-Za-z0-9_.-]*(?:%3d|%253d)(?!$)", tok
    ):
        return True
    if low_tok.startswith(("http://", "https://")):
        return True
    stripped = low_tok.rstrip(".!?")
    return not stripped or stripped in _SMUG_SP_STOP_WORDS


def _redact_red_smug_sp(text: str) -> str:
    """O(N) collapse of smuggled space/%20/%2520-separated tokens after anchored [REDACTED]."""
    n = len(text)
    pos = text.find(_REDACT)
    if pos == -1:
        return text
    low = text.lower()
    has_eq = "=" in text or "%3d" in low or "%253d" in low
    has_co = ":" in text or "%3a" in low or "%253a" in low
    has_dbl = "//" in text
    has_word = "--" in text or _join("bea", "rer") in low
    if not has_eq and not has_co and not has_dbl and not has_word:
        return text
    out: list[str] = []
    emit = 0
    stop_pcts = (
        "%20",
        "%2520",
        "%26",
        "%2526",
        "%3f",
        "%253f",
        "%0d",
        "%0a",
        "%250d",
        "%250a",
        "%3b",
        "%253b",
        "%2c",
        "%252c",
        "%22",
        "%2522",
        "%27",
        "%2527",
        "%29",
        "%2529",
        "%5d",
        "%255d",
    )
    while pos != -1 and pos < n:
        after = pos + _REDACT_LEN
        if after >= n or text[after] not in " \t%":
            pos = text.find(_REDACT, after)
            continue
        scan = after
        while scan < n:
            if text[scan] in " \t":
                scan += 1
            elif text[scan] == "%" and low.startswith("%20", scan):
                scan += 3
            elif text[scan] == "%" and low.startswith("%2520", scan):
                scan += 5
            else:
                break
        if scan == after or scan >= n:
            pos = text.find(_REDACT, after)
            continue
        tail_ch = text[pos - 1] if pos > 0 else ""
        anchored = False
        if has_dbl and tail_ch == "/" and pos >= 2 and text[pos - 2] == "/":
            if (pos >= 3 and text[pos - 3] == "=") or text.startswith(_REDACT, scan):
                anchored = True
        elif has_dbl and tail_ch in "= \t":
            j = pos
            while j > 0 and text[j - 1] in " \t" and (pos - j) < _MAX_SP_AT_GAP:
                j -= 1
            if j >= 3 and text[j - 3 : j] == "//=":
                anchored = True
        if not anchored and tail_ch in "= \t:dDaA0":
            win = text[max(0, pos - 96) : pos]
            win_pct = "%" in win
            eq_re = _RED_ANCHOR_EQ_RE if win_pct else _RED_ANCHOR_EQ_RAW_RE
            co_re = _RED_ANCHOR_COLON_RE if win_pct else _RED_ANCHOR_COLON_RAW_RE
            wd_re = _RED_ANCHOR_WORD_RE if win_pct else _RED_ANCHOR_WORD_RAW_RE
            if (
                has_eq
                and tail_ch in "= \tdD0"
                and ("=" in win or win_pct)
                and (m_eq := eq_re.search(win)) is not None
                and _is_sensitive_key(m_eq.group(1))
            ):
                anchored = True
            elif (
                has_co
                and tail_ch in ": \taA0"
                and (":" in win or win_pct)
                and (m_co := co_re.search(win)) is not None
                and _is_sensitive_key(m_co.group(1))
            ):
                anchored = True
            elif has_word and tail_ch in "= \tdD0" and wd_re.search(win) is not None:
                anchored = True
        if not anchored:
            pos = text.find(_REDACT, after)
            continue
        end_eat = after
        cur = scan
        while cur < n:
            if text.startswith(_REDACT, cur):
                tok_end = cur + _REDACT_LEN
                tok = _REDACT
            else:
                tok_end = cur
                while tok_end < n and text[tok_end] not in _SMUG_STOP_CHARS:
                    ch = text[tok_end]
                    if ch == "%" and low.startswith(stop_pcts, tok_end):
                        break
                    if ch == "\\" and tok_end + 1 < n and text[tok_end + 1] in "rn":
                        break
                    tok_end += 1
                tok = text[cur:tok_end]
            if not tok or _is_benign_smug_tok(tok):
                break
            if tok != _REDACT and len(tok) > 1 and tok.endswith(".") and (tok_end == n or text[tok_end] in " \t\r\n"):
                tok_end -= 1
            end_eat = tok_end
            nxt = tok_end
            while nxt < n:
                if text[nxt] in " \t":
                    nxt += 1
                elif text[nxt] == "%" and low.startswith("%20", nxt):
                    nxt += 3
                elif text[nxt] == "%" and low.startswith("%2520", nxt):
                    nxt += 5
                else:
                    break
            if nxt == tok_end:
                break
            cur = nxt
        if end_eat > after:
            out.append(text[emit:after])
            emit = end_eat
            pos = text.find(_REDACT, end_eat)
            continue
        pos = text.find(_REDACT, after)
    if emit == 0:
        return text
    out.append(text[emit:])
    return "".join(out)


def _collapse_redacted_brackets(text: str) -> str:
    """O(N) collapse of balanced extra brackets immediately around [REDACTED]."""
    if _REDACT not in text:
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
    """Truncate without splitting UTF-8 characters, combining sequences, or [REDACTED]."""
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
    if _join("di", "gest") in low:
        s = _DIGEST_STANDALONE_RE.sub(_REDACT, s)
        s = _DIGEST_DBL_BRACKET_RE.sub(_sub_digest_dbl_bracket, s)
        low = s.lower()
    if any(m in low for m in _HDR_FAST_MARKERS):
        if ":" in s or "%3a" in low or "%253a" in low:
            if _join("coo", "kie") in low:
                s = _COOKIE_HDR_RE.sub(_sub_hdr_colon, s)
            s = _SENSITIVE_HDR_COLON_RE.sub(_sub_hdr_colon, s)
        s = _AUTH_SCHEME_NO_COLON_RE.sub(_sub_auth_no_colon, s)
        s = _HDR_NO_COLON_RE.sub(_sub_hdr_no_colon, s)
        low = s.lower()
    if "@" in s or "%40" in s or "%2540" in s:
        s = _redact_dbl_slash_userinfo(s)
        s = _redact_bare_userinfo(s)
        low = s.lower()
    if "=" in s or "%3d" in low or "%253d" in low:
        if any(m in low for m in ("?", "&", ";", "#", "%26", "%2526", "%3f", "%253f", "%3b", "%253b")):
            s = _QUERY_SECRET_RE.sub(lambda m: m.group(1) + _REDACT, s)
            low = s.lower()
    if "MII" in s or "MIG" in s or "MIH" in s or "MC4CAQAw" in s:
        s = _DER_B64_PKCS8_RE.sub(_REDACT, s)
        low = s.lower()
    if _join("sla", "ck") in low:
        s = _SLACK_WEBHOOK_RE.sub(_REDACT, s)
        low = s.lower()
    if _join("web", "hooks") in low:
        s = _DISCORD_WEBHOOK_RE.sub(_REDACT, s)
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
    has_eq = "=" in s
    has_pct_kv = "%3d" in low or "%253d" in low or "%3a" in low or "%253a" in low
    if has_colon or has_eq or has_pct_kv:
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
            if has_pct_kv:
                s = _PCT_KV_RE.sub(_sub_pct_kv, s)
            if s is not prev:
                low = s.lower()
    if " " in s or "\t" in s or "%20" in low or "%2520" in low:
        if _join("bea", "rer") in low:
            s = _PROSE_BEARER_RE.sub(_sub_prose_bearer, s)
        if any(m in low for m in _PROSE_FAST_MARKERS[1:]):
            s = _PROSE_TOK_RE.sub(_sub_prose_tok, s)
    if _REDACT in s and (" " in s or "\t" in s or "%20" in low or "%2520" in low):
        s = _redact_red_smug_sp(s)
    if "\r" in s or "\n" in s or "\t" in s:
        s = _WS_COLLAPSE_RE.sub(" ", s)
    s = _collapse_redacted_brackets(s)
    if max_len is None:
        return s
    return _truncate_safe(s, max_len)


def _validate_path_str(raw: str, *, label: str, max_len: int = MAX_PATH_LEN, require_abs: bool = False) -> str:
    if not isinstance(raw, str) or not raw:
        raise ValueError(f"invalid {label}")
    if len(raw) > max_len or _has_path_unsafe_chars(raw):
        raise ValueError(f"invalid {label}")
    try:
        raw_bytes = raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(f"invalid {label}") from exc
    if len(raw_bytes) > max_len:
        raise ValueError(f"invalid {label}")
    if raw.startswith("-"):
        raise ValueError(f"invalid {label}")
    path = Path(raw)
    if ".." in path.parts:
        raise ValueError(f"invalid {label}")
    if require_abs and not path.is_absolute():
        raise ValueError(f"invalid {label}")
    return raw


def _safe_home() -> Path:
    env_home = os.environ.get("HOME")
    if env_home is None:
        raise ValueError("HOME is not set")
    validated = _validate_path_str(env_home, label="HOME", max_len=MAX_HOME_LEN, require_abs=True)
    return Path(validated)


def _read_regular_bytes(path: Path | str, max_bytes: int = MAX_COLLECTOR_BYTES) -> bytes:
    raw = _validate_path_str(os.fspath(path), label="path")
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
            raise ValueError("path must not be a symlink") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("path must be a regular file")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} bytes")
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} bytes")
    finally:
        os.close(fd)
    return b"".join(chunks)


def _verify_regular_file(path: Path | str, max_bytes: int = MAX_COLLECTOR_BYTES) -> Path:
    raw = _validate_path_str(os.fspath(path), label="collector path", require_abs=True)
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
            raise ValueError("collector must not be a symlink") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("collector must be a regular file")
        if st.st_size > max_bytes:
            raise ValueError("collector exceeds maximum allowed size")
    finally:
        os.close(fd)
    return Path(raw)


def _resolve_executable(name: str) -> str | None:
    found = shutil.which(name)
    if not found:
        return None
    try:
        validated = _validate_path_str(found, label=name, require_abs=True)
        st = os.stat(validated)
    except (OSError, ValueError):
        return None
    if not stat.S_ISREG(st.st_mode) or not os.access(validated, os.X_OK):
        return None
    return validated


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


MAX_JSON_DEPTH = 64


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


def _parse_uuid_arg(raw: str) -> UUID:
    if not isinstance(raw, str) or not raw or len(raw) > MAX_UUID_LEN or _has_unsafe_chars(raw):
        raise argparse.ArgumentTypeError("invalid UUID")
    if raw.startswith("-"):
        raise argparse.ArgumentTypeError("invalid UUID")
    try:
        parsed = UUID(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("invalid UUID") from exc
    if str(parsed) != raw.lower():
        raise argparse.ArgumentTypeError("invalid UUID")
    return parsed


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


def _run_subprocess(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: float,
    capture_stdout: bool = False,
    capture_stderr: bool = False,
    interactive: bool = False,
    max_output_bytes: int = MAX_OUTPUT_BYTES,
) -> tuple[int, str, str, bool]:
    """Run a command with explicit timeout, bounded pipe reads, and process-group reap."""
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be positive and finite")
    # Interactive collector keeps controlling terminal for hidden key entry.
    start_new_session = not interactive
    stdin_arg = None if interactive else subprocess.DEVNULL
    stdout_arg = subprocess.PIPE if capture_stdout else (None if interactive else subprocess.DEVNULL)
    stderr_arg = subprocess.PIPE if capture_stderr else (None if interactive else subprocess.DEVNULL)
    proc = subprocess.Popen(
        cmd,
        env=env,
        stdin=stdin_arg,
        stdout=stdout_arg,
        stderr=stderr_arg,
        start_new_session=start_new_session,
        close_fds=True,
    )
    deadline = time.monotonic() + timeout
    buffers: dict[str, list[bytes]] = {"stdout": [], "stderr": []}
    totals = {"stdout": 0, "stderr": 0}
    truncated = False
    selector: selectors.BaseSelector | None = None
    try:
        if capture_stdout or capture_stderr:
            selector = selectors.DefaultSelector()
            if capture_stdout and proc.stdout is not None:
                os.set_blocking(proc.stdout.fileno(), False)
                selector.register(proc.stdout, selectors.EVENT_READ, data="stdout")
            if capture_stderr and proc.stderr is not None:
                os.set_blocking(proc.stderr.fileno(), False)
                selector.register(proc.stderr, selectors.EVENT_READ, data="stderr")
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(cmd, timeout)
                events = selector.select(timeout=min(remaining, 0.25))
                for key, _mask in events:
                    stream = key.fileobj
                    name = key.data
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
    return returncode, stdout_text, stderr_text, truncated


def _child_env(*strip_names: str) -> dict[str, str]:
    env = os.environ.copy()
    for name in strip_names:
        env.pop(name, None)
    return env


def _sanitize_receipt_value(value: Any) -> Any:
    if isinstance(value, str):
        return sanitize_diagnostic(value, max_len=MAX_DIAGNOSTIC_LEN)
    if isinstance(value, list):
        return [_sanitize_receipt_value(item) for item in value]
    if isinstance(value, dict):
        return {
            sanitize_diagnostic(k, max_len=128): (
                _REDACT if isinstance(k, str) and _is_sensitive_key(k) else _sanitize_receipt_value(v)
            )
            for k, v in value.items()
        }
    return value


def _validate_receipt(raw_stdout: str, *, truncated: bool) -> tuple[bool, str]:
    if truncated:
        return False, "Paseo notification output exceeded size limit."
    try:
        receipt = _load_json_strict(raw_stdout, max_bytes=MAX_OUTPUT_BYTES)
    except ValueError:
        return False, sanitize_diagnostic(raw_stdout)
    if not isinstance(receipt, dict):
        return False, sanitize_diagnostic(raw_stdout)
    resolved = receipt.get("agentId")
    status = receipt.get("status")
    valid_recipient = False
    if isinstance(resolved, str) and not _has_unsafe_chars(resolved) and len(resolved) <= MAX_UUID_LEN:
        try:
            valid_recipient = str(UUID(resolved)) == resolved
        except ValueError:
            valid_recipient = False
    valid_status = isinstance(status, str) and status in _VALID_RECEIPT_STATUSES
    sanitized = json.dumps(_sanitize_receipt_value(receipt))
    return valid_recipient and valid_status, sanitized


class _SanitizingArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        safe = sanitize_diagnostic(message)
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog}: error: {safe}\n")


def verified(broker: str) -> bool:
    broker_path = _validate_path_str(broker, label="broker path")
    python_path = _validate_path_str(sys.executable, label="python executable")
    env = _child_env(SECRET)
    try:
        returncode, _stdout, stderr, _truncated = _run_subprocess(
            [
                broker_path,
                "run",
                "--reason",
                "verify CSPaper key enrollment",
                "--",
                python_path,
                "-I",
                "-c",
                'import os, re, sys; sys.exit(not bool(re.fullmatch(r"csp_live_[A-Za-z0-9_-]+", '
                'os.environ.get("CSPAPER_API_KEY", ""))))',
            ],
            env=env,
            timeout=VERIFY_TIMEOUT_SECONDS,
            capture_stderr=True,
        )
    except subprocess.TimeoutExpired:
        print("Timed out while verifying CSPaper key enrollment.", file=sys.stderr)
        return False
    except OSError as exc:
        print(f"Failed to run broker verification: {sanitize_diagnostic(exc)}", file=sys.stderr)
        return False
    if returncode != 0 and stderr:
        print(sanitize_diagnostic(stderr), file=sys.stderr)
    return returncode == 0


def main(argv: list[str] | None = None) -> int:
    try:
        parser = _SanitizingArgumentParser(description=__doc__)
        parser.add_argument("--notify-agent", type=_parse_uuid_arg, help="Paseo agent that requested enrollment")
        parser.add_argument("--links", action="store_true", help="print account links and exit")
        args = parser.parse_args(argv)
        print("\n".join(URLS), flush=True)
        if args.links:
            return 0
        if not sys.stdin.isatty():
            parser.error("run in an interactive terminal for hidden key entry")

        broker = _resolve_executable("sudo-secretspec")
        try:
            home = _safe_home()
            collector = _verify_regular_file(home / COLLECTOR_RELPATH)
            python_path = _validate_path_str(sys.executable, label="python executable")
        except (OSError, ValueError):
            parser.error("the installed sudo-secretspec client and its secrets-collect.py are required")
        if not broker:
            parser.error("the installed sudo-secretspec client and its secrets-collect.py are required")

        if not verified(broker):
            try:
                returncode, _stdout, _stderr, _truncated = _run_subprocess(
                    [
                        python_path,
                        "-I",
                        str(collector),
                        "--declare",
                        "--reason",
                        REASON,
                        "--secret",
                        f"{SECRET}={DESCRIPTION}",
                    ],
                    env=_child_env(SECRET),
                    timeout=COLLECTOR_TIMEOUT_SECONDS,
                    interactive=True,
                )
            except subprocess.TimeoutExpired:
                print("Timed out waiting for CSPaper key collection.", file=sys.stderr)
                return 1
            except OSError as exc:
                print(f"Failed to launch key collector: {sanitize_diagnostic(exc)}", file=sys.stderr)
                return 1
            if returncode:
                return returncode
            if not verified(broker):
                print("The broker did not return a key with CSPaper's documented csp_live_ prefix.", file=sys.stderr)
                return 1
        print("CSPaper key is present. Sign in to arXiv separately in your browser.")

        if args.notify_agent:
            paseo = _resolve_executable("paseo")
            if not paseo:
                print("Key is stored. The Paseo CLI is unavailable for notification.", file=sys.stderr)
                return 1
            target = str(args.notify_agent)
            try:
                returncode, stdout, stderr, truncated = _run_subprocess(
                    [
                        paseo,
                        "send",
                        "--no-wait",
                        "--json",
                        "--behavior",
                        "queue",
                        target,
                        "CSPAPER_API_KEY is enrolled in sudo-secretspec and its format was verified. "
                        "Continue the CSPaper review when ready.",
                    ],
                    env=_child_env(*_STRIPPED_PASEO_ENV),
                    timeout=NOTIFY_TIMEOUT_SECONDS,
                    capture_stdout=True,
                    capture_stderr=True,
                )
            except subprocess.TimeoutExpired:
                print("Key is stored. Timed out notifying the Paseo agent.", file=sys.stderr)
                return 1
            except OSError as exc:
                print(f"Key is stored. Failed to invoke Paseo CLI: {sanitize_diagnostic(exc)}", file=sys.stderr)
                return 1
            if stderr:
                print(sanitize_diagnostic(stderr), file=sys.stderr)
            valid_receipt, display = _validate_receipt(stdout, truncated=truncated)
            if display:
                print(display)
            if returncode in (0, 5) and valid_receipt:
                return 0
            return returncode or 1
        return 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
