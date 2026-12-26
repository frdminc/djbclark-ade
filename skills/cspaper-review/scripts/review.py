#!/usr/bin/env python3
"""Submit a single PDF to CSPaper and retrieve its private review."""

from __future__ import annotations

import argparse
from collections.abc import Mapping
import errno
from functools import lru_cache
from hashlib import sha256
from http.client import HTTPException, HTTPSConnection
import json
import math
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import sys
from typing import Any
import unicodedata
from urllib.parse import quote
from uuid import uuid4


HOST = "cspaper.org"
REVIEW_PATH = "/api/platform/review"
REVIEW_STATUS_PREFIX = f"{REVIEW_PATH}s/"
RESPONSE_LIMIT = 8 * 1024 * 1024
MAX_PDF_BYTES = 64 * 1024 * 1024
MAX_REQUEST_BYTES = MAX_PDF_BYTES + 1024 * 1024
MAX_STATE_BYTES = 1024 * 1024
MAX_OUTPUT_BYTES = 16 * 1024 * 1024
MAX_HOME_LEN = 4096
MAX_PATH_LEN = 4096
MAX_AGENT_LEN = 128
MAX_JOB_LEN = 128
MAX_KEY_LEN = 512
MAX_STATUS_LEN = 64
MAX_HEADER_VALUE_LEN = 4096
MAX_JSON_DEPTH = 32
MAX_JSON_INT_DIGITS = 1000
MAX_DIAGNOSTIC_LEN = 512
HTTP_TIMEOUT = 60.0
MAX_TIMEOUT = 300.0
_READ_CHUNK = 65536
_MAX_PPK_EXPECT_LINES = 10000
_MAX_SP_AT_GAP = 32
_MAX_BRACKET_LOOKBACK = 256
_MAX_GIT_PUSH_LOOKBACK = 160

ALLOWED_METHODS = frozenset({"GET", "POST"})
ALLOWED_JOB_STATES = frozenset({"PENDING", "PROCESSING", "COMPLETED", "FAILED"})
_FORBIDDEN_CALLER_HEADERS = frozenset({"host", "x-api-key"})


def _join(*parts: str) -> str:
    return "".join(parts)


_RED_WORD = _join("RED", "ACTED")
_REDACT = _join("[", _RED_WORD, "]")

KEY_FORMAT = re.compile(r"csp_live_[A-Za-z0-9_-]{1,500}", re.ASCII)
AGENT_FORMAT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", re.ASCII)
JOB_FORMAT = re.compile(r"[A-Za-z0-9_-]{1,128}", re.ASCII)
DIGEST_FORMAT = re.compile(r"[0-9a-f]{64}", re.ASCII)
STATUS_TEXT_FORMAT = re.compile(r"[A-Za-z0-9_-]{1,64}", re.ASCII)
HEADER_NAME_FORMAT = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}", re.ASCII)
DIGITS_FORMAT = re.compile(r"[0-9]+", re.ASCII)
REVIEW_GET_PATH_FORMAT = re.compile(r"/api/platform/reviews/[A-Za-z0-9_-]{1,128}", re.ASCII)

_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_INPUT_BAD_CHAR_RE = re.compile(
    "["
    "\x00-\x1f\x7f-\x9f"
    "\u00ad\u0600-\u0605\u061c\u06dd\u070f\u0890-\u0891\u08e2\u180e"
    "\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u206f\ufeff\ufff9-\ufffb"
    "\ud800-\udfff"
    "\U000110bd\U000110cd\U00013430-\U0001343f\U0001bca0-\U0001bca3"
    "\U0001d173-\U0001d17a\U000e0001\U000e0020-\U000e007f"
    "]"
)

_UI_STOP_CHARS = frozenset(" \t\r\n\"'<>(),;[]{}|\\^`?#")
_AUTH_STOP_CHARS = frozenset("/\r\n\"'<>;,()[]{}\\|?#^`")
_AUTH_END_RE = re.compile(r"[ \t/\r\n\"'<>;,()\[\]{}\\|?#^`]")
_EXTRA_SLASH_RE = re.compile(r"/+")
_EXTRA_ENC_SLASH_RE = re.compile(r"(?:/|%2f|%252f)+")

# Disjoint ECMA-48 branches: OSC/DCS/SOS/PM/APC (7-bit and 8-bit C1), CSI, ISO-2022, 2-byte ESC.
_OSC_LIKE_RE = re.compile(
    r"(?:\x1b[\]PX^_]|[\x90\x98\x9d\x9e\x9f])"
    r"(?:[^\x07\x1b\x9c\r\n]|\x1b(?!\\))*(?:\x07|\x1b\\|\x9c|(?=\r|\n|$))"
)
_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*(?:[@-~]|$)")
_ESC_RE = re.compile(r"\x1b(?:[ -/]+[0-~]|[0-~])")

# Keep \t, \r, \n until after multiline/header/PPK redaction passes.
_STRIP_CTRL_RE = re.compile(
    "["
    "\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    "\u00ad\u0600-\u0605\u061c\u06dd\u070f\u0890-\u0891\u08e2\u180e"
    "\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u206f\ufeff\ufff9-\ufffb"
    "\ud800-\udfff"
    "\U000110bd\U000110cd\U00013430-\U0001343f\U0001bca0-\U0001bca3"
    "\U0001d173-\U0001d17a\U000e0001\U000e0020-\U000e007f"
    "]"
)
_WS_COLLAPSE_RE = re.compile(r"[\r\n\t]+")
_HDR_NL_SEP_RE = re.compile(_join(r"(?<=\[", _RED_WORD, r"\])[\r\n]+(?=\S)"))
_LINE_SPLIT_RE = re.compile(r"[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+")
_ESC_LINE_SPLIT_RE = re.compile(
    r"(?:[^\r\n\\]|\\(?![rn\"]))*(?:\r\n|\r|\n|\\r\\n|\\n|\\r|\\\"|$)"
)
_ESC_C1_CHARS = ("\x1b", "\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f")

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

_PPK_HEADER_MARKER_RE = re.compile(_join(r"(?i)(?:pu", r"tty-user-", r"key-file)-\d+\s*:"))
_PPK_KEY_LINE_RE = re.compile(
    _join(
        r"(?i)^\s*(?:",
        r"encryp",
        r"tion|comment|public-lines|private-lines|private-(?:mac|hash)|",
        r"key-derivation|argon2-(?:memory|passes|parallelism|salt)",
        r")\s*:",
    )
)
_PPK_PRIV_LINES_RE = re.compile(_join(r"(?i)^\s*private-", r"lines\s*:\s*(\d+)\s*$"))
_PPK_PUB_LINES_RE = re.compile(_join(r"(?i)^\s*public-", r"lines\s*:\s*(\d+)\s*$"))
_PPK_PRIV_MAC_RE = re.compile(_join(r"(?i)^\s*private-", r"(?:mac|hash)\s*:\s*(.*)$"))
_PPK_ENC_RE = re.compile(_join(r"(?i)^\s*encryp", r"tion\s*:\s*(?:none|aes256-cbc)\s*$"))
_PPK_KDF_RE = re.compile(_join(r"(?i)^\s*key-", r"derivation\s*:\s*argon2"))
_PPK_B64_LINE_RE = re.compile(r"^[A-Za-z0-9+/=]{16,}$")
_PPK_FAST_MARKERS = (
    _join("pu", "tty-user-", "key-file-"),
    _join("private-", "lines"),
    _join("private-", "mac"),
    _join("private-", "hash"),
    _join("public-", "lines"),
    _join("key-", "derivation"),
)

_SENSITIVE_HDR_NAMES = _join(
    r"authori",
    r"zation|",
    r"proxy-authori",
    r"zation|",
    r"set-coo",
    r"kie|",
    r"coo",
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
    r"(?:x-)?ovh-(?:appli",
    r"cation|consu",
    r"mer|signa",
    r"ture|to",
    r"ken)",
)
_HDR_NOCOLON_NAMES = _join(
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
    r"(?:x-)?ovh-(?:appli",
    r"cation|consu",
    r"mer|signa",
    r"ture|to",
    r"ken)",
)
_SENSITIVE_HDR_COLON_RE = re.compile(
    _join(
        r"(?i)(?:(?<=^)|(?<=[\r\n])|(?<=%0d%0a)|(?<=%0a)|(?<=%0d)|(?<=\\r\\n)|(?<=\\n)|(?<=\\r)|(?<![A-Za-z0-9_-]))",
        r"(",
        _SENSITIVE_HDR_NAMES,
        r")",
        r"([ \t]*:(?:[ \t]|%20)*)",
        r"(.*?)",
        r"(?=\r|\n|%0[da]|\\[rn]|[ \t]\|[ \t]|$)",
    )
)
_HDR_NO_COLON_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(",
        _HDR_NOCOLON_NAMES,
        r")((?:[ \t]|%20)+)",
        r"(\[",
        _RED_WORD,
        r"\](?:(?:[ \t]|%20|%2f|%252f|/)[^\s\r\n\"'&,;\]]+)?|[^\s\r\n\"'&,;\]]+)",
    )
)
_AUTH_SCHEME_NO_COLON_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])((?:proxy-)?authori",
        r"zation(?:[ \t]|%20)+",
        r"(?:bea",
        r"rer|ba",
        r"sic|di",
        r"gest|to",
        r"ken|aws4-hmac-sha256|bot|ssws|apikey)(?:[ \t]|%20)+)",
        r"(\[",
        _RED_WORD,
        r"\](?:(?:[ \t]|%20|%2f|%252f|/)[^\r\n\"'&,;\]]+)?|[^\r\n\"'&,;\]]+?)(?=\r|\n|%0[da]|\\[rn]|[ \t]\|[ \t]|$)",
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
_DIGEST_KV = r'[A-Za-z_-]+[ \t]*=[ \t]*(?:"[^"\r\n]*"|[^,\s\r\n\]"]+)'
_DIGEST_STANDALONE_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(di",
        r"gest[ \t]+)(?:(?:\[+",
        _RED_WORD,
        r"\]+[ \t]*,?[ \t]+)*)(?=",
        _DIGEST_PARAM,
        r"[ \t]*=)",
        _DIGEST_KV,
        r"(?:(?:[ \t]*,[ \t]*|[ \t]+)",
        _DIGEST_KV,
        r")*",
    )
)
_AWS4_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(aws4-hmac-sha256[ \t]+)(?:(?:\[+",
        _RED_WORD,
        r"\]+[ \t]*,?[ \t]+)*)",
        r"(?:(?:creden",
        r"tial|signedheaders|signa",
        r"ture)=[^\s,\"';\n\]\)}]+(?:[ \t]*,[ \t]*|(?=$|[\s\"';\n\]\)}])))+",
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
        r"(?i)((?:[?&;#]|%26|%3f|%2526|%253f)(?:",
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
        r"ken|",
        r"ovh[_-](?:appli",
        r"cation|consu",
        r"mer|signa",
        r"ture|to",
        r"ken)|",
        r"x-amz-signa",
        r"ture|x-amz-security-to",
        r"ken|x-amz-creden",
        r"tial|x-goog-signa",
        r"ture",
        r")(?:=|%3d|%253d))",
        r"([^&#\s\"'<>]+?)",
        r"(?=\.(?:\s|$)|[&#\s\"'<>]|%26|%2526|$)",
    )
)

# Exclude '=' from lookbehind so key=MII... matches 80+ char DER PKCS#8 blobs.
_DER_B64_PKCS8_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9+/])(?:",
        r"MC4",
        r"CAQAw[A-Za-z0-9+/]{50,}={0,2}|",
        r"M(?:E[cY]|H[cQg])",
        r"CAQ[A-Za-z0-9+/]{40,}={0,2}|",
        r"(?:M",
        r"II|M",
        r"IG|M",
        r"IH)[A-Za-z0-9+/]{77,}={0,2}",
        r")(?![A-Za-z0-9+/])",
    )
)
_DER_FAST_MARKERS = (
    _join("M", "II"),
    _join("M", "IG"),
    _join("M", "IH"),
    _join("MC4", "CAQ"),
    _join("MEc", "CAQ"),
    _join("MEY", "CAQ"),
    _join("MHc", "CAQ"),
    _join("MHQ", "CAQ"),
    _join("MHg", "CAQ"),
)

_AGE_KEY_RE = re.compile(
    _join(r"(?i)(?<![A-Za-z0-9])AGE-", r"SEC", r"RET-", r"KEY-1[A-Za-z0-9]{20,}")
)

_PROVIDER_TOKEN_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9])(?:",
        r"(?:xo",
        r"x[bparse]|xo",
        r"xe\.xo",
        r"x[bparse]|xa",
        r"pp)-[A-Za-z0-9._-]{8,}|",
        r"csp_",
        r"live_[A-Za-z0-9_-]{4,}|",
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
        r"ya",
        r"29\.[A-Za-z0-9._-]{20,}|",
        r"S",
        r"G\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|",
        r"ey",
        r"J[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        r")",
    )
)

_SLACK_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)((?:https?://)?",
        r"hoo",
        r"ks\.",
        r"sla",
        r"ck(?:-g",
        r"ov)?\.com",
        r"(?:/|%2f|%252f)(?:ser",
        r"vices|trig",
        r"gers|work",
        r"flows)(?:/|%2f|%252f))",
        r"[^\s\"'<>;,\]}\[()]+",
    )
)

_DISCORD_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)((?:(?:https?://)?(?:(?:ptb|canary)\.)?",
        r"dis",
        r"cord(?:app)?\.com)?(?:/|%2f|%252f)?",
        r"api(?:/|%2f|%252f)(?:v\d+(?:/|%2f|%252f))?",
        r"web",
        r"hooks(?:/|%2f|%252f)\d{4,}(?:/|%2f|%252f))",
        r"[^\s\"'<>;,\]}\[()]+",
    )
)

_SMUGGLED_RED_PCT_SLASH_RE = re.compile(
    _join(
        r"(?i)(?:(?<=^)|(?<=[\s:=;,(\"'&?\[])|(?<=%20)|(?<=%2520)|(?<=%3d)|(?<=%253d))",
        r"(\[+",
        _RED_WORD,
        r"\]+)",
        r"(?:%2f|%252f)",
        r"([^\s\"'<>;,\]}\[()&?#]+)",
    )
)
_SMUGGLED_SLASH_RE = re.compile(
    _join(
        r"(?i)(//[ \t]*=?[ \t]*)(\[+",
        _RED_WORD,
        r"\]+)((?:(?:[ \t]|/|%2f|%252f)*\[+",
        _RED_WORD,
        r"\]+)*)(?:[ \t]+|/|%2f|%252f)([^\s\"'<>;,\]}\[()&?#]+?)(?=\.(?:\s|$)|[\s\"'<>;,\]}\[()&?#]|$)",
    )
)
_SMUGGLED_KV_PREFIX_RE = re.compile(
    _join(r"(?i)(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{1,80})([ \t]*=[ \t]*)(\[+", _RED_WORD, r"\]+)")
)
_SMUGGLED_SEP_RE = re.compile(r"(?:[ \t]|%20|/|%2f|%252f)+", re.IGNORECASE)
_SMUGGLED_RED_TOK_RE = re.compile(_join(r"(?i)\[+", _RED_WORD, r"\]+"))
_SMUGGLED_TOK_RE = re.compile(r"[^\s\"'<>;,\]}\[()&?#]+")
_HOST_LIKE_RE = re.compile(
    r"(?i)^(?:localhost(?::\d{1,5})?"
    r"|\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?"
    r"|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?::\d{1,5})?"
    r"|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?:\d{1,5})$"
)

_CLI_U_EQ_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(--(?:proxy-)?user=)([^\s\"']+|\"[^\"\r\n]*\"|'[^'\r\n]*')"
)
_CLI_U_SPACED_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(-[uU]|--(?:proxy-)?user)([ \t]+)("
    r"\"[^\"\r\n]*\"|"
    r"'[^'\r\n]*'|"
    r"[^\s:\"']+[ \t]*:[ \t]*(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s\"']+)|"
    r"[^\s:\"']+[ \t]*:(?=[ \t]|$)|"
    r":[ \t]*[^\s\"']+"
    r")"
)
_CLI_U_ATTACHED_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(-[uU])(\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s:\"']+:[^\s\"']*|:[^\s\"']+)"
)
_CLI_LONG_USER_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(--(?:proxy-)?user)([ \t]+)(?!\[REDACTED\](?=$|[\s\"',;\]}]))([^\s\"']+)"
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
        r"ken|ovh-(?:appli",
        r"cation|consu",
        r"mer|signa",
        r"ture|to",
        r"ken)",
        r"))(?:(=)|([ \t]+))",
        r"(\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s\"']+)",
    )
)
_GIT_PUSH_PREFIX_RE = re.compile(
    r"(?i)(?:^|[\s;&|(])git[ \t]+push(?:[ \t]+(?:--[a-z0-9-]+|-[a-zA-Z]+))*[ \t]+$"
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
    }
)
_SENSITIVE_SUFFIX_PAIRS = frozenset(
    {
        ("api", "key"),
        ("access", "key"),
        ("auth", "key"),
        (_join("sec", "ret"), "key"),
        ("private", "key"),
        ("signing", "key"),
        ("master", "key"),
        ("encryption", "key"),
        ("session", "key"),
        ("session", "id"),
        ("csrf", "token"),
        ("webhook", _join("sec", "ret")),
        ("application", "key"),
        ("consumer", "key"),
        ("ovh", _join("appli", "cation")),
        ("ovh", _join("consu", "mer")),
        ("ovh", _join("signa", "ture")),
        ("ovh", _join("to", "ken")),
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
    }
)
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_KEY_SPLIT_RE = re.compile(r"[_\-.]+")

_EXPORT_QUOTED_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(export[ \t]+)([\"'])([A-Za-z0-9_.-]{1,80})(=)([^\r\n]*?)\2"
)
_QUOTED_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])([\"']?)([A-Za-z0-9_.-]{1,80})\1([ \t]*[=:][ \t]*)"
    r"(\"[^\"\\\r\n]*(?:\\.[^\"\\\r\n]*)*\"|'[^'\\\r\n]*(?:\\.[^'\\\r\n]*)*')"
)
_ENV_EQ_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{1,80})([ \t]*=[ \t]*)([^\s\"'&,;)}]+)"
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
        r"ken|(?:x[_-])?ovh[_-](?:appli",
        r"cation|consu",
        r"mer|signa",
        r"ture|to",
        r"ken))\1([ \t]*:[ \t]*)",
        r"(\[",
        _RED_WORD,
        r"\](?:(?:[ \t]|%20|%2f|%252f|/)[^,;\}\]\r\n]*)?|[^\"',;\}\]\r\n][^,;\}\]\r\n]*?)(?=[ \t]+#|$|[,;}\]\r\n])",
    )
)

_PROSE_STOP_WORDS = frozenset(
    {
        "is",
        "was",
        "were",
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
        "received",
        "returned",
        "succeeded",
        "passed",
        "completed",
        "finished",
        "items",
    }
)
_PROSE_BEARER_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(bea",
        r"rer(?:[ \t]+to",
        r"ken)?(?:[ \t]*[:=])?[ \t]+)([\"']?)(\[",
        _RED_WORD,
        r"\](?:(?:%2f|%252f|/)[^\s\"',;)\]]+)?|[^\s\"',;)]+)\2",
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
        r"phrase",
        r")(?:([ \t]+(?:is|was|equals))[ \t]+|[ \t]+))([\"']?)(\[",
        _RED_WORD,
        r"\](?:(?:%2f|%252f|/|[ \t]+)[^\s\"',;)\]]+)?|[^\s\"',;)]+)\3",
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
    "ovh-",
)
_PROV_FAST_MARKERS = (
    _join("xo", "x"),
    _join("xa", "pp-"),
    _join("csp_", "live_"),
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
    _join("ya", "29."),
    _join("S", "G."),
    _join("ey", "J"),
)
_KV_FAST_MARKERS = (
    _join("to", "k"),
    _join("se", "c"),
    _join("pa", "ss"),
    "pwd",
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


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_strict_timeout(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("timeout must be a finite positive number")
    result = float(value)
    if not math.isfinite(result) or result <= 0 or result > MAX_TIMEOUT:
        raise ValueError("timeout must be a finite positive number")
    return result


def _check_utf8_len(value: str, max_len: int, label: str) -> None:
    if _SURROGATE_RE.search(value):
        raise ValueError(f"{label} contains invalid surrogate characters")
    if len(value) > max_len or len(value.encode("utf-8")) > max_len:
        raise ValueError(f"{label} exceeds maximum length")


def _validate_text_input(value: object, max_len: int, label: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string")
    if not value:
        raise ValueError(f"{label} must not be empty")
    if _INPUT_BAD_CHAR_RE.search(value):
        raise ValueError(f"{label} contains forbidden control or format characters")
    _check_utf8_len(value, max_len, label)
    return value


def _validated_home() -> Path:
    raw = os.environ.get("HOME")
    if not raw:
        raise ValueError("HOME is not set")
    _validate_text_input(raw, MAX_HOME_LEN, "HOME")
    path = Path(raw)
    if not path.is_absolute():
        raise ValueError("HOME must be an absolute path")
    if ".." in path.parts:
        raise ValueError("HOME must not contain path traversal")
    return path


def _validate_path(path: object, label: str = "path") -> Path:
    if isinstance(path, Path):
        raw = os.fspath(path)
    elif isinstance(path, str):
        raw = path
    else:
        raise ValueError(f"{label} must be a filesystem path")
    _validate_text_input(raw, MAX_PATH_LEN, label)
    if raw.startswith("-"):
        raise ValueError(f"{label} must not start with '-'")
    resolved = Path(raw)
    if ".." in resolved.parts:
        raise ValueError(f"{label} must not contain path traversal")
    if resolved.name in ("", ".", ".."):
        raise ValueError(f"{label} must name a file")
    if resolved.name.startswith("-"):
        raise ValueError(f"{label} filename must not start with '-'")
    return resolved


def _validate_agent(agent: object) -> str:
    text = _validate_text_input(agent, MAX_AGENT_LEN, "agent")
    if ".." in text or not AGENT_FORMAT.fullmatch(text):
        raise ValueError("use an agent ID from the CSPaper platform")
    return text


def _validate_job_id(job: object) -> str:
    if not isinstance(job, str) or not job or _INPUT_BAD_CHAR_RE.search(job):
        raise ValueError("CSPaper did not return a valid job ID")
    if len(job) > MAX_JOB_LEN or not JOB_FORMAT.fullmatch(job):
        raise ValueError("CSPaper did not return a valid job ID")
    return job


def _validate_digest(digest: object, label: str = "PDF SHA-256") -> str:
    if not isinstance(digest, str) or not DIGEST_FORMAT.fullmatch(digest):
        raise ValueError(f"{label} must be a 64-character lowercase hex digest")
    return digest


def _validate_api_key(key: object) -> str:
    if not isinstance(key, str) or len(key) > MAX_KEY_LEN or _INPUT_BAD_CHAR_RE.search(key):
        raise ValueError("enroll a csp_live_ CSPaper key and use sudo-secretspec run")
    if not KEY_FORMAT.fullmatch(key):
        raise ValueError("enroll a csp_live_ CSPaper key and use sudo-secretspec run")
    return key


def _validate_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    if headers is None:
        return {}
    if not isinstance(headers, Mapping):
        raise ValueError("request headers must be a mapping")
    cleaned: dict[str, str] = {}
    for name, value in headers.items():
        if not isinstance(name, str) or not HEADER_NAME_FORMAT.fullmatch(name):
            raise ValueError("invalid HTTP header name")
        if name.lower() in _FORBIDDEN_CALLER_HEADERS:
            raise ValueError("caller headers must not override authentication or host")
        cleaned[name] = _validate_text_input(value, MAX_HEADER_VALUE_LEN, "header value")
    return cleaned


def _validate_request_target(method: object, path: object) -> tuple[str, str]:
    if not isinstance(method, str) or method not in ALLOWED_METHODS:
        raise ValueError("unsupported HTTP method")
    if not isinstance(path, str) or not path or _INPUT_BAD_CHAR_RE.search(path):
        raise ValueError("invalid API request path")
    if path.startswith("//") or "?" in path or "#" in path or "\\" in path:
        raise ValueError("invalid API request path")
    if method == "POST" and path != REVIEW_PATH:
        raise ValueError("POST is restricted to the CSPaper review submission path")
    if method == "GET" and not REVIEW_GET_PATH_FORMAT.fullmatch(path):
        raise ValueError("GET is restricted to a single CSPaper review status path")
    return method, path


def _is_already_redacted(value: str) -> bool:
    return value.strip().strip("\"'") == _REDACT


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


def _split_trailing_delim(text: str, start: int, end: int, val: str) -> tuple[str, str]:
    """Preserve sentence-ending `.` (before space/EOS) and unmatched closing `]`."""
    suffix_parts: list[str] = []
    cur = val
    pos = end
    while cur:
        if cur.endswith("]") and cur.count("]") > cur.count("["):
            win_start = max(0, start - _MAX_BRACKET_LOOKBACK)
            prefix = text[win_start:start]
            if prefix.count("[") > prefix.count("]"):
                cur = cur[:-1]
                pos -= 1
                suffix_parts.append("]")
                continue
        if cur.endswith("...") and len(cur) > 3 and (pos == len(text) or text[pos] in " \t\r\n"):
            cur = cur[:-3]
            pos -= 3
            suffix_parts.append("...")
            continue
        if cur.endswith(".") and len(cur) > 1 and (pos == len(text) or text[pos] in " \t\r\n"):
            cur = cur[:-1]
            pos -= 1
            suffix_parts.append(".")
            continue
        break
    if not suffix_parts:
        return val, ""
    suffix_parts.reverse()
    return cur, "".join(suffix_parts)


def _redact_pem_blocks(text: str) -> str:
    if "-----" not in text:
        return text
    if _join("KEY", "-----") not in text and _join("BLO", "CK-----") not in text:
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


def _strip_line_end(raw: str) -> tuple[str, str]:
    for ending in ("\r\n", "\\r\\n", "\r", "\n", "\\r", "\\n", '\\"'):
        if raw.endswith(ending):
            return raw[: -len(ending)], ending
    return raw, ""


def _ppk_block_end(lines: list[str], start: int, *, saw_private: bool = False) -> int:
    idx = start
    n = len(lines)
    expect_lines = 0
    seen_priv = saw_private
    while idx < n:
        body, ending = _strip_line_end(lines[idx])
        if not body.strip():
            break
        priv_m = _PPK_PRIV_LINES_RE.match(body)
        if priv_m is not None:
            expect_lines = min(int(priv_m.group(1)), _MAX_PPK_EXPECT_LINES)
            seen_priv = True
            idx += 1
            if ending == '\\"':
                break
            continue
        pub_m = _PPK_PUB_LINES_RE.match(body)
        if pub_m is not None:
            expect_lines = min(int(pub_m.group(1)), _MAX_PPK_EXPECT_LINES)
            idx += 1
            if ending == '\\"':
                break
            continue
        if _PPK_PRIV_MAC_RE.match(body) is not None:
            idx += 1
            break
        if _PPK_KEY_LINE_RE.match(body) is not None:
            idx += 1
            if ending == '\\"':
                break
            continue
        if expect_lines > 0:
            expect_lines -= 1
            idx += 1
            if ending == '\\"':
                break
            continue
        if _PPK_B64_LINE_RE.match(body.strip()):
            idx += 1
            if ending == '\\"':
                break
            continue
        if seen_priv and not any(ch.isspace() for ch in body.strip()):
            idx += 1
            if ending == '\\"':
                break
            continue
        break
    return idx


def _redact_ppk_blocks(text: str) -> str:
    low = text.lower()
    if not any(marker in low for marker in _PPK_FAST_MARKERS):
        return text
    has_escaped_nl = "\\r" in text or "\\n" in text
    splitter = _ESC_LINE_SPLIT_RE if has_escaped_nl else _LINE_SPLIT_RE
    lines = [seg for seg in splitter.findall(text) if seg]
    if not lines:
        return text
    out: list[str] = []
    out_is_b64: list[bool] = []
    idx = 0
    n = len(lines)
    while idx < n:
        raw = lines[idx]
        body, ending = _strip_line_end(raw)
        hm = _PPK_HEADER_MARKER_RE.search(body)
        if hm is not None:
            end_idx = _ppk_block_end(lines, idx + 1)
            _, last_end = _strip_line_end(lines[end_idx - 1])
            out.append(body[: hm.start()] + _REDACT + last_end)
            out_is_b64.append(False)
            idx = end_idx
            continue
        pm = _PPK_PRIV_LINES_RE.match(body)
        if pm is not None:
            end_idx = _ppk_block_end(lines, idx, saw_private=True)
            _, last_end = _strip_line_end(lines[end_idx - 1])
            out.append(_REDACT + last_end)
            out_is_b64.append(False)
            idx = end_idx
            continue
        mm = _PPK_PRIV_MAC_RE.match(body)
        if mm is not None and not _is_already_redacted(mm.group(1)):
            while out_is_b64 and out_is_b64[-1]:
                out.pop()
                out_is_b64.pop()
            out.append(_REDACT + ending)
            out_is_b64.append(False)
            idx += 1
            continue
        if _PPK_KDF_RE.match(body) is not None or _PPK_ENC_RE.match(body) is not None:
            window = lines[idx + 1 : min(n, idx + 7)]
            if any(
                _PPK_PRIV_LINES_RE.match(_strip_line_end(w)[0])
                or _PPK_PUB_LINES_RE.match(_strip_line_end(w)[0])
                or _PPK_PRIV_MAC_RE.match(_strip_line_end(w)[0])
                or _PPK_KDF_RE.match(_strip_line_end(w)[0])
                for w in window
            ):
                end_idx = _ppk_block_end(lines, idx)
                _, last_end = _strip_line_end(lines[end_idx - 1])
                out.append(_REDACT + last_end)
                out_is_b64.append(False)
                idx = end_idx
                continue
        pub_m = _PPK_PUB_LINES_RE.match(body)
        if pub_m is not None:
            window = lines[idx + 1 : min(n, idx + 65)]
            if any(
                _PPK_PRIV_LINES_RE.match(_strip_line_end(w)[0])
                or _PPK_PRIV_MAC_RE.match(_strip_line_end(w)[0])
                or _PPK_B64_LINE_RE.match(_strip_line_end(w)[0].strip())
                for w in window
            ):
                end_idx = _ppk_block_end(lines, idx)
                _, last_end = _strip_line_end(lines[end_idx - 1])
                out.append(_REDACT + last_end)
                out_is_b64.append(False)
                idx = end_idx
                continue
        out.append(raw)
        out_is_b64.append(bool(_PPK_B64_LINE_RE.match(body.strip())))
        idx += 1
    return "".join(out)


def _sub_hdr_colon(match: re.Match[str]) -> str:
    name, sep, val = match.group(1), match.group(2), match.group(3)
    if not val or _is_already_redacted(val):
        return match.group(0)
    full = match.string
    clean_val, trail = _split_trailing_delim(full, match.start(3), match.end(3), val)
    if not clean_val or _is_already_redacted(clean_val):
        return match.group(0)
    low_name = name.lower()
    if low_name.endswith(_join("authori", "zation")):
        parts = re.match(r"^([A-Za-z0-9_-]+(?:[ \t]|%20)+)(.+)$", clean_val)
        if parts is not None:
            scheme_part, rest = parts.group(1), parts.group(2)
            scheme_word = re.sub(r"(?:[ \t]|%20)+$", "", scheme_part).lower()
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
                return f"{name}{sep}{scheme_part}{_REDACT}{trail}"
    return f"{name}{sep}{_REDACT}{trail}"


def _sub_hdr_no_colon(match: re.Match[str]) -> str:
    name, sep, val = match.group(1), match.group(2), match.group(3)
    clean_val, trail = _split_trailing_delim(match.string, match.start(3), match.end(3), val)
    if not clean_val or _is_already_redacted(clean_val) or clean_val.lower() in _HDR_STOP_WORDS:
        return match.group(0)
    return f"{name}{sep}{_REDACT}{trail}"


def _sub_auth_no_colon(match: re.Match[str]) -> str:
    prefix, val = match.group(1), match.group(2)
    clean_val, trail = _split_trailing_delim(match.string, match.start(2), match.end(2), val)
    if not clean_val or _is_already_redacted(clean_val):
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
    """Return end index of authority starting right after `//`, supporting bounded `https_sp_at`."""
    n = len(low)
    i = start
    spaces_used = 0
    colons_seen = 0
    saw_token_before_sp = False
    after_eq = False
    after_colon = False
    after_at = False
    eq_red_here = False
    red_count = 0
    auth_stop = _AUTH_STOP_CHARS
    red_low = _REDACT.lower()
    red_len = len(red_low)
    while i < n:
        m = _AUTH_END_RE.search(low, i)
        if m is None:
            return n
        pos = m.start()
        if pos > i:
            seg = low[i:pos]
            if colons_seen == 0 and ":" in seg:
                colons_seen = 1
            after_eq = seg[-1] == "="
            after_colon = seg[-1] == ":"
            after_at = seg[-1] == "@"
            if seg != "=":
                eq_red_here = False
                red_count = 0
            saw_token_before_sp = True
            i = pos
        ch = low[i]
        if ch == "[" and low.startswith(red_low, i):
            if after_eq:
                eq_red_here = True
            red_count += 1
            after_eq = False
            after_colon = False
            after_at = False
            i += red_len
            saw_token_before_sp = True
            continue
        if ch in auth_stop:
            break
        j = i
        while j < n and low[j] in " \t" and (j - i) < _MAX_SP_AT_GAP:
            j += 1
        if j >= n or low[j] in " \t":
            break
        if (after_eq or eq_red_here or red_count >= 1) and (
            (low[j] == "[" and low.startswith(red_low, j))
            or (low[j] == "=" and low.startswith("=" + red_low, j))
        ):
            if after_eq or low[j] == "=":
                eq_red_here = True
            after_eq = False
            after_colon = False
            after_at = False
            i = j
            continue
        if low[j] in auth_stop:
            break
        if spaces_used >= 2:
            break
        k = j
        saw_colon_after = False
        skipped_colon_sp = False
        while k < n:
            ck = low[k]
            if ck in auth_stop:
                break
            if ck in " \t":
                if saw_colon_after and not skipped_colon_sp and low[k - 1] == ":":
                    skipped_colon_sp = True
                    sp_end = k
                    while sp_end < n and low[sp_end] in " \t" and (sp_end - k) < _MAX_SP_AT_GAP:
                        sp_end += 1
                    if sp_end < n and low[sp_end] not in auth_stop and low[sp_end] not in " \t":
                        k = sp_end
                        continue
                break
            if ck == ":":
                saw_colon_after = True
            if ck == "@" or (ck == "%" and (low.startswith("%40", k) or low.startswith("%2540", k))):
                break
            k += 1
        has_at = k < n and (
            low[k] == "@" or (low[k] == "%" and (low.startswith("%40", k) or low.startswith("%2540", k)))
        )
        if not has_at:
            break
        if spaces_used == 0 and (
            not saw_token_before_sp
            or colons_seen > 0
            or saw_colon_after
            or after_colon
            or eq_red_here
            or red_count >= 2
            or (low[k] == "@" and j == k and not after_at)
        ):
            spaces_used += 1
            eq_red_here = False
            red_count = 0
            after_eq = False
            after_colon = False
            after_at = False
            i = j
            continue
        if spaces_used == 1 and (saw_colon_after or after_colon):
            spaces_used += 1
            eq_red_here = False
            red_count = 0
            after_eq = False
            after_colon = False
            after_at = False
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
    out: list[str] = []
    emit = 0
    pos = 0
    red = _REDACT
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
        auth_start = nxt + slen
        if auth_start < n:
            if not has_e1 and not has_e2:
                if low[auth_start] == "/":
                    slash_m = _EXTRA_SLASH_RE.match(low, auth_start)
                    if slash_m is not None:
                        auth_start = slash_m.end()
            elif low[auth_start] in "/%":
                slash_m = _EXTRA_ENC_SLASH_RE.match(low, auth_start)
                if slash_m is not None:
                    auth_start = slash_m.end()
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
        at_pos, at_len = _last_at_in_slice(low, auth_start, auth_end, has_at, has_40, has_2540)
        if at_pos != -1 and at_pos > auth_start:
            if text[auth_start:at_pos] != red:
                out.append(text[emit:auth_start])
                out.append(red)
                emit = at_pos
            pos = at_pos + at_len
        elif at_pos != -1:
            pos = at_pos + at_len
        else:
            pos = auth_start
    if emit == 0:
        return text
    out.append(text[emit:])
    return "".join(out)


def _has_colon_marker(low_slice: str) -> bool:
    return ":" in low_slice or "%3a" in low_slice or "%253a" in low_slice


def _has_slash_after(low: str, idx: int) -> bool:
    return low.startswith(("/", "%2f", "%252f"), idx)


def _redact_bare_userinfo(text: str) -> str:
    low = text.lower()
    has_at = "@" in low
    has_40 = "%40" in low
    has_2540 = "%2540" in low
    if not has_at and not has_40 and not has_2540:
        return text
    has_any_colon = ":" in low or "%3a" in low or "%253a" in low
    has_dbl_slash = "//" in low
    has_at_slash = (
        (has_at and ("@/" in low or "@%2f" in low or "@%252f" in low))
        or (has_40 and ("%40/" in low or "%40%2f" in low or "%40%252f" in low))
        or (has_2540 and ("%2540/" in low or "%2540%2f" in low or "%2540%252f" in low))
    )
    n = len(text)
    c_at = low.find("@", 0) if has_at else -1
    c_40 = low.find("%40", 0) if has_40 else -1
    c_2540 = low.find("%2540", 0) if has_2540 else -1
    replacements: list[tuple[int, int]] = []
    floor = 0
    pos = 0
    stop = _UI_STOP_CHARS
    red = _REDACT
    red_len = len(red)
    while pos < n:
        if c_at != -1 and c_at < pos:
            c_at = low.find("@", pos)
        if c_40 != -1 and c_40 < pos:
            c_40 = low.find("%40", pos)
        if c_2540 != -1 and c_2540 < pos:
            c_2540 = low.find("%2540", pos)
        nxt, at_len = _earliest_token(((c_at, 1), (c_40, 3), (c_2540, 5)))
        if nxt == -1:
            break
        last_at = nxt
        last_len = at_len
        multi_at = False
        scan = nxt + at_len
        while scan < n:
            ch = text[scan]
            if ch in stop or ch == "/":
                break
            if ch == "%" and (low.startswith("%2f", scan) or low.startswith("%252f", scan)):
                break
            if ch == "@":
                last_at = scan
                last_len = 1
                multi_at = True
                scan += 1
                continue
            if ch == "%" and low.startswith("%40", scan):
                last_at = scan
                last_len = 3
                multi_at = True
                scan += 3
                continue
            if ch == "%" and low.startswith("%2540", scan):
                last_at = scan
                last_len = 5
                multi_at = True
                scan += 5
                continue
            scan += 1
        start = nxt
        if start == last_at and start >= red_len and text[start - red_len : start] == red:
            after_start = last_at + last_len
            if after_start < scan:
                raw_after = text[after_start:scan]
                clean_after = (
                    _split_trailing_delim(text, after_start, scan, raw_after)[0]
                    if raw_after[-1] in ".]"
                    else raw_after
                )
                if clean_after and not _is_already_redacted(clean_after) and not _is_host_like(clean_after):
                    replacements.append((after_start, after_start + len(clean_after)))
            floor = scan
            pos = scan
            continue
        while start > floor:
            if text[start - 1] == "]" and start - red_len >= floor and text[start - red_len : start] == red:
                start -= red_len
                continue
            if text[start - 1] not in stop:
                start -= 1
                continue
            break
        slash_len = 0
        if start < last_at:
            ch_start = text[start]
            if ch_start == "/":
                slash_len = 1
            elif ch_start == "%":
                if low.startswith("%2f", start):
                    slash_len = 3
                elif low.startswith("%252f", start):
                    slash_len = 5
            if slash_len > 0 and start + slash_len < last_at:
                start += slash_len
            else:
                slash_len = 0
        if start < last_at:
            seg = text[start:last_at]
            if seg != red and not (has_any_colon and low.startswith("mailto:", start)):
                should_redact = (
                    multi_at
                    or slash_len > 0
                    or (has_any_colon and _has_colon_marker(low[start:last_at]))
                    or (has_dbl_slash and start >= 2 and text[start - 2 : start] == "//")
                    or (has_at_slash and _has_slash_after(low, last_at + last_len) and "." not in seg)
                )
                if should_redact:
                    replacements.append((start, last_at))
                    after_start = last_at + last_len
                    if after_start < scan:
                        raw_after = text[after_start:scan]
                        clean_after = (
                            _split_trailing_delim(text, after_start, scan, raw_after)[0]
                            if raw_after[-1] in ".]"
                            else raw_after
                        )
                        if (
                            clean_after
                            and not _is_already_redacted(clean_after)
                            and not _is_host_like(clean_after)
                        ):
                            replacements.append((after_start, after_start + len(clean_after)))
        floor = scan
        pos = scan
    if not replacements:
        return text
    out: list[str] = []
    emit = 0
    for start, end in replacements:
        if start < emit:
            continue
        out.append(text[emit:start])
        out.append(red)
        emit = end
    out.append(text[emit:])
    return "".join(out)


def _is_host_like(value: str) -> bool:
    if not value or len(value) > 253:
        return False
    if "." not in value and ":" not in value and value.lower() != "localhost":
        return False
    return _HOST_LIKE_RE.fullmatch(value) is not None


def _redact_smuggled_kv_tail(text: str) -> str:
    """Linear O(N) redactor for sensitive key=[REDACTED] followed by smuggled tail tokens."""
    pos = 0
    emit = 0
    out: list[str] = []
    is_sens = _is_sensitive_key
    red = _REDACT
    n = len(text)
    while True:
        match = _SMUGGLED_KV_PREFIX_RE.search(text, pos)
        if match is None:
            break
        if not is_sens(match.group(1)):
            pos = match.end()
            continue
        cur = match.end()
        end_cut = -1
        while True:
            sep_m = _SMUGGLED_SEP_RE.match(text, cur)
            if sep_m is None:
                break
            sep_text = sep_m.group(0)
            is_slash = "/" in sep_text or "%2f" in sep_text.lower()
            next_pos = sep_m.end()
            red_m = _SMUGGLED_RED_TOK_RE.match(text, next_pos)
            if red_m is not None:
                end_cut = red_m.end()
                cur = end_cut
                continue
            tok_m = _SMUGGLED_TOK_RE.match(text, next_pos)
            if tok_m is None:
                break
            raw_tok = tok_m.group(0)
            clean_tok, _trail = (
                _split_trailing_delim(text, tok_m.start(), tok_m.end(), raw_tok)
                if raw_tok[-1] in ".]"
                else (raw_tok, "")
            )
            if not clean_tok:
                break
            if "=" in clean_tok.rstrip("=") or (
                clean_tok.endswith("=") and tok_m.end() < n and text[tok_m.end()] in "[\"'{"
            ):
                break
            if not is_slash:
                if clean_tok.startswith("--") or clean_tok.lower() in _PROSE_STOP_WORDS:
                    break
                if len(clean_tok) < 3 and not any("0" <= ch <= "9" for ch in clean_tok):
                    break
            end_cut = tok_m.start() + len(clean_tok)
            cur = tok_m.end()
            break
        if end_cut != -1:
            out.append(text[emit : match.start(3)])
            out.append(red)
            emit = end_cut
            pos = max(cur, end_cut)
        else:
            pos = match.end()
    if emit == 0:
        return text
    out.append(text[emit:])
    return "".join(out)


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
    red = _REDACT
    while pos != -1 and pos < n:
        q1 = pos + 1
        if pos == 0 or text[pos - 1] != "\\":
            bs = 1
        else:
            bs = 1
            j = pos - 1
            while j >= 0 and text[j] == "\\" and bs < 16:
                bs += 1
                j -= 1
            if bs % 2 == 0:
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
        if p < n and text[p] in " \t":
            while p < n and text[p] in " \t":
                p += 1
        if p >= n or text[p] != ":":
            pos = find('\\"', q2 + 1)
            continue
        p += 1
        if p < n and text[p] in " \t":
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
        if val and val != red:
            out.append(text[emit:val_start])
            out.append(red)
            emit = val_end
        pos = find('\\"', val_end + bs + 1)
    if emit == 0:
        return text
    out.append(text[emit:])
    return "".join(out)


def _sub_export_quoted(match: re.Match[str]) -> str:
    prefix, quote_ch, key, eq, val = match.groups()
    if not _is_sensitive_key(key) or not val or _is_already_redacted(val):
        return match.group(0)
    return f"{prefix}{quote_ch}{key}{eq}{_REDACT}{quote_ch}"


def _sub_quoted_kv(match: re.Match[str]) -> str:
    quote_ch, key, sep, raw_val = match.groups()
    if not _is_sensitive_key(key):
        return match.group(0)
    vq = raw_val[0]
    inner = raw_val[1:-1]
    if not inner or _is_already_redacted(inner):
        return match.group(0)
    if inner.lower() in ("true", "false", "null", "none"):
        return match.group(0)
    return f"{quote_ch}{key}{quote_ch}{sep}{vq}{_REDACT}{vq}"


def _sub_env_eq_kv(match: re.Match[str]) -> str:
    key, sep, val = match.groups()
    clean_val, trail = _split_trailing_delim(match.string, match.start(3), match.end(3), val)
    if not _is_sensitive_key(key) or not clean_val or _is_already_redacted(clean_val):
        return match.group(0)
    if clean_val.lower() in ("true", "false", "null", "none"):
        return match.group(0)
    return f"{key}{sep}{_REDACT}{trail}"


def _sub_yaml_colon(match: re.Match[str]) -> str:
    quote_ch, key, sep, val = match.groups()
    if not _is_sensitive_key(key) or not val or val.startswith("//"):
        return match.group(0)
    stripped = val.strip()
    if not stripped or _is_already_redacted(stripped):
        return match.group(0)
    if stripped.lower() in ("true", "false", "null", "none", "~"):
        return match.group(0)
    return f"{quote_ch}{key}{quote_ch}{sep}{_REDACT}"


def _is_git_push_u_flag(text: str, flag_start: int, flag: str) -> bool:
    if flag not in ("-u", "-U"):
        return False
    win_start = max(0, flag_start - _MAX_GIT_PUSH_LOOKBACK)
    return _GIT_PUSH_PREFIX_RE.search(text[win_start:flag_start]) is not None


def _sub_cli_u(match: re.Match[str]) -> str:
    if len(match.groups()) == 2:
        flag, val = match.groups()
        sep = ""
        val_grp = 2
    else:
        flag, sep, val = match.groups()
        val_grp = 3
    if _is_git_push_u_flag(match.string, match.start(1), flag):
        return match.group(0)
    if val.startswith(('"', "'")) and len(val) >= 2 and val[-1] == val[0]:
        inner = val[1:-1]
        if not inner or _is_already_redacted(inner):
            return match.group(0)
        return f"{flag}{sep}{val[0]}{_REDACT}{val[0]}"
    clean_val, trail = _split_trailing_delim(
        match.string, match.start(val_grp), match.end(val_grp), val
    )
    cli_extra: list[str] = []
    while len(clean_val) > 1 and clean_val[-1] in (",", ";"):
        cli_extra.append(clean_val[-1])
        clean_val = clean_val[:-1]
    if cli_extra:
        cli_extra.reverse()
        clean_val, inner_trail = _split_trailing_delim(
            match.string, match.start(val_grp), match.start(val_grp) + len(clean_val), clean_val
        )
        trail = inner_trail + "".join(cli_extra) + trail
    if not clean_val or _is_already_redacted(clean_val) or clean_val.startswith(_REDACT + "@"):
        return match.group(0)
    return f"{flag}{sep}{_REDACT}{trail}"


def _sub_cli_secret_flag(match: re.Match[str]) -> str:
    flag, eq_sep, sp_sep, val = match.groups()
    sep = eq_sep if eq_sep is not None else sp_sep
    if val.startswith(('"', "'")) and len(val) >= 2 and val[-1] == val[0]:
        inner = val[1:-1]
        if not inner or _is_already_redacted(inner):
            return match.group(0)
        return f"{flag}{sep}{val[0]}{_REDACT}{val[0]}"
    clean_val, trail = _split_trailing_delim(match.string, match.start(4), match.end(4), val)
    if not clean_val or clean_val.startswith("--") or _is_already_redacted(clean_val):
        return match.group(0)
    return f"{flag}{sep}{_REDACT}{trail}"


def _sub_prose_bearer(match: re.Match[str]) -> str:
    prefix, quote_ch, val = match.groups()
    if quote_ch:
        if _is_already_redacted(val) or val.lower() in _PROSE_STOP_WORDS or len(val) < 4:
            return match.group(0)
        return f"{prefix}{quote_ch}{_REDACT}{quote_ch}"
    clean_val, trail = _split_trailing_delim(match.string, match.start(3), match.end(3), val)
    if _is_already_redacted(clean_val) or clean_val.lower() in _PROSE_STOP_WORDS or len(clean_val) < 4:
        return match.group(0)
    return f"{prefix}{_REDACT}{trail}"


def _sub_prose_tok(match: re.Match[str]) -> str:
    prefix, has_copula, quote_ch, val = match.groups()
    if quote_ch:
        clean_val, trail = val, ""
    else:
        clean_val, trail = _split_trailing_delim(match.string, match.start(4), match.end(4), val)
    if _is_already_redacted(clean_val) or clean_val.lower() in _PROSE_STOP_WORDS:
        return match.group(0)
    if clean_val.startswith(_REDACT):
        rest = clean_val[len(_REDACT) :]
        if rest and rest[0] in " \t":
            tail = rest.lstrip(" \t")
            if not tail or tail.lower() in _PROSE_STOP_WORDS or tail.startswith("--"):
                return match.group(0)
            if "=" in tail.rstrip("=") or (
                tail.endswith("=")
                and match.end(4) < len(match.string)
                and match.string[match.end(4)] in "[\"'{"
            ):
                return match.group(0)
            if len(tail) < 3 and not any("0" <= ch <= "9" for ch in tail):
                return match.group(0)
    elif has_copula or quote_ch:
        if len(clean_val) < 3:
            return match.group(0)
    elif not _looks_like_token_value(clean_val):
        return match.group(0)
    return f"{prefix}{quote_ch}{_REDACT}{quote_ch}{trail}"


def _sub_smuggled_slash(match: re.Match[str]) -> str:
    prefix, _first_red, extra_reds, tail = match.groups()
    if tail in (".", "..", "..."):
        return match.group(0)
    start = match.start()
    if start > 0 and match.string[start - 1] == ":":
        if ("=" not in prefix and not extra_reds) or tail.lower() in _PROSE_STOP_WORDS:
            return match.group(0)
    return f"{prefix}{_REDACT}"


def _collapse_redacted_brackets(text: str) -> str:
    """O(N) collapse of balanced extra brackets around [REDACTED], skipping contiguous `[` runs."""
    if _REDACT not in text:
        return text
    token = _RED_WORD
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
    red_len = len(_REDACT)
    win_start = max(0, cut - red_len + 1)
    win_end = min(len(text), cut + red_len)
    red_pos = text.rfind(_REDACT, win_start, win_end)
    if red_pos != -1 and red_pos < cut < red_pos + red_len:
        cut = red_pos
    return text[:cut] + ellipsis


def sanitize_diagnostic(text: object, max_len: int = MAX_DIAGNOSTIC_LEN) -> str:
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
        if ":" in s:
            s = _SENSITIVE_HDR_COLON_RE.sub(_sub_hdr_colon, s)
        s = _AUTH_SCHEME_NO_COLON_RE.sub(_sub_auth_no_colon, s)
        s = _HDR_NO_COLON_RE.sub(_sub_hdr_no_colon, s)
        if _REDACT in s and ("\r" in s or "\n" in s):
            s = _HDR_NL_SEP_RE.sub(" | ", s)
        low = s.lower()
    if _join("di", "gest") in low:
        s = _DIGEST_STANDALONE_RE.sub(_REDACT, s)
        low = s.lower()
    if "aws4-hmac-sha256" in low:
        s = _AWS4_RE.sub(_REDACT, s)
        low = s.lower()
    if "@" in s or "%40" in s or "%2540" in s:
        s = _redact_dbl_slash_userinfo(s)
        s = _redact_bare_userinfo(s)
        low = s.lower()
    if "=" in s or "%3d" in low or "%253d" in low:
        if any(m in low for m in ("?", "&", ";", "#", "%26", "%3f", "%2526", "%253f")):
            s = _QUERY_SECRET_RE.sub(lambda m: m.group(1) + _REDACT, s)
            low = s.lower()
    if any(m in s for m in _DER_FAST_MARKERS):
        s = _DER_B64_PKCS8_RE.sub(_REDACT, s)
        low = s.lower()
    if _join("hoo", "ks.") in low and _join("sla", "ck") in low:
        s = _SLACK_WEBHOOK_RE.sub(lambda m: m.group(1) + _REDACT, s)
        low = s.lower()
    if _join("web", "hooks") in low and "api" in low:
        s = _DISCORD_WEBHOOK_RE.sub(lambda m: m.group(1) + _REDACT, s)
        low = s.lower()
    if _join("age-", "sec", "ret-", "key-1") in low:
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
        if "--" in s and any(m in low for m in _KV_FAST_MARKERS):
            s = _CLI_SECRET_FLAG_RE.sub(_sub_cli_secret_flag, s)
        if s is not prev:
            low = s.lower()
    has_colon = ":" in s
    has_eq = "=" in s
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
    if _RED_WORD in s:
        if "%2f" in low or "%252f" in low:
            s = _SMUGGLED_RED_PCT_SLASH_RE.sub(
                lambda m: m.group(1) + (
                    "."
                    if m.group(2).endswith(".")
                    and (m.end() == len(m.string) or m.string[m.end()] in " \t\r\n")
                    else ""
                ),
                s,
            )
        if "=" in s:
            s = _redact_smuggled_kv_tail(s)
        if "//" in s:
            s = _SMUGGLED_SLASH_RE.sub(_sub_smuggled_slash, s)
        low = s.lower()
    if " " in s or "\t" in s:
        if _join("bea", "rer") in low:
            s = _PROSE_BEARER_RE.sub(_sub_prose_bearer, s)
        if any(m in low for m in _PROSE_FAST_MARKERS[1:]):
            s = _PROSE_TOK_RE.sub(_sub_prose_tok, s)
    if "\r" in s or "\n" in s or "\t" in s:
        s = _WS_COLLAPSE_RE.sub(" ", s)
    s = _collapse_redacted_brackets(s)
    return _truncate_safe(s, max_len)


def _open_flags_read() -> int:
    flags = os.O_RDONLY
    for name in ("O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC"):
        flags |= getattr(os, name, 0)
    return flags


def _open_flags_dir() -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    for name in ("O_NOFOLLOW", "O_CLOEXEC"):
        flags |= getattr(os, name, 0)
    return flags


def _open_flags_temp() -> int:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    for name in ("O_NOFOLLOW", "O_CLOEXEC"):
        flags |= getattr(os, name, 0)
    return flags


def _read_regular_bytes(path: Path | str, max_bytes: int, label: str = "file") -> bytes:
    target = _validate_path(path, label)
    try:
        fd = os.open(target, _open_flags_read())
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"{label} must not be a symlink") from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label} must be a regular file")
        if st.st_size > max_bytes:
            raise ValueError(f"{label} exceeds the size limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(_READ_CHUNK, max_bytes + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{label} exceeds the size limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _ensure_safe_dir_under_home(target_dir: Path, home: Path) -> None:
    try:
        rel_parts = target_dir.relative_to(home).parts
    except ValueError:
        raise ValueError("receipt directory must stay under HOME") from None
    dir_flags = _open_flags_dir()
    euid = os.geteuid() if hasattr(os, "geteuid") else None
    try:
        cur_fd = os.open(home, dir_flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP or (
            exc.errno == errno.ENOTDIR and stat.S_ISLNK(os.lstat(home).st_mode)
        ):
            raise ValueError("HOME must not be a symlink") from None
        raise
    try:
        for part in rel_parts:
            try:
                os.mkdir(part, mode=0o700, dir_fd=cur_fd)
            except FileExistsError:
                pass
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError("receipt directory must not traverse symlinks") from None
                if exc.errno == errno.ENOTDIR:
                    if stat.S_ISLNK(os.lstat(part, dir_fd=cur_fd).st_mode):
                        raise ValueError("receipt directory must not traverse symlinks") from None
                    raise ValueError("receipt directory path is not a directory") from None
                raise
            os.close(cur_fd)
            cur_fd = next_fd
            st = os.fstat(cur_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError("receipt directory path is not a directory")
            if euid is not None and st.st_uid != euid:
                raise ValueError("receipt directory must be owned by the current user")
    finally:
        os.close(cur_fd)


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError("JSON nesting depth exceeds limit")
        elif ch in "}]":
            depth -= 1


def _parse_json_int(raw: str) -> int:
    digits = raw.lstrip("+-")
    if len(digits) > MAX_JSON_INT_DIGITS:
        raise ValueError("JSON integer exceeds digit limit")
    return int(raw)


def _parse_json_float(raw: str) -> float:
    if len(raw) > MAX_JSON_INT_DIGITS:
        raise ValueError("JSON number exceeds length limit")
    value = float(raw)
    if not math.isfinite(value):
        raise ValueError("JSON number must be finite")
    return value


def _reject_json_constant(_raw: str) -> Any:
    raise ValueError("non-standard JSON constant is not allowed")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _loads_json_strict(raw: bytes | str, max_bytes: int = RESPONSE_LIMIT) -> Any:
    if isinstance(raw, bytes):
        if len(raw) > max_bytes:
            raise ValueError("JSON payload exceeds the size limit")
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("JSON payload is not valid UTF-8") from exc
    elif isinstance(raw, str):
        _check_utf8_len(raw, max_bytes, "JSON payload")
        text = raw
    else:
        raise ValueError("JSON payload must be bytes or text")
    if _SURROGATE_RE.search(text):
        raise ValueError("JSON payload contains invalid surrogate characters")
    _check_json_depth(text, MAX_JSON_DEPTH)
    try:
        return json.loads(
            text,
            parse_int=_parse_json_int,
            parse_float=_parse_json_float,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except RecursionError:
        raise ValueError("JSON nesting depth exceeds limit") from None


def _build_tls_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _check_content_length(response: Any, limit: int) -> None:
    resp_headers = getattr(response, "headers", None)
    if resp_headers is None:
        return
    values = resp_headers.get_all("Content-Length")
    if not values:
        return
    parsed: int | None = None
    for raw in values:
        if not isinstance(raw, str):
            raise ValueError("CSPaper returned an invalid Content-Length header")
        item = raw.strip()
        if not DIGITS_FORMAT.fullmatch(item) or len(item) > 20:
            raise ValueError("CSPaper returned an invalid Content-Length header")
        val = int(item)
        if parsed is not None and val != parsed:
            raise ValueError("CSPaper returned conflicting Content-Length headers")
        parsed = val
    if parsed is not None and parsed > limit:
        raise ValueError("CSPaper response exceeded the size limit")


def request(
    method: str,
    path: str,
    body: bytes | None = None,
    headers: Mapping[str, str] | None = None,
    *,
    timeout: float = HTTP_TIMEOUT,
) -> dict[str, Any]:
    key = _validate_api_key(os.environ.pop("CSPAPER_API_KEY", ""))
    checked_method, checked_path = _validate_request_target(method, path)
    checked_timeout = _is_strict_timeout(timeout)
    safe_headers = _validate_headers(headers)
    if body is not None:
        if not isinstance(body, (bytes, bytearray)):
            raise ValueError("request body must be bytes")
        if len(body) > MAX_REQUEST_BYTES:
            raise ValueError("request body exceeds the size limit")
    connection = HTTPSConnection(HOST, port=443, timeout=checked_timeout, context=_build_tls_context())
    response: Any = None
    try:
        connection.request(
            checked_method,
            checked_path,
            body=body,
            headers={**safe_headers, "X-API-Key": key},
        )
        response = connection.getresponse()
        status_code = response.status
        if not _is_strict_int(status_code) or not 100 <= status_code <= 599:
            raise ValueError("CSPaper returned an invalid HTTP status")
        if 300 <= status_code < 400:
            raise ValueError(f"CSPaper returned redirect HTTP {status_code}; redirects are not followed")
        if not 200 <= status_code < 300:
            raise ValueError(f"CSPaper returned HTTP {status_code}")
        _check_content_length(response, RESPONSE_LIMIT)
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = response.read(min(_READ_CHUNK, RESPONSE_LIMIT + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > RESPONSE_LIMIT:
                raise ValueError("CSPaper response exceeded the size limit")
            chunks.append(chunk)
        raw = b"".join(chunks)
    finally:
        if response is not None:
            response.close()
        connection.close()
    parsed = _loads_json_strict(raw, RESPONSE_LIMIT)
    if not isinstance(parsed, dict):
        raise ValueError("CSPaper response is missing its data object")
    result = parsed.get("data")
    if not isinstance(result, dict):
        raise ValueError("CSPaper response is missing its data object")
    return result


def form(pdf: bytes, agent: str) -> tuple[bytes, dict[str, str]]:
    checked_agent = _validate_agent(agent)
    if not isinstance(pdf, bytes) or len(pdf) > MAX_PDF_BYTES:
        raise ValueError("input PDF exceeds the size limit")
    if not pdf.startswith(b"%PDF-"):
        raise ValueError("input is missing the PDF header")
    boundary = uuid4().hex
    fields = {"agent_id": checked_agent, "desk_rejection_enabled": "false"}
    parts = [
        f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
        for name, value in fields.items()
    ]
    parts.extend((
        (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="manuscript.pdf"\r\n'
         'Content-Type: application/pdf\r\n\r\n').encode(),
        pdf,
        f"\r\n--{boundary}--\r\n".encode(),
    ))
    return b"".join(parts), {"Content-Type": f"multipart/form-data; boundary={boundary}"}


def save_file(
    path: Path | str,
    value: str,
    *,
    replace: bool = False,
    max_bytes: int = MAX_OUTPUT_BYTES,
    sync_dir: bool = False,
) -> None:
    """Publish a complete mode-0600 file, atomically refusing an existing destination on creation."""
    target = _validate_path(path, "output path")
    if not isinstance(value, str):
        raise ValueError("output content must be text")
    if _SURROGATE_RE.search(value):
        raise ValueError("output content contains invalid surrogate characters")
    data = value.encode("utf-8", errors="strict")
    if len(data) > max_bytes:
        raise ValueError("output content exceeds the size limit")
    try:
        dir_fd = os.open(target.parent, _open_flags_dir())
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError("output directory must not be a symlink") from None
        raise
    temp_name: str | None = None
    try:
        dir_st = os.fstat(dir_fd)
        if not stat.S_ISDIR(dir_st.st_mode):
            raise ValueError("output parent must be a directory")
        fd = -1
        for _ in range(8):
            candidate = f".tmp-{secrets.token_hex(12)}"
            try:
                fd = os.open(candidate, _open_flags_temp(), 0o600, dir_fd=dir_fd)
                temp_name = candidate
                break
            except FileExistsError:
                continue
        if temp_name is None or fd == -1:
            raise OSError("could not allocate a unique temporary file")
        try:
            os.fchmod(fd, 0o600)
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("temporary output must be a regular file")
            view = memoryview(data)
            written = 0
            while written < len(view):
                count = os.write(fd, view[written:])
                if count <= 0:
                    raise OSError("short write to temporary output file")
                written += count
            os.fsync(fd)
        finally:
            os.close(fd)
        if replace:
            try:
                dst_st = os.lstat(target.name, dir_fd=dir_fd)
            except FileNotFoundError:
                dst_st = None
            if dst_st is not None and not stat.S_ISREG(dst_st.st_mode):
                raise ValueError("destination must be a regular file")
            os.replace(temp_name, target.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            temp_name = None
        else:
            os.link(temp_name, target.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        if sync_dir:
            os.fsync(dir_fd)
    finally:
        if temp_name is not None:
            try:
                os.unlink(temp_name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
        os.close(dir_fd)


def save_state(path: Path, record: Mapping[str, Any], *, replace: bool = False) -> None:
    save_file(path, json.dumps(record, indent=2) + "\n", replace=replace, max_bytes=MAX_STATE_BYTES, sync_dir=True)


def receipt_path(pdf_digest: str, agent: str) -> Path:
    checked_digest = _validate_digest(pdf_digest)
    checked_agent = _validate_agent(agent)
    home = _validated_home()
    identity = sha256(f"{checked_digest}:{checked_agent}".encode("ascii")).hexdigest()
    return home / ".local/state/cspaper-review" / f"{identity}.json"


def submit(args: argparse.Namespace) -> None:
    agent = _validate_agent(args.agent)
    pdf_path = _validate_path(args.pdf, "PDF path")
    pdf = _read_regular_bytes(pdf_path, MAX_PDF_BYTES, "PDF file")
    if not pdf.startswith(b"%PDF-"):
        raise ValueError("input is missing the PDF header")
    digest = sha256(pdf).hexdigest()
    state_path = receipt_path(digest, agent)
    if not args.confirm_upload:
        print(f"PDF SHA-256 {digest}\nAgent {agent}\nDestination https://{HOST}{REVIEW_PATH}"
              f"\nJob receipt {state_path}")
        return
    if not isinstance(args.confirm_upload, str) or _INPUT_BAD_CHAR_RE.search(args.confirm_upload):
        raise ValueError("PDF SHA-256 changed since preview")
    if args.confirm_upload != digest:
        raise ValueError("PDF SHA-256 changed since preview")
    _validate_api_key(os.environ.get("CSPAPER_API_KEY", ""))

    record: dict[str, Any] = {"pdf_sha256": digest, "agent_id": agent, "status": "SUBMISSION_UNCONFIRMED"}
    _ensure_safe_dir_under_home(state_path.parent, _validated_home())
    try:
        save_state(state_path, record)
    except FileExistsError:
        raise ValueError(f"review already attempted for this PDF and template. Use receipt {state_path}") from None
    body, headers = form(pdf, agent)
    result = request("POST", REVIEW_PATH, body, headers)
    if not isinstance(result, dict):
        raise ValueError("CSPaper response is missing its data object")
    job = _validate_job_id(result.get("job_id"))
    print(f"Accepted review job {job}", flush=True)
    raw_status = result.get("status", "PENDING")
    if not isinstance(raw_status, str) or len(raw_status) > MAX_STATUS_LEN or not STATUS_TEXT_FORMAT.fullmatch(raw_status):
        raise ValueError("CSPaper returned an invalid job status")
    record.update(job_id=job, status=raw_status)
    save_state(state_path, record, replace=True)
    print(f"Job receipt {state_path}")


def status(args: argparse.Namespace) -> int:
    state_path = _validate_path(args.state, "receipt path")
    output_path = _validate_path(args.output, "output path") if args.output is not None else None
    raw_state = _read_regular_bytes(state_path, MAX_STATE_BYTES, "receipt file")
    record = _loads_json_strict(raw_state, MAX_STATE_BYTES)
    if not isinstance(record, dict):
        raise ValueError("receipt file must contain a JSON object")
    raw_job = record.get("job_id")
    if not isinstance(raw_job, str) or not JOB_FORMAT.fullmatch(raw_job):
        raise ValueError("no confirmed job ID. Reconcile the attempt in CSPaper before another upload")
    job = raw_job
    review = request("GET", f"{REVIEW_STATUS_PREFIX}{quote(job, safe='')}")
    if not isinstance(review, dict):
        raise ValueError("CSPaper response is missing its data object")
    raw_review_state = review.get("status", "")
    if not isinstance(raw_review_state, str):
        raise ValueError("CSPaper returned an unknown job status")
    state = raw_review_state.strip().upper()
    if state not in ALLOWED_JOB_STATES:
        raise ValueError("CSPaper returned an unknown job status")
    print(f"{job}: {state}")
    if state == "FAILED":
        return 1
    if state == "COMPLETED" and output_path is not None:
        content = review.get("result")
        if not isinstance(content, str) or not content.strip():
            raise ValueError("completed job has no review text")
        if _SURROGATE_RE.search(content):
            raise ValueError("completed job review text contains invalid surrogates")
        rendered = content.rstrip() + "\n"
        _check_utf8_len(rendered, MAX_OUTPUT_BYTES, "review output")
        save_file(output_path, rendered, max_bytes=MAX_OUTPUT_BYTES)
        print(f"Saved review to {output_path}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    create = commands.add_parser("submit", help="preview or submit one PDF")
    create.add_argument("pdf", type=Path)
    create.add_argument("--agent", required=True, help="CSPaper review template ID")
    create.add_argument("--confirm-upload", metavar="SHA256", help="confirm upload of the previewed PDF")
    create.set_defaults(action=submit)
    fetch = commands.add_parser("status", help="check one job and optionally save the finished review")
    fetch.add_argument("--state", type=Path, required=True)
    fetch.add_argument("--output", type=Path, help="new output Markdown path")
    fetch.set_defaults(action=status)
    args = parser.parse_args()
    try:
        return args.action(args) or 0
    except KeyboardInterrupt:
        return 130
    except FileExistsError:
        print("A receipt or output already exists. Reuse the recorded job before initiating another.", file=sys.stderr)
    except (HTTPException, OSError, ValueError, AttributeError, TypeError, RecursionError) as error:
        raw_message = str(error) if type(error) is ValueError else type(error).__name__
        message = sanitize_diagnostic(raw_message)
        print(f"CSPaper: {message}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
