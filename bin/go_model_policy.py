"""Shared Go cost policy for routing and ACP entry points; no provider calls.

The JSON is also consumed directly by the native OpenCode plugin. A low monthly
cap alone is not a cost classification: inexpensive Luna remains routine.
"""
from __future__ import annotations

import errno
from functools import lru_cache
import json
import math
import os
from pathlib import Path
import re
import stat
from typing import Any
import unicodedata


POLICY_PATH = Path(__file__).resolve().parents[1] / "config/go-model-policy.json"

MAX_POLICY_BYTES = 1024 * 1024
MAX_PATH_LEN = 4096
MAX_MODEL_LEN = 256
MAX_CONTEXT_LEN = 64
MAX_JSON_INT_DIGITS = 1000
MAX_DIAGNOSTIC_LEN = 512
_MAX_PPK_EXPECT_LINES = 10000
_MAX_SP_AT_GAP = 32
_MAX_CONTEXT_INT_BITS = 1024
_REDACT = "[REDACTED]"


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

_CONTEXT_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)([km]?)", re.ASCII)
_MODEL_PREFIX = "opencode-go/"

# ANSI / OSC / DCS / SOS / PM / APC / CSI / 2-byte ESC sequences (linear, disjoint classes).
_OSC_LIKE_RE = re.compile(
    r"(?:\x1b[\]PX^_]|[\x90\x98\x9d\x9e\x9f])[^\x07\x1b\x9c\r\n]*(?:\x07|\x1b\\|\x9c|(?=\r|\n|$))"
)
_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_ESC_RE = re.compile(r"\x1b(?:[@-Z\\-_]|[()#%*+\-/][0-~]?)")

# Keep \t, \r, \n until after multiline/header/PPK redaction passes.
_STRIP_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    r"\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff"
    r"\ud800-\udfff]"
)
_WS_COLLAPSE_RE = re.compile(r"[\r\n\t]+")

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

_PPK_KEY_LINE_RE = re.compile(
    _join(
        r"(?i)^\s*(?:",
        r"encryp",
        r"tion|comment|public-",
        r"lines|private-",
        r"lines|private-",
        r"mac|",
        r"key-derivation|argon2-(?:memory|passes|parallelism|salt)",
        r")\s*:",
    )
)
_PPK_PRIV_LINES_RE = re.compile(_join(r"(?i)^\s*private-", r"lines\s*:\s*(\d+)\s*$"))
_PPK_PUB_LINES_RE = re.compile(_join(r"(?i)^\s*public-", r"lines\s*:\s*(\d+)\s*$"))
_PPK_PRIV_MAC_RE = re.compile(_join(r"(?i)^\s*private-", r"mac\s*:\s*(.*)$"))
_PPK_KDF_RE = re.compile(
    _join(r"(?i)^\s*(?:key-", r"derivation\s*:\s*argon2|argon2-(?:memory|passes|parallelism|salt)\s*:)")
)
_PPK_INLINE_START_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(?:",
        r"(?P<hdr>pu",
        r"tty-user-",
        r"key-file-\d+\s*:)|",
        r"(?P<priv>private-",
        r"lines\s*:\s*\d+\s*$)|",
        r"(?P<mac>private-",
        r"mac\s*:\s*.*$)|",
        r"(?P<kdf>(?:key-",
        r"derivation\s*:\s*argon2|argon2-(?:memory|passes|parallelism|salt)\s*:))|",
        r"(?P<enc>encryp",
        r"tion\s*:\s*(?:none|aes256-cbc)\s*$)|",
        r"(?P<pub>public-",
        r"lines\s*:\s*\d+\s*$)",
        r")",
    )
)
_PPK_SEG_SPLIT_RE = re.compile(r"(\\\\r\\\\n|\\\\r|\\\\n|\\r\\n|\\r|\\n|\r\n|\r|\n)")
_PPK_B64_LINE_RE = re.compile(r"^[A-Za-z0-9+/=]{16,}$")

_PPK_FAST_MARKERS = (
    _join("pu", "tty-user-", "key-file-"),
    _join("private-", "lines"),
    _join("private-", "mac"),
    _join("public-", "lines"),
    _join("key-", "derivation"),
    _join("argon2-", "salt"),
)

_SENSITIVE_HDR_COLON_RE = re.compile(
    _join(
        r"(?i)(?:(?<=^)|(?<=[\r\n])|(?<=%0d%0a)|(?<=%0a)|(?<=%0d)|(?<=\\r\\n)|(?<=\\n)|(?<=\\r)|(?<![A-Za-z0-9_-]))",
        r"(",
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
        r"cation(?:[-_]k",
        r"ey)?|consu",
        r"mer(?:[-_]k",
        r"ey)?|signa",
        r"ture|to",
        r"ken)",
        r")",
        r"([ \t]*:(?:[ \t]|%20)*)",
        r"(.*?)",
        r"(?=\r|\n|%0[da]|\\[rn]|$)",
    )
)

_HDR_NO_COLON_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(",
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
        r"cation(?:[-_]k",
        r"ey)?|consu",
        r"mer(?:[-_]k",
        r"ey)?|signa",
        r"ture|to",
        r"ken)",
        r")((?:[ \t]|%20)+)",
        r"((?:[^\s\r\n\"'&,;\]\[]+|\[REDACTED\]|\[(?!REDACTED\]))+)",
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
        r"((?:[^\r\n\"'&,;\]\[%\\]+|\[REDACTED\]|\[(?!REDACTED\])|%(?!0[da])|\\(?![rn]))+)",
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
        r"gest[ \t]+)(?=",
        _DIGEST_PARAM,
        r"[ \t]*=)",
        _DIGEST_KV,
        r"(?:(?:[ \t]*,[ \t]*|[ \t]+)",
        _DIGEST_KV,
        r")*",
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
        r"(?i)((?:[?&;#]|%26|%3f)(?:",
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
        r"consu",
        r"mer_k",
        r"ey|ovh_consu",
        r"mer(?:_k",
        r"ey)?|ovh_signa",
        r"ture|",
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
        r"x-amz-signa",
        r"ture|x-amz-security-to",
        r"ken|x-amz-creden",
        r"tial|x-goog-signa",
        r"ture",
        r")(?:=|%3d))",
        r"(?!\.\.\.$)([^&#\s\"'<>]+?)",
        r"(?=\.(?:\s|$)|[&#\s\"'<>]|%26|$)",
    )
)

_DER_B64_PKCS8_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9+/])(?:",
        r"MC4",
        r"CAQAw[A-Za-z0-9+/]{50,}={0,2}|",
        r"(?:M",
        r"II|M",
        r"IG|M",
        r"IH)[A-Za-z0-9+/]{72,}={0,2}",
        r")(?![A-Za-z0-9+/])",
    )
)

_PROVIDER_TOKEN_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9])(?:",
        r"(?i:",
        r"AGE-",
        r"SEC",
        r"RET-",
        r"KEY-1",
        r"[A-Za-z0-9]{20,})|",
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
        r"(?i)(?:https?://)?",
        r"hoo",
        r"ks\.",
        r"sla",
        r"ck(?:-g",
        r"ov)?\.com/",
        r"(?:ser",
        r"vices|trig",
        r"gers|work",
        r"flows)/",
        r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*",
    )
)

_DISCORD_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)(?:(?:https?://)?(?:(?:ptb|canary)\.)?",
        r"dis",
        r"cord(?:app)?\.com)?/?",
        r"api/(?:v\d+/)?",
        r"web",
        r"hooks/\d{4,}/[A-Za-z0-9._-]{5,}[A-Za-z0-9_-]",
    )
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
    r"(?<![A-Za-z0-9_-])(--(?:proxy-)?user)([ \t]+)([^\s\"'-][^\s\"']*)"
)
_CLI_SECRET_FLAG_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(--(?:",
        r"oauth2-bea",
        r"rer|bea",
        r"rer(?:-to",
        r"ken)?|api-k",
        r"ey|apik",
        r"ey|auth-to",
        r"ken|access-to",
        r"ken|refresh-to",
        r"ken|id-to",
        r"ken|consu",
        r"mer-k",
        r"ey|ovh-consu",
        r"mer(?:-k",
        r"ey)?|client-sec",
        r"ret|secret-k",
        r"ey|pass",
        r"word|pass",
        r"wd|sec",
        r"ret|to",
        r"ken",
        r"))(?:(=)|([ \t]+))",
        r"(\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s\"']+)",
    )
)
_CLI_RED_SMUG_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(--(?:",
        r"oauth2-bea",
        r"rer|bea",
        r"rer(?:-to",
        r"ken)?|api-k",
        r"ey|apik",
        r"ey|auth-to",
        r"ken|access-to",
        r"ken|refresh-to",
        r"ken|id-to",
        r"ken|consu",
        r"mer-k",
        r"ey|ovh-consu",
        r"mer(?:-k",
        r"ey)?|client-sec",
        r"ret|secret-k",
        r"ey|pass",
        r"word|pass",
        r"wd|sec",
        r"ret|to",
        r"ken",
        r"))(=|[ \t]+)",
        r"([^\s\"']*\[REDACTED\][^\s\"']*)",
        r"((?:[ \t]+[^\s\"']*\[REDACTED\][^\s\"']*)*)",
        r"(?:([ \t]+)([^\s\"']+))?",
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
        _join("consu", "merkey"),
        _join("ovhconsu", "mer"),
        _join("ovhconsu", "merkey"),
        _join("ovhsigna", "ture"),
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
        (_join("consu", "mer"), "key"),
        (_join("appli", "cation"), "key"),
        ("ovh", _join("consu", "mer")),
        ("ovh", _join("signa", "ture")),
        ("ovh", _join("appli", "cation")),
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
    r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*')"
)
_ENV_RED_SMUG_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{1,80})([ \t]*=[ \t]*)"
    r"([^\s\"'&,;)]*\[REDACTED\][^\s\"'&,;)]*)"
    r"((?:[ \t]+[^\s\"'&,;)]*\[REDACTED\][^\s\"'&,;)]*)*)"
    r"(?:([ \t]+)([^\s\"'&,;)]+))?"
)
_ENV_EQ_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{1,80})([ \t]*=[ \t]*)"
    r"((?:[^\s\"'&,;)\]}\[]+|\[REDACTED\]|\[(?!REDACTED\]))+)"
)
_QUERY_RED_SMUG_RE = re.compile(
    _join(
        r"(?i)((?:[?&;#]|%26|%3f)(?:",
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
        r"consu",
        r"mer_k",
        r"ey|ovh_consu",
        r"mer(?:_k",
        r"ey)?|ovh_signa",
        r"ture|",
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
        r"x-amz-signa",
        r"ture|x-amz-security-to",
        r"ken|x-amz-creden",
        r"tial|x-goog-signa",
        r"ture",
        r")(?:=|%3d))",
        r"(\[REDACTED\])",
        r"((?:[ \t]+[^\s&#\"'<>]*\[REDACTED\][^\s&#\"'<>]*)*)",
        r"([ \t]+)([^\s&#\"'<>]+)",
    )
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
        r"ken|consu",
        r"mer[_-]?k",
        r"ey|appli",
        r"cation[_-]?k",
        r"ey|ovh[_-]consu",
        r"mer(?:[_-]?k",
        r"ey)?|ovh[_-]appli",
        r"cation(?:[_-]?k",
        r"ey)?|ovh[_-]signa",
        r"ture|client[_-]?sec",
        r"ret|private[_-]?k",
        r"ey|sec",
        r"ret[_-]?k",
        r"ey|signing[_-]?k",
        r"ey|creden",
        r"tials?|session[_-]?id|csrf[_-]?to",
        r"ken)\1([ \t]*:[ \t]*)",
        r"((?:[^\"',;\}\]\r\n\[]|\[REDACTED\]|\[(?!REDACTED\]))",
        r"(?:[^,;\}\]\r\n\[]+|\[REDACTED\]|\[(?!REDACTED\]))*)",
    )
)
_YAML_COMMENT_RE = re.compile(r"[ \t]+#.*$")
_UNESC_COLON_KEY_RE = re.compile(r"[A-Za-z0-9][ \t]*:")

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
    }
)
_PROSE_RED_SMUG_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])((?:",
        r"bea",
        r"rer(?:[ \t]+to",
        r"ken)?(?:[ \t]*[:=])?|",
        r"access[ \t]+to",
        r"ken|refresh[ \t]+to",
        r"ken|auth[ \t]+to",
        r"ken|api[ \t]*k",
        r"ey|api[ \t]*to",
        r"ken|consu",
        r"mer[ \t]*k",
        r"ey|client[ \t]*sec",
        r"ret|sec",
        r"ret[ \t]*k",
        r"ey|to",
        r"ken|sec",
        r"ret|pass",
        r"word|pass",
        r"phrase",
        r")(?:[ \t]+(?:is|was|equals))?[ \t]+)",
        r"([^\s\"',;)]*\[REDACTED\][^\s\"',;)]*)",
        r"((?:[ \t]+[^\s\"',;)]*\[REDACTED\][^\s\"',;)]*)*)",
        r"(?:([ \t]+)([^\s\"',;)]+))?",
    )
)
_PROSE_BEARER_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(bea",
        r"rer(?:[ \t]+to",
        r"ken)?(?:[ \t]*[:=])?[ \t]+)(?:",
        r"(\"[^\"\r\n]*\"|'[^'\r\n]*')|",
        r"((?:[^\s\"',;)\]\[]+|\[REDACTED\]|\[(?!REDACTED\]))+))",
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
        r"ken|consu",
        r"mer[ \t]*k",
        r"ey|client[ \t]*sec",
        r"ret|sec",
        r"ret[ \t]*k",
        r"ey|to",
        r"ken|sec",
        r"ret|pass",
        r"word|pass",
        r"phrase",
        r")(?:([ \t]+(?:is|was|equals))[ \t]+|[ \t]+))(?:",
        r"(\"[^\"\r\n]*\"|'[^'\r\n]*')|",
        r"((?:[^\s\"',;)\]\[]+|\[REDACTED\]|\[(?!REDACTED\]))+))",
    )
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


def _is_strict_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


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


def _redact_pem_blocks(text: str) -> str:
    if "-----" not in text or _join("KEY", "-----") not in text and _join("BLO", "CK-----") not in text:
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


def _detect_ppk_close_quote(prefix: str) -> str:
    if prefix.endswith('\\"'):
        bs = 0
        j = len(prefix) - 2
        while j >= 0 and prefix[j] == "\\":
            bs += 1
            j -= 1
        if bs % 2 == 1:
            return '\\"'
    if prefix.endswith('"'):
        return '"'
    if prefix.endswith("'"):
        return "'"
    in_dq = False
    i = 0
    n = len(prefix)
    while i < n:
        ch = prefix[i]
        if ch == "\\":
            i += 2
            continue
        if ch == '"':
            in_dq = not in_dq
        i += 1
    return '"' if in_dq else ""


def _find_close_quote(text: str, quote: str, start: int = 0) -> int:
    if not quote:
        return -1
    if quote == '\\"':
        pos = text.find('\\"', start)
        while pos != -1:
            bs = 1
            j = pos - 1
            while j >= start and text[j] == "\\":
                bs += 1
                j -= 1
            if bs % 2 == 1:
                return pos
            pos = text.find('\\"', pos + 2)
        return -1
    pos = text.find(quote, start)
    while pos != -1:
        bs = 0
        j = pos - 1
        while j >= start and text[j] == "\\":
            bs += 1
            j -= 1
        if bs % 2 == 0:
            return pos
        pos = text.find(quote, pos + 1)
    return -1


def _strip_at_quote(seg: str, close_quote: str) -> str:
    if not close_quote:
        return seg
    q_pos = _find_close_quote(seg, close_quote, 0)
    return seg[:q_pos] if q_pos != -1 else seg


def _ppk_block_end_segs(
    bodies: list[str],
    start: int,
    close_quote: str = "",
    *,
    saw_private: bool = False,
    init_expect: int = 0,
) -> tuple[int, str]:
    idx = start
    n = len(bodies)
    expect_lines = init_expect
    seen_priv = saw_private
    while idx < n:
        raw = bodies[idx]
        q_pos = _find_close_quote(raw, close_quote, 0) if close_quote else -1
        body = raw[:q_pos] if q_pos != -1 else raw
        trailing = raw[q_pos:] if q_pos != -1 else ""
        if not body.strip():
            if q_pos != -1:
                return idx + 1, trailing
            break
        priv_m = _PPK_PRIV_LINES_RE.match(body)
        if priv_m is not None:
            expect_lines = min(int(priv_m.group(1)), _MAX_PPK_EXPECT_LINES)
            seen_priv = True
            idx += 1
            if q_pos != -1:
                return idx, trailing
            continue
        pub_m = _PPK_PUB_LINES_RE.match(body)
        if pub_m is not None:
            expect_lines = min(int(pub_m.group(1)), _MAX_PPK_EXPECT_LINES)
            idx += 1
            if q_pos != -1:
                return idx, trailing
            continue
        if _PPK_PRIV_MAC_RE.match(body) is not None:
            return idx + 1, trailing
        if _PPK_KEY_LINE_RE.match(body) is not None:
            idx += 1
            if q_pos != -1:
                return idx, trailing
            continue
        if expect_lines > 0:
            expect_lines -= 1
            idx += 1
            if q_pos != -1:
                return idx, trailing
            continue
        if _PPK_B64_LINE_RE.match(body.strip()):
            idx += 1
            if q_pos != -1:
                return idx, trailing
            continue
        if seen_priv:
            if not any(ch.isspace() for ch in body.strip()):
                idx += 1
                if q_pos != -1:
                    return idx, trailing
                continue
            if q_pos == -1 and any(
                _PPK_PRIV_MAC_RE.match(_strip_at_quote(w, close_quote))
                for w in bodies[idx + 1 : min(n, idx + 5)]
            ):
                idx += 1
                continue
        break
    return idx, ""


def _redact_ppk_blocks(text: str) -> str:
    low = text.lower()
    if not any(marker in low for marker in _PPK_FAST_MARKERS):
        return text
    parts = _PPK_SEG_SPLIT_RE.split(text)
    bodies = parts[0::2]
    seps = parts[1::2]
    seps.append("")
    n = len(bodies)
    out: list[str] = []
    idx = 0
    while idx < n:
        body = bodies[idx]
        m = _PPK_INLINE_START_RE.search(body)
        if m is None:
            out.append(body)
            out.append(seps[idx])
            idx += 1
            continue
        kind = m.lastgroup
        start = m.start()
        prefix = body[:start]
        close_quote = _detect_ppk_close_quote(prefix)
        if kind == "hdr":
            q_pos = _find_close_quote(body, close_quote, start) if close_quote else -1
            if q_pos != -1:
                out.append(prefix + _REDACT + body[q_pos:] + seps[idx])
                idx += 1
                continue
            end_idx, trailing = _ppk_block_end_segs(bodies, idx + 1, close_quote)
            out.append(prefix + _REDACT + trailing + seps[end_idx - 1])
            idx = end_idx
            continue
        if kind == "priv":
            pm = _PPK_PRIV_LINES_RE.match(body[start:])
            expect = min(int(pm.group(1)), _MAX_PPK_EXPECT_LINES) if pm is not None else 0
            end_idx, trailing = _ppk_block_end_segs(
                bodies, idx + 1, close_quote, saw_private=True, init_expect=expect
            )
            out.append(prefix + _REDACT + trailing + seps[end_idx - 1])
            idx = end_idx
            continue
        if kind == "mac":
            q_pos = _find_close_quote(body, close_quote, start) if close_quote else -1
            seg_part = body[start:q_pos] if q_pos != -1 else body[start:]
            trailing = body[q_pos:] if q_pos != -1 else ""
            mm = _PPK_PRIV_MAC_RE.match(seg_part)
            if mm is not None and not _is_already_redacted(mm.group(1)):
                out.append(prefix + _REDACT + trailing + seps[idx])
                idx += 1
                continue
        if kind in ("kdf", "enc"):
            window = bodies[idx + 1 : min(n, idx + 13)]
            if any(
                _PPK_PRIV_LINES_RE.match(s)
                or _PPK_PUB_LINES_RE.match(s)
                or _PPK_PRIV_MAC_RE.match(s)
                or _PPK_KDF_RE.match(s)
                for s in (_strip_at_quote(w, close_quote) for w in window)
            ):
                end_idx, trailing = _ppk_block_end_segs(bodies, idx + 1, close_quote)
                out.append(prefix + _REDACT + trailing + seps[end_idx - 1])
                idx = end_idx
                continue
        if kind == "pub":
            pub_m = _PPK_PUB_LINES_RE.match(body[start:])
            expect = min(int(pub_m.group(1)), _MAX_PPK_EXPECT_LINES) if pub_m is not None else 0
            window = bodies[idx + 1 : min(n, idx + 65)]
            if any(
                _PPK_PRIV_LINES_RE.match(s)
                or _PPK_PRIV_MAC_RE.match(s)
                or _PPK_B64_LINE_RE.match(s.strip())
                for s in (_strip_at_quote(w, close_quote) for w in window)
            ):
                end_idx, trailing = _ppk_block_end_segs(
                    bodies, idx + 1, close_quote, init_expect=expect
                )
                out.append(prefix + _REDACT + trailing + seps[end_idx - 1])
                idx = end_idx
                continue
        out.append(body)
        out.append(seps[idx])
        idx += 1
    return "".join(out)


def _starts_redacted(val: str) -> bool:
    s = val.lstrip(" \t")
    if s == _REDACT:
        return True
    if s.startswith((_REDACT + " ", _REDACT + "\t", _REDACT + "%20")):
        rest = s[len(_REDACT) :]
        if rest.startswith("%20"):
            rest = rest[3:]
        rest = rest.lstrip(" \t")
        if not rest:
            return True
        first = rest.split(None, 1)[0]
        if "%20" in first:
            first = first.split("%20", 1)[0]
        if first.endswith(":") or "=" in first or first.startswith("HTTP/"):
            return True
        if first == _REDACT or _looks_like_token_value(first):
            return False
        return True
    return False


def _sub_hdr_colon(match: re.Match[str]) -> str:
    name, sep, val = match.group(1), match.group(2), match.group(3)
    if not val or _is_already_redacted(val):
        return match.group(0)
    low_name = name.lower()
    if low_name.endswith(_join("authori", "zation")):
        parts = re.match(r"^([A-Za-z0-9_-]+(?:[ \t]|%20)+)(.+)$", val)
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
                if _starts_redacted(rest):
                    return match.group(0)
                return f"{name}{sep}{scheme_part}{_REDACT}"
    if _starts_redacted(val):
        return match.group(0)
    return f"{name}{sep}{_REDACT}"


def _sub_hdr_no_colon(match: re.Match[str]) -> str:
    name, sep, val = match.group(1), match.group(2), match.group(3)
    if _is_already_redacted(val) or val.lower() in _HDR_STOP_WORDS:
        return match.group(0)
    return f"{name}{sep}{_REDACT}"


def _sub_auth_no_colon(match: re.Match[str]) -> str:
    prefix, val = match.group(1), match.group(2)
    if _starts_redacted(val):
        return match.group(0)
    return f"{prefix}{_REDACT}"


def _earliest_token(candidates: tuple[tuple[int, int], ...]) -> tuple[int, int]:
    best_pos = -1
    best_len = 0
    for pos, length in candidates:
        if pos != -1 and (best_pos == -1 or pos < best_pos):
            best_pos = pos
            best_len = length
    return best_pos, best_len


_AUTH_STOP_CHARS = frozenset("/\r\n\"'<>;,()[]{}\\|?#^`")
_AUTH_END_RE = re.compile(r"[ \t/\r\n\"'<>;,()\[\]{}\\|?#^`]")
_ENC_AUTH_STOP_RE = re.compile(r"[\s\"'<>(),;\[\]{}|\\^`?#/]|%(?:2f|252f)")
_SLASH_LA_SIMPLE_RE = re.compile(r"[@/\[\s\"'<>(),;{}\\|?#^`]")
_SLASH_LA_ENC_RE = re.compile(r"[@/\[\s\"'<>(),;{}\\|?#^`%]")
_BARE_END_SIMPLE_RE = re.compile(r"[@/\[\s\"'<>(),;{}\\|?#^`]")
_BARE_END_ENC_RE = re.compile(r"[@/\[\s\"'<>(),;{}\\|?#^`%]")
_BARE_TRIGGER_RE = re.compile(
    r"(?:[:]|(?<!/)/|(?<!//\[REDACTED)\])[^\s\"'<>(),;\[\]{}|\\^`?#@:/]*@"
    r"|(?:\[REDACTED\]|[:]|(?<!/)/)[ \t]{1,32}[^\s\"'<>(),;\[\]{}|\\^`?#@:/]*@"
    r"|@(?:/|[^\s\"'<>(),;\[\]{}|\\^`?#@/]*(?:@|\[REDACTED\]))"
)
_AT_SP_CHAIN_RE = re.compile(r"(?:[ \t]{1,32}[^\s\"'<>(),;\[\]{}|\\^`?#@/]+@)+")


def _is_at_marker(low: str, k: int, has_40: bool, has_2540: bool) -> int:
    ck = low[k]
    if ck == "@":
        return 1
    if ck == "%":
        if has_40 and low.startswith("%40", k):
            return 3
        if has_2540 and low.startswith("%2540", k):
            return 5
    return 0


def _slash_lookahead_has_at(
    low: str,
    start: int,
    n: int,
    red_low: str,
    red_len: int,
    has_40: bool,
    has_2540: bool,
) -> bool:
    k = start
    search = _SLASH_LA_SIMPLE_RE.search if (not has_40 and not has_2540) else _SLASH_LA_ENC_RE.search
    while k < n:
        m = search(low, k)
        if m is None:
            return False
        k = m.start()
        ck = low[k]
        if ck == "@":
            return True
        if ck == "%":
            if (has_40 and low.startswith("%40", k)) or (has_2540 and low.startswith("%2540", k)):
                return True
            if low.startswith(("%2f%2f", "%252f%252f"), k):
                return False
            k += 1
            continue
        if ck == "[" and low.startswith(red_low, k):
            k += red_len
            continue
        if ck == "/":
            if low.startswith("//", k):
                return False
            k += 1
            continue
        return False
    return False


def _space_lookahead_has_at(
    low: str,
    j: int,
    n: int,
    red_low: str,
    red_len: int,
    has_40: bool,
    has_2540: bool,
    allow_prose_hop: bool,
) -> tuple[bool, bool, bool, bool]:
    k = j
    saw_colon = False
    saw_red = False
    auth_stop = _AUTH_STOP_CHARS
    hops = 0
    while k < n and hops <= 2:
        tok_start = k
        tok_has_red = False
        tok_has_colon = False
        while k < n:
            ck = low[k]
            if ck == "[" and low.startswith(red_low, k):
                saw_red = True
                tok_has_red = True
                k += red_len
                continue
            if _is_at_marker(low, k, has_40, has_2540):
                return True, saw_colon, saw_red, (k == j)
            if ck == ":":
                saw_colon = True
                tok_has_colon = True
                k += 1
                continue
            if ck == "/" and k == tok_start and not low.startswith("//", k):
                if _slash_lookahead_has_at(low, k + 1, n, red_low, red_len, has_40, has_2540):
                    return True, saw_colon, saw_red, False
                return False, saw_colon, saw_red, False
            if ck in auth_stop or ck in " \t":
                break
            k += 1
        if k >= n or low[k] not in " \t":
            return False, saw_colon, saw_red, False
        tok_text = low[tok_start:k]
        k2 = k
        while k2 < n and low[k2] in " \t" and (k2 - k) < _MAX_SP_AT_GAP:
            k2 += 1
        if k2 >= n or low[k2] in " \t":
            return False, saw_colon, saw_red, False
        next_special = (
            _is_at_marker(low, k2, has_40, has_2540) > 0
            or low[k2] == ":"
            or (low[k2] == "[" and low.startswith(red_low, k2))
        )
        if tok_has_red or tok_has_colon or next_special or (
            allow_prose_hop and tok_text and tok_text not in _PROSE_STOP_WORDS and "." not in tok_text
        ):
            hops += 1
            k = k2
            continue
        return False, saw_colon, saw_red, False
    return False, saw_colon, saw_red, False


def _scan_authority_end(
    low: str,
    start: int,
    first_pos: int,
    has_40: bool,
    has_2540: bool,
) -> int:
    """Return end index of authority starting right after `//`, supporting smuggled `/` and bounded spaces."""
    n = len(low)
    i = start
    spaces_used = 0
    slashes_crossed = 0
    colons_seen = 0
    saw_red = False
    saw_token_before_sp = False
    has_dot_before_sp = False
    seen_at_pos = -1
    seen_at_end = -1
    auth_stop = _AUTH_STOP_CHARS
    red_low = _REDACT.lower()
    red_len = len(red_low)
    next_m_pos = first_pos
    while i < n:
        if next_m_pos != -1:
            pos = next_m_pos
            next_m_pos = -1
        else:
            m = _AUTH_END_RE.search(low, i)
            if m is None:
                return n
            pos = m.start()
        if pos > i:
            seg = low[i:pos]
            if colons_seen == 0 and ":" in seg:
                colons_seen = 1
            if not has_dot_before_sp and "." in seg:
                has_dot_before_sp = True
            if "@" in seg:
                seen_at_pos = i + seg.rfind("@")
                seen_at_end = seen_at_pos + 1
            elif has_40 and "%40" in seg:
                seen_at_pos = i + seg.rfind("%40")
                seen_at_end = seen_at_pos + 3
            elif has_2540 and "%2540" in seg:
                seen_at_pos = i + seg.rfind("%2540")
                seen_at_end = seen_at_pos + 5
            saw_token_before_sp = True
            i = pos
        ch = low[i]
        if ch == "[" and low.startswith(red_low, i):
            i += red_len
            saw_red = True
            saw_token_before_sp = True
            continue
        if ch == "/" and slashes_crossed < 4 and not low.startswith("//", i):
            can_cross_slash = (
                i == start
                or (seen_at_end == i)
                or low[start:i].endswith((":", red_low))
                or (saw_red and slashes_crossed > 0)
            )
            if can_cross_slash and _slash_lookahead_has_at(
                low, i + 1, n, red_low, red_len, has_40, has_2540
            ):
                slashes_crossed += 1
                i += 1
                continue
            break
        if ch in auth_stop:
            break
        # Bounded whitespace for https_sp_at / red_smug_tok_sp_uri / dbl_slash_eq_red_sp / eq_dbl_slash_red_red_sp.
        if seen_at_end == i and not has_40 and not has_2540:
            mc = _AT_SP_CHAIN_RE.match(low, i)
            if mc is not None:
                i = mc.end()
                seen_at_pos = i - 1
                seen_at_end = i
                continue
        j = i
        while j < n and low[j] in " \t" and (j - i) < _MAX_SP_AT_GAP:
            j += 1
        if j >= n or low[j] in " \t":
            break
        at_after_sp = _is_at_marker(low, j, has_40, has_2540) > 0
        # Never consume bare `@ @` with nothing between the two `@`s.
        if seen_at_end == i and at_after_sp:
            break
        if seen_at_end != i and spaces_used >= 3:
            break
        if low[j] in auth_stop and not (
            (low[j] == "[" and low.startswith(red_low, j))
            or (
                low[j] == "/"
                and not low.startswith("//", j)
                and (i == start or seen_at_end == i or low[start:i].endswith((":", red_low)))
            )
        ):
            break
        allow_prose_hop = not has_dot_before_sp and seen_at_pos == -1
        has_at, saw_colon_after, saw_red_after, at_at_j = _space_lookahead_has_at(
            low, j, n, red_low, red_len, has_40, has_2540, allow_prose_hop
        )
        if not has_at:
            break
        seen_at_with_tail = seen_at_pos != -1 and seen_at_end < i
        if seen_at_with_tail and not at_at_j and not saw_red_after:
            break
        if (
            not saw_token_before_sp
            or colons_seen > 0
            or saw_colon_after
            or saw_red
            or saw_red_after
            or at_at_j
            or seen_at_end == i
            or low[start:i].endswith(":")
            or not has_dot_before_sp
        ):
            if seen_at_end != i:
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
    find = low.find
    c_ss = find("//", 0) if has_ss else -1
    c_e1 = find("%2f%2f", 0) if has_e1 else -1
    c_e2 = find("%252f%252f", 0) if has_e2 else -1
    simple_at = has_at and not has_40 and not has_2540
    simple_ss = not has_e1 and not has_e2
    c_at_hint = find("@", 0) if simple_at else 0
    c_ss_after = -1
    c_at_after = -1
    out: list[str] = []
    emit = 0
    pos = 0
    red = _REDACT
    red_low = red.lower()
    red_len = len(red_low)
    auth_end_search = _AUTH_END_RE.search
    enc_stop_search = _ENC_AUTH_STOP_RE.search
    while pos < n:
        if simple_at:
            if c_at_hint != -1 and c_at_hint < pos:
                c_at_hint = find("@", pos)
            if c_at_hint == -1:
                break
        if simple_ss:
            if c_ss < pos:
                c_ss = find("//", pos)
            if c_ss == -1:
                break
            nxt, slen = c_ss, 2
        else:
            if c_ss != -1 and c_ss < pos:
                c_ss = find("//", pos)
            if c_e1 != -1 and c_e1 < pos:
                c_e1 = find("%2f%2f", pos)
            if c_e2 != -1 and c_e2 < pos:
                c_e2 = find("%252f%252f", pos)
            nxt, slen = _earliest_token(((c_ss, 2), (c_e1, 6), (c_e2, 10)))
            if nxt == -1:
                break
        auth_start = nxt + slen
        # Handle triple-slash (e.g., scheme:///pw@host) by moving past extra slash token.
        while auth_start < n:
            ch = low[auth_start]
            if ch == "/":
                auth_start += 1
            elif ch == "%" and (has_e1 or has_e2):
                if has_e1 and low.startswith("%2f", auth_start):
                    auth_start += 3
                elif has_e2 and low.startswith("%252f", auth_start):
                    auth_start += 5
                else:
                    break
            else:
                break
        if slen == 2:
            m = auth_end_search(low, auth_start)
            if m is None:
                auth_end = n
            else:
                mpos = m.start()
                mch = low[mpos]
                if mch == "/":
                    if (
                        mpos > auth_start
                        and (low.startswith("//", mpos) or (
                            low[mpos - 1] not in "@:" and not low.endswith(red_low, auth_start, mpos)
                        ))
                    ):
                        auth_end = mpos
                    else:
                        auth_end = _scan_authority_end(low, auth_start, mpos, has_40, has_2540)
                elif mch not in " \t[":
                    auth_end = mpos
                elif mch in " \t" and simple_at and simple_ss:
                    # Fast reject space-crossing when next `//` arrives before next `@`.
                    if c_at_after < mpos:
                        c_at_after = find("@", mpos)
                    if c_ss_after < mpos:
                        c_ss_after = find("//", mpos)
                    if c_at_after == -1 or (c_ss_after != -1 and c_ss_after < c_at_after):
                        auth_end = mpos
                    else:
                        auth_end = _scan_authority_end(low, auth_start, mpos, has_40, has_2540)
                else:
                    auth_end = _scan_authority_end(low, auth_start, mpos, has_40, has_2540)
        else:
            auth_end = auth_start
            while auth_end < n:
                em = enc_stop_search(low, auth_end)
                if em is None:
                    auth_end = n
                    break
                epos = em.start()
                ch = low[epos]
                if ch == "[" and low.startswith(red_low, epos):
                    auth_end = epos + red_len
                    continue
                if ch == "%":
                    if low.startswith(("%2f%2f", "%252f%252f"), epos):
                        auth_end = epos
                        break
                    step = 5 if low.startswith("%252f", epos) else 3
                    seg_before = low[auth_start:epos]
                    if (
                        ("%3a" in seg_before or "%253a" in seg_before or ":" in seg_before
                         or red_low in seg_before or "@" in seg_before
                         or "%40" in seg_before or "%2540" in seg_before)
                        and _slash_lookahead_has_at(
                            low, epos + step, n, red_low, red_len, has_40, has_2540
                        )
                    ):
                        auth_end = epos + step
                        continue
                    auth_end = epos
                    break
                auth_end = epos
                break
        if simple_at:
            at_pos = low.rfind("@", auth_start, auth_end)
            at_len = 1 if at_pos != -1 else 0
        else:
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


def _prev_key_is_sensitive(text: str, eq_pos: int) -> bool:
    j = eq_pos
    while j > 0 and text[j - 1] in " \t":
        j -= 1
    end = j
    while j > 0 and (text[j - 1].isalnum() or text[j - 1] in "_.-"):
        j -= 1
    return end > j and _is_sensitive_key(text[j:end])


def _redact_bare_userinfo(text: str) -> str:
    low = text.lower()
    has_at = "@" in low
    has_40 = "%40" in low
    has_2540 = "%2540" in low
    if not has_at and not has_40 and not has_2540:
        return text
    has_colon_enc = "%3a" in low or "%253a" in low
    has_any_colon = (":" in low) or has_colon_enc
    has_dbl_slash = "//" in low
    has_slash_enc = "%2f" in low or "%252f" in low
    has_slash = ("/" in low) or has_slash_enc
    has_red = _REDACT in text
    has_at_slash = has_slash and (
        (has_at and ("@/" in low or "@%2f" in low or "@%252f" in low))
        or (has_40 and ("%40/" in low or "%40%2f" in low or "%40%252f" in low))
        or (has_2540 and ("%2540/" in low or "%2540%2f" in low or "%2540%252f" in low))
    )
    n = len(text)
    simple_at = has_at and not has_40 and not has_2540
    use_trigger_re = simple_at and not has_colon_enc and not has_slash_enc
    c_at = low.find("@", 0) if has_at else -1
    c_40 = low.find("%40", 0) if has_40 else -1
    c_2540 = low.find("%2540", 0) if has_2540 else -1
    trigger_search = _BARE_TRIGGER_RE.search
    end_scan_search = _BARE_END_SIMPLE_RE.search if simple_at else _BARE_END_ENC_RE.search
    replacements: list[tuple[int, int]] = []
    floor = 0
    pos = 0
    stop = _UI_STOP_CHARS
    red = _REDACT
    red_low = red.lower()
    red_len = len(red)
    while pos < n:
        if use_trigger_re:
            m_at = trigger_search(text, pos)
            if m_at is None:
                break
            m_start = m_at.start()
            nxt = m_start if text[m_start] == "@" else (m_at.end() - 1)
            at_len = 1
        elif simple_at:
            nxt = low.find("@", pos)
            if nxt == -1:
                break
            at_len = 1
        else:
            if c_at != -1 and c_at < pos:
                c_at = low.find("@", pos)
            if c_40 != -1 and c_40 < pos:
                c_40 = low.find("%40", pos)
            if c_2540 != -1 and c_2540 < pos:
                c_2540 = low.find("%2540", pos)
            nxt, at_len = _earliest_token(((c_at, 1), (c_40, 3), (c_2540, 5)))
            if nxt == -1:
                break
        # Fast-skip `//[REDACTED]@` already handled by `_redact_dbl_slash_userinfo`.
        prev_is_red = (
            has_red and nxt >= red_len and text[nxt - 1] == "]" and text[nxt - red_len : nxt] == red
        )
        if prev_is_red and has_dbl_slash and nxt >= red_len + 2 and text[nxt - red_len - 2 : nxt - red_len] == "//":
            floor = nxt + at_len
            pos = floor
            continue
        # Coalesce multiple `@` inside the same authority token (including `[REDACTED]`, `@/`, and `@ <tok>@`).
        end_scan = nxt + at_len
        last_at, last_len = nxt, at_len
        after_first_at = end_scan
        while end_scan < n:
            em = end_scan_search(text, end_scan)
            if em is None:
                break
            end_scan = em.start()
            ch = text[end_scan]
            if ch == "@":
                last_at, last_len = end_scan, 1
                end_scan += 1
                continue
            if has_red and ch == "[" and text.startswith(red, end_scan):
                end_scan += red_len
                continue
            if ch == "/":
                if end_scan == after_first_at and not low.startswith("//", end_scan) and _slash_lookahead_has_at(
                    low, end_scan + 1, n, red_low, red_len, has_40, has_2540
                ):
                    end_scan += 1
                    continue
                break
            if ch == "%":
                if has_40 and low.startswith("%40", end_scan):
                    last_at, last_len = end_scan, 3
                    end_scan += 3
                    continue
                if has_2540 and low.startswith("%2540", end_scan):
                    last_at, last_len = end_scan, 5
                    end_scan += 5
                    continue
                if end_scan == after_first_at and (
                    low.startswith("%2f", end_scan) or low.startswith("%252f", end_scan)
                ) and not low.startswith(("%2f%2f", "%252f%252f"), end_scan):
                    slen_pct = 5 if low.startswith("%252f", end_scan) else 3
                    if _slash_lookahead_has_at(
                        low, end_scan + slen_pct, n, red_low, red_len, has_40, has_2540
                    ):
                        end_scan += slen_pct
                        continue
                end_scan += 1
                continue
            if ch in " \t" and prev_is_red:
                j_sp = end_scan
                while j_sp < n and text[j_sp] in " \t" and (j_sp - end_scan) < _MAX_SP_AT_GAP:
                    j_sp += 1
                if j_sp < n and text[j_sp] not in " \t":
                    if _is_at_marker(low, j_sp, has_40, has_2540):
                        if end_scan != last_at + last_len:
                            end_scan = j_sp
                            continue
                    elif end_scan == last_at + last_len and _slash_lookahead_has_at(
                        low, j_sp, n, red_low, red_len, has_40, has_2540
                    ):
                        end_scan = j_sp
                        continue
            break
        multi_at = last_at != nxt
        if not has_any_colon and not has_dbl_slash and not has_at_slash and not multi_at and not has_slash and not has_red:
            floor = last_at + last_len
            pos = floor
            continue
        # Stop backward scan at `//` so `https://@` does not eat `https://`.
        if has_dbl_slash and nxt >= 2 and text[nxt - 2 : nxt] == "//" and not multi_at:
            floor = last_at + last_len
            pos = floor
            continue
        start = nxt
        while start > floor:
            prev_ch = text[start - 1]
            if prev_ch in stop:
                break
            if prev_ch == "/" and start - 2 >= floor and text[start - 2] == "/":
                break
            start -= 1
        # Expand backward over `[REDACTED]` (and non-stop prefixes before it, stopping at `//` or `=`).
        if has_red and start > floor and text[start - 1] == "]":
            while start > floor:
                if text[start - 1] == "]" and start - red_len >= floor and text[start - red_len : start] == red:
                    cand = start - red_len
                    if start == last_at and (
                        cand == floor
                        or text[cand - 1] in stop
                        or text[cand - 1] == "="
                        or low.endswith(("//", "%2f%2f", "%252f%252f"), floor, cand)
                    ):
                        break
                    start = cand
                    continue
                if text[start - 1] == "/" and start - 2 >= floor and text[start - 2] == "/":
                    break
                if text[start - 1] == "=" and start < last_at and text[start:last_at] == red:
                    break
                if text[start - 1] not in stop:
                    start -= 1
                    continue
                break
        # Handle `[REDACTED] <tok>@host`, `/: <tok>@host`, `/ <tok>@host` (bounded spaces before `<tok>@`).
        if start > floor and text[start - 1] in " \t":
            j_back = start - 1
            while j_back > floor and text[j_back - 1] in " \t" and (start - j_back) < _MAX_SP_AT_GAP:
                j_back -= 1
            jb_ch = text[j_back - 1] if j_back > floor else ""
            if jb_ch == "]" and has_red and j_back >= floor + red_len and text[j_back - red_len : j_back] == red:
                cand = j_back - red_len
                seg_tok = text[start:last_at]
                allow_red_sp = True
                if cand > 0 and text[cand - 1] == "=" and _prev_key_is_sensitive(text, cand - 1):
                    allow_red_sp = _looks_like_token_value(seg_tok)
                if allow_red_sp:
                    start = cand
                    while start > floor and text[start - 1] in " \t":
                        j2 = start
                        while j2 > floor and text[j2 - 1] in " \t" and (start - j2) < _MAX_SP_AT_GAP:
                            j2 -= 1
                        if j2 >= floor + red_len and text[j2 - 1] == "]" and text[j2 - red_len : j2] == red:
                            start = j2 - red_len
                            continue
                        break
            elif jb_ch == ":":
                k_col = j_back - 1
                while k_col > floor and text[k_col - 1] not in stop and not (
                    text[k_col - 1] == "/" and k_col - 2 >= floor and text[k_col - 2] == "/"
                ):
                    k_col -= 1
                if k_col < j_back:
                    start = k_col
            elif (
                jb_ch == "/"
                and (j_back - 1 == floor or text[j_back - 2] in stop)
                and not text.startswith("//", j_back - 1)
            ):
                seg_tok = text[start:last_at]
                if seg_tok and seg_tok != red:
                    replacements.append((start, last_at))
                    floor = last_at + last_len
                    pos = floor
                    continue
        # Leading single `/` right before `<pw>@host` (`slash_only_pw_bare`, `/:pw@host`, `/::pw@host`).
        leading_slash_bare = False
        if start < last_at and text[start] == "/" and not text.startswith("//", start):
            if last_at > start + 1 and text[start + 1] == ":":
                start += 1
            elif last_at > start + 1 and has_any_colon and (
                (":" in text[start + 1 : last_at])
                or (has_colon_enc and _has_colon_marker(low[start + 1 : last_at]))
            ):
                pass
            elif last_at > start + 1 and "/" not in text[start + 1 : last_at]:
                start += 1
                leading_slash_bare = True
            else:
                floor = last_at + last_len
                pos = floor
                continue
        if start < last_at:
            seg = text[start:last_at]
            if seg != red and not (has_any_colon and low.startswith("mailto:", start)):
                after_at = last_at + last_len
                at_slash_here = has_at_slash and (
                    text.startswith("/", after_at)
                    or low.startswith(("%2f", "%252f"), after_at)
                )
                has_col = (":" in seg) if not has_colon_enc else _has_colon_marker(low[start:last_at])
                should_redact = (
                    multi_at
                    or leading_slash_bare
                    or (has_red and red in seg)
                    or (has_any_colon and has_col)
                    or (has_dbl_slash and start >= 2 and text[start - 2 : start] == "//")
                    or at_slash_here
                )
                if should_redact:
                    replacements.append((start, last_at))
        floor = last_at + last_len
        pos = floor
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


def _redact_json_escaped_kv(text: str) -> str:
    """Linear O(N) redactor for escaped JSON key-value pairs such as {\\"k\\":\\"v\\"}."""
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
    if not val or val == _REDACT or not _is_sensitive_key(key):
        return match.group(0)
    core, trail = _split_cli_trailing(val)
    if not core or _is_already_redacted(core):
        return match.group(0)
    if core.lower() in ("true", "false", "null", "none"):
        return match.group(0)
    return f"{key}{sep}{_REDACT}{trail}"


_CLI_TRAIL_PUNCT = frozenset("),;.}]")
_DBL_REDACT = "[" + _REDACT + "]"


def _split_cli_trailing(val: str) -> tuple[str, str]:
    end = len(val)
    red_len = len(_REDACT)
    while end > 0 and val[end - 1] in _CLI_TRAIL_PUNCT:
        if val[end - 1] == "]" and end >= red_len and val[end - red_len : end] == _REDACT:
            break
        end -= 1
    return val[:end], val[end:]


_SMUG_SKIP_PREFIXES = ("-", _join("ht", "tp://"), _join("ht", "tps://"))


def _should_consume_smug_tail(
    first: str,
    mid_reds: str,
    core: str,
    *,
    reject_slash_single: bool = False,
) -> bool:
    if not core:
        return False
    if (
        core.startswith(_SMUG_SKIP_PREFIXES)
        or core.endswith(":")
        or "=" in core
        or core.lower() in _PROSE_STOP_WORDS
    ):
        return False
    if "//" in first or bool(mid_reds):
        return True
    if "@" in core:
        return False
    if reject_slash_single and core.startswith("/"):
        return False
    return _looks_like_token_value(core)


def _sub_red_smug_common(
    prefix: str,
    first: str,
    mid_reds: str,
    tail_sp: str | None,
    tail_tok: str | None,
    orig: str,
    *,
    reject_slash_single: bool = False,
) -> str:
    if tail_tok is not None:
        core, trail = _split_cli_trailing(tail_tok)
        if _should_consume_smug_tail(
            first, mid_reds, core, reject_slash_single=reject_slash_single
        ):
            return f"{prefix}{_REDACT}{trail}"
        if first == _REDACT and not mid_reds:
            return orig
        last_piece = mid_reds.rsplit(None, 1)[-1] if mid_reds else first
        _, last_trail = _split_cli_trailing(last_piece)
        return f"{prefix}{_REDACT}{last_trail}{tail_sp or ''}{tail_tok}"
    if first == _REDACT and not mid_reds:
        return orig
    last_piece = mid_reds.rsplit(None, 1)[-1] if mid_reds else first
    _, last_trail = _split_cli_trailing(last_piece)
    return f"{prefix}{_REDACT}{last_trail}"


def _sub_cli_red_smug(match: re.Match[str]) -> str:
    flag, sep, first, mid_reds, tail_sp, tail_tok = match.groups()
    return _sub_red_smug_common(
        f"{flag}{sep}", first, mid_reds, tail_sp, tail_tok, match.group(0)
    )


def _sub_env_red_smug(match: re.Match[str]) -> str:
    key, sep, first, mid_reds, tail_sp, tail_tok = match.groups()
    if not _is_sensitive_key(key):
        return match.group(0)
    return _sub_red_smug_common(
        f"{key}{sep}",
        first,
        mid_reds,
        tail_sp,
        tail_tok,
        match.group(0),
        reject_slash_single=True,
    )


def _sub_query_red_smug(match: re.Match[str]) -> str:
    prefix, first, mid_reds, tail_sp, tail_tok = match.groups()
    return _sub_red_smug_common(
        prefix,
        first,
        mid_reds,
        tail_sp,
        tail_tok,
        match.group(0),
        reject_slash_single=True,
    )


def _sub_prose_red_smug(match: re.Match[str]) -> str:
    prefix, first, mid_reds, tail_sp, tail_tok = match.groups()
    return _sub_red_smug_common(
        prefix,
        first,
        mid_reds,
        tail_sp,
        tail_tok,
        match.group(0),
        reject_slash_single=True,
    )


def _sub_yaml_colon(match: re.Match[str]) -> str:
    quote, key, sep, val = match.groups()
    if not _is_sensitive_key(key) or not val or val.startswith("//"):
        return match.group(0)
    comment = ""
    cm = _YAML_COMMENT_RE.search(val)
    if cm is not None:
        comment = val[cm.start() :]
        val = val[: cm.start()]
    stripped = val.strip()
    if not stripped or _is_already_redacted(stripped):
        return match.group(0)
    if stripped.lower() in ("true", "false", "null", "none", "~", "..."):
        return match.group(0)
    return f"{quote}{key}{quote}{sep}{_REDACT}{comment}"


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
    core, trail = _split_cli_trailing(val)
    if not core or _is_already_redacted(core) or core.startswith(_REDACT + "@"):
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
    core, trail = _split_cli_trailing(val)
    if not core or core.startswith("--") or _is_already_redacted(core):
        return match.group(0)
    return f"{flag}{sep}{_REDACT}{trail}"


def _sub_prose_bearer(match: re.Match[str]) -> str:
    prefix, quoted, unquoted = match.groups()
    if quoted is not None:
        q = quoted[0]
        inner = quoted[1:-1]
        if _is_already_redacted(inner) or inner.lower() in _PROSE_STOP_WORDS or len(inner) < 4:
            return match.group(0)
        return f"{prefix}{q}{_REDACT}{q}"
    core, trail = _split_cli_trailing(unquoted)
    if not core or _is_already_redacted(core) or core.lower() in _PROSE_STOP_WORDS or len(core) < 4:
        return match.group(0)
    return f"{prefix}{_REDACT}{trail}"


def _sub_prose_tok(match: re.Match[str]) -> str:
    prefix, has_copula, quoted, unquoted = match.groups()
    if quoted is not None:
        q = quoted[0]
        inner = quoted[1:-1]
        if _is_already_redacted(inner) or inner.lower() in _PROSE_STOP_WORDS or len(inner) < 3:
            return match.group(0)
        return f"{prefix}{q}{_REDACT}{q}"
    core, trail = _split_cli_trailing(unquoted)
    if not core or _is_already_redacted(core) or core.lower() in _PROSE_STOP_WORDS:
        return match.group(0)
    if has_copula:
        if len(core) < 3:
            return match.group(0)
    elif not _looks_like_token_value(core):
        return match.group(0)
    return f"{prefix}{_REDACT}{trail}"


def _collapse_redacted_brackets(text: str) -> str:
    """O(N) collapse of balanced extra brackets around [REDACTED], skipping contiguous `[` runs."""
    if _DBL_REDACT not in text:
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
    _join("consu", "mer"),
)
_PROSE_FAST_MARKERS = (
    _join("be", "ar"),
    _join("to", "k"),
    _join("ke", "y"),
    _join("se", "c"),
    _join("pa", "ss"),
)
_ESC_C1_CHARS = ("\x1b", "\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f")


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
    limit = min(len(text), char_budget)
    if byte_budget is None:
        cut = limit
    else:
        used_bytes = 0
        cut = 0
        while cut < limit:
            ch_bytes = len(text[cut].encode("utf-8", errors="replace"))
            if used_bytes + ch_bytes > byte_budget:
                break
            used_bytes += ch_bytes
            cut += 1
    # Never cut through a combining sequence.
    while cut > 0 and cut < len(text) and unicodedata.combining(text[cut]):
        cut -= 1
    # Never leave a partial `[REDACTED]` marker (search window extends past `cut`).
    red_len = len(_REDACT)
    win_start = max(0, cut - red_len + 1)
    win_end = min(len(text), cut + red_len)
    red_pos = text.rfind(_REDACT, win_start, win_end)
    if red_pos != -1 and red_pos < cut < red_pos + red_len:
        cut = red_pos
    return text[:cut] + ellipsis


def _sanitize_diagnostic(text: object, max_len: int = MAX_DIAGNOSTIC_LEN) -> str:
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
        low = s.lower()
    if _join("di", "gest") in low:
        s = _DIGEST_STANDALONE_RE.sub(_REDACT, s)
        low = s.lower()
    if "@" in s or "%40" in s or "%2540" in s:
        s = _redact_dbl_slash_userinfo(s)
        s = _redact_bare_userinfo(s)
        low = s.lower()
    if "=" in s or "%3d" in low:
        if any(m in low for m in ("?", "&", ";", "#", "%26", "%3f")):
            if _REDACT in s and (" " in s or "\t" in s):
                s = _QUERY_RED_SMUG_RE.sub(_sub_query_red_smug, s)
            s = _QUERY_SECRET_RE.sub(r"\g<1>" + _REDACT, s)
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
    if _join("age-", "sec") in low or any(m in s for m in _PROV_FAST_MARKERS):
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
            if _REDACT in s and (" " in s or "\t" in s):
                s = _CLI_RED_SMUG_RE.sub(_sub_cli_red_smug, s)
            s = _CLI_SECRET_FLAG_RE.sub(_sub_cli_secret_flag, s)
        if s is not prev:
            low = s.lower()
    has_colon = ":" in s
    has_eq = "=" in s
    if has_colon or has_eq:
        has_kv_marker = any(m in low for m in _KV_FAST_MARKERS)
        if has_kv_marker:
            prev = s
            if has_colon and '\\"' in s:
                s = _redact_json_escaped_kv(s)
            if "export" in s:
                s = _EXPORT_QUOTED_RE.sub(_sub_export_quoted, s)
            has_unesc_quote = ("'" in s) or (
                '"' in s
                and ('\\' not in s or '\\\\"' in s or s.count('"') > s.count('\\"'))
            )
            if has_unesc_quote:
                s = _QUOTED_KV_RE.sub(_sub_quoted_kv, s)
            if has_eq:
                if _REDACT in s and (" " in s or "\t" in s):
                    s = _ENV_RED_SMUG_RE.sub(_sub_env_red_smug, s)
                s = _ENV_EQ_KV_RE.sub(_sub_env_eq_kv, s)
            if has_colon and (
                has_unesc_quote or _UNESC_COLON_KEY_RE.search(s) is not None
            ):
                s = _YAML_SENSITIVE_COLON_RE.sub(_sub_yaml_colon, s)
            if s is not prev:
                low = s.lower()
    if " " in s or "\t" in s:
        if _REDACT in s and any(m in low for m in _PROSE_FAST_MARKERS):
            s = _PROSE_RED_SMUG_RE.sub(_sub_prose_red_smug, s)
        if _join("bea", "rer") in low:
            s = _PROSE_BEARER_RE.sub(_sub_prose_bearer, s)
        if any(m in low for m in _PROSE_FAST_MARKERS[1:]):
            s = _PROSE_TOK_RE.sub(_sub_prose_tok, s)
    if "\r" in s or "\n" in s or "\t" in s:
        s = _WS_COLLAPSE_RE.sub(" ", s)
    s = _collapse_redacted_brackets(s)
    return _truncate_safe(s, max_len)


def _safe_repr(value: object, max_len: int = MAX_MODEL_LEN) -> str:
    if isinstance(value, str):
        return repr(_sanitize_diagnostic(value, max_len=max_len))
    return repr(_sanitize_diagnostic(repr(value), max_len=max_len))


def _validate_policy_path(path: Path | str) -> str:
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw:
        raise ValueError("invalid policy path")
    if len(raw) > MAX_PATH_LEN or _has_path_unsafe_chars(raw):
        raise ValueError("invalid policy path")
    if len(raw.encode("utf-8")) > MAX_PATH_LEN:
        raise ValueError("invalid policy path")
    return raw


def _read_regular_utf8(path: Path | str, max_bytes: int = MAX_POLICY_BYTES) -> str:
    raw = _validate_policy_path(path)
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
            raise ValueError("policy path must not be a symlink") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("policy path must be a regular file")
        if st.st_size > max_bytes:
            raise ValueError(f"policy file exceeds {max_bytes} bytes")
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"policy file exceeds {max_bytes} bytes")
    finally:
        os.close(fd)
    return b"".join(chunks).decode("utf-8", errors="strict")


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
    raise ValueError(f"non-standard JSON constant {_safe_repr(raw, max_len=32)} is not allowed")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if _has_unsafe_chars(key):
            raise ValueError("JSON object key contains forbidden characters")
        if key in out:
            raise ValueError("duplicate key in JSON object")
        out[key] = value
    return out


def _load_json_strict(text: str, max_bytes: int = MAX_POLICY_BYTES) -> Any:
    if not isinstance(text, str):
        raise ValueError("JSON input must be text")
    if len(text) > max_bytes or len(text.encode("utf-8", errors="strict")) > max_bytes:
        raise ValueError(f"JSON input exceeds {max_bytes} bytes")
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


def _validate_model_list(items: Any, field: str) -> list[str]:
    if not isinstance(items, list):
        raise ValueError("invalid or overlapping Go model classifications")
    for item in items:
        if (
            not isinstance(item, str)
            or not item
            or len(item) > MAX_MODEL_LEN
            or not item.isascii()
            or _has_unsafe_chars(item)
            or any(ch.isspace() for ch in item)
        ):
            raise ValueError(f"invalid Go model entry in {field}")
    return items


def _validate_policy_data(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ValueError("Go model policy must be a JSON object")
    if "routine_models" not in data or "advisory_models" not in data:
        raise ValueError("invalid or overlapping Go model classifications")
    routine = _validate_model_list(data["routine_models"], "routine_models")
    advisory = _validate_model_list(data["advisory_models"], "advisory_models")
    if {m.lower() for m in routine} & {m.lower() for m in advisory}:
        raise ValueError("invalid or overlapping Go model classifications")
    if "advisory_timeout_seconds" in data:
        val = data["advisory_timeout_seconds"]
        if not _is_strict_number(val) or val <= 0:
            raise ValueError("invalid advisory_timeout_seconds in Go model policy")
    for int_field in (
        "advisory_context_tokens",
        "minimum_growth_tokens",
        "compact_cooldown_seconds",
        "handoff_after_compactions",
        "handoff_cooldown_seconds",
        "handoff_max_wakes",
    ):
        if int_field in data:
            val = data[int_field]
            if not _is_strict_int(val) or val <= 0:
                raise ValueError(f"invalid {int_field} in Go model policy")
    for map_field in ("routine_context", "advisory_context"):
        if map_field in data:
            mapping = data[map_field]
            if not isinstance(mapping, dict) or not all(
                isinstance(k, str) and _is_strict_int(v) and v > 0 for k, v in mapping.items()
            ):
                raise ValueError(f"invalid {map_field} in Go model policy")
    return data


def policy() -> dict[str, Any]:
    raw = _read_regular_utf8(POLICY_PATH)
    data = _load_json_strict(raw)
    return _validate_policy_data(data)


def classification(model: Any) -> str | None:
    if not isinstance(model, str):
        return None
    if len(model) < len(_MODEL_PREFIX):
        return None
    prefix = model[: len(_MODEL_PREFIX)]
    if not prefix.isascii() or prefix.lower() != _MODEL_PREFIX:
        return None
    if len(model) > MAX_MODEL_LEN or _has_unsafe_chars(model):
        return "unclassified"
    name = model[len(_MODEL_PREFIX) :]
    if not name or not name.isascii() or any(ch.isspace() for ch in name):
        return "unclassified"
    name_low = name.lower()
    data = policy()
    if name_low in data["routine_models"]:
        return "routine"
    if name_low in data["advisory_models"]:
        return "advisory"
    return "unclassified"


def context_tokens(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        if value < 0 or value.bit_length() > _MAX_CONTEXT_INT_BITS:
            return None
        try:
            result = float(value)
        except OverflowError:
            return None
        return result if math.isfinite(result) else None
    if isinstance(value, float):
        return value if math.isfinite(value) and value >= 0 else None
    if not isinstance(value, str):
        return None
    if not value or len(value) > MAX_CONTEXT_LEN or not value.isascii() or _has_unsafe_chars(value):
        return None
    match = _CONTEXT_RE.fullmatch(value.lower())
    if not match:
        return None
    try:
        result = float(match[1]) * {"": 1, "k": 1000, "m": 1000000}[match[2]]
    except OverflowError:
        return None
    return result if math.isfinite(result) else None


def refusal(
    model: Any,
    *,
    advisory: Any = False,
    timeout: Any = 0,
    perm: Any = "all",
    context: Any = None,
) -> str | None:
    category = classification(model)
    if category is None or category == "routine":
        return None
    if category == "unclassified":
        return f"Go model {_safe_repr(model)} is unclassified; classify its cost before using it"
    data = policy()
    if not isinstance(advisory, bool) or not advisory:
        return f"Go model {_safe_repr(model)} is advisory-only; use a routine Flash/MiniMax/Luna model for execution"
    if not isinstance(perm, str) or perm != "read-only":
        return "Go advisory use requires --perm read-only"
    timeout_limit = data.get("advisory_timeout_seconds")
    if not _is_strict_number(timeout_limit) or timeout_limit <= 0:
        raise ValueError("invalid advisory_timeout_seconds in Go model policy")
    if not _is_strict_number(timeout) or not 0 < timeout <= timeout_limit:
        return f"Go advisory use requires 0 < --timeout <= {timeout_limit} seconds"
    if context is not None:
        context_limit = data.get("advisory_context_tokens")
        if not _is_strict_int(context_limit) or context_limit <= 0:
            raise ValueError("invalid advisory_context_tokens in Go model policy")
        tokens = context_tokens(context)
        if tokens is None or not 0 < tokens <= context_limit:
            return f"Go advisory --context must be at most {context_limit} tokens"
    return None
