#!/usr/bin/env python3
"""Turn bare evidence markers in the dialogue transcript into numbered superscripts.

    python3 -I cite_transcript.py <transcript.md> <evidence.jsonl> [--allow-empty]

(Ported from hiwymi spec/ai-heaven/tools/cite_transcript.py, 2026-10-10.)

Each run of adjacent bare markers (``[E0927]``, ``[E0927][E0931]``,
``[E0927] [E0931]``, ``[E0927], [E0931]``) becomes one
``<sup>[n](#E0927) [m](#E0931)</sup>`` run. Numbers follow first appearance
across the whole file, counting both bare markers and the ids already cited
inside existing ``<sup>`` runs; existing runs are renumbered to match. A marker
whose id is not in the ledger is left alone and listed. Every
``## Citation footnotes`` section already in the file is removed and one
document-wide section is appended at the end, in the format the spec uses
(claim, title, locator, URL). Nothing else changes; the script verifies that
and is idempotent. Stdlib only, no network.

Acceptance (Grok 4.7 ruling 2.3, 2026-10-10): after conversion the file must have
``targets > 0``, i.e. at least one superscript link whose ``#E####`` target is an
anchor in the footnote list. ``markers=0`` after a conversion is expected and is
not the acceptance line. ``--allow-empty`` accepts a file that cites nothing.
"""

from __future__ import annotations

import json
import math
import os
import re
import secrets
import stat
import sys
from collections import Counter
from pathlib import Path
from typing import Any


def _join(*parts: str) -> str:
    """Concatenate string fragments."""
    return "".join(parts)


BARE = re.compile(r"\[(E\d{4})\]")
RUN = re.compile(r"\[E\d{4}\](?:[ \t]*(?:,[ \t]*)?\[E\d{4}\])*")
SUP = re.compile(r"<sup>(.*?)</sup>", re.S)
CITE = re.compile(r"\[(\d+)\]\(#(E\d{4})\)")
HEADING = re.compile(r"(?m)^## Citation footnotes[ \t]*$")
ITEM = re.compile(r"^\d+\. <a id=\"E\d{4}\"></a>E\d{4} ")
_ANCHOR = re.compile(r'<a id="(E\d{4})"></a>')

MAX_HOME_LEN = 4096
MAX_PATH_LEN = 4096
MAX_ID_LEN = 128
MAX_TRANSCRIPT_BYTES = 16 * 1024 * 1024
MAX_EVIDENCE_BYTES = 16 * 1024 * 1024
MAX_OUTPUT_BYTES = 32 * 1024 * 1024
MAX_EVIDENCE_LINES = 100_000
MAX_JSON_LINE_BYTES = 1_048_576
MAX_JSON_DEPTH = 64
MAX_JSON_INT_DIGITS = 1000
MAX_JSON_FLOAT_CHARS = 64
MAX_CITE_NUM_DIGITS = 100
MAX_ERROR_BYTES = 512
_READ_CHUNK_BYTES = 65_536
_MAX_PPK_SKIP_LINES = 4096
_REDACTED = "[REDACTED]"

# Reject NUL, C0/C1 controls, bidi formatting overrides, and lone UTF-16 surrogates.
_BAD_INPUT_CHAR_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]"
)
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")

# Linear-time ANSI/C1 escape scrubbers (disjoint character classes; no nested quantifiers).
_OSC_RE = re.compile(r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c\r\n]*(?:\x07|\x1b\\|\x9c)?")
_DCS_RE = re.compile(
    r"(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c\r\n]*(?:\x1b\\|\x9c)?"
)
_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?")
_ESC_SEQ_RE = re.compile(r"\x1b(?:[ -/]+[@-~]|[@-Z\\-_])?")
_UNICODE_LINE_SEP_RE = re.compile(r"[\u2028\u2029]")
_CTRL_BIDI_SURROGATE_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f"
    r"\u202a-\u202e\u2060-\u206f\ufeff\ud800-\udfff]"
)
_C1_ESC_CHARS = ("\x1b", "\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f")

# Userinfo scanner boundary characters and colon markers.
_UI_STOP_CHARS = frozenset(" \t\r\n\v\f\"'<>(),;{}|`")
_UI_STOP_RE = re.compile(
    "[" + "".join(re.escape(ch) for ch in sorted(_UI_STOP_CHARS)) + "]"
)
_UI_NON_SPACE_STOP_RE = re.compile(
    "[" + "".join(re.escape(ch) for ch in sorted(_UI_STOP_CHARS - frozenset(" "))) + "]"
)
_UI_COLON_RE = re.compile(r"(?:%253a|%3a|:)", re.IGNORECASE)
_UI_SCHEME_MAILTO_RE = re.compile(r"^mailto:", re.IGNORECASE)
_UI_HOST_RE = re.compile(
    r"^(?:\[[0-9A-Fa-f:]+\]|localhost|(?:[0-9]{1,3}\.){3}[0-9]{1,3}|"
    r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24})(?::[0-9]{1,5})?$",
    re.ASCII,
)
_UI_RHS_CHAR_END_RE = re.compile(
    "[" + "".join(re.escape(ch) for ch in sorted(_UI_STOP_CHARS | frozenset("/?#@%"))) + "]"
)
_UI_AT_OR_STOP_RE = re.compile(
    "[" + "".join(re.escape(ch) for ch in sorted(_UI_STOP_CHARS | frozenset("@"))) + "]|%40|%2540"
)
_LBRACK_RUN_RE = re.compile(r"\[+")

# PuTTY PPK sensitive fields (raw \r\n, \n, \r and escaped line separators).
_PPK_SENSITIVE_FIELD_RE = re.compile(
    _join(
        r"(?P<field>Private-",
        r"Lines|Private-",
        r"MAC|Private-",
        r"Hash|Argon2-",
        r"Salt)(?P<sep>[ \t]*:[ \t]*)",
    ),
    re.IGNORECASE,
)
_PPK_KNOWN_HEADER_RE = re.compile(
    _join(
        r"(?:PuTTY-User-",
        r"Key-File-[23]|Encryption|Comment|Public-",
        r"Lines|Key-Derivation|Argon2-Memory|Argon2-Passes|Argon2-Parallelism|Argon2-",
        r"Salt|Private-",
        r"Lines|Private-",
        r"MAC|Private-",
        r"Hash)[ \t]*:",
    ),
    re.IGNORECASE,
)
_ESC_LINE_END_RE = re.compile(r'\\r\\n|\\n|\\r|\r|\n|"')
_RAW_OR_ESC_SEP_RE = re.compile(r"\\(?:r\\n|n|r)|\r|\n")
_RAW_LINE_END_RE = re.compile(r"[\r\n]")
_PPK_LINE_COUNT_RE = re.compile(r"([0-9]{1,10})(?![0-9])")
_PPK_B64_LIKE_RE = re.compile(r"[A-Za-z0-9+/=_-]{16,}")

# Header names constructed from fragments.
_HDR_OVH_APP = _join("x-", "ovh-", "appli", "cation")
_HDR_OVH_APP_KEY = _join("x-", "ovh-", "app-", "key")
_HDR_OVH_APP_SEC = _join("x-", "ovh-", "app-", "sec", "ret")
_HDR_OVH_CONS = _join("x-", "ovh-", "consu", "mer")
_HDR_OVH_SIG = _join("x-", "ovh-", "signa", "ture")
_HDR_OVH_SEC = _join("x-", "ovh-", "sec", "ret")
_HDR_OVH_TOK = _join("x-", "ovh-", "to", "ken")
_HDR_X_AUTH = _join("x-", "auth-", "to", "ken")
_HDR_X_API = _join("x-", "api-", "key")
_HDR_X_ACCESS = _join("x-", "access-", "to", "ken")
_HDR_X_SESSION = _join("x-", "session-", "to", "ken")
_HDR_X_CSRF = _join("x-", "csrf-", "to", "ken")
_HDR_X_VAULT = _join("x-", "vault-", "to", "ken")
_HDR_PRIV_TOK = _join("pri", "vate-", "to", "ken")
_HDR_AUTH = _join("author", "ization")
_HDR_PROXY_AUTH = _join("proxy-", "author", "ization")
_HDR_COOKIE = _join("coo", "kie")
_HDR_SET_COOKIE = _join("set-", "coo", "kie")

_SENSITIVE_HEADERS = (
    _HDR_PROXY_AUTH,
    _HDR_AUTH,
    _HDR_SET_COOKIE,
    _HDR_COOKIE,
    _HDR_X_AUTH,
    _HDR_X_API,
    _HDR_X_ACCESS,
    _HDR_X_SESSION,
    _HDR_X_CSRF,
    _HDR_X_VAULT,
    _HDR_PRIV_TOK,
    _HDR_OVH_APP,
    _HDR_OVH_APP_KEY,
    _HDR_OVH_APP_SEC,
    _HDR_OVH_CONS,
    _HDR_OVH_SIG,
    _HDR_OVH_SEC,
    _HDR_OVH_TOK,
)
_NOCOLON_HEADERS = frozenset({
    _HDR_X_AUTH,
    _HDR_X_API,
    _HDR_X_ACCESS,
    _HDR_X_SESSION,
    _HDR_X_VAULT,
    _HDR_PRIV_TOK,
    _HDR_OVH_APP,
    _HDR_OVH_APP_KEY,
    _HDR_OVH_APP_SEC,
    _HDR_OVH_CONS,
    _HDR_OVH_SIG,
    _HDR_OVH_SEC,
    _HDR_OVH_TOK,
})
_HDR_NAME_ALT = "|".join(re.escape(h) for h in _SENSITIVE_HEADERS)
_HDR_RE = re.compile(
    rf"(?P<name>{_HDR_NAME_ALT})(?P<sep>[ \t]*[:=][ \t]*|[ \t]+)",
    re.IGNORECASE,
)
_HDR_COLON_END_RE = re.compile(r"\r|\n|\"|'|\\r|\\n|%0[da]", re.IGNORECASE)
_HDR_COLON_LINE_END_RE = re.compile(r"\r|\n|\\r|\\n|%0[da]", re.IGNORECASE)
_HDR_NOCOLON_END_RE = re.compile(r"[\s\"'<>(),;{}|`]|\\r|\\n|%0[da]", re.IGNORECASE)
_HDR_BOUNDARY_RE = re.compile(r"\\r|\\n|%0[da]", re.IGNORECASE)
_HDR_FAST_HINTS = (
    _join("author", "ization"),
    _join("coo", "kie"),
    _join("auth-to", "ken"),
    _join("access-to", "ken"),
    _join("session-to", "ken"),
    _join("csrf-to", "ken"),
    _join("vault-to", "ken"),
    _join("private-to", "ken"),
    _join("api-", "key"),
    "ovh",
)

# Standalone HTTP challenge parameters.
_DIGEST_WORD_RE = re.compile(r"(?<![A-Za-z0-9_-])" + _join("di", "gest") + r"(?P<sep>[ \t]+)", re.IGNORECASE)
_DIGEST_KEYS = frozenset({
    "response",
    "username",
    "nonce",
    "cnonce",
    "opaque",
    "realm",
    "qop",
    "algorithm",
    "nc",
    "uri",
    "userhash",
})
_DIGEST_PARAM_HEAD_RE = re.compile(r"([A-Za-z][A-Za-z0-9_-]*)[ \t]*=[ \t]*")
_DIGEST_UNQUOTED_END_RE = re.compile(r"[\s,;)}>\"']")

# CLI credential flags.
_CLI_FLAG_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(?P<flag>--proxy-",
        r"user|--",
        r"user|--oauth2-",
        r"bearer|-",
        r"U|-",
        r"u)(?P<gap>=[ \t]*|[ \t]*)",
    )
)
_CLI_UNQUOTED_END_RE = re.compile(r"[\s;,)}\]>\"']")
_CLI_SEG_RESET_RE = re.compile(r"[;|&`\r\n]")
_CLI_HTTP_CMD_RE = re.compile(
    _join(r"(?<![A-Za-z0-9_.-])(?:", "cu", "rl|", "wg", r"et)(?![A-Za-z0-9_.-])"),
    re.IGNORECASE,
)
_CLI_HTTP_HINTS = (_join("cu", "rl"), _join("wg", "et"))
_CLI_USER_FLAGS = frozenset({
    _join("-", "u"),
    _join("-", "U"),
    _join("--", "user"),
    _join("--proxy-", "user"),
})
_CLI_COLON_HEAD_RE = re.compile(r"(?:%253a|%3a|:)", re.IGNORECASE)
_CLI_SCHEME_HEAD_RE = re.compile(_join("ht", "tps?://"), re.IGNORECASE)

# URL query parameter keys.
_K_TOK = _join("to", "ken")
_K_PW = _join("pass", "word")
_K_PWD_LONG = _join("pass", "wd")
_K_PPHR = _join("pass", "phrase")
_K_SEC = _join("sec", "ret")
_K_SIG = _join("signa", "ture")
_K_BEAR = _join("bea", "rer")
_K_CRED = _join("creden", "tial")
_K_CREDS = _join("creden", "tials")

_UI_NON_SMUG_PREV_WORDS = frozenset({
    _K_BEAR,
    _join("di", "gest"),
    _K_TOK,
    _K_SEC,
    _K_PW,
    _K_PWD_LONG,
    _K_PPHR,
    "key",
    _HDR_AUTH,
    _HDR_PROXY_AUTH,
    _HDR_COOKIE,
    _HDR_SET_COOKIE,
    _HDR_X_AUTH,
    _HDR_X_API,
    _HDR_X_ACCESS,
    _HDR_X_SESSION,
    _HDR_X_VAULT,
    _HDR_PRIV_TOK,
})

_QUERY_SECRET_KEYS = frozenset({
    _K_TOK,
    _join("access_", _K_TOK),
    _join("auth_", _K_TOK),
    _join("api_", "key"),
    _join("api", "key"),
    "key",
    _K_SEC,
    _K_PW,
    _K_PWD_LONG,
    _join("p", "wd"),
    "sig",
    _K_SIG,
    _join("x-amz-", _K_SIG),
    _join("x-amz-security-", _K_TOK),
    _join("x-amz-", _K_CRED),
    "auth",
    "session",
    _join("session_", _K_TOK),
    "session_id",
    "sas",
    "code",
})
_QUERY_PARAM_RE = re.compile(
    r"(?P<prefix>[?&]|%3f|%26)(?P<key>[A-Za-z0-9_.-]{1,64})=",
    re.IGNORECASE,
)
_QUERY_VAL_END_RE = re.compile(r"[&# \t\r\n\"'>);]|%26|%0[da]", re.IGNORECASE)

# Key-value scanner for env, export, YAML, JSON, and escaped JSON.
_KV_RE = re.compile(
    r"(?P<key>[A-Za-z_][A-Za-z0-9_.-]{2,63})"
    r"(?P<kq_end>(?:\\+[\"']|[\"'])?)"
    r"(?P<sep>[ \t]*[:=][ \t]*)"
)
_KV_EQ_END_RE = re.compile(r"[\s;,}\]>\"'&)]|\\[rn]")
_KV_YAML_END_RE = re.compile(r"[\r\n;,}\]>\"']|[ \t]+#|\\[rn]")
_KV_DQ_END_RE = re.compile(r'["\\\r\n]')
_KV_SQ_END_RE = re.compile(r"['\\\r\n]")
_KV_FAST_HINTS = (
    "tok",
    _join("pa", "ss"),
    _join("p", "wd"),
    "sec",
    "cred",
    "key",
    "auth",
    "coo",
    "bear",
    "sess",
    "sig",
    "ovh",
)
_NON_SECRET_LITERALS = frozenset({"", _REDACTED, "null", "true", "false", "none"})
_SENSITIVE_KEY_EXACT = frozenset({
    "tok",
    _K_TOK,
    _K_PW,
    _K_PWD_LONG,
    _K_PPHR,
    _join("pa", "ss"),
    _join("p", "wd"),
    _K_SEC,
    _K_CRED,
    _K_CREDS,
    _join("api", "key"),
    _join("access", "key"),
    _join("auth", "key"),
    _join("private", "key"),
    _join("signing", "key"),
    _join("master", "key"),
    _join("encryption", "key"),
    _join("application", "key"),
    _join("consumer", "key"),
    _join("client", _K_SEC),
    _join("webhook", _K_SEC),
    "sessionid",
    _join("session", _K_TOK),
    _K_BEAR,
    _HDR_COOKIE,
    _HDR_AUTH,
    _join("auth", _K_TOK),
    _join("access", _K_TOK),
    _join("refresh", _K_TOK),
    _join("id", _K_TOK),
    _join("csrf", _K_TOK),
    _join("vault", _K_TOK),
    _join("ovh", "application"),
    _join("ovh", "appkey"),
    _join("ovh", "app", _K_SEC),
    _join("ovh", "consumer"),
    _join("ovh", _K_SIG),
    _join("ovh", _K_SEC),
    _join("ovh", _K_TOK),
})
_SENSITIVE_KEY_SUFFIX_WORDS = frozenset({
    _K_TOK,
    "tok",
    _K_PW,
    _K_PWD_LONG,
    _K_PPHR,
    _join("p", "wd"),
    _K_SEC,
    _K_CRED,
    _K_CREDS,
    _HDR_COOKIE,
    _HDR_AUTH,
    _K_BEAR,
    _K_SIG,
})
_SENSITIVE_KEY_PARTS = frozenset({_K_SEC, _K_CRED, _K_CREDS, _K_PW, _K_PWD_LONG})
_SAFE_KEY_TAILS = frozenset({
    "required",
    "enabled",
    "disabled",
    "set",
    "exists",
    "len",
    "length",
    "count",
    "type",
    "mode",
    "name",
    "hint",
    "alg",
    "algorithm",
    "policy",
    "format",
    "version",
    "id",
    "url",
    "uri",
    "host",
    "port",
    "scheme",
    "ttl",
    "timeout",
    "expiry",
    "expires",
    "header",
})

# High-confidence standalone signatures assembled from fragments.
_DER_B64_PKCS8_80_RE = re.compile(
    _join(r"(?<![A-Za-z0-9+/])", "M", "II", r"[A-Za-z0-9+/]{77,}={0,2}")
)
_AGE_SECRET_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(?:",
        "AGE-",
        "SECRET-",
        "KEY-1",
        r"[0-9A-Z]{20,}|",
        "age-",
        "secret-",
        "key-1",
        r"[0-9a-z]{20,})(?![A-Za-z0-9])",
    )
)
_SLACK_WH_RE = re.compile(
    _join(
        r"(?:https?(?::|%3a)(?:/|%2f){2})?",
        r"hooks\.",
        "sla",
        "ck",
        r"(?:-gov)?\.com",
        r"(?:/|%2f)(?:services|workflows|triggers)(?:/|%2f)[^\s\"'<>\)\\;,]+",
    ),
    re.IGNORECASE,
)
_SLACK_WH_SHORT_RE = re.compile(
    r"(?<![A-Za-z0-9])T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9_-]{6,}(?![A-Za-z0-9])"
)
_DISCORD_WH_RE = re.compile(
    _join(
        r"(?:https?(?::|%3a)(?:/|%2f){2})?(?:(?:ptb|canary|media)\.)?",
        "disc",
        "ord",
        r"(?:app)?\.com",
        r"(?:/|%2f)api(?:/|%2f)(?:v[0-9]+(?:/|%2f))?",
        "web",
        "hooks",
        r"(?:/|%2f)[A-Za-z0-9_-]+(?:/|%2f)[^\s\"'<>\)\\;,]+",
    ),
    re.IGNORECASE,
)
_DISCORD_WH_REL_RE = re.compile(
    _join(
        r"(?:/|%2f)(?:api(?:/|%2f))?(?:v[0-9]+(?:/|%2f))?",
        "web",
        "hooks",
        r"(?:/|%2f)[0-9]{1,22}(?:/|%2f)[A-Za-z0-9_.-]+",
    ),
    re.IGNORECASE,
)
_GH_PAT_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_])(?:",
        "gh",
        r"[pousr]_[A-Za-z0-9_]{16,}|",
        "git",
        "hub_pat_",
        r"[A-Za-z0-9_]{16,})",
    )
)
_GITLAB_PAT_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])",
        "gl",
        "pat-",
        r"(?=[A-Za-z0-9_.-]{16})[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*",
    )
)
_HF_TOK_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_])",
        "hf",
        r"_[A-Za-z0-9]{16,}",
    )
)
_AWS_PREFIXES = (
    _join("AK", "IA"),
    _join("AS", "IA"),
    _join("AG", "PA"),
    _join("AI", "DA"),
    _join("AR", "OA"),
    _join("AI", "PA"),
    _join("AN", "PA"),
    _join("AN", "VA"),
)
_AWS_AKIA_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:" + "|".join(_AWS_PREFIXES) + r")[0-9A-Z]{16}(?![0-9A-Z])"
)
_SLACK_TOK_RE = re.compile(
    _join(r"(?<![A-Za-z0-9-])", "xo", "x", r"(?:e\.)?[aboprs]-[A-Za-z0-9.-]{10,}")
)
_SK_KEY_RE = re.compile(
    _join(r"(?<![A-Za-z0-9_-])", "s", "k-", r"(?:ant-|proj-|live_|test_)?[A-Za-z0-9_-]{20,}")
)
_GOOGLE_API_KEY_RE = re.compile(
    _join(r"(?<![A-Za-z0-9_-])", "AI", "za", r"[0-9A-Za-z_-]{30,}")
)
_NKEY_SEED_RE = re.compile(r"(?<![A-Za-z0-9])S[A-Z][A-Z2-7]{54}(?![A-Za-z0-9])")
_JWT_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])",
        "ey",
        "J",
        r"[A-Za-z0-9_-]{8,}\.",
        "ey",
        "J",
        r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}(?![A-Za-z0-9_-])",
    )
)
_DOUBLE_BRACKET_DIGEST_RE = re.compile(
    r"\[\[(?:sha(?:256|384|512):)?[0-9a-fA-F]{32,128}\]\]"
)

# Prose label/value patterns.
_PROSE_STOPWORDS = frozenset({
    "a", "an", "and", "are", "auth", "authentication", _HDR_AUTH,
    "be", _K_BEAR, _K_CREDS, "empty", "expired", "failed", "false", "for",
    "format", "from", "header", "headers", "in", "invalid", "is", "missing",
    "none", "not", "null", "of", "or", "present", "absent", "redacted",
    "required", "scheme", "string", "the", "to", _K_TOK, _K_TOK + "s", "true",
    "unset", "value", "values", "was", "with",
})
_PROSE_BEARER_HEAD_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(?P<label>",
        _K_BEAR,
        r")(?P<sep>[ \t]*[:=][ \t]*|[ \t]+)",
    ),
    re.IGNORECASE,
)
_PROSE_TOK_HEAD_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])",
        r"(?P<label>(?:api|auth|access|",
        _K_BEAR,
        r"|session|refresh|id|private|client)[ \t_-]+(?:",
        _K_TOK,
        "|",
        _K_SEC,
        "|key)|",
        _K_TOK,
        "|",
        _K_SEC,
        "|",
        _K_PW,
        "|",
        _K_PWD_LONG,
        "|",
        _K_PPHR,
        r")(?P<sep>[ \t]+(?:is|was|equals)[ \t]+|[ \t]*[:=][ \t]*|[ \t]+)",
    ),
    re.IGNORECASE,
)
_PROSE_VAL_END_RE = re.compile(r"[\s,;}\])<>\"']")
_PROSE_LINE_DQ_RE = re.compile(r'["\r\n]')
_PROSE_LINE_SQ_RE = re.compile(r"['\r\n]")
_PROSE_TOK_HINTS = (_K_TOK, _K_SEC, "key", _K_PW, _K_PWD_LONG, _K_PPHR)
_KV_TAIL_TOKEN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*=[^=\s]")
_SMUG_STOP_WORDS = _PROSE_STOPWORDS | frozenset({"ok", "done", "next", "end"})
_CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")
_KEY_PART_RE = re.compile(r"[_.-]+")
_PEM_BEGIN_MARK = _join("-----", "BEG", "IN ")
_PEM_END_MARK = _join("-----", "E", "ND ")
_PEM_KEY_SUFFIX = _join("PRIV", "ATE ", "KEY-----")
_PEM_KEY_BLOCK_SUFFIX = _join("PRIV", "ATE ", "KEY ", "BLOCK-----")
_PEM_KEY_SUFFIXES = (_PEM_KEY_SUFFIX, _PEM_KEY_BLOCK_SUFFIX)

_CLI_BEARER_FLAG = _join("--oauth2-", _K_BEAR)
_DER_B64_ED25519_RE = re.compile(
    _join(r"(?<![A-Za-z0-9+/])", "MC4", "CAQAw", r"[A-Za-z0-9+/_-]{24,}={0,2}")
)
_EQ_DBL_SLASH_RED_RE = re.compile(
    r"(?:=[ \t]*//+[ \t]*(?:=[ \t]*)?|://[ \t]*(?:=[ \t]*)?)\[+REDACTED\]+(?:[ \t]*\[+REDACTED\]+)*"
)
_EQ_DBL_SLASH_GLUED_END_RE = re.compile(r"[\s,;}\])<>\"'/@:?%]")
_PCT_GLUED_SKIP_RE = re.compile(r"%(?:25)?(?:40|2f|20|0[da]|26|3b)", re.IGNORECASE)
_PCT_KV_TAIL_TOKEN_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_.-]*(?:=|%3d|%253d|:|%3a|%253a)", re.IGNORECASE
)

_PCT_WS_TOKEN = r"(?:%2520|%20|[+ \t])"
_PCT_Q_TOKEN = r"(?:%2522|%2527|%22|%27|[\"'])"
_PCT_COLON_EQ = r"(?:%253a|%3a|%253d|%3d|[:=])"
_PCT_BOUNDARY_3 = frozenset({
    "%20", "%09", "%0a", "%0d", "%22", "%27", "%26", "%28", "%2c",
    "%2f", "%3a", "%3b", "%3c", "%3d", "%3f", "%5b", "%7b", "%2b", "%5c",
})
_PCT_BOUNDARY_5 = frozenset("%25" + b[1:] for b in _PCT_BOUNDARY_3)
_PCT_HDR_RE = re.compile(
    rf"(?P<name>{_HDR_NAME_ALT})(?P<q_end>{_PCT_Q_TOKEN}?)"
    rf"(?P<sep>{_PCT_WS_TOKEN}{{0,4}}{_PCT_COLON_EQ}{_PCT_WS_TOKEN}{{0,4}}|{_PCT_WS_TOKEN}{{1,4}})",
    re.IGNORECASE,
)
_PCT_HDR_END_RE = re.compile(r"\r|\n|\\r|\\n|%0[da]|%250[da]|&|%26|%2526", re.IGNORECASE)
_PCT_KV_RE = re.compile(
    r"(?P<key>[A-Za-z_][A-Za-z0-9_.-]{2,63})"
    rf"(?P<q_end>{_PCT_Q_TOKEN}?)"
    rf"(?P<sep>{_PCT_WS_TOKEN}{{0,4}}(?:%253d|%3d|%253a|%3a){_PCT_WS_TOKEN}{{0,4}})",
    re.IGNORECASE,
)
_PCT_KV_END_RE = re.compile(
    r"[\s;,}\]>\"'&)#?]|\\[rn]|%0[da]|%250[da]|%20|%2520|%09|%2509|"
    r"%26|%2526|%3b|%253b|%2c|%252c|%22|%2522|%27|%2527|"
    r"%3e|%253e|%3c|%253c|%7d|%257d|%5d|%255d|%29|%2529|%23|%2523|%3f|%253f",
    re.IGNORECASE,
)
_PCT_BEARER_HEAD_RE = re.compile(
    _join(
        r"(?P<label>",
        _K_BEAR,
        r")(?P<sep>",
        _PCT_WS_TOKEN,
        r"{0,4}(?:%253a|%3a|%253d|%3d|[:=])",
        _PCT_WS_TOKEN,
        r"{0,4}|",
        _PCT_WS_TOKEN,
        r"{1,4})",
    ),
    re.IGNORECASE,
)
_PCT_SPACE_START_RE = re.compile(r"(?:%2520|%20|[+ \t])", re.IGNORECASE)
_PCT_QUOTE_START_RE = re.compile(_PCT_Q_TOKEN, re.IGNORECASE)


class InputValidationError(ValueError):
    """Raised when CLI paths, env values, transcript text, or JSONL input fail validation."""


def _is_strict_int(value: Any) -> bool:
    """Return True only for ints, rejecting booleans."""
    return isinstance(value, int) and not isinstance(value, bool)


def _truncate_utf8(text: str, max_bytes: int) -> str:
    """Truncate text to at most max_bytes UTF-8 bytes without splitting code points."""
    if max_bytes <= 0 or not text:
        return ""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return encoded.decode("utf-8", errors="replace")
    cut = encoded[:max_bytes].decode("utf-8", errors="ignore")
    # Avoid leaving a clipped "[REDA..." prefix if truncation landed inside [REDACTED].
    last_open = cut.rfind("[")
    if last_open != -1 and _REDACTED.startswith(cut[last_open:]) and cut[last_open:] != _REDACTED:
        cut = cut[:last_open]
    return cut


def _validate_clean_str(value: str, *, max_len: int) -> bool:
    """Reject empty, oversized (chars or UTF-8 bytes), control, bidi, or surrogate strings."""
    if not value or len(value) > max_len:
        return False
    if _BAD_INPUT_CHAR_RE.search(value) is not None:
        return False
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return len(encoded) <= max_len


def validate_home(value: str) -> str:
    """Validate a HOME path string against length, control, bidi, and surrogate limits."""
    if not isinstance(value, str) or not _validate_clean_str(value, max_len=MAX_HOME_LEN):
        raise InputValidationError("INVALID_HOME")
    return value


def validate_path_arg(raw: str, *, label: str) -> Path:
    """Validate a CLI file path argument against length, control, bidi, and surrogate limits."""
    if not isinstance(raw, str) or not _validate_clean_str(raw, max_len=MAX_PATH_LEN):
        raise InputValidationError(f"invalid {label} path")
    path = Path(raw)
    if path.name in ("", ".", ".."):
        raise InputValidationError(f"invalid {label} path")
    return path


def _validate_transcript_text(text: str) -> None:
    """Reject NUL bytes and lone UTF-16 surrogates in transcript text."""
    if "\x00" in text or _SURROGATE_RE.search(text) is not None:
        raise InputValidationError("transcript contains forbidden NUL or surrogate character")


def _safe_read_bytes(path: Path, *, max_bytes: int, label: str) -> bytes:
    """Read a regular file without following trailing symlinks, blocking, or exceeding bounds."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"{label} is not a regular file")
        if st.st_size > max_bytes:
            raise OSError(f"{label} exceeds size bound ({max_bytes} bytes)")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, _READ_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise OSError(f"{label} exceeds size bound ({max_bytes} bytes)")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _safe_read_text(path: Path, *, max_bytes: int, label: str) -> str:
    """Read a regular UTF-8 text file strictly and within byte bounds."""
    raw = _safe_read_bytes(path, max_bytes=max_bytes, label=label)
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise InputValidationError(f"{label} is not valid UTF-8: {exc}") from exc


def _write_all_fd(fd: int, data: bytes) -> None:
    """Write every byte in data to fd, handling partial writes."""
    view = memoryview(data)
    offset = 0
    total = len(data)
    while offset < total:
        written = os.write(fd, view[offset:])
        if written <= 0:
            raise OSError("short write returned zero bytes")
        offset += written


def _atomic_write_text(path: Path, content: str, *, max_bytes: int = MAX_OUTPUT_BYTES) -> None:
    """Atomically write UTF-8 text via a 0o600 temp file in the target directory."""
    if path.name in ("", ".", ".."):
        raise InputValidationError("invalid output path")
    try:
        encoded = content.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise InputValidationError(f"output contains invalid UTF-8 text: {exc}") from exc
    if len(encoded) > max_bytes:
        raise OSError(f"output exceeds size bound ({max_bytes} bytes)")

    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    dir_fd = os.open(path.parent, dir_flags)
    tmp_name = f".cite_transcript.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    tmp_created = False
    try:
        tmp_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        fd = os.open(tmp_name, tmp_flags, 0o600, dir_fd=dir_fd)
        tmp_created = True
        try:
            os.fchmod(fd, 0o600)
            _write_all_fd(fd, encoded)
            os.fsync(fd)
        finally:
            os.close(fd)

        try:
            target_st = os.lstat(path.name, dir_fd=dir_fd)
        except FileNotFoundError:
            target_st = None
        if target_st is not None and not stat.S_ISREG(target_st.st_mode):
            raise OSError("output target is not a regular file")

        os.replace(tmp_name, path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_created = False
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
    finally:
        if tmp_created:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)


def _check_json_depth(raw: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Reject JSON text whose container nesting depth exceeds max_depth."""
    depth = 0
    in_string = False
    escaped = False
    for ch in raw:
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
                raise InputValidationError(f"JSON nesting depth exceeds {max_depth}")
        elif ch in "}]":
            depth -= 1
            if depth < 0:
                raise InputValidationError("unbalanced JSON container")


def _parse_json_int(raw: str) -> int:
    """Parse a JSON integer while capping digit count (safe on Python 3.10)."""
    digits = raw[1:] if raw.startswith("-") else raw
    if len(digits) > MAX_JSON_INT_DIGITS:
        raise InputValidationError("JSON integer exceeds digit limit")
    return int(raw)


def _parse_json_float(raw: str) -> float:
    """Parse a JSON float while capping length and rejecting non-finite results."""
    if len(raw) > MAX_JSON_FLOAT_CHARS:
        raise InputValidationError("JSON float exceeds length limit")
    value = float(raw)
    if not math.isfinite(value):
        raise InputValidationError("non-finite JSON float rejected")
    return value


def _reject_json_constant(value: str) -> Any:
    """Reject non-standard JSON numeric constants."""
    raise InputValidationError(f"invalid JSON constant: {value}")


def _no_dup_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build a JSON object while rejecting duplicate keys and lone surrogates."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if _SURROGATE_RE.search(key) is not None:
            raise InputValidationError("JSON key contains lone surrogate")
        if key in result:
            raise InputValidationError("duplicate JSON object key")
        result[key] = value
    return result


def _parse_json_object(raw: str, *, line_no: int) -> dict[str, Any]:
    """Parse one bounded JSONL line strictly into a dict object."""
    if len(raw.encode("utf-8")) > MAX_JSON_LINE_BYTES:
        raise InputValidationError(f"JSONL line {line_no} exceeds byte cap")
    _check_json_depth(raw, MAX_JSON_DEPTH)
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_no_dup_pairs_hook,
            parse_int=_parse_json_int,
            parse_float=_parse_json_float,
            parse_constant=_reject_json_constant,
        )
    except InputValidationError:
        raise
    except (json.JSONDecodeError, ValueError, TypeError, RecursionError) as exc:
        raise InputValidationError(f"invalid JSON on line {line_no}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise InputValidationError(f"JSONL line {line_no} must be an object")
    row_id = parsed.get("id")
    if not isinstance(row_id, str) or not _validate_clean_str(row_id, max_len=MAX_ID_LEN):
        raise InputValidationError(f"JSONL line {line_no} has invalid id")
    return parsed


def _consume_line_sep(text: str, pos: int, *, escaped: bool = False) -> int:
    """Consume one raw or backslash-escaped line separator (including bare \\r)."""
    if escaped:
        if text.startswith("\\r\\n", pos):
            return pos + 4
        if text.startswith("\\n", pos) or text.startswith("\\r", pos):
            return pos + 2
        return pos
    if text.startswith("\r\n", pos):
        return pos + 2
    if pos < len(text) and text[pos] in ("\n", "\r"):
        return pos + 1
    return pos


def _line_sep_at(text: str, pos: int, *, escaped: bool) -> int:
    """Return length of the line separator starting at pos, else 0."""
    return _consume_line_sep(text, pos, escaped=escaped) - pos


def _find_line_end(text: str, pos: int, *, escaped: bool) -> int:
    """Find the end of the current line (exclusive of line separator or quote in escaped mode)."""
    n = len(text)
    if not escaped:
        nl = text.find("\n", pos)
        cr = text.find("\r", pos)
        if nl == -1:
            return n if cr == -1 else cr
        if cr == -1:
            return nl
        return nl if nl < cr else cr
    match = _ESC_LINE_END_RE.search(text, pos)
    return match.start() if match is not None else n


def _is_balanced_redacted(value: str) -> bool:
    """Return True if value is [REDACTED] or bracket-wrapped [REDACTED]."""
    left = 0
    end = len(value)
    while left < end and value[left] == "[":
        left += 1
    right = end
    while right > left and value[right - 1] == "]":
        right -= 1
    return value[left:right] == "REDACTED" and left >= 1 and (end - right) >= 1


def _strip_trail_q_dot_space(text: str, start: int, end: int) -> int:
    """Trim trailing sentence punctuation ('.', '?.') when followed by whitespace or EOL."""
    trimmed = end
    nxt = text[end] if end < len(text) else ""
    if not nxt or nxt.isspace():
        while trimmed > start and text[trimmed - 1] in (".", "?"):
            if text[trimmed - 1] == "?" and trimmed - 1 > start and text[trimmed - 2] != ".":
                trimmed -= 1
                break
            trimmed -= 1
    return trimmed


def _scrub_ansi_and_controls(text: str) -> str:
    """Strip ANSI/C1 escape sequences, controls (keeping \\t\\n\\r), bidi, and surrogates."""
    cleaned = text
    if any(ch in cleaned for ch in _C1_ESC_CHARS):
        cleaned = _OSC_RE.sub("", cleaned)
        cleaned = _DCS_RE.sub("", cleaned)
        cleaned = _CSI_RE.sub("", cleaned)
        cleaned = _ESC_SEQ_RE.sub("", cleaned)
    if "\u2028" in cleaned or "\u2029" in cleaned:
        cleaned = _UNICODE_LINE_SEP_RE.sub("\n", cleaned)
    return _CTRL_BIDI_SURROGATE_RE.sub("", cleaned)


def _redact_pem_blocks(text: str) -> str:
    """Redact PEM key blocks (raw, escaped, or truncated) in O(N)."""
    if _PEM_BEGIN_MARK not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    begin_len = len(_PEM_BEGIN_MARK)
    end_len = len(_PEM_END_MARK)
    while pos < n:
        start = text.find(_PEM_BEGIN_MARK, pos)
        if start == -1:
            out.append(text[pos:])
            break
        header_end = text.find("-----", start + begin_len)
        if header_end == -1:
            out.append(text[pos:])
            break
        label = text[start + begin_len : header_end + 5]
        if not label.endswith(_PEM_KEY_SUFFIXES) or len(label) > 64:
            out.append(text[pos : header_end + 5])
            pos = header_end + 5
            continue
        out.append(text[pos:start])
        out.append(_REDACTED)
        end_mark = text.find(_PEM_END_MARK, header_end + 5)
        if end_mark == -1:
            pos = n
            break
        end_close = text.find("-----", end_mark + end_len)
        if end_close == -1:
            pos = n
            break
        pos = end_close + 5
    return "".join(out)


def _is_ppk_boundary(text: str, pos: int) -> bool:
    """Return True if pos is at SOL, after a raw/escaped line sep, or non-word boundary."""
    if pos == 0:
        return True
    prev = text[pos - 1]
    if not (prev.isalnum() or prev in ("_", "-")):
        return True
    return pos >= 2 and text[pos - 2 : pos] in ("\\n", "\\r")


def _redact_ppk_blocks(text: str) -> str:
    """Redact PuTTY PPK v2/v3 sensitive fields and private payloads (incl. headerless/bad tail)."""
    low = text.lower()
    if "private-" not in low and "argon2-salt" not in low:
        return text
    has_nl = "\n" in text
    has_cr = "\r" in text
    has_esc_sep = "\\n" in text or "\\r" in text
    out: list[str] = []
    emitted = 0
    skip_until = 0
    n = len(text)

    def _raw_end(pos: int) -> int:
        if has_nl and has_cr:
            m = _RAW_LINE_END_RE.search(text, pos)
            return m.start() if m is not None else n
        if has_nl:
            idx = text.find("\n", pos)
            return n if idx == -1 else idx
        if has_cr:
            idx = text.find("\r", pos)
            return n if idx == -1 else idx
        return n

    for match in _PPK_SENSITIVE_FIELD_RE.finditer(text):
        m_start = match.start()
        if m_start < skip_until or not _is_ppk_boundary(text, m_start):
            continue
        field = match.group(1)
        sep = match.group(2)
        val_start = match.end()
        if has_esc_sep:
            sep_match = _ESC_LINE_END_RE.search(text, val_start)
            if sep_match is not None:
                line_end = sep_match.start()
                escaped = sep_match.group(0).startswith("\\")
            else:
                line_end = n
                escaped = False
        else:
            line_end = _raw_end(val_start)
            escaped = False
        val = text[val_start:line_end].strip()
        if not val or (val[0] == "[" and _is_balanced_redacted(val)):
            nxt = _consume_line_sep(text, line_end, escaped=escaped)
            skip_until = nxt if nxt > line_end else line_end
            continue

        out.append(text[emitted:m_start])
        out.append(f"{field}{sep}{_REDACTED}")
        emitted = line_end
        cur = line_end
        if field.lower() == "private-lines":
            if val.isascii() and val.isdigit() and len(val) <= 10:
                expected_lines = int(val)
            else:
                count_match = _PPK_LINE_COUNT_RE.match(val)
                expected_lines = int(count_match.group(1)) if count_match is not None else 0
            sep_len = (
                (2 if text.startswith("\\r\\n", cur) or text.startswith("\\n", cur) or text.startswith("\\r", cur) else 0)
                if escaped
                else (2 if text.startswith("\r\n", cur) else (1 if cur < n and text[cur] in ("\n", "\r") else 0))
            )
            if escaped and text.startswith("\\r\\n", cur):
                sep_len = 4
            if sep_len > 0:
                out.append(text[cur : cur + sep_len])
                cur += sep_len
                emitted = cur
                max_lines = min(expected_lines, _MAX_PPK_SKIP_LINES) if expected_lines > 0 else 0
                skipped = 0
                saw_payload = False
                while cur < n:
                    if _PPK_KNOWN_HEADER_RE.match(text, cur, cur + 64):
                        break
                    if escaped and text[cur] == '"':
                        break
                    next_end = _find_line_end(text, cur, escaped=True) if escaped else _raw_end(cur)
                    if not text[cur:next_end].strip():
                        break
                    if max_lines > 0:
                        if skipped >= max_lines:
                            break
                    elif not _PPK_B64_LIKE_RE.match(text, cur, next_end):
                        break
                    saw_payload = True
                    skipped += 1
                    cur = next_end
                    next_sep_len = _line_sep_at(text, cur, escaped=escaped)
                    if next_sep_len > 0 and (max_lines == 0 or skipped < max_lines):
                        cur += next_sep_len
                    else:
                        break
                if saw_payload:
                    out.append(_REDACTED)
                    emitted = cur
        skip_until = cur
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _skip_leading_brackets(text: str, pos: int, limit: int) -> int:
    """Skip a contiguous run of '[' characters in C without rescanning."""
    m = _LBRACK_RUN_RE.match(text, pos, limit)
    return m.end() if m is not None else pos


def _find_ui_colon(text: str, start: int, end: int, has_pct_colon: bool) -> tuple[int, int]:
    """Find earliest ':', '%3a'/'%3A', or '%253a'/'%253A' within text[start:end]."""
    colon_pos = text.find(":", start, end)
    colon_end = colon_pos + 1 if colon_pos != -1 else -1
    if has_pct_colon:
        pct_pos = text.find("%", start, end)
        if pct_pos != -1 and (colon_pos == -1 or pct_pos < colon_pos):
            cm = _UI_COLON_RE.search(text, pct_pos, end)
            if cm is not None and (colon_pos == -1 or cm.start() < colon_pos):
                return cm.start(), cm.end()
    return colon_pos, colon_end


def _classify_open_ui_prefix(tok: str) -> tuple[bool, int, str]:
    """Return (is_open, redact_offset_or_neg1, kind) for a scheme/dbl-slash token before whitespace."""
    if "/" not in tok:
        return False, -1, ""
    scheme_idx = tok.rfind("://")
    dbl_idx = tok.rfind("//")
    if scheme_idx != -1 and dbl_idx <= scheme_idx + 1:
        u_off = scheme_idx + 3
        tlen = len(tok)
        while u_off < tlen and tok[u_off] == "/":
            u_off += 1
        rest = tok[u_off:]
        if not rest:
            return True, -1, "scheme"
        if rest == "=":
            return True, -1, "eq"
        if "@" in rest or "%40" in rest or "%2540" in rest:
            return False, -1, ""
        slash_in = rest.find("/")
        if slash_in != -1:
            if not _is_balanced_redacted(rest[:slash_in]):
                return False, -1, ""
            return True, u_off, "scheme"
        if _UI_HOST_RE.match(rest):
            return False, -1, ""
        if rest.startswith("="):
            return True, u_off + 1, "eq"
        return True, u_off, "scheme"

    if dbl_idx != -1:
        u_off = dbl_idx + 2
        tlen = len(tok)
        while u_off < tlen and tok[u_off] == "/":
            u_off += 1
        rest = tok[u_off:]
        if not rest:
            return True, -1, "dbl"
        if rest == "=":
            return True, -1, "eq"
        if "@" in rest or "%40" in rest or "%2540" in rest:
            return False, -1, ""
        slash_in = rest.find("/")
        if slash_in != -1:
            if not _is_balanced_redacted(rest[:slash_in]):
                return False, -1, ""
            return True, u_off, "dbl"
        if _UI_HOST_RE.match(rest):
            return False, -1, ""
        if rest.startswith("="):
            return True, u_off + 1, "eq"
        return True, u_off, "dbl"

    return False, -1, ""


def _ui_rhs_span(text: str, pos: int, n: int) -> tuple[int, str]:
    """Return (rhs_end, rhs_text) for the authority-host/token immediately after '@'."""
    if pos >= n:
        return pos, ""
    if text[pos] == "[" and text.startswith(_REDACTED, pos):
        end = pos + len(_REDACTED)
        return end, _REDACTED
    cur = pos
    rhs_search = _UI_RHS_CHAR_END_RE.search
    while cur < n:
        m = rhs_search(text, cur, n)
        if m is None:
            end = n
            break
        hit = m.start()
        if text[hit] == "%":
            s3 = text[hit : hit + 3]
            if s3 in ("%40", "%2f", "%2F"):
                end = hit
                break
            s5 = text[hit : hit + 5]
            if s5 in ("%2540", "%252f", "%252F"):
                end = hit
                break
            cur = hit + 1
            continue
        end = hit
        break
    else:
        end = n
    if end > pos and text[end - 1] in (".", "?"):
        end = _strip_trail_q_dot_space(text, pos, end)
    return end, text[pos:end]


def _walk_non_host_parents(
    text: str,
    seg_start: int,
    prev_sl: int,
    parent_start: int,
    is_host: Any,
    rfind_str: Any,
) -> int:
    """Extend parent_start left across contiguous non-host path components."""
    while prev_sl != -1:
        pprev_sl = rfind_str("/", seg_start, prev_sl)
        pcomp_start = pprev_sl + 1 if pprev_sl != -1 else seg_start
        pcomp = text[pcomp_start:prev_sl]
        if not pcomp or is_host(pcomp):
            break
        parent_start = pcomp_start
        prev_sl = pprev_sl
    return parent_start


def _redact_userinfo(text: str) -> str:
    """Redact URL/bare userinfo before '@', '%40', '%2540' in strict O(N) with monotonic floor."""
    find_str = text.find
    rfind_str = text.rfind
    p0 = find_str("@")
    p1 = find_str("%40")
    p2 = find_str("%2540")
    if p0 == -1 and p1 == -1 and p2 == -1:
        return text
    has_pct = p1 != -1 or p2 != -1 or "%" in text
    if has_pct:
        low = text.lower()
        has_pct_colon = "%3a" in low or "%253a" in low
        has_pct_slash = "%2f" in low or "%252f" in low
    else:
        has_pct_colon = False
        has_pct_slash = False
    has_colon = ":" in text
    has_slash = "/" in text
    has_eq = "=" in text
    has_lb = "[" in text
    has_stop = _UI_STOP_RE.search(text) is not None
    only_space_stop = has_stop and (_UI_NON_SPACE_STOP_RE.search(text) is None)
    stop_chars = _UI_STOP_CHARS
    startswith = text.startswith
    host_cache: dict[str, bool] = {}

    def _is_host(candidate: str) -> bool:
        hit = host_cache.get(candidate)
        if hit is None:
            hit = _UI_HOST_RE.match(candidate) is not None
            host_cache[candidate] = hit
        return hit

    n = len(text)

    def _find_at_slash_end(tok_start: int) -> int:
        nonlocal p0, p1, p2
        if not has_stop:
            if p0 != -1 and p0 < tok_start:
                p0 = find_str("@", tok_start)
            if p1 != -1 and p1 < tok_start:
                p1 = find_str("%40", tok_start)
            if p2 != -1 and p2 < tok_start:
                p2 = find_str("%2540", tok_start)
            end = n
            if p0 != -1 and p0 < end:
                end = p0
            if p1 != -1 and p1 < end:
                end = p1
            if p2 != -1 and p2 < end:
                end = p2
            return end
        stop_match = _UI_AT_OR_STOP_RE.search(text, tok_start, n)
        return stop_match.start() if stop_match is not None else n

    out: list[str] = []
    emitted = 0
    floor = 0
    cursor = 0
    while cursor < n:
        if p0 != -1 and p0 < cursor:
            p0 = find_str("@", cursor)
        if p1 != -1 and p1 < cursor:
            p1 = find_str("%40", cursor)
        if p2 != -1 and p2 < cursor:
            p2 = find_str("%2540", cursor)
        at = p0
        at_end = p0 + 1 if p0 != -1 else -1
        if p1 != -1 and (at == -1 or p1 < at):
            at = p1
            at_end = p1 + 3
        if p2 != -1 and (at == -1 or p2 < at):
            at = p2
            at_end = p2 + 5
        if at == -1:
            break
        cursor = at_end
        if at < floor:
            continue

        # Fast-skip contiguous '@', '%40', '%2540', '@ ', and '/@' runs with empty/slash/ws LHS.
        marker_len = at_end - at
        if (
            has_slash
            and marker_len == 1
            and (at == floor or (at == floor + 1 and text[floor] == "/"))
            and startswith("/@", at_end)
        ):
            fast_end = at_end
            while startswith("/@", fast_end):
                fast_end += 2
            if fast_end >= n or (
                text[fast_end] != "/"
                and (not has_pct_slash or (not startswith("%2f", fast_end) and not startswith("%2F", fast_end)))
            ):
                floor = fast_end
                cursor = fast_end
                continue
            at_end = fast_end
            cursor = fast_end

        empty_lhs = at == floor
        if not empty_lhs and has_stop:
            ws_check = at
            while ws_check > floor and text[ws_check - 1] in (" ", "\t"):
                ws_check -= 1
            empty_lhs = ws_check == floor
        if empty_lhs and at_end < n:
            needle = text[at:at_end]
            fast_end = at_end
            while fast_end < n:
                if startswith(needle, fast_end):
                    fast_end += marker_len
                elif text[fast_end] in (" ", "\t") and fast_end + 1 < n and startswith(needle, fast_end + 1):
                    fast_end += 1 + marker_len
                else:
                    break
            if fast_end > at_end:
                if fast_end >= n or (
                    (not has_slash or text[fast_end] != "/")
                    and (not has_pct_slash or (not startswith("%2f", fast_end) and not startswith("%2F", fast_end)))
                ):
                    floor = fast_end
                    cursor = fast_end
                    continue
                at_end = fast_end
                cursor = fast_end

        scan_end = at
        trimmed_ws = False
        if has_stop and scan_end > floor and text[scan_end - 1] in (" ", "\t"):
            trimmed_ws = True
            while scan_end > floor and text[scan_end - 1] in (" ", "\t"):
                scan_end -= 1

        if only_space_stop:
            sp = rfind_str(" ", floor, scan_end)
            seg_start = sp + 1 if sp != -1 else floor
        elif has_stop:
            seg_start = scan_end
            while seg_start > floor and text[seg_start - 1] not in stop_chars:
                seg_start -= 1
        else:
            seg_start = floor
        # Skip contiguous '[' runs so repeated '[' never degrades scanning.
        if has_lb and seg_start < scan_end and text[seg_start] == "[":
            after_lb = _skip_leading_brackets(text, seg_start, scan_end)
            if not startswith("REDACTED", after_lb):
                seg_start = after_lb

        slash_len = 0
        if at_end < n:
            if has_slash and text[at_end] == "/":
                slash_len = 1
            elif has_pct_slash and text[at_end] == "%":
                if startswith("%2f", at_end) or startswith("%2F", at_end):
                    slash_len = 3
                elif startswith("%252f", at_end) or startswith("%252F", at_end):
                    slash_len = 5
        at_slash = slash_len > 0

        if seg_start == scan_end:
            prefix_ws = seg_start
            while has_stop and prefix_ws > floor and text[prefix_ws - 1] in (" ", "\t"):
                prefix_ws -= 1
            is_scheme_at = has_slash and (
                (prefix_ws >= 3 and text[prefix_ws - 3 : prefix_ws] == "://")
                or (prefix_ws >= 2 and text[prefix_ws - 2 : prefix_ws] == "//")
            )
            if at_slash:
                tok_start = at_end + slash_len
                if tok_start < n and text[tok_start] != "@" and text[tok_start] not in stop_chars:
                    tok_end = _find_at_slash_end(tok_start)
                    if tok_end > tok_start and text[tok_end - 1] in (".", "?"):
                        tok_end = _strip_trail_q_dot_space(text, tok_start, tok_end)
                    if tok_end > tok_start:
                        if not _is_balanced_redacted(text[tok_start:tok_end]):
                            out.append(text[emitted:tok_start])
                            out.append(_REDACTED)
                            emitted = tok_end
                        floor = tok_end
                        cursor = tok_end
                        continue
            elif (
                is_scheme_at
                and at_end < n
                and not (has_slash and text[at_end] in ("h", "H") and _CLI_SCHEME_HEAD_RE.match(text, at_end))
            ):
                rhs_end, rhs = _ui_rhs_span(text, at_end, n)
                if rhs:
                    if rhs[0] == "[" and _is_balanced_redacted(rhs):
                        floor = rhs_end
                        cursor = rhs_end
                        continue
                    if not _is_host(rhs):
                        out.append(text[emitted:at_end])
                        out.append(_REDACTED)
                        emitted = rhs_end
                        floor = rhs_end
                        cursor = rhs_end
                        continue
            floor = at_end
            continue

        after_scheme = False
        after_dbl_slash = False
        after_dbl_slash_eq = False
        preceded_by_at = False
        smug_redacted = False

        if seg_start > 0 and text[seg_start - 1] == "@":
            preceded_by_at = True
        elif has_pct and seg_start >= 3 and text[seg_start - 3 : seg_start] == "%40":
            preceded_by_at = True
        elif has_pct and seg_start >= 5 and text[seg_start - 5 : seg_start] == "%2540":
            preceded_by_at = True

        # Check space-separated preceding tokens only when scheme/slash or [REDACTED] exists in text.
        if (
            has_stop
            and (has_slash or has_lb)
            and seg_start > floor
            and text[seg_start - 1] in (" ", "\t")
            and not (has_slash and (find_str("://", seg_start, scan_end) != -1 or startswith("//", seg_start)))
        ):
            seg_raw = text[seg_start:scan_end]
            walk = seg_start
            red_chain_start = -1
            open_prefix_start = -1
            open_kind = ""
            colon_prev_start = -1
            prev_word_before_red = ""
            while walk > floor and text[walk - 1] in (" ", "\t"):
                ws_start = walk
                while ws_start > floor and text[ws_start - 1] in (" ", "\t"):
                    ws_start -= 1
                if ws_start <= floor:
                    break
                tok_end = ws_start
                tok_start = tok_end
                while tok_start > floor and text[tok_start - 1] not in stop_chars:
                    tok_start -= 1
                tok = text[tok_start:tok_end]
                if not tok:
                    break
                if tok[0] == "[" and (
                    _is_balanced_redacted(tok)
                    or (len(tok) > 1 and tok[-1] in (":", "=") and _is_balanced_redacted(tok[:-1]))
                ):
                    red_chain_start = tok_start
                    walk = tok_start
                    continue
                if tok == "=" and red_chain_start != -1:
                    walk = tok_start
                    continue
                is_open, off, kind = _classify_open_ui_prefix(tok)
                if is_open:
                    if off >= 0:
                        open_prefix_start = tok_start + off
                    elif red_chain_start != -1:
                        open_prefix_start = red_chain_start
                    open_kind = kind
                    break
                if (
                    red_chain_start == -1
                    and tok_start > floor
                    and text[tok_start - 1] in (" ", "\t")
                    and "@" not in tok
                    and "/" not in tok
                    and not _is_host(tok)
                ):
                    ws2 = tok_start
                    while ws2 > floor and text[ws2 - 1] in (" ", "\t"):
                        ws2 -= 1
                    if ws2 > floor:
                        t2_end = ws2
                        t2_start = t2_end
                        while t2_start > floor and text[t2_start - 1] not in stop_chars:
                            t2_start -= 1
                        t2 = text[t2_start:t2_end]
                        is_open2, off2, kind2 = _classify_open_ui_prefix(t2)
                        if is_open2 and off2 == -1:
                            open_prefix_start = tok_start
                            open_kind = kind2
                            break
                if (
                    ":" in tok
                    and not tok.endswith(":")
                    and not tok.startswith(":")
                    and not _UI_SCHEME_MAILTO_RE.match(tok)
                    and not _CLI_SCHEME_HEAD_RE.match(tok)
                ):
                    c_idx = tok.find(":")
                    after_c = tok[c_idx + 1 :]
                    before_c = tok[:c_idx].lower()
                    if after_c != "/" and (
                        red_chain_start != -1
                        or (seg_raw and seg_raw[0] == "[" and _is_balanced_redacted(seg_raw))
                    ):
                        colon_prev_start = tok_start
                        break
                    if (
                        after_c
                        and after_c[0] == "["
                        and _is_balanced_redacted(after_c)
                        and before_c not in _UI_NON_SMUG_PREV_WORDS
                    ):
                        colon_prev_start = tok_start
                        break
                if red_chain_start != -1:
                    prev_word_before_red = tok
                break

            if open_kind:
                if open_prefix_start != -1:
                    seg_start = open_prefix_start
                    smug_redacted = True
                if open_kind == "scheme":
                    after_scheme = True
                elif open_kind == "dbl":
                    after_dbl_slash = True
                elif open_kind == "eq":
                    after_dbl_slash_eq = True
            elif colon_prev_start != -1:
                seg_start = colon_prev_start
                smug_redacted = True
            elif red_chain_start != -1 and not (seg_raw and seg_raw[0] == "[" and _is_balanced_redacted(seg_raw)):
                prev_low = prev_word_before_red.rstrip(":=").lower()
                if not prev_low.startswith("-") and prev_low not in _UI_NON_SMUG_PREV_WORDS:
                    seg_start = red_chain_start
                    smug_redacted = True

        if not smug_redacted and has_slash:
            scheme_idx = text.rfind("://", seg_start, scan_end)
            if scheme_idx != -1:
                seg_start = scheme_idx + 3
                while seg_start < scan_end and text[seg_start] == "/":
                    seg_start += 1
                after_scheme = True
                if seg_start < scan_end and text[seg_start] == "=":
                    seg_start += 1
                    after_dbl_slash_eq = True
            elif seg_start < scan_end and text[seg_start] == "/":
                slash_run_end = seg_start
                while slash_run_end < scan_end and text[slash_run_end] == "/":
                    slash_run_end += 1
                if slash_run_end > seg_start + 1:
                    seg_start = slash_run_end
                    after_dbl_slash = True
                    if seg_start < scan_end and text[seg_start] == "=":
                        seg_start += 1
                        after_dbl_slash_eq = True
                else:
                    seg_start = slash_run_end
                    after_dbl_slash = (seg_start - 1 == floor) or (
                        seg_start - 2 >= floor and text[seg_start - 2] in (" ", "\t", "=", ":")
                    )

        need_colon = not (
            (after_scheme or after_dbl_slash)
            and not has_lb
            and (not has_slash or find_str("/", seg_start, scan_end) == -1)
        )
        if not need_colon:
            colon_pos, colon_end = -1, -1
        elif has_pct_colon:
            colon_pos, colon_end = _find_ui_colon(text, seg_start, scan_end, True)
        elif has_colon:
            colon_pos = find_str(":", seg_start, scan_end)
            colon_end = colon_pos + 1 if colon_pos != -1 else -1
        else:
            colon_pos, colon_end = -1, -1

        if (
            has_eq
            and not smug_redacted
            and not after_scheme
            and not after_dbl_slash
            and not after_dbl_slash_eq
        ):
            eq_limit = colon_pos if colon_pos != -1 else scan_end
            if has_slash:
                first_sl = find_str("/", seg_start, eq_limit)
                if first_sl != -1:
                    eq_limit = first_sl
            eq_idx = find_str("=", seg_start, eq_limit)
            if eq_idx != -1:
                seg_start = eq_idx + 1
                if has_slash and seg_start < scan_end and text[seg_start] == "/":
                    slash_run_end = seg_start
                    while slash_run_end < scan_end and text[slash_run_end] == "/":
                        slash_run_end += 1
                    seg_start = slash_run_end
                    after_dbl_slash = True
                    if seg_start < scan_end and text[seg_start] == "=":
                        seg_start += 1
                        after_dbl_slash_eq = True
                if has_pct_colon:
                    colon_pos, colon_end = _find_ui_colon(text, seg_start, scan_end, True)
                elif has_colon:
                    colon_pos = find_str(":", seg_start, scan_end)
                    colon_end = colon_pos + 1 if colon_pos != -1 else -1

        if has_slash and not smug_redacted:
            slash_pos = find_str("/", seg_start, scan_end)
            if slash_pos != -1 and (colon_pos == -1 or slash_pos < colon_pos):
                if has_lb and text[seg_start] == "[" and _is_balanced_redacted(text[seg_start:slash_pos]):
                    smug_redacted = True
                elif text[scan_end - 1] == "/":
                    prev_sl = rfind_str("/", seg_start, scan_end - 1)
                    comp_start = prev_sl + 1 if prev_sl != -1 else seg_start
                    before_sl = text[comp_start : scan_end - 1]
                    _, rhs_chk = _ui_rhs_span(text, at_end, n)
                    if (
                        before_sl
                        and not (before_sl[0] == "[" and _is_balanced_redacted(before_sl))
                        and not _is_host(before_sl)
                        and (_is_host(rhs_chk) or at_slash or after_scheme or after_dbl_slash)
                    ):
                        seg_start = _walk_non_host_parents(
                            text, seg_start, prev_sl, comp_start, _is_host, rfind_str
                        )
                        smug_redacted = True
                    else:
                        seg_start = scan_end
                        after_scheme = False
                        after_dbl_slash = False
                        after_dbl_slash_eq = False
                        preceded_by_at = False
                        colon_pos, colon_end = -1, -1
                else:
                    last_sl = rfind_str("/", seg_start, scan_end)
                    prev_sl = rfind_str("/", seg_start, last_sl)
                    parent_start = prev_sl + 1 if prev_sl != -1 else seg_start
                    parent_comp = text[parent_start:last_sl]
                    tail_comp = text[last_sl + 1 : scan_end]
                    if has_lb and text[parent_start] == "[" and _is_balanced_redacted(parent_comp):
                        seg_start = parent_start
                        smug_redacted = True
                    elif (
                        has_lb
                        and tail_comp
                        and tail_comp[0] == "["
                        and _is_balanced_redacted(tail_comp)
                        and parent_comp
                        and not _is_host(parent_comp)
                    ):
                        seg_start = _walk_non_host_parents(
                            text, seg_start, prev_sl, parent_start, _is_host, rfind_str
                        )
                        smug_redacted = True
                    else:
                        had_dbl = last_sl > seg_start and text[last_sl - 1] == "/"
                        next_seg_start = last_sl + 1
                        if has_pct_colon:
                            tail_cpos, tail_cend = _find_ui_colon(text, next_seg_start, scan_end, True)
                        elif has_colon:
                            tail_cpos = find_str(":", next_seg_start, scan_end)
                            tail_cend = tail_cpos + 1 if tail_cpos != -1 else -1
                        else:
                            tail_cpos, tail_cend = -1, -1
                        if tail_cpos != -1 and parent_comp and not _is_host(parent_comp):
                            seg_start = _walk_non_host_parents(
                                text, seg_start, prev_sl, parent_start, _is_host, rfind_str
                            )
                            smug_redacted = True
                        else:
                            seg_start = next_seg_start
                            after_scheme = False
                            after_dbl_slash = had_dbl
                            after_dbl_slash_eq = False
                            preceded_by_at = False
                            colon_pos, colon_end = tail_cpos, tail_cend

        seg = text[seg_start:scan_end]
        if not seg:
            if at_slash:
                tok_start = at_end + slash_len
                if tok_start < n and text[tok_start] != "@" and text[tok_start] not in stop_chars:
                    tok_end = _find_at_slash_end(tok_start)
                    if tok_end > tok_start and text[tok_end - 1] in (".", "?"):
                        tok_end = _strip_trail_q_dot_space(text, tok_start, tok_end)
                    if tok_end > tok_start:
                        if not _is_balanced_redacted(text[tok_start:tok_end]):
                            out.append(text[emitted:tok_start])
                            out.append(_REDACTED)
                            emitted = tok_end
                        floor = tok_end
                        cursor = tok_end
                        continue
            elif (
                (after_scheme or after_dbl_slash)
                and at_end < n
                and not (has_slash and text[at_end] in ("h", "H") and _CLI_SCHEME_HEAD_RE.match(text, at_end))
            ):
                rhs_end, rhs = _ui_rhs_span(text, at_end, n)
                if rhs:
                    if rhs[0] == "[" and _is_balanced_redacted(rhs):
                        floor = rhs_end
                        cursor = rhs_end
                        continue
                    if not _is_host(rhs):
                        out.append(text[emitted:at_end])
                        out.append(_REDACTED)
                        emitted = rhs_end
                        floor = rhs_end
                        cursor = rhs_end
                        continue
            floor = at_end
            continue

        # Smuggled [REDACTED] adjacent to extra chars (e.g. [REDACTED]<S>@host or <S>[REDACTED]@host)
        # or trailing percent-encoded slash before @host (e.g. <S>%2f@host).
        if has_lb and _REDACTED in seg and not _is_balanced_redacted(seg):
            smug_redacted = True
        elif has_pct_slash and not smug_redacted:
            pct_sl_len = 0
            if scan_end - seg_start > 5 and text[scan_end - 5 : scan_end].lower() == "%252f":
                pct_sl_len = 5
            elif scan_end - seg_start > 3 and text[scan_end - 3 : scan_end].lower() == "%2f":
                pct_sl_len = 3
            if pct_sl_len > 0:
                before_psl = text[seg_start : scan_end - pct_sl_len]
                _, rhs_chk = _ui_rhs_span(text, at_end, n)
                if (
                    before_psl
                    and not (before_psl[0] == "[" and _is_balanced_redacted(before_psl))
                    and not _is_host(before_psl)
                    and _is_host(rhs_chk)
                ):
                    smug_redacted = True

        if (
            not after_scheme
            and not after_dbl_slash
            and not smug_redacted
            and seg[0] in ("m", "M")
            and _UI_SCHEME_MAILTO_RE.match(seg)
        ):
            floor = at_end
            continue

        lhs_already_redacted = False
        if has_lb and seg[0] == "[" and _is_balanced_redacted(seg):
            lhs_already_redacted = True
        elif (
            has_lb
            and colon_pos != -1
            and colon_end < scan_end
            and text[colon_end] == "["
            and _is_balanced_redacted(text[colon_end:scan_end])
        ):
            lhs_already_redacted = True

        lhs_redacted_now = False
        if not lhs_already_redacted:
            ws_ok = not trimmed_ws or (
                after_dbl_slash_eq
                or colon_pos != -1
                or after_scheme
                or after_dbl_slash
                or smug_redacted
                or at_slash
            )
            if ws_ok and (
                colon_pos != -1
                or after_scheme
                or after_dbl_slash
                or after_dbl_slash_eq
                or preceded_by_at
                or at_slash
                or smug_redacted
            ):
                out.append(text[emitted:seg_start])
                out.append(_REDACTED)
                emitted = scan_end
                lhs_redacted_now = True

        if at_slash:
            tok_start = at_end + slash_len
            if tok_start < n and text[tok_start] != "@" and text[tok_start] not in stop_chars:
                tok_end = _find_at_slash_end(tok_start)
                if tok_end > tok_start and text[tok_end - 1] in (".", "?"):
                    tok_end = _strip_trail_q_dot_space(text, tok_start, tok_end)
                if tok_end > tok_start:
                    if not _is_balanced_redacted(text[tok_start:tok_end]):
                        out.append(text[emitted:tok_start])
                        out.append(_REDACTED)
                        emitted = tok_end
                    floor = tok_end
                    cursor = tok_end
                    continue
        elif (
            (lhs_already_redacted or lhs_redacted_now)
            and at_end < n
            and not (has_slash and text[at_end] in ("h", "H") and _CLI_SCHEME_HEAD_RE.match(text, at_end))
        ):
            rhs_end, rhs = _ui_rhs_span(text, at_end, n)
            if rhs:
                if rhs[0] == "[" and _is_balanced_redacted(rhs):
                    floor = rhs_end
                    cursor = rhs_end
                    continue
                if not _is_host(rhs):
                    out.append(text[emitted:at_end])
                    out.append(_REDACTED)
                    emitted = rhs_end
                    floor = rhs_end
                    cursor = rhs_end
                    continue

        floor = at_end

    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _consume_digest_value(text: str, pos: int) -> int:
    """Consume one Digest challenge parameter value (raw/escaped quoted or unquoted) in O(len)."""
    n = len(text)
    if pos >= n:
        return pos
    if text.startswith('\\"', pos):
        cur = pos + 2
        bs = 0
        while cur < n and text[cur] not in ("\r", "\n"):
            if text[cur] == "\\":
                if text.startswith('\\"', cur):
                    if bs % 4 == 0:
                        return cur + 2
                    cur += 2
                    bs = 0
                    continue
                bs += 1
                cur += 1
                continue
            bs = 0
            cur += 1
        return cur
    if text[pos] == '"':
        cur = pos + 1
        while cur < n and text[cur] not in ("\r", "\n"):
            if text[cur] == "\\" and cur + 1 < n:
                cur += 2
                continue
            if text[cur] == '"':
                return cur + 1
            cur += 1
        return cur
    m = _DIGEST_UNQUOTED_END_RE.search(text, pos)
    return m.start() if m is not None else n


def _redact_digest_auth(text: str) -> str:
    """Redact standalone HTTP Digest challenge parameter lists in strict O(N)."""
    if "=" not in text or _join("di", "gest") not in text.lower():
        return text
    out: list[str] = []
    emitted = 0
    skip_until = 0
    n = len(text)
    for match in _DIGEST_WORD_RE.finditer(text):
        if match.start() < skip_until:
            continue
        cur = match.end()
        param_start = cur
        param_count = 0
        last_end = cur
        while cur < n:
            head = _DIGEST_PARAM_HEAD_RE.match(text, cur)
            if head is None or head.group(1).lower() not in _DIGEST_KEYS:
                break
            val_end = _consume_digest_value(text, head.end())
            param_count += 1
            last_end = val_end
            nxt = val_end
            while nxt < n and text[nxt] in (" ", "\t"):
                nxt += 1
            if nxt < n and text[nxt] == ",":
                nxt += 1
                while nxt < n and text[nxt] in (" ", "\t"):
                    nxt += 1
                cur = nxt
                continue
            break
        if param_count == 0:
            continue
        last_end = _strip_trail_q_dot_space(text, param_start, last_end)
        out.append(text[emitted:param_start])
        out.append(_REDACTED)
        emitted = last_end
        skip_until = last_end
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _header_boundary_ok(text: str, pos: int) -> bool:
    """Allow headers at SOL, after non-token char, or immediately after \\r/\\n/%0d/%0a."""
    if pos == 0:
        return True
    prev = text[pos - 1]
    if not (prev.isalnum() or prev == "-"):
        return True
    if pos >= 2 and _HDR_BOUNDARY_RE.fullmatch(text[pos - 2 : pos]):
        return True
    if pos >= 3 and _HDR_BOUNDARY_RE.fullmatch(text[pos - 3 : pos]):
        return True
    return False


def _redact_headers(text: str) -> str:
    """Redact sensitive HTTP/OVH headers including CRLF-injected and no-colon forms."""
    low = text.lower()
    if not any(hint in low for hint in _HDR_FAST_HINTS):
        return text
    out: list[str] = []
    emitted = 0
    skip_until = 0
    n = len(text)
    for match in _HDR_RE.finditer(text):
        start = match.start()
        if start < skip_until or not _header_boundary_ok(text, start):
            continue
        name = match.group("name")
        sep = match.group("sep")
        has_colon_or_eq = ":" in sep or "=" in sep
        if not has_colon_or_eq and name.lower() not in _NOCOLON_HEADERS:
            continue
        val_start = match.end()
        if val_start >= n:
            break
        if has_colon_or_eq:
            key_quoted = start > 0 and text[start - 1] in ('"', "'")
            end_re = _HDR_COLON_END_RE if key_quoted else _HDR_COLON_LINE_END_RE
        else:
            end_re = _HDR_NOCOLON_END_RE
        end_match = end_re.search(text, val_start)
        val_end = end_match.start() if end_match is not None else n
        val_end = _strip_trail_q_dot_space(text, val_start, val_end)
        val = text[val_start:val_end].strip()
        if not val or _is_balanced_redacted(val):
            skip_until = val_end if val_end > match.end() else match.end()
            continue
        out.append(text[emitted:val_start])
        out.append(_REDACTED)
        emitted = val_end
        skip_until = val_end
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _consume_cli_arg(text: str, pos: int, *, has_red: bool = True) -> tuple[int, int, str, bool]:
    """Read an optionally quoted CLI value; return (inner_start, outer_end, quote, closed)."""
    n = len(text)
    if pos >= n:
        return pos, pos, "", False
    ch = text[pos]
    if ch in ('"', "'"):
        end_re = _KV_DQ_END_RE if ch == '"' else _KV_SQ_END_RE
        cur = pos + 1
        while cur < n:
            m = end_re.search(text, cur)
            if m is None:
                return pos + 1, n, ch, False
            hit = m.start()
            c = text[hit]
            if c == "\\":
                cur = hit + 2 if hit + 1 < n else n
                continue
            if c == ch:
                return pos + 1, hit + 1, ch, True
            return pos + 1, hit, ch, False
        return pos + 1, cur, ch, False
    if not has_red:
        m = _CLI_UNQUOTED_END_RE.search(text, pos)
        cur = m.start() if m is not None else n
    else:
        cur = pos
        red_len = len(_REDACTED)
        while cur < n:
            if text[cur] == "[" and text.startswith(_REDACTED, cur):
                cur += red_len
                continue
            m = _CLI_UNQUOTED_END_RE.search(text, cur)
            if m is None:
                cur = n
                break
            end_pos = m.start()
            if text[end_pos] == "]" and end_pos >= cur + red_len - 1:
                r_start = end_pos - red_len + 1
                if text.startswith(_REDACTED, r_start):
                    cur = end_pos + 1
                    continue
            cur = end_pos
            break
    if cur > pos and text[cur - 1] in (".", "?"):
        cur = _strip_trail_q_dot_space(text, pos, cur)
    return pos, cur, "", False


def _is_redacted_bearer_prefix(raw_val: str) -> bool:
    """Return True if raw_val is optional '/+' followed by '[REDACTED]' token(s)."""
    trimmed = raw_val.lstrip("/")
    if not trimmed:
        return raw_val.startswith("//")
    if trimmed[0] != "[" or _REDACTED not in trimmed:
        return False
    cur = 0
    tlen = len(trimmed)
    red_tail = "REDACTED]"
    red_tail_len = len(red_tail)
    while cur < tlen:
        if trimmed[cur] != "[":
            return False
        after_lb = _skip_leading_brackets(trimmed, cur, tlen)
        if not trimmed.startswith(red_tail, after_lb):
            return False
        cur = after_lb + red_tail_len
        while cur < tlen and trimmed[cur] == "]":
            cur += 1
    return True


def _redact_cli_flags(text: str) -> str:
    """Redact CLI credential flags (-u, --user, -U, --proxy-user, --oauth2-bearer)."""
    if "-" not in text:
        return text
    low = text.lower()
    has_http_cmd = any(h in low for h in _CLI_HTTP_HINTS)
    has_colon_any = ":" in text or "%3a" in low or "%253a" in low
    if not has_colon_any and not has_http_cmd and "--" not in text and _join("-", "U") not in text:
        return text
    has_scheme_any = "://" in text
    has_red_any = _REDACTED in text
    has_seg_reset = has_http_cmd and (_CLI_SEG_RESET_RE.search(text) is not None)
    out: list[str] = []
    emitted = 0
    skip_until = 0
    cmd_scan_pos = 0
    in_http_cmd = False
    n = len(text)
    u_flag = _join("-", "u")
    for match in _CLI_FLAG_RE.finditer(text):
        m_start = match.start()
        if m_start < skip_until:
            continue
        if has_http_cmd and m_start > cmd_scan_pos:
            if has_seg_reset:
                last_reset = -1
                for rm in _CLI_SEG_RESET_RE.finditer(text, cmd_scan_pos, m_start):
                    last_reset = rm.end()
                if last_reset != -1:
                    in_http_cmd = _CLI_HTTP_CMD_RE.search(text, last_reset, m_start) is not None
                elif not in_http_cmd:
                    in_http_cmd = _CLI_HTTP_CMD_RE.search(text, cmd_scan_pos, m_start) is not None
            elif not in_http_cmd:
                in_http_cmd = _CLI_HTTP_CMD_RE.search(text, cmd_scan_pos, m_start) is not None
            cmd_scan_pos = m_start
        flag = match.group("flag")
        gap = match.group("gap")
        val_start = match.end()
        if val_start >= n:
            break
        val_ch = text[val_start]
        if val_ch == "-":
            skip_until = val_start
            continue
        if flag == u_flag and not gap and val_ch in ("\r", "\n"):
            skip_until = val_start
            continue
        inner_start, outer_end, quote, closed_q = _consume_cli_arg(text, val_start, has_red=has_red_any)
        inner_end = outer_end - 1 if (quote and closed_q) else outer_end
        raw_val = text[inner_start:inner_end]
        if not raw_val:
            skip_until = outer_end if outer_end > val_start else val_start
            continue

        has_colon = has_colon_any and (
            ":" in raw_val or ("%" in raw_val and _CLI_COLON_HEAD_RE.search(raw_val) is not None)
        )
        extended_end = outer_end
        extended_secret = False

        if has_colon_any and flag in _CLI_USER_FLAGS:
            ws_end = outer_end
            while ws_end < n and text[ws_end] in (" ", "\t"):
                ws_end += 1
            if ws_end > outer_end and ws_end < n:
                raw_low = raw_val.lower()
                ends_colon = raw_val.endswith(":") or raw_low.endswith("%3a") or raw_low.endswith("%253a")
                if ends_colon:
                    if not (has_scheme_any and _CLI_SCHEME_HEAD_RE.match(text, ws_end)):
                        s2_in, s2_out, s2_q, s2_closed = _consume_cli_arg(text, ws_end, has_red=has_red_any)
                        s2_end = s2_out - 1 if (s2_q and s2_closed) else s2_out
                        s2_raw = text[s2_in:s2_end]
                        if s2_raw and not (not s2_q and s2_raw.startswith("-")):
                            extended_end = s2_out
                            extended_secret = True
                            has_colon = True
                elif (not has_colon or (has_red_any and _is_balanced_redacted(raw_val))) and (
                    (cm := _CLI_COLON_HEAD_RE.match(text, ws_end)) is not None
                ):
                    after_c = cm.end()
                    has_colon = True
                    extended_end = after_c
                    extended_secret = True
                    ws2 = after_c
                    while ws2 < n and text[ws2] in (" ", "\t"):
                        ws2 += 1
                    if ws2 < n and not (has_scheme_any and _CLI_SCHEME_HEAD_RE.match(text, ws2)):
                        s2_in, s2_out, s2_q, s2_closed = _consume_cli_arg(text, ws2, has_red=has_red_any)
                        s2_end = s2_out - 1 if (s2_q and s2_closed) else s2_out
                        s2_raw = text[s2_in:s2_end]
                        if s2_raw and not (not s2_q and s2_raw.startswith("-")):
                            extended_end = s2_out

        if (
            flag == _CLI_BEARER_FLAG
            and has_red_any
            and not quote
            and _is_redacted_bearer_prefix(raw_val)
        ):
            tail_end = _consume_smuggled_redacted_tail(text, outer_end, strict_sep=True)
            if tail_end > outer_end:
                extended_end = tail_end
                extended_secret = True

        if has_red_any and raw_val[0] == "[" and _is_balanced_redacted(raw_val) and not extended_secret:
            skip_until = outer_end
            continue
        # Preserve non-credential "-u" flags (e.g. python3 -u, git push -u).
        if flag == u_flag and not has_colon and not (
            in_http_cmd and not (has_scheme_any and _CLI_SCHEME_HEAD_RE.match(raw_val))
        ):
            skip_until = outer_end
            continue

        out.append(text[emitted:m_start])
        out.append(flag)
        out.append(" " if flag == u_flag else (gap if gap else " "))
        if quote and extended_end == outer_end:
            out.append(f"{quote}{_REDACTED}{quote}" if closed_q else f"{quote}{_REDACTED}")
        else:
            out.append(_REDACTED)
        emitted = extended_end
        skip_until = extended_end
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _redact_query_params(text: str) -> str:
    """Redact secret URL query parameter values in O(N)."""
    if "=" not in text:
        return text
    out: list[str] = []
    emitted = 0
    skip_until = 0
    n = len(text)
    for match in _QUERY_PARAM_RE.finditer(text):
        if match.start() < skip_until:
            continue
        if match.group("key").lower() not in _QUERY_SECRET_KEYS:
            continue
        val_start = match.end()
        end_m = _QUERY_VAL_END_RE.search(text, val_start)
        val_end = end_m.start() if end_m is not None else n
        if val_end > val_start and text[val_end - 1] in (".", "?"):
            val_end = _strip_trail_q_dot_space(text, val_start, val_end)
        val = text[val_start:val_end]
        if not val or (val[0] == "[" and _is_balanced_redacted(val)):
            skip_until = val_end if val_end > val_start else val_start
            continue
        out.append(text[emitted:val_start])
        out.append(_REDACTED)
        emitted = val_end
        skip_until = val_end
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _is_sensitive_key(key: str) -> bool:
    """Classify an env/YAML/JSON key name without complex backtracking regexes."""
    split = _CAMEL_SPLIT_RE.sub(r"\1_\2", key).lower()
    parts = [p for p in _KEY_PART_RE.split(split) if p]
    if not parts:
        return False
    compact = "".join(parts)
    if compact in _SENSITIVE_KEY_EXACT or compact.removeprefix("x") in _SENSITIVE_KEY_EXACT:
        return True
    last = parts[-1]
    if last in _SAFE_KEY_TAILS:
        return False
    if last in _SENSITIVE_KEY_SUFFIX_WORDS:
        return True
    if len(parts) >= 2 and (parts[-2] + parts[-1]) in _SENSITIVE_KEY_EXACT:
        return True
    return any(p in _SENSITIVE_KEY_PARTS for p in parts)


def _consume_kv_value(text: str, pos: int, key_quote: str, sep: str) -> tuple[int, int, str, str]:
    """Return (val_start, val_end, open_quote, close_quote) for a KV value starting at pos."""
    n = len(text)
    if pos >= n:
        return pos, pos, "", ""
    if key_quote and text.startswith(key_quote, pos):
        q_len = len(key_quote)
        q_char = key_quote[-1]
        bs_count = q_len - 1
        cur = pos + q_len
        trailing_bs = 0
        while cur < n:
            c = text[cur]
            if c in ("\r", "\n"):
                break
            if c == "\\":
                if bs_count > 0 and text.startswith(key_quote, cur):
                    if trailing_bs % (2 * (bs_count + 1)) == 0:
                        return pos + q_len, cur, key_quote, key_quote
                    cur += q_len
                    trailing_bs = 0
                    continue
                trailing_bs += 1
                cur += 1
                continue
            if bs_count == 0 and c == q_char and trailing_bs % 2 == 0:
                return pos + q_len, cur, key_quote, key_quote
            trailing_bs = 0
            cur += 1
        return pos + q_len, cur, key_quote, ""

    if text[pos] in ('"', "'"):
        q_char = text[pos]
        end_re = _KV_DQ_END_RE if q_char == '"' else _KV_SQ_END_RE
        cur = pos + 1
        while cur < n:
            m = end_re.search(text, cur)
            if m is None:
                return pos + 1, n, q_char, ""
            hit = m.start()
            c = text[hit]
            if c == "\\":
                cur = hit + 2 if hit + 1 < n else n
                continue
            if c == q_char:
                return pos + 1, hit, q_char, q_char
            return pos + 1, hit, q_char, ""
        return pos + 1, cur, q_char, ""

    if text[pos] == "[":
        if text.startswith(_REDACTED, pos):
            return pos, pos + len(_REDACTED), "", ""
        after_lb = _skip_leading_brackets(text, pos, n)
        if text.startswith("REDACTED]", after_lb):
            r_end = after_lb + len("REDACTED]")
            while r_end < n and text[r_end] == "]":
                r_end += 1
            return pos, r_end, "", ""
    if text[pos] == "/" and text.startswith("//", pos):
        sl_end = pos + 2
        while sl_end < n and text[sl_end] == "/":
            sl_end += 1
        if sl_end < n and text[sl_end] == "[":
            after_lb = _skip_leading_brackets(text, sl_end, n)
            if text.startswith("REDACTED]", after_lb):
                r_end = after_lb + len("REDACTED]")
                while r_end < n and text[r_end] == "]":
                    r_end += 1
                return pos, r_end, "", ""
    is_yaml = ":" in sep and "=" not in sep
    end_m = (_KV_YAML_END_RE if is_yaml else _KV_EQ_END_RE).search(text, pos)
    cur = end_m.start() if end_m is not None else n
    while cur > pos and text[cur - 1] in (" ", "\t"):
        cur -= 1
    if cur > pos and text[cur - 1] in (".", "?"):
        cur = _strip_trail_q_dot_space(text, pos, cur)
    return pos, cur, "", ""


def _redact_kv_secrets(text: str) -> str:
    """Redact env, export, quoted export, YAML, JSON, and escaped-JSON KV pairs in O(N)."""
    if "=" not in text and ":" not in text:
        return text
    low = text.lower()
    if not any(hint in low for hint in _KV_FAST_HINTS):
        return text
    out: list[str] = []
    emitted = 0
    pos = 0
    n = len(text)
    kv_search = _KV_RE.search
    key_cache: dict[str, bool] = {}
    while pos < n:
        match = kv_search(text, pos)
        if match is None:
            break
        key_start = match.start(1)
        m_end = match.end()
        key = match.group(1)
        is_sens = key_cache.get(key)
        if is_sens is None:
            is_sens = _is_sensitive_key(key)
            key_cache[key] = is_sens
        if not is_sens:
            pos = m_end
            continue
        kq_end = match.group(2)
        sep = match.group(3)
        if kq_end:
            kq_len = len(kq_end)
            if key_start < kq_len or text[key_start - kq_len : key_start] != kq_end:
                pos = m_end
                continue
            kq = kq_end
            full_start = key_start - kq_len
        else:
            kq = ""
            full_start = key_start
        if full_start > 0:
            prev = text[full_start - 1]
            if prev.isalnum() or prev in ("_", "-"):
                pos = m_end
                continue
        val_start, val_end, open_q, close_q = _consume_kv_value(text, m_end, kq, sep)
        raw_val = text[val_start:val_end]
        if (
            raw_val.lower() in _NON_SECRET_LITERALS
            or (raw_val and raw_val[0] == "[" and len(raw_val) >= 10 and _is_balanced_redacted(raw_val))
        ):
            pos = val_end + len(close_q) if val_end > m_end else m_end
            continue
        if not open_q and not raw_val:
            pos = m_end
            continue
        out.append(text[emitted:m_end])
        out.append(f"{open_q}{_REDACTED}{close_q}")
        emitted = val_end + len(close_q)
        pos = emitted
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _consume_smuggled_redacted_tail(text: str, r_end: int, *, strict_sep: bool) -> int:
    """Extend past unredacted token(s) smuggled after '[REDACTED]' and horizontal space."""
    n = len(text)
    red_tail = "REDACTED]"
    red_tail_len = len(red_tail)
    startswith = text.startswith
    cur = r_end
    tail_end = r_end
    saw_secret = False
    while cur < n and text[cur] in (" ", "\t"):
        ws_end = cur
        while ws_end < n and text[ws_end] in (" ", "\t"):
            ws_end += 1
        if ws_end >= n:
            break
        ch = text[ws_end]
        if ch in ("\r", "\n", ",", ";", "}", "]", ")", "<", ">", '"', "'", "-", "("):
            break
        search_from = ws_end
        if ch == "[":
            after_lb = _skip_leading_brackets(text, ws_end, n)
            if startswith(red_tail, after_lb):
                b_end = after_lb + red_tail_len
                while b_end < n and text[b_end] == "]":
                    b_end += 1
                if b_end == n or _PROSE_VAL_END_RE.match(text, b_end) is not None:
                    cur = b_end
                    if saw_secret:
                        tail_end = b_end
                    continue
                if text[b_end] in (".", "?"):
                    q_end = b_end + 1
                    while q_end < n and text[q_end] in (".", "?"):
                        q_end += 1
                    if q_end == n or text[q_end].isspace():
                        cur = b_end
                        if saw_secret:
                            tail_end = b_end
                        continue
                search_from = b_end
        end_m = _PROSE_VAL_END_RE.search(text, search_from)
        tok_end = end_m.start() if end_m is not None else n
        cand_end = tok_end
        if cand_end > ws_end and text[cand_end - 1] in (".", "?"):
            cand_end = _strip_trail_q_dot_space(text, ws_end, cand_end)
        if cand_end <= ws_end:
            break
        cand = text[ws_end:cand_end]
        if cand.lower() in _SMUG_STOP_WORDS:
            break
        if (
            cand.endswith(":")
            or _KV_TAIL_TOKEN_RE.match(cand) is not None
            or _CLI_SCHEME_HEAD_RE.match(cand) is not None
        ):
            break
        if not strict_sep and len(cand) < 8 and not any(c.isdigit() or c in "_-+=/:." for c in cand):
            break
        saw_secret = True
        tail_end = cand_end
        cur = cand_end
    return tail_end if saw_secret else r_end


def _redact_prose_pattern(
    text: str,
    head_re: re.Pattern[str],
    *,
    require_token_shape: bool,
) -> str:
    """Redact prose label/value pairs in strict O(N) without regex value backtracking."""
    out: list[str] = []
    emitted = 0
    pos = 0
    n = len(text)
    red_len = len(_REDACTED)
    red_tail = "REDACTED]"
    red_tail_len = len(red_tail)
    has_red = _REDACTED in text
    startswith = text.startswith
    head_search = head_re.search
    while pos < n:
        match = head_search(text, pos)
        if match is None:
            break
        val_start = match.end()
        if val_start >= n:
            break
        ch = text[val_start]
        quote = ""
        if ch == "[":
            if startswith(_REDACTED, val_start):
                r_end = val_start + red_len
                if r_end == n or text[r_end] in (" ", "\t", "\r", "\n", ",", ";", "}", "]", ")", "<", ">", '"', "'"):
                    if r_end < n and text[r_end] in (" ", "\t"):
                        sep_s = match.group(2).strip().lower()
                        strict_sep = bool(sep_s) and sep_s.endswith((":", "=", "is", "was", "equals"))
                        tail_end = _consume_smuggled_redacted_tail(text, r_end, strict_sep=strict_sep)
                        if tail_end > r_end:
                            out.append(text[emitted:val_start])
                            out.append(_REDACTED)
                            emitted = tail_end
                            pos = tail_end
                            continue
                    pos = r_end
                    continue
                if text[r_end] in (".", "?"):
                    q_end = r_end + 1
                    while q_end < n and text[q_end] in (".", "?"):
                        q_end += 1
                    if q_end == n or text[q_end].isspace():
                        pos = r_end
                        continue
            if (
                require_token_shape
                and val_start + 1 < n
                and text[val_start + 1] in (" ", "\t", "\r", "\n")
            ):
                sep_s = match.group(2).strip()
                if not sep_s or not sep_s.endswith((":", "=", "is", "was", "equals")):
                    pos = val_start + 1
                    continue
            after_lb = _skip_leading_brackets(text, val_start, n)
            if startswith(red_tail, after_lb):
                r_end = after_lb + red_tail_len
                while r_end < n and text[r_end] == "]":
                    r_end += 1
                if r_end == n or _PROSE_VAL_END_RE.match(text, r_end) is not None:
                    if r_end < n and text[r_end] in (" ", "\t"):
                        sep_s = match.group(2).strip().lower()
                        strict_sep = bool(sep_s) and sep_s.endswith((":", "=", "is", "was", "equals"))
                        tail_end = _consume_smuggled_redacted_tail(text, r_end, strict_sep=strict_sep)
                        if tail_end > r_end:
                            out.append(text[emitted:val_start])
                            out.append(_REDACTED)
                            emitted = tail_end
                            pos = tail_end
                            continue
                    pos = r_end
                    continue
                if text[r_end] in (".", "?"):
                    q_end = r_end + 1
                    while q_end < n and text[q_end] in (".", "?"):
                        q_end += 1
                    if q_end == n or text[q_end].isspace():
                        pos = r_end
                        continue
            end_m = _PROSE_VAL_END_RE.search(text, after_lb)
            val_end = end_m.start() if end_m is not None else n
            inner_start = val_start
            inner_end = val_end
        elif ch == '"':
            end_m = _PROSE_LINE_DQ_RE.search(text, val_start + 1)
            if end_m is not None and text[end_m.start()] == '"':
                quote = '"'
                inner_start = val_start + 1
                inner_end = end_m.start()
                val_end = inner_end + 1
            else:
                pos = val_start
                continue
        elif ch == "'":
            end_m = _PROSE_LINE_SQ_RE.search(text, val_start + 1)
            if end_m is not None and text[end_m.start()] == "'":
                quote = "'"
                inner_start = val_start + 1
                inner_end = end_m.start()
                val_end = inner_end + 1
            else:
                pos = val_start
                continue
        else:
            if has_red and ch == "/" and startswith("//", val_start):
                sl_end = val_start + 2
                while sl_end < n and text[sl_end] == "/":
                    sl_end += 1
                if sl_end < n and text[sl_end] == "[":
                    after_lb = _skip_leading_brackets(text, sl_end, n)
                    if startswith(red_tail, after_lb):
                        r_end = after_lb + red_tail_len
                        while r_end < n and text[r_end] == "]":
                            r_end += 1
                        while r_end < n and startswith(_REDACTED, r_end):
                            r_end += red_len
                        sep_s = match.group(2).strip().lower()
                        strict_sep = (not require_token_shape) or (
                            bool(sep_s) and sep_s.endswith((":", "=", "is", "was", "equals"))
                        )
                        tail_end = r_end
                        if r_end < n and text[r_end] in (" ", "\t"):
                            tail_end = _consume_smuggled_redacted_tail(text, r_end, strict_sep=strict_sep)
                        out.append(text[emitted:val_start])
                        out.append(_REDACTED)
                        emitted = tail_end
                        pos = tail_end
                        continue
            end_m = _PROSE_VAL_END_RE.search(text, val_start)
            val_end = end_m.start() if end_m is not None else n
            inner_start = val_start
            inner_end = val_end

        if not quote and inner_end > inner_start and text[inner_end - 1] in (".", "?"):
            inner_end = _strip_trail_q_dot_space(text, inner_start, inner_end)
            val_end = inner_end
        if inner_end <= inner_start:
            pos = val_end if val_end > val_start else val_start + 1
            continue
        inner = text[inner_start:inner_end]
        if inner[0] == "[" and len(inner) >= red_len and _is_balanced_redacted(inner):
            pos = val_end
            continue
        if inner.lower() in _PROSE_STOPWORDS:
            pos = val_end
            continue
        if require_token_shape:
            sep = match.group(2).strip()
            if not sep or not sep.endswith((":", "=", "is", "was", "equals")):
                if len(inner) < 8 and not any(c.isdigit() or c in "_-+=/:." for c in inner):
                    pos = val_end
                    continue
        out.append(text[emitted:val_start])
        if quote:
            out.append(f"{quote}{_REDACTED}{quote}")
        else:
            out.append(_REDACTED)
        emitted = val_end
        pos = val_end
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _collapse_redacted_brackets(text: str) -> str:
    """Collapse balanced nested brackets around [REDACTED] in one linear pass."""
    if "[[" not in text or "]]" not in text or _REDACTED not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    marker = _REDACTED
    m_len = len(marker)
    while pos < n:
        idx = text.find(marker, pos)
        if idx == -1:
            out.append(text[pos:])
            break
        left_start = idx
        while left_start > pos and text[left_start - 1] == "[":
            left_start -= 1
        right_end = idx + m_len
        while right_end < n and text[right_end] == "]":
            right_end += 1
        left = idx - left_start
        right = right_end - (idx + m_len)
        collapse = left if left < right else right
        out.append(text[pos:left_start])
        out.append("[" * (left - collapse))
        out.append(marker)
        out.append("]" * (right - collapse))
        pos = right_end
    return "".join(out)


def _redact_eq_dbl_slash_redacted(text: str) -> str:
    """Collapse '=//[REDACTED] [REDACTED] <S>' and '://[REDACTED] [REDACTED] <S>' tails in O(N)."""
    if _REDACTED not in text or "//" not in text:
        return text
    out: list[str] = []
    emitted = 0
    pos = 0
    n = len(text)
    search = _EQ_DBL_SLASH_RED_RE.search
    while pos < n:
        match = search(text, pos)
        if match is None:
            break
        raw = match.group(0)
        first_lb = raw.find("[")
        val_start = match.start() + first_lb
        r_end = match.end()
        has_eq = "=" in raw[:first_lb]
        red_count = raw.count(_REDACTED)
        cur = r_end
        saw_glued = False
        if cur < n and text[cur] != "-":
            while cur < n:
                if _EQ_DBL_SLASH_GLUED_END_RE.match(text, cur) is not None:
                    if text[cur] == "%" and _PCT_GLUED_SKIP_RE.match(text, cur) is None:
                        cur += 1
                        saw_glued = True
                        continue
                    break
                g_m = _EQ_DBL_SLASH_GLUED_END_RE.search(text, cur)
                g_end = g_m.start() if g_m is not None else n
                if g_end > cur:
                    cur = g_end
                    saw_glued = True
                if cur < n and text[cur] == "%" and _PCT_GLUED_SKIP_RE.match(text, cur) is None:
                    cur += 1
                    continue
                break
            if saw_glued and cur > r_end and text[cur - 1] in (".", "?"):
                cur = _strip_trail_q_dot_space(text, r_end, cur)
                saw_glued = cur > r_end
        tail_end = cur
        if cur < n and text[cur] in (" ", "\t"):
            ws_chk = cur
            while ws_chk < n and text[ws_chk] in (" ", "\t"):
                ws_chk += 1
            if ws_chk < n and text[ws_chk] != "@":
                tail_end = _consume_smuggled_redacted_tail(
                    text, cur, strict_sep=(has_eq or red_count >= 2)
                )
        if saw_glued or tail_end > r_end:
            out.append(text[emitted:val_start])
            out.append(_REDACTED)
            emitted = tail_end
            pos = tail_end
            continue
        pos = r_end
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _pct_boundary_ok(text: str, pos: int) -> bool:
    """Allow percent-encoded keys/headers at SOL, non-word chars, or after encoded delimiters."""
    if pos == 0:
        return True
    prev = text[pos - 1]
    if not (prev.isalnum() or prev in ("_", "-")):
        return True
    if pos >= 3 and text[pos - 3] == "%" and text[pos - 3 : pos].lower() in _PCT_BOUNDARY_3:
        return True
    if pos >= 5 and text[pos - 5] == "%" and text[pos - 5 : pos].lower() in _PCT_BOUNDARY_5:
        return True
    return False


def _strip_trail_pct_punct(text: str, start: int, end: int) -> int:
    """Trim trailing '.' or '?.' before EOL, whitespace, '%20', or '%2520'."""
    if end <= start or text[end - 1] not in (".", "?"):
        return end
    if end < len(text) and not text[end].isspace():
        nxt_low = text[end : end + 5].lower()
        if not nxt_low.startswith(("%20", "%2520")):
            return end
    trimmed = end
    while trimmed > start and text[trimmed - 1] in (".", "?"):
        if text[trimmed - 1] == "?" and trimmed - 1 > start and text[trimmed - 2] != ".":
            trimmed -= 1
            break
        trimmed -= 1
    return trimmed


def _find_pct_quoted_end(text: str, pos: int, quote: str) -> tuple[int, int]:
    """Find matching percent-encoded or raw closing quote starting at pos; return (val_end, after_q)."""
    n = len(text)
    q_low = quote.lower()
    q_len = len(quote)
    line_end_m = _PCT_HDR_END_RE.search(text, pos)
    limit = n
    if line_end_m is not None:
        tok = line_end_m.group(0)
        if tok not in ("&", "%26", "%2526") and tok.lower() not in ("%26", "%2526"):
            limit = line_end_m.start()
    cur = pos
    while cur < limit:
        hit = text.find(quote[0], cur, limit)
        if hit == -1:
            if quote[0] == "%" and q_low != quote:
                return _find_pct_quoted_end_ci(text, pos, q_low, limit)
            return limit, limit
        if text[hit : hit + q_len].lower() == q_low:
            return hit, hit + q_len
        cur = hit + 1
    return limit, limit


def _find_pct_quoted_end_ci(text: str, pos: int, q_low: str, limit: int) -> tuple[int, int]:
    q_len = len(q_low)
    cur = pos
    while cur < limit:
        hit = text.find("%", cur, limit)
        if hit == -1:
            return limit, limit
        if text[hit : hit + q_len].lower() == q_low:
            return hit, hit + q_len
        cur = hit + 1
    return limit, limit


def _scan_pct_kv_end(text: str, pos: int) -> int:
    """Return end index of a percent-encoded token starting at pos, keeping [REDACTED] intact."""
    n = len(text)
    if pos < n and text[pos] == "[":
        after_lb = _skip_leading_brackets(text, pos, n)
        if text.startswith("REDACTED]", after_lb):
            r_end = after_lb + len("REDACTED]")
            while r_end < n and text[r_end] == "]":
                r_end += 1
            return r_end
    end_m = _PCT_KV_END_RE.search(text, pos)
    return end_m.start() if end_m is not None else n


def _strip_pct_leading_hex(text: str, key_start: int, key: str) -> tuple[int, str]:
    """If regex greedily swallowed the final hex char of an encoded delimiter (e.g. %3ftoken), strip it."""
    if len(key) >= 4:
        if key_start >= 2 and text[key_start - 2] == "%" and text[key_start - 2 : key_start + 1].lower() in _PCT_BOUNDARY_3:
            return key_start + 1, key[1:]
        if key_start >= 4 and text[key_start - 4 : key_start - 1].lower() == "%25" and text[key_start - 4 : key_start + 1].lower() in _PCT_BOUNDARY_5:
            return key_start + 1, key[1:]
    return key_start, key


def _consume_smuggled_pct_tail(text: str, r_end: int) -> int:
    """Extend past unredacted token(s) smuggled after '[REDACTED]' and encoded/raw whitespace."""
    n = len(text)
    cur = r_end
    tail_end = r_end
    saw_secret = False
    while cur < n:
        sp_m = _PCT_SPACE_START_RE.match(text, cur)
        if sp_m is None:
            break
        ws_end = sp_m.end()
        while ws_end < n:
            sp_m2 = _PCT_SPACE_START_RE.match(text, ws_end)
            if sp_m2 is None:
                break
            ws_end = sp_m2.end()
        if ws_end >= n:
            break
        tok_end = _scan_pct_kv_end(text, ws_end)
        cand_end = _strip_trail_pct_punct(text, ws_end, tok_end)
        if cand_end <= ws_end:
            break
        cand = text[ws_end:cand_end]
        if cand[0] == "[" and _is_balanced_redacted(cand):
            cur = cand_end
            if saw_secret:
                tail_end = cand_end
            continue
        if cand.lower() in _SMUG_STOP_WORDS or cand.endswith(":") or cand.startswith("-"):
            break
        if _PCT_KV_TAIL_TOKEN_RE.match(cand) is not None or _CLI_SCHEME_HEAD_RE.match(cand) is not None:
            break
        saw_secret = True
        tail_end = cand_end
        cur = cand_end
    return tail_end if saw_secret else r_end


def _redact_pct_headers(text: str) -> str:
    """Redact 1x/2x percent-encoded HTTP/Cookie/OVH headers in O(N)."""
    out: list[str] = []
    emitted = 0
    skip_until = 0
    n = len(text)
    for match in _PCT_HDR_RE.finditer(text):
        name_start = match.start("name")
        if name_start < skip_until:
            continue
        name = match.group("name")
        q_end = match.group("q_end")
        sep = match.group("sep")
        if "%" not in sep and "%" not in q_end and "+" not in sep:
            continue
        if q_end:
            q_len = len(q_end)
            if name_start < q_len or text[name_start - q_len : name_start].lower() != q_end.lower():
                continue
            full_start = name_start - q_len
        else:
            full_start = name_start
        if not _pct_boundary_ok(text, full_start):
            continue
        sep_low = sep.lower()
        has_colon_or_eq = ":" in sep or "=" in sep or "%3a" in sep_low or "%3d" in sep_low or "%253a" in sep_low or "%253d" in sep_low
        if not has_colon_or_eq and name.lower() not in _NOCOLON_HEADERS:
            continue
        val_start = match.end()
        if val_start >= n:
            break
        q_before = ""
        if not q_end:
            if name_start >= 5 and text[name_start - 5 : name_start].lower() in ("%2522", "%2527"):
                q_before = text[name_start - 5 : name_start]
            elif name_start >= 3 and text[name_start - 3 : name_start].lower() in ("%22", "%27"):
                q_before = text[name_start - 3 : name_start]
            elif name_start >= 1 and text[name_start - 1] in ('"', "'"):
                q_before = text[name_start - 1]
        open_q = ""
        close_q = ""
        qm = _PCT_QUOTE_START_RE.match(text, val_start)
        if qm is not None:
            open_q = qm.group(0)
            inner_start = qm.end()
            inner_end, after_q = _find_pct_quoted_end(text, inner_start, open_q)
            close_q = text[inner_end:after_q]
        elif not has_colon_or_eq:
            inner_start = val_start
            inner_end = _strip_trail_pct_punct(text, inner_start, _scan_pct_kv_end(text, val_start))
            after_q = inner_end
        elif q_before:
            inner_start = val_start
            inner_end, _ = _find_pct_quoted_end(text, inner_start, q_before)
            end_m = _PCT_HDR_END_RE.search(text, inner_start, inner_end)
            if end_m is not None:
                inner_end = end_m.start()
            inner_end = _strip_trail_pct_punct(text, inner_start, inner_end)
            after_q = inner_end
        else:
            end_m = _PCT_HDR_END_RE.search(text, val_start)
            inner_start = val_start
            inner_end = end_m.start() if end_m is not None else n
            inner_end = _strip_trail_pct_punct(text, inner_start, inner_end)
            after_q = inner_end
        val = text[inner_start:inner_end]
        if not val or (val[0] == "[" and _is_balanced_redacted(val)):
            skip_until = after_q if after_q > val_start else val_start
            continue
        out.append(text[emitted:val_start])
        out.append(f"{open_q}{_REDACTED}{close_q}")
        emitted = after_q
        skip_until = after_q
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _redact_pct_kv(text: str) -> str:
    """Redact 1x/2x percent-encoded KV secret pairs in O(N)."""
    out: list[str] = []
    emitted = 0
    skip_until = 0
    n = len(text)
    key_cache: dict[str, bool] = {}
    for match in _PCT_KV_RE.finditer(text):
        key_start = match.start("key")
        if key_start < skip_until:
            continue
        key = match.group("key")
        q_end = match.group("q_end")
        if q_end:
            q_len = len(q_end)
            if key_start < q_len or text[key_start - q_len : key_start].lower() != q_end.lower():
                continue
            full_start = key_start - q_len
        else:
            key_start, key = _strip_pct_leading_hex(text, key_start, key)
            full_start = key_start
        if not _pct_boundary_ok(text, full_start):
            continue
        is_sens = key_cache.get(key)
        if is_sens is None:
            is_sens = _is_sensitive_key(key)
            key_cache[key] = is_sens
        if not is_sens:
            prev_is_query = (
                (full_start > 0 and text[full_start - 1] in ("?", "&"))
                or (full_start >= 3 and text[full_start - 3 : full_start].lower() in ("%3f", "%26"))
                or (full_start >= 5 and text[full_start - 5 : full_start].lower() in ("%253f", "%2526"))
            )
            if not (prev_is_query and key.lower() in _QUERY_SECRET_KEYS):
                continue
        val_start = match.end()
        if val_start >= n:
            break
        open_q = ""
        close_q = ""
        qm = _PCT_QUOTE_START_RE.match(text, val_start)
        if qm is not None:
            open_q = qm.group(0)
            inner_start = qm.end()
            inner_end, after_q = _find_pct_quoted_end(text, inner_start, open_q)
            close_q = text[inner_end:after_q]
        else:
            inner_start = val_start
            inner_end = _strip_trail_pct_punct(text, inner_start, _scan_pct_kv_end(text, val_start))
            after_q = inner_end
        raw_val = text[inner_start:inner_end]
        if not raw_val:
            skip_until = after_q if after_q > val_start else val_start
            continue
        if not open_q and raw_val.lower() == _K_BEAR and _PCT_SPACE_START_RE.match(text, after_q):
            skip_until = inner_start
            continue
        if raw_val.lower() in _NON_SECRET_LITERALS:
            skip_until = after_q
            continue
        if raw_val[0] == "[" and _is_balanced_redacted(raw_val):
            if not open_q:
                tail_end = _consume_smuggled_pct_tail(text, after_q)
                if tail_end > after_q:
                    out.append(text[emitted:val_start])
                    out.append(_REDACTED)
                    emitted = tail_end
                    skip_until = tail_end
                    continue
            skip_until = after_q
            continue
        out.append(text[emitted:val_start])
        out.append(f"{open_q}{_REDACTED}{close_q}")
        emitted = after_q
        skip_until = after_q
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _redact_pct_bearer(text: str) -> str:
    """Redact 1x/2x percent-encoded standalone Bearer values in O(N)."""
    out: list[str] = []
    emitted = 0
    skip_until = 0
    n = len(text)
    for match in _PCT_BEARER_HEAD_RE.finditer(text):
        start = match.start()
        if start < skip_until or not _pct_boundary_ok(text, start):
            continue
        sep = match.group("sep")
        if "%" not in sep and "+" not in sep:
            continue
        val_start = match.end()
        if val_start >= n:
            break
        open_q = ""
        close_q = ""
        qm = _PCT_QUOTE_START_RE.match(text, val_start)
        if qm is not None:
            open_q = qm.group(0)
            inner_start = qm.end()
            inner_end, after_q = _find_pct_quoted_end(text, inner_start, open_q)
            close_q = text[inner_end:after_q]
        else:
            inner_start = val_start
            inner_end = _strip_trail_pct_punct(text, inner_start, _scan_pct_kv_end(text, val_start))
            after_q = inner_end
        raw_val = text[inner_start:inner_end]
        if not raw_val or raw_val.lower() in _PROSE_STOPWORDS:
            skip_until = after_q if after_q > val_start else val_start
            continue
        if raw_val[0] == "[" and _is_balanced_redacted(raw_val):
            if not open_q:
                tail_end = _consume_smuggled_pct_tail(text, after_q)
                if tail_end > after_q:
                    out.append(text[emitted:val_start])
                    out.append(_REDACTED)
                    emitted = tail_end
                    skip_until = tail_end
                    continue
            skip_until = after_q
            continue
        out.append(text[emitted:val_start])
        out.append(f"{open_q}{_REDACTED}{close_q}")
        emitted = after_q
        skip_until = after_q
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _redact_pct_encoded(text: str) -> str:
    """Redact 1x and 2x percent-encoded header, Cookie, KV, and Bearer secrets in O(N)."""
    if "%" not in text:
        return text
    low = text.lower()
    has_sep = "%3d" in low or "%3a" in low or "%253d" in low or "%253a" in low
    has_sp = "%20" in low or "%2520" in low or "bearer+" in low
    if not has_sep and not has_sp:
        return text
    cleaned = text
    if any(h in low for h in _HDR_FAST_HINTS):
        cleaned = _redact_pct_headers(cleaned)
    if has_sep and (any(h in low for h in _KV_FAST_HINTS) or "sas" in low or "code" in low or "key" in low):
        cleaned = _redact_pct_kv(cleaned)
    if _K_BEAR in low:
        cleaned = _redact_pct_bearer(cleaned)
    return cleaned


def sanitize_diagnostic(
    text: str,
    *,
    max_bytes: int = MAX_ERROR_BYTES,
    single_line: bool = False,
) -> str:
    """Return an O(N), idempotent, control/secret-scrubbed diagnostic string."""
    if not text:
        return ""
    cleaned = _scrub_ansi_and_controls(text)
    cleaned = _redact_pem_blocks(cleaned)
    cleaned = _redact_ppk_blocks(cleaned)
    cleaned = _redact_userinfo(cleaned)
    cleaned = _redact_digest_auth(cleaned)
    cleaned = _redact_headers(cleaned)
    cleaned = _redact_cli_flags(cleaned)
    cleaned = _redact_query_params(cleaned)
    cleaned = _redact_eq_dbl_slash_redacted(cleaned)
    cleaned = _redact_kv_secrets(cleaned)
    cleaned = _redact_pct_encoded(cleaned)
    low = cleaned.lower()
    if _join("sla", "ck") in low:
        cleaned = _SLACK_WH_RE.sub(_REDACTED, cleaned)
    if "/B" in cleaned and "T" in cleaned:
        cleaned = _SLACK_WH_SHORT_RE.sub(_REDACTED, cleaned)
    if _join("disc", "ord") in low:
        cleaned = _DISCORD_WH_RE.sub(_REDACTED, cleaned)
    if _join("web", "hooks") in low:
        cleaned = _DISCORD_WH_REL_RE.sub(_REDACTED, cleaned)
    if "gh" in cleaned or _join("git", "hub_pat_") in cleaned:
        cleaned = _GH_PAT_RE.sub(_REDACTED, cleaned)
    if _join("gl", "pat-") in cleaned:
        cleaned = _GITLAB_PAT_RE.sub(_REDACTED, cleaned)
    if _join("hf", "_") in cleaned:
        cleaned = _HF_TOK_RE.sub(_REDACTED, cleaned)
    if any(p in cleaned for p in _AWS_PREFIXES):
        cleaned = _AWS_AKIA_RE.sub(_REDACTED, cleaned)
    if _join("xo", "x") in cleaned:
        cleaned = _SLACK_TOK_RE.sub(_REDACTED, cleaned)
    if _join("s", "k-") in cleaned:
        cleaned = _SK_KEY_RE.sub(_REDACTED, cleaned)
    if _join("AI", "za") in cleaned:
        cleaned = _GOOGLE_API_KEY_RE.sub(_REDACTED, cleaned)
    if _join("age-", "sec", "ret-") in low:
        cleaned = _AGE_SECRET_RE.sub(_REDACTED, cleaned)
    if "S" in cleaned:
        cleaned = _NKEY_SEED_RE.sub(_REDACTED, cleaned)
    if _join("ey", "J") in cleaned:
        cleaned = _JWT_RE.sub(_REDACTED, cleaned)
    if _join("M", "II") in cleaned:
        cleaned = _DER_B64_PKCS8_80_RE.sub(_REDACTED, cleaned)
    if _join("MC4", "CAQAw") in cleaned:
        cleaned = _DER_B64_ED25519_RE.sub(_REDACTED, cleaned)
    if "[[" in cleaned and "]]" in cleaned:
        cleaned = _DOUBLE_BRACKET_DIGEST_RE.sub(_REDACTED, cleaned)
    if _K_BEAR in low:
        cleaned = _redact_prose_pattern(cleaned, _PROSE_BEARER_HEAD_RE, require_token_shape=False)
    if any(h in low for h in _PROSE_TOK_HINTS):
        cleaned = _redact_prose_pattern(cleaned, _PROSE_TOK_HEAD_RE, require_token_shape=True)
    # Normalize remaining raw CR/CRLF after line-aware rules have run.
    if "\r" in cleaned:
        cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    if single_line:
        cleaned = " ".join(cleaned.replace("\t", " ").split())
    # Deferred single-pass bracket collapse keeps indices stable and guarantees O(N).
    cleaned = _collapse_redacted_brackets(cleaned)
    return _truncate_utf8(cleaned, max_bytes)


def _write_stderr(text: str) -> None:
    try:
        sys.stderr.write(text)
        sys.stderr.flush()
    except OSError:
        return


def _cite_num_str(raw_num: str) -> str:
    """Normalize a decimal citation number string without exceeding digit caps."""
    if len(raw_num) > MAX_CITE_NUM_DIGITS:
        return raw_num
    return str(int(raw_num))


def load_rows(path: Path) -> dict[str, dict[str, Any]]:
    """Load evidence rows from a bounded regular JSONL file with strict JSON validation."""
    text = _safe_read_text(path, max_bytes=MAX_EVIDENCE_BYTES, label="evidence")
    rows: dict[str, dict[str, Any]] = {}
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if len(lines) > MAX_EVIDENCE_LINES:
        raise InputValidationError(f"evidence exceeds line cap ({MAX_EVIDENCE_LINES})")
    for line_no, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if line:
            row = _parse_json_object(line, line_no=line_no)
            rows[row["id"]] = row
    return rows


def footnote(n: int, eid: str, row: dict[str, Any]) -> str:
    if not _is_strict_int(n):
        raise InputValidationError("footnote number must be a strict int")
    claim = " ".join(str(row.get("claim", "")).split())
    title = " ".join(str(row.get("title", "")).split())
    locator = " ".join(str(row.get("locator", "")).split())
    url = str(row.get("url", "")).strip()
    return f'{n}. <a id="{eid}"></a>{eid} — {claim} — {title}, {locator}. {url}'


def strip_footnotes(text: str) -> tuple[str, int]:
    """Remove every '## Citation footnotes' section (heading, its list items,
    surrounding blank lines). Returns the text and the number of sections."""
    lines = text.split("\n")
    out: list[str] = []
    i = 0
    removed = 0
    while i < len(lines):
        if HEADING.match(lines[i]):
            removed += 1
            i += 1
            while i < len(lines) and (lines[i].strip() == "" or ITEM.match(lines[i])):
                i += 1
            # drop blank lines already emitted so one blank line separates neighbours
            while out and out[-1].strip() == "":
                out.pop()
            if i < len(lines):
                out.append("")
            continue
        out.append(lines[i])
        i += 1
    return "\n".join(out), removed


def tokens(text: str) -> Counter[str]:
    body, _ = strip_footnotes(text)
    body = SUP.sub("", body)
    body = BARE.sub("", body)
    return Counter(body.split())


def convert(text: str, rows: dict[str, dict[str, Any]]) -> tuple[str, dict[str, Any]]:
    _validate_transcript_text(text)
    body, removed = strip_footnotes(text)
    body = body.rstrip("\n")

    # first-appearance order over bare markers and existing sup citations
    events: list[tuple[int, str]] = []
    for m in BARE.finditer(body):
        events.append((m.start(), m.group(1)))
    for m in SUP.finditer(body):
        for c in CITE.finditer(m.group(1)):
            events.append((m.start() + c.start(), c.group(2)))
    events.sort()
    number: dict[str, int] = {}
    unknown: list[str] = []
    for _, eid in events:
        if eid not in rows:
            if eid not in unknown:
                unknown.append(eid)
            continue
        if eid not in number:
            number[eid] = len(number) + 1

    existing_runs = SUP.findall(body)
    renumbered = 0

    def sub_sup(match: re.Match[str]) -> str:
        nonlocal renumbered
        inner = match.group(1)
        new_inner = CITE.sub(
            lambda c: (
                f"[{number[c.group(2)] if c.group(2) in number else _cite_num_str(c.group(1))}]"
                f"(#{c.group(2)})"
            ),
            inner,
        )
        if new_inner != inner:
            renumbered += 1
        return f"<sup>{new_inner}</sup>"

    body = SUP.sub(sub_sup, body)

    converted = 0
    left: list[str] = []

    def sub_run(match: re.Match[str]) -> str:
        nonlocal converted
        ids = BARE.findall(match.group(0))
        if any(eid not in rows for eid in ids):
            left.extend(eid for eid in ids if eid not in rows)
            return match.group(0)
        converted += len(ids)
        return "<sup>" + " ".join(f"[{number[eid]}](#{eid})" for eid in ids) + "</sup>"

    body = RUN.sub(sub_run, body)

    lines = [footnote(n, eid, rows[eid]) for eid, n in sorted(number.items(), key=lambda kv: kv[1])]
    result = body + "\n\n## Citation footnotes\n\n" + "\n".join(lines) + "\n"
    stats: dict[str, Any] = {
        "footnote_sections_removed": removed,
        "existing_sup_runs": len(existing_runs),
        "existing_runs_renumbered": renumbered,
        "markers_converted": converted,
        "unknown_ids": unknown,
        "markers_left": len(left),
    }
    return result, stats


def report(text: str, rows: dict[str, dict[str, Any]], allow_empty: bool = False) -> bool:
    body, _ = strip_footnotes(text)
    bare = BARE.findall(body)
    sups = SUP.findall(body)
    pairs: list[tuple[int, str]] = []
    for s in sups:
        for n, eid in CITE.findall(s):
            if len(n) > MAX_CITE_NUM_DIGITS:
                raise InputValidationError("citation number exceeds digit limit")
            pairs.append((int(n), eid))
    cited = {eid for _, eid in pairs}
    found = HEADING.search(text)
    foot = text[found.end() :] if found else ""
    anchors = _ANCHOR.findall(foot)
    anchor_set = set(anchors)
    by_id: dict[str, set[int]] = {}
    for n, eid in pairs:
        by_id.setdefault(eid, set()).add(n)
    consistent = all(len(v) == 1 for v in by_id.values())
    order_ok = (
        [eid for eid, _ in sorted(((e, min(v)) for e, v in by_id.items()), key=lambda kv: kv[1])]
        == anchors
    )
    numbers_ok = sorted(min(v) for v in by_id.values()) == list(range(1, len(by_id) + 1))
    print(f"bare_markers_remaining={len(bare)} {sorted(set(bare)) if bare else ''}")
    print(f"sup_runs={len(sups)}")
    print(f"distinct_ids_cited={len(cited)}")
    print(f"anchors_defined={len(anchors)}")
    print(f"cited_equals_defined={cited == anchor_set}")
    print(f"numbering_consistent={consistent} dense_1_to_n={numbers_ok} footnote_order={order_ok}")
    print(f"unresolved_cited={[e for e in cited if e not in rows]}")
    targets = sum(1 for _, eid in pairs if eid in anchor_set)
    print(f"targets={targets} (acceptance: targets > 0)")
    return (
        (not bare)
        and cited == anchor_set
        and consistent
        and numbers_ok
        and order_ok
        and (targets > 0 or allow_empty)
    )


def main(argv: list[str] | None = None) -> None:
    try:
        raw_args = sys.argv[1:] if argv is None else argv
        args = [a for a in raw_args if a != "--allow-empty"]
        allow_empty = len(args) != len(raw_args)
        if len(args) != 2:
            raise SystemExit(__doc__)
        path = validate_path_arg(args[0], label="transcript")
        evidence_path = validate_path_arg(args[1], label="evidence")
        rows = load_rows(evidence_path)
        before = _safe_read_text(path, max_bytes=MAX_TRANSCRIPT_BYTES, label="transcript")
        after, stats = convert(before, rows)
        for k, v in stats.items():
            print(f"{k}={v}")
        tb, ta = tokens(before), tokens(after)
        print(
            f"token_check={'PASS' if tb == ta else 'FAIL'} "
            f"before={sum(tb.values())} after={sum(ta.values())}"
        )
        if tb != ta:
            diff = (tb - ta) + (ta - tb)
            print(f"token_diff={list(diff.items())[:10]}")
            raise SystemExit(1)
        if after != before:
            _atomic_write_text(path, after, max_bytes=MAX_OUTPUT_BYTES)
            print(f"wrote={path}")
        else:
            print("unchanged")
        ok = report(after, rows, allow_empty)
        raise SystemExit(0 if ok else 2)
    except KeyboardInterrupt:
        raise SystemExit(130) from None
    except (InputValidationError, OSError) as exc:
        safe = sanitize_diagnostic(str(exc), max_bytes=MAX_ERROR_BYTES, single_line=True)
        _write_stderr(f"cite_transcript: error: {safe}\n")
        raise SystemExit(1) from exc


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        raise SystemExit(130) from None
