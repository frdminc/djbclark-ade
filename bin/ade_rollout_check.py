"""Validate a project's rollout hook file (`.ade/rollout.toml`) for skills/rollout. Read-only.

It parses the file, checks it against schema 1 (docs/rollout.md) and prints the host order. It never runs a
check command, never contacts a host and never writes a file. Exit 0: valid. Exit 1: invalid (each problem
listed). Exit 2: no hook file, unreadable, not TOML, or a usage error. The core skill refuses to guess
project facts, so anything other than exit 0 stops a rollout.
"""
from __future__ import annotations

import argparse
import datetime
import difflib
import errno
import json
import math
import os
import posixpath
import re
import shlex
import stat
import sys
import tomllib
from pathlib import Path
from typing import Any, NoReturn

HOOK_REL = Path(".ade/rollout.toml")
SCHEMA = 1
MAX_TOML_BYTES = 1_048_576
MAX_TOML_DEPTH = 64
MAX_TOML_NODES = 100_000
MAX_COMMAND_CHARS = 65_536
MAX_COMMAND_TOKENS = 8_192
MAX_UNKNOWN_KEY_DISPLAY = 128
REDACTED = "[redacted]"
PHASES = ("baseline", "drain", "preflight", "apply", "verify", "rollback", "post")
REQUIRED_PHASES = ("baseline", "drain", "verify", "rollback")
READ_ONLY_PHASES = ("baseline", "drain", "verify")
ROLES = ("remote", "local", "operator-mac")
ROLE_RANK = {"remote": 0, "local": 1, "operator-mac": 2}
CONSOLE_ROLES = ("local", "operator-mac")
ON_FAIL = ("hold", "rollback", "stop")
APPROVALS = ("fresh-dialog", "operator-message")
OVERRIDES = ("dialog", "operator-message", "none")
CONSOLE = ("all", "offline-hosts", "none")
# The only channels that authenticate an `operator-message` approval or override (docs/rollout.md section C).
# A peer agent's message is trusted as the operator for ordinary requests, but never authenticates one of these.
# A Hermes/Telegram message is a notification route only (hermes-ping): the lead can read it only through the
# Hermes peer, so nothing independent of that peer confirms it, and the channel is not accepted.
OPERATOR_CHANNELS = ("question-card",)
READINESS_KINDS = ("command", "log")
KEY_NAME = re.compile(r"\A[A-Z][A-Z0-9_]*\Z")

# Shapes of real credentials. A hook file names sudo-secretspec keys only; a match is refused, never printed.
SECRET_SHAPES = (
    re.compile(r"(?i)-{3,5}\s*BEGIN [A-Z0-9 ]{0,40}(?:PRIVATE KEY(?: BLOCK)?|PGP MESSAGE)\s*-{3,5}"),
    re.compile(r"(?<![A-Za-z0-9])(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}"),
    re.compile(r"(?<![A-Za-z0-9])sk-(?:(?:proj|ant|svcacct|admin|live|test)-[A-Za-z0-9_-]{12,}|[A-Za-z0-9_-]{20,})"),
    re.compile(r"(?<![A-Za-z0-9])(?:xox[aboprs]|xapp)-[0-9A-Za-z-]{10,}"),
    re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9])ops_[A-Za-z0-9_-]{20,}"),
    re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"(?<![A-Za-z0-9])gl(?:pat|dt|rt|oas|soat|ft|cbt|imt|ptt)-[0-9A-Za-z._-]{16,}"),
    re.compile(r"(?<![A-Za-z0-9])hf_[A-Za-z0-9]{20,}"),
    re.compile(r"(?i)AGE-SECRET-KEY-1[0-9A-Z]{20,}"),
    re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.(?:[A-Za-z0-9_-]{8,})?"),
    re.compile(r"(?i)(?:(?<![A-Za-z0-9_])|(?<=\\[rn]))PuTTY-User-Key-File-\d+\s*:"),
    re.compile(r"(?i)(?:(?<![A-Za-z0-9_])|(?<=\\[rn]))Private-(?:MAC|Hash)(?:\\?['\"])?\s*[:=]\s*(?:\\?['\"])?[A-Za-z0-9+/=_-]{16,}"),
    re.compile(r"(?i)(?:(?<![A-Za-z0-9_])|(?<=\\[rn]))Private-Lines(?:\\?['\"])?\s*[:=]\s*(?:\\?['\"])?\d+(?:\\+[rn]|\s)+[A-Za-z0-9+/=_-]{4,}"),
    re.compile(
        r"(?<![A-Za-z0-9+/=_-])(?:"
        r"MI(?:I[A-Za-z0-9+/]|[EFGH][A-Za-z0-9+/])(?:[A-Za-z0-9+/=_-]|\\/){76,}"
        r"|(?:MC4|ME[A-Za-z0-9+/]|MF[A-Za-z0-9+/])CAQAw(?:[A-Za-z0-9+/=_-]|\\/){40,}"
        r"|MHcCAQEE(?:[A-Za-z0-9+/=_-]|\\/){40,}"
        r"|308[12][0-9A-Fa-f]{76,})"
    ),
    re.compile(
        r"(?i)(?:discord(?:app)?\.com(?:/|%2[fF]|%252[fF]|\\/|\\u002[fF])api"
        r"(?:(?:/|%2[fF]|%252[fF]|\\/|\\u002[fF])v[0-9]{1,2})?"
        r"(?:/|%2[fF]|%252[fF]|\\/|\\u002[fF])webhooks"
        r"(?:/|%2[fF]|%252[fF]|\\/|\\u002[fF])[0-9]{1,22}"
        r"(?:/|%2[fF]|%252[fF]|\\/|\\u002[fF])[A-Za-z0-9._-]+)"
    ),
    re.compile(
        r"(?i)hooks\.slack(?:-[a-z0-9-]+)?\.com"
        r"(?:/|%2[fF]|%252[fF]|\\/|\\u002[fF])(?:services|triggers|workflows)"
        r"(?:(?:/|%2[fF]|%252[fF]|\\/|\\u002[fF])[A-Za-z0-9._-]+)+"
    ),
    re.compile(
        r"(?i)(?:[a-z0-9-]+\.)?(?:webhook\.office(?:365)?|outlook\.office(?:365)?)\.(?:com|us|de|cn)"
        r"(?:/|%2[fF]|%252[fF]|\\/|\\u002[fF])webhook(?:b2)?"
        r"(?:/|%2[fF]|%252[fF]|\\/|\\u002[fF])(?:[A-Za-z0-9._@:-]|%(?!(?:25)?2[fF])[0-9A-Fa-f]{2}|\\u0040)+"
        r"(?:/|%2[fF]|%252[fF]|\\/|\\u002[fF])IncomingWebhook"
        r"(?:(?:/|%2[fF]|%252[fF]|\\/|\\u002[fF])[A-Za-z0-9._-]+)+"
    ),
    re.compile(
        r"(?i)(?:[a-z0-9-]+\.){1,6}(?:logic\.azure\.(?:com|us|cn)|powerplatform\.com)(?::[0-9]{1,5})?"
        r"(?:/|%2[fF]|%252[fF]|\\/|\\u002[fF])(?:workflows|powerautomate)"
        r"(?:(?:/|%2[fF]|%252[fF]|\\/|\\u002[fF])[A-Za-z0-9._-]+)+"
    ),
    re.compile(
        r"(?i)(?:api\.telegram\.org(?:/|%2[fF]|%252[fF]|\\/|\\u002[fF])(?:file(?:/|%2[fF]|%252[fF]|\\/|\\u002[fF]))?"
        r"bot[0-9]{6,12}(?::|%253[aA]|%3[aA]|\\u003[aA])[A-Za-z0-9_-]{12,}"
        r"|(?<![A-Za-z0-9])bot[0-9]{6,12}(?::|%253[aA]|%3[aA]|\\u003[aA])[A-Za-z0-9_-]{12,}"
        r"|(?<![A-Za-z0-9])[0-9]{8,12}(?::|%253[aA]|%3[aA]|\\u003[aA])AA[A-Za-z0-9_-]{14,})"
    ),
)

# Stage 1: terminal escape sequences (OSC, DCS/SOS/PM/APC, CSI, ISO-2022, 2-char ESC),
# C0/C1 controls (preserving \n temporarily for multi-line key blocks), lone surrogates,
# and invisible/zero-width/bidi format code points. Disjoint character classes guarantee O(N).
_STRIP_CTRL_RE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|\Z)"
    r"|(?:\x1b[P^_X]|[\x90\x98\x9e\x9f])[^\x1b\x9c]*(?:\x1b\\|\x9c|\Z)"
    r"|(?:\x1b\[|\x9b)[\x30-\x3f]*[\x20-\x2f]*(?:[\x40-\x7e]|\Z)"
    r"|\x1b[\x20-\x2f]+[\x30-\x7e]?"
    r"|\x1b[\x30-\x7e]?"
    r"|[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f-\x9f]"
    r"|[\ud800-\udfff]"
    r"|[\u00ad\u034f\u0600-\u0605\u061c\u06dd\u070f\u0890-\u0891\u08e2\u115f\u1160"
    r"\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufeff\uffa0"
    r"\ufff9-\ufffb\U000110bd\U000110cd\U00013430-\U0001343f\U0001bca0-\U0001bca3"
    r"\U0001d173-\U0001d17a\U000e0001\U000e0020-\U000e007f]"
)
_CTRL_DETECT_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ud800-\udfff"
    r"\u00ad\u034f\u0600-\u0605\u061c\u06dd\u070f\u0890-\u0891\u08e2\u115f\u1160"
    r"\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufeff\uffa0"
    r"\ufff9-\ufffb\U000110bd\U000110cd\U00013430-\U0001343f\U0001bca0-\U0001bca3"
    r"\U0001d173-\U0001d17a\U000e0001\U000e0020-\U000e007f]"
)
_LINE_BREAK_WS_RE = re.compile(r"[\r\n\t\u2028\u2029]")

# Multi-line / JSON-escaped private key, PGP, PPK, and DER PKCS#8 blocks.
_PEM_PGP_RE = re.compile(
    r"(?is)-{3,5}\s*BEGIN [A-Z0-9 ]{0,40}(?:PRIVATE KEY(?: BLOCK)?|PGP MESSAGE)\s*-{3,5}"
    r".*?(?:-{3,5}\s*END [A-Z0-9 ]{0,40}(?:PRIVATE KEY(?: BLOCK)?|PGP MESSAGE)\s*-{3,5}|\Z)"
)
_PPK_START = r"(?:(?<![A-Za-z0-9_])|(?<=\\[rn]))"
_PPK_SEP = r"(?:\\+[rn]|\n)+"
_PPK_HDR_KW = r"(?:Encryption|Comment|Public-Lines|Key-Derivation|Argon2-[A-Za-z-]+|Private-Lines|Private-MAC|Private-Hash)"
_PPK_B64_LINE = r"(?!" + _PPK_HDR_KW + r"(?:\\?['\"])?\s*[:=])(?:[A-Za-z0-9+/=_-]|\\/){4,}"
_PPK_B64_BLOCK = _PPK_B64_LINE + r"(?:" + _PPK_SEP + _PPK_B64_LINE + r")*"
_PPK_FULL_RE = re.compile(
    r"(?i)" + _PPK_START + r"PuTTY-User-Key-File-\d+\s*:[^\r\n\\]*"
    + r"(?:" + _PPK_SEP + r"(?:Encryption|Comment|Public-Lines|Key-Derivation|Argon2-[A-Za-z-]+|Private-Lines)"
    + r"(?:\\?['\"])?\s*[:=][^\r\n\\]*(?:" + _PPK_SEP + _PPK_B64_BLOCK + r")?)*"
    + r"(?:" + _PPK_SEP + r"Private-(?:MAC|Hash)(?:\\?['\"])?\s*[:=]\s*(?:\\?['\"])?[A-Za-z0-9+/=_-]{16,}(?:\\?['\"])?)?"
)
_PPK_HEADERLESS_RE = re.compile(
    r"(?i)" + _PPK_START + r"Private-Lines(?:\\?['\"])?\s*[:=]\s*(?:\\?['\"])?\d+(?:\\?['\"])?"
    + r"(?:" + _PPK_SEP + _PPK_B64_BLOCK + r")?"
    + r"(?:" + _PPK_SEP + r"Private-(?:MAC|Hash)(?:\\?['\"])?\s*[:=]\s*(?:\\?['\"])?[A-Za-z0-9+/=_-]{16,}(?:\\?['\"])?)?"
)
_PPK_MAC_ONLY_RE = re.compile(
    r"(?i)" + _PPK_START + r"(?:Private-(?:MAC|Hash)|Argon2-Salt)(?:\\?['\"])?\s*[:=]\s*(?:\\?['\"])?[A-Za-z0-9+/=_-]{16,}(?:\\?['\"])?"
)
_DER_PKCS8_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])(?:"
    r"MI(?:I[A-Za-z0-9+/]|[EFGH][A-Za-z0-9+/])(?:[A-Za-z0-9+/=_-]|\\/){76,}"
    r"|(?:MC4|ME[A-Za-z0-9+/]|MF[A-Za-z0-9+/])CAQAw(?:[A-Za-z0-9+/=_-]|\\/){40,}"
    r"|MHcCAQEE(?:[A-Za-z0-9+/=_-]|\\/){40,}"
    r"|308[12][0-9A-Fa-f]{76,})"
)

# High-confidence standalone credential prefixes (linear, non-overlapping).
_TOKEN_PREFIX_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])AGE-SECRET-KEY-1[0-9A-Z]{20,}"
    r"|(?<![A-Za-z0-9])(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}"
    r"|(?<![A-Za-z0-9])sk-(?:(?:proj|ant|svcacct|admin|live|test)-[A-Za-z0-9_-]{12,}|[A-Za-z0-9_-]{20,})"
    r"|(?<![A-Za-z0-9])(?:rk|pk|sk)_(?:live|test)_[0-9A-Za-z]{16,}"
    r"|(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{20,}"
    r"|(?<![A-Za-z0-9])gl(?:pat|dt|rt|oas|soat|ft|cbt|imt|ptt)-[0-9A-Za-z._-]{16,}"
    r"|(?<![A-Za-z0-9])glsa_[A-Za-z0-9_]{20,}"
    r"|(?<![A-Za-z0-9])hf_[A-Za-z0-9]{20,}"
    r"|(?<![A-Za-z0-9])(?:xox[aboprs]|xapp)-[0-9A-Za-z-]{10,}"
    r"|(?<![A-Za-z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}(?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9])ops_[A-Za-z0-9_-]{20,}"
    r"|(?<![A-Za-z0-9])SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|(?<![A-Za-z0-9])npm_[A-Za-z0-9]{20,}"
    r"|(?<![A-Za-z0-9])pypi-[A-Za-z0-9_-]{20,}"
    r"|(?<![A-Za-z0-9])do[por]_v1_[0-9a-f]{40,}"
    r"|(?<![A-Za-z0-9])lin_api_[A-Za-z0-9]{20,}"
    r"|(?<![A-Za-z0-9])dapi[0-9a-f]{32}"
    r"|(?<![A-Za-z0-9])hv[bs]\.[A-Za-z0-9_-]{20,}"
    r"|(?<![A-Za-z0-9])pplx-[A-Za-z0-9]{20,}"
    r"|(?<![A-Za-z0-9])gsk_[A-Za-z0-9]{20,}"
    r"|(?<![A-Za-z0-9])xai-[A-Za-z0-9]{20,}"
    r"|(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.(?:[A-Za-z0-9_-]{8,})?"
)

# Discord ([0-9]{1,22}), Slack (including short and slack-gov), and Teams webhooks (raw, %-encoded, or JSON-escaped).
_WH_SEP = r"(?:\\?/|%252[fF]|%2[fF]|\\u002[fF])"
_WH_SEG = r"(?:[A-Za-z0-9._-]|%(?!(?:25)?2[fF])[0-9A-Fa-f]{2})+"
_WH_TEAMS_SEG = r"(?:[A-Za-z0-9._@:-]|%(?!(?:25)?2[fF])[0-9A-Fa-f]{2}|\\u0040)+"
_WH_SCHEME = r"(?:https?(?::|%253[aA]|%3[aA]|\\u003[aA])" + _WH_SEP + r"{2})?"
_WEBHOOK_RE = re.compile(
    r"(?i)" + _WH_SCHEME
    + r"(?:(?:canary|ptb)\.)?discord(?:app)?\.com" + _WH_SEP + r"api"
    + r"(?:" + _WH_SEP + r"v[0-9]{1,2})?" + _WH_SEP + r"webhooks"
    + _WH_SEP + r"[0-9]{1,22}" + _WH_SEP + _WH_SEG
    + r"|" + _WH_SCHEME
    + r"hooks\.slack(?:-[a-z0-9-]+)?\.com" + _WH_SEP + r"(?:services|triggers|workflows)"
    + r"(?:" + _WH_SEP + _WH_SEG + r")+"
    + r"|" + _WH_SCHEME
    + r"(?:[a-z0-9-]+\.)?(?:webhook\.office(?:365)?|outlook\.office(?:365)?)\.(?:com|us|de|cn)"
    + _WH_SEP + r"webhook(?:b2)?" + _WH_SEP + _WH_TEAMS_SEG
    + _WH_SEP + r"IncomingWebhook(?:" + _WH_SEP + _WH_SEG + r")+"
    + r"|" + _WH_SCHEME
    + r"(?:[a-z0-9-]+\.){1,6}(?:logic\.azure\.(?:com|us|cn)|powerplatform\.com)(?::[0-9]{1,5})?"
    + _WH_SEP + r"(?:workflows|powerautomate)(?:" + _WH_SEP + _WH_SEG + r")+"
)
_TELEGRAM_RE = re.compile(
    r"(?i)" + _WH_SCHEME + r"api\.telegram\.org" + _WH_SEP
    + r"(?:file" + _WH_SEP + r")?bot[0-9]{6,12}(?::|%253[aA]|%3[aA]|\\u003[aA])[A-Za-z0-9_-]{12,}"
    + r"|(?<![A-Za-z0-9])bot[0-9]{6,12}(?::|%253[aA]|%3[aA]|\\u003[aA])[A-Za-z0-9_-]{12,}"
    + r"|(?<![A-Za-z0-9])[0-9]{8,12}(?::|%253[aA]|%3[aA]|\\u003[aA])AA[A-Za-z0-9_-]{14,}"
)

# At-token scanner for linear O(N) URI userinfo, percent/double-percent/JSON-escaped URIs, and redaction smuggling.
_AT_TOK_RE = re.compile(r"(?i)%2540|%40|\\u0040|@")
_PLAIN_HOST_RE = re.compile(
    r"\A(?:localhost|(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}"
    r"|(?:\d{1,3}\.){3}\d{1,3}|\[[0-9A-Fa-f:]+\])(?::\d{1,5})?\Z"
)
_RED_BARE_AT_RE = re.compile(r"(?i)\[redacted\]@([A-Za-z0-9._~+/=%:-]+)")
_RED_SMUG_PREFIX_RE = re.compile(
    r"(?i)(?:[:=]|%253[aAdD]|%3[aAdD]|\\u003[aAdD]|//)[ \t]*\[redacted\](?:[:=/@ \t]+\[redacted\])*"
)
_RED_SMUG_PORT_RE = re.compile(r"\A\d{1,5}(?:\Z|[\s/\"',;)}\]>?#])")
_SMUG_NEXT_KV_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_.-]*=")
_RED_SMUG_STOP = frozenset(" \t\r\n\"',;)}>\\]")
_DBL_SLASH_EQ_RED_RE = re.compile(
    r"(?i)(//=)(\[redacted\]|(?:[^\s\"',;)}\]>/\\?#\[]|\[(?![Rr][Ee][Dd][Aa][Cc][Tt][Ee][Dd]\]))+)"
)

# Sensitive HTTP headers (including Cookie/Set-Cookie, Authorization/Digest, Proxy-Authorization, OVH, X-*-Token/Key).
_HDR_NAME_PAT = (
    r"(?:set-)?cookie|(?:proxy-)?authorization|private-token"
    r"|x-ovh-(?:consumer|application|signature)"
    r"|x-(?:api-key|auth-token|access-token|session-token|csrf-token|xsrf-token"
    r"|gitlab-token|github-token|amz-security-token|goog-security-token|secret-key)"
    r"|x-[a-z0-9-]*?(?:api-key|auth-token|access-token|secret-key|private-key|session-token)"
)
_HDR_START_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(" + _HDR_NAME_PAT + r")((?:\\?['\"])?\s*:\s*)"
)
_NEXT_HDR_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9-]*:(?:[ \t]|\Z)")
_ENC_WS_PAT = r"(?:%2520|%20|\\u0020|\+|[ \t])"
_ENC_HDR_START_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(" + _HDR_NAME_PAT + r")((?:\\?['\"])?(?:%253[aA]|%3[aA]|\\u003[aA])"
    + _ENC_WS_PAT + r"*)"
)
_ENC_HDR_SCHEME_RE = re.compile(r"(?i)(?:Bearer|Basic|Digest)" + _ENC_WS_PAT + r"+")
_ENC_HDR_RED_WS_RE = re.compile(r"(?i)\[redacted\]" + _ENC_WS_PAT + r"+")
_ENC_HDR_VAL_RE = re.compile(
    r"(?i)(?:\[redacted\]|[^\s\"'&,;)}\]>\\[]|\[(?![Rr][Ee][Dd][Aa][Cc][Tt][Ee][Dd]\])"
    r"|%(?!(?:25)?(?:0[aAdD]|26|22|27|29|3[eE]|7[dD]))[0-9A-Fa-f]{2}|\\(?![rnt\"'u]))+"
)
_ENC_HDR_TOK_RE = re.compile(
    r"(?i)(?:[^\s\"'&,;)}\]>\\[]|%(?!(?:25)?(?:0[aAdD]|20|26|22|27|29|3[eE]|7[dD]))[0-9A-Fa-f]{2}|\\(?![rnt\"'u]))+"
)
_DIGEST_STANDALONE_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(Digest\s+)(?:username|realm|nonce|uri|response|cnonce|opaque|qop|nc|algorithm)\s*="
    + r"(?:[^\\\r\n]|\\(?![rn]))+"
)

_BEARER_PROSE_WORDS = frozenset({
    "a", "an", "and", "accepted", "auth", "authentication", "authorization", "be", "cannot",
    "configured", "credential", "credentials", "empty", "env", "expected", "expired", "failed",
    "for", "format", "found", "from", "header", "if", "in", "invalid", "is", "may", "missing",
    "must", "needed", "none", "not", "null", "of", "on", "or", "prefix", "provided", "rejected",
    "required", "scheme", "should", "string", "supplied", "the", "to", "token", "tokens", "true",
    "false", "unset", "value", "verification", "was", "will", "with", "without", "[redacted]",
})
_SMUG_PROSE_WORDS = _BEARER_PROSE_WORDS | frozenset({
    "after", "again", "all", "already", "also", "always", "any", "api", "app", "are", "arg", "as",
    "at", "bad", "before", "body", "build", "but", "by", "can", "check", "clean", "cli", "closed",
    "cmd", "code", "commit", "complete", "completed", "config", "count", "custom", "data", "days",
    "debug", "default", "denied", "deploy", "did", "dir", "do", "does", "done", "drain", "due",
    "else", "entry", "env", "err", "error", "errors", "even", "exit", "exited", "fail", "field",
    "file", "fine", "finished", "first", "flag", "good", "got", "had", "has", "have", "head",
    "healthy", "help", "here", "hint", "home", "host", "hosts", "hours", "http", "https", "id",
    "idle", "info", "input", "instead", "into", "item", "its", "job", "json", "key", "kind", "last",
    "left", "len", "less", "level", "like", "limit", "line", "lines", "local", "log", "logs", "main",
    "master", "max", "message", "min", "mode", "more", "msg", "name", "never", "new", "next", "no",
    "node", "note", "notes", "now", "ok", "old", "only", "open", "opt", "option", "origin", "other",
    "out", "output", "over", "param", "pass", "passed", "path", "paths", "per", "phase", "plain",
    "plan", "please", "port", "private", "public", "query", "quiet", "raw", "ready", "reason",
    "ref", "refused", "remote", "repo", "retry", "rollout", "root", "row", "run", "runs", "same",
    "sec", "second", "seconds", "secs", "see", "seen", "sent", "server", "service", "set", "since",
    "size", "skip", "skipped", "some", "stale", "started", "status", "step", "still", "stop",
    "stopped", "such", "task", "test", "tests", "text", "than", "that", "then", "there", "these",
    "this", "those", "timed", "timeout", "toml", "too", "try", "ttl", "type", "under", "unit",
    "until", "usage", "used", "user", "using", "valid", "var", "version", "very", "via", "warn",
    "warning", "were", "when", "where", "which", "while", "why", "would", "yaml", "yes", "yet",
})
_BEARER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(Bearer(?:[ \t]+|%2520|%20|\+))((?:\[redacted\](?:[ \t]+|%2520|%20|\+))+)?([A-Za-z0-9._~+/=-]+)?"
)
_BASIC_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(Basic(?:[ \t]+|%2520|%20|\+))((?:\[redacted\](?:[ \t]+|%2520|%20|\+))+)?([A-Za-z0-9+/=_-]{6,})?"
)

_PW_PROSE_STOPWORDS = frozenset({
    "a", "an", "and", "after", "accepted", "argument", "at", "be", "before", "by", "can", "cannot",
    "changed", "check", "configured", "denied", "empty", "env", "error", "expected", "expired",
    "failed", "field", "file", "for", "from", "has", "have", "hash", "header", "if", "in",
    "incorrect", "invalid", "is", "manager", "may", "missing", "must", "needed", "none", "not",
    "null", "of", "on", "or", "param", "parameter", "path", "policy", "prompt", "prompted",
    "provided", "redacted", "refused", "rejected", "required", "reset", "set", "should", "store",
    "string", "supplied", "the", "to", "too", "true", "false", "unset", "updated", "value", "was",
    "when", "will", "with", "without", "wrong", "[redacted]",
})
_PROSE_PW_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])((?:password|passwd|passphrase)(?:\s+for\s+[^\s\"',;)}\]]+)?"
    r"(?:\s+(?:is|was|as|using|with))?\s+)"
    + r"(?:\"([^\"\r\n]{1,512})\"|'([^'\r\n]{1,512})'|(\[redacted\]|[^\s\"',;)}\]]+))"
)

# Query parameters (signatures, OVH consumer/app keys, tokens/passwords/secrets), raw or encoded.
_Q_SEP = r"(?:\?|&|%253[fF]|%3[fF]|%2526|%26|\\u003[fF]|\\u0026)"
_Q_EQ = r"(?:=|%253[dD]|%3[dD]|\\u003[dD])"
_Q_KEY = (
    r"x[-_]amz[-_](?:signature|credential|security[-_]token)"
    r"|x[-_]goog[-_](?:signature|credential|security[-_]token)"
    r"|x[-_]ms[-_]signature|awsaccesskeyid|googleaccessid"
    r"|ovh[-_]?(?:consumer|cons|application|app)[-_]?(?:key|secret)"
    r"|consumer[-_]?key|cons[-_]?key|application[-_]?(?:key|secret)|app[-_]?(?:key|secret)"
    r"|signature|sig|hmac|token|access[-_]?token|refresh[-_]?token|id[-_]?token|auth[-_]?token"
    r"|api[-_]?token|session[-_]?token|csrf[-_]?token|bearer|auth|api[-_]?key|apikey|key"
    r"|secret|client[-_]?secret|password|passwd|pwd|passphrase|private[-_]?key|access[-_]?key"
    r"|secret[-_]?key|x[-_]api[-_]key"
)
_Q_VAL = (
    r"(?:(?:\[redacted\]|[^\s\"'&,;)}\]>\\?%\[]|\[(?![Rr][Ee][Dd][Aa][Cc][Tt][Ee][Dd]\])"
    r"|%(?!(?:26|3[fFdD]|2526|253[fFdD]))[0-9A-Fa-f]{2}|\\(?![rnt\"'u]))+)"
)
_QUERY_SECRET_RE = re.compile(
    r"(?i)(" + _Q_SEP + r")(" + _Q_KEY + r")(" + _Q_EQ + r")(" + _Q_VAL + r")"
)

# Generic key=value / JSON / JSON-escaped secret keys (whole-key match so token_ttl is preserved).
_KV_KEY = (
    r"(?:[A-Za-z0-9]+[-_]){0,8}(?:access|refresh|id|auth|api|bearer|session|csrf|xsrf|github|gh"
    r"|gitlab|hf|slack|discord|bot|service|deploy|personal|secret|security|private|vault|npm"
    r"|pypi|oauth|jwt|webhook|signing|encryption|master|admin|root|user|ovh)"
    r"[-_]?(?:token|api[-_]?key|secret|password|passwd|pwd|passphrase|consumer[-_]?key|cons[-_]?key"
    r"|application[-_]?key|application[-_]?secret|app[-_]?key|app[-_]?secret|private[-_]?key"
    r"|access[-_]?key|secret[-_]?key|signature)"
    r"|ovh[-_]?(?:consumer|cons|application|app)[-_]?(?:key|secret)"
    r"|consumer[-_]?key|cons[-_]?key|application[-_]?(?:key|secret)|app[-_]?(?:key|secret)"
    r"|x[-_]ovh[-_](?:consumer|application|signature)"
    r"|x[-_]amz[-_](?:signature|credential|security[-_]token)"
    r"|x[-_]goog[-_](?:signature|credential|security[-_]token)"
    r"|x[-_]api[-_]key|x[-_]auth[-_]token"
    r"|token|apikey|api[-_]?key|password|passwd|pwd|passphrase|secret|client[-_]?secret"
    r"|private[-_]?key|signing[-_]?key|signing[-_]?secret|webhook[-_]?secret|access[-_]?key"
    r"|secret[-_]?key|cred|credential|credentials|auth[-_]?pw|auth[-_]?pass|sig|signature"
)
_KV_EQ = r"(?:[:=]|%253[aAdD]|%3[aAdD]|\\u003[aAdD])"
_KV_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])((?:\\?['\"])?(?:" + _KV_KEY + r")(?:\\?['\"])?\s*" + _KV_EQ + r"\s*)"
    + r"(?:\\+\"((?:[^\\\r\n]|\\[^\"rn])*?)\\+\""
    + r"|\"((?:[^\"\\\r\n]|\\.)*)\""
    + r"|'((?:[^'\\\r\n]|\\.)*)'"
    + r"|((?:\[redacted\]|[^\s\"'&,;)}\]>\\[]|\[(?![Rr][Ee][Dd][Aa][Cc][Tt][Ee][Dd]\])|\\(?![rnt\"']))+))"
)

# CLI flags (with git push -u preservation handled in _redact_short_u).
_CLI_LONG_FLAG = (
    r"--(?:access-token|refresh-token|auth-token|api-token|bearer-token|session-token|id-token"
    r"|github-token|gitlab-token|token|password|passwd|passphrase|pass|secret|client-secret"
    r"|secret-key|private-key|access-key|api-key|apikey|consumer-key|cons-key|app-key"
    r"|application-key|application-secret|signing-key|signing-secret|webhook-secret"
    r"|ovh-consumer-key|ovh-cons-key|ovh-app-key|ovh-application-key|ovh-application-secret"
    r"|oauth2-bearer|bearer|auth|authorization|cookie|user|proxy-user)"
)
_CLI_FLAG_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(" + _CLI_LONG_FLAG + r"(?:\s+|=))"
    + r"(?:\"([^\"\r\n]*)\"|'([^'\r\n]*)'|([^\s\"']+))"
)
_CLI_FLAG_RED_SMUG_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(" + _CLI_LONG_FLAG + r"[ \t]+)(\[redacted\](?:[ \t]+\[redacted\])*)"
    + r"(?:([ \t]+)([^\s\"',;)}\]>\\]+))?"
)
_CLI_SHORT_U_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(-u(?:\s+|=)?)(?:\"([^\"\r\n]*)\"|'([^'\r\n]*)'|([^\s\"']+))"
)
_CLI_TRAIL_PUNCT = ",;.)"
_USER_FLAG_CMDS = frozenset({"curl", "wget", "htpasswd", "httpie", "http", "https", "xh"})
_ENV_ASSIGN_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*=")


def _is_already_redacted(val: str) -> bool:
    return val.strip().lower() == REDACTED


_TOK_MARKERS = (
    "age-secret-key-1", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
    "sk-", "rk_live_", "rk_test_", "pk_live_", "pk_test_", "sk_live_", "sk_test_",
    "aiza", "glpat-", "gldt-", "glrt-", "gloas-", "glsoat-", "glft-", "glcbt-", "glimt-", "glptt-",
    "glsa_", "hf_", "xoxa-", "xoxb-", "xoxp-", "xoxo-", "xoxr-", "xoxs-", "xapp-",
    "akia", "asia", "agpa", "aida", "aroa", "aipa", "anpa", "anva", "ops_", "sg.",
    "npm_", "pypi-", "dop_v1_", "dor_v1_", "lin_api_", "dapi", "hvb.", "hvs.",
    "pplx-", "gsk_", "xai-", "eyj",
)
_DER_MARKERS = ("MII", "MIE", "MIF", "MIG", "MIH", "MC4", "ME", "MF", "MHc", "3081", "3082")
_HDR_MARKERS = ("cookie", "authorization", "private-token", "x-")
_KV_MARKERS = ("token", "key", "secret", "pass", "pwd", "cred", "auth", "sig", "ovh", "cons", "app")
_URI_AUTH_END_RE = re.compile(r"(?i)[ \t\r\n?#\"',;)}>\\/]|%(?:25)?2[fF]")
_HDR_Q_ESC_RE = re.compile(r'\\+"((?:[^\\\r\n]|\\[^"rn])*?)\\+"')
_HDR_Q_DQ_RE = re.compile(r'"((?:[^"\\\r\n]|\\.)*)"')
_HDR_Q_SQ_RE = re.compile(r"'((?:[^'\\\r\n]|\\.)*)'")
_HDR_UNQ_RE = re.compile(
    r"(?:[^\\\r\n]+|\\(?![rn])[^\\\r\n]*)(?:\\(?![rn])[^\\\r\n]*)*"
)
_ENC_NEXT_HDR_RE = re.compile(r"(?i)\A[A-Za-z][A-Za-z0-9-]*(?:%253[aA]|%3[aA]|\\u003[aA])")


def _has_uri_sep(seg: str) -> bool:
    if ":" in seg or "\\/" in seg:
        return True
    low = seg.lower()
    if REDACTED in low:
        return True
    if "/" in seg:
        first = seg.find("/")
        if first == 0 or not _PLAIN_HOST_RE.match(seg[:first]):
            return True
    if "%" in seg:
        return "%3a" in low or "%253a" in low or "%2f" in low or "%252f" in low or "%40" in low or "%2540" in low
    if "\\u00" in low:
        return "\\u003a" in low or "\\u002f" in low or "\\u0040" in low
    return False


def _starts_with_slash_sep(text: str, idx: int) -> bool:
    if idx >= len(text):
        return False
    ch = text[idx]
    if ch == "/":
        return True
    if ch == "\\":
        if idx + 1 < len(text) and text[idx + 1] == "/":
            return True
        return text[idx:idx + 6].lower() == "\\u002f"
    if ch == "%":
        seg = text[idx:idx + 5].lower()
        return seg.startswith("%2f") or seg == "%252f"
    return False


_URI_STOP_FAST = frozenset(" \t\r\n?#\"',;)}>/")
_URI_BARE_STOP_RE = re.compile(r"[\s\"',;(<{]")
_MULTI_AT_RE = re.compile(r"@[^\s\"',;)}>\\/]*@")


def _redact_uri_at(text: str) -> str:
    """Redact URI userinfo (raw, %/%25-encoded, JSON-escaped, smuggled, bare @tok/) in strictly O(N) time."""
    low_text = text.lower()
    has_pct_or_bs = "%" in text or "\\" in text
    has_slash = "/" in text
    has_dbl_slash = (
        "//" in text or "\\/" in text
        or ("%" in text and ("%2f%2f" in low_text or "%252f%252f" in low_text))
        or ("\\u00" in low_text and "\\u002f\\u002f" in low_text)
    )
    if (
        not has_dbl_slash and not has_slash and not has_pct_or_bs
        and ":" not in text and "=" not in text and REDACTED not in low_text
        and _MULTI_AT_RE.search(text) is None
    ):
        return text
    out: list[str] = []
    emitted = 0
    floor = 0
    n = len(text)
    has_ws = " " in text or "\t" in text
    for m in _AT_TOK_RE.finditer(text):
        at_start, at_end = m.start(), m.end()
        if at_start < floor:
            continue
        # Find the end of the authority in C (stopping before path/query/whitespace).
        last_start, last_end = at_start, at_end
        scan = at_end
        while scan < n:
            if text[scan] in _URI_STOP_FAST:
                break
            sm = _URI_AUTH_END_RE.search(text, scan)
            if sm is None:
                scan = n
                break
            idx = sm.start()
            if text[idx] == "\\":
                if idx + 1 < n and text[idx + 1] in "/rn\"'t":
                    scan = idx
                    break
                if text.startswith("\\u002f", idx) or text.startswith("\\u002F", idx):
                    scan = idx
                    break
                scan = idx + 1
                continue
            scan = idx
            break
        host_end = scan
        if host_end > at_end:
            mid = text[at_end:host_end]
            low_mid = mid.lower()
            has_enc_at = has_pct_or_bs and "%" in mid and ("%40" in low_mid or "%2540" in low_mid)
            has_u_at = has_pct_or_bs and "\\" in mid and "\\u0040" in low_mid
            if has_enc_at or has_u_at:
                for nm in _AT_TOK_RE.finditer(text, at_end, host_end):
                    last_start, last_end = nm.start(), nm.end()
            elif "@" in mid:
                ridx = mid.rfind("@")
                last_start = at_end + ridx
                last_end = last_start + 1

        # Scan backward from last_start down to floor, crossing [redacted] but stopping at authority boundaries.
        dbl_pos = -1
        dbl_end = -1
        saw_literal_slash = False
        saw_space = False
        if not has_dbl_slash:
            bwd = floor
            if has_ws:
                sp = max(text.rfind(" ", floor, last_start), text.rfind("\t", floor, last_start))
                if sp != -1:
                    bwd = sp + 1
                    saw_space = True
            # Check remaining stop chars inside the single token [bwd, last_start) in C.
            stop_scan = bwd
            while stop_scan < last_start:
                bm = _URI_BARE_STOP_RE.search(text, stop_scan, last_start)
                if bm is None:
                    break
                bwd = bm.end()
                stop_scan = bm.end()
        else:
            bwd = last_start
            while bwd > floor:
                ch = text[bwd - 1]
                if ch in "\r\n\"',;(<{":
                    break
                if ch == "[":
                    if text[bwd - 1:bwd + 9].lower() == REDACTED:
                        bwd -= 1
                        continue
                    break
                if ch == "\\" and bwd < n and text[bwd] in "rn\"'t":
                    bwd += 1
                    break
                if ch == "/" and bwd - 1 > floor and text[bwd - 2] == "/":
                    dbl_end = bwd
                    dbl_pos = bwd - 2
                    if dbl_pos > floor and text[dbl_pos - 1] == "/":
                        dbl_pos = len(text[:dbl_pos].rstrip("/"))
                        if dbl_pos < floor:
                            dbl_pos = floor
                    while dbl_pos - 2 >= floor and text[dbl_pos - 2:dbl_pos] == "\\/":
                        dbl_pos -= 2
                    break
                if bwd >= floor + 4 and text[bwd - 4:bwd] == "\\/\\/":
                    dbl_end = bwd
                    dbl_pos = bwd - 4
                    while dbl_pos >= floor + 2 and text[dbl_pos - 2:dbl_pos] == "\\/":
                        dbl_pos -= 2
                    break
                if ch == "f" or ch == "F":
                    low12 = text[max(floor, bwd - 12):bwd].lower()
                    if low12.endswith("%252f%252f"):
                        dbl_end = bwd
                        dbl_pos = bwd - 10
                        break
                    if low12.endswith("%2f%2f"):
                        dbl_end = bwd
                        dbl_pos = bwd - 6
                        break
                    if low12.endswith("\\u002f\\u002f"):
                        dbl_end = bwd
                        dbl_pos = bwd - 12
                        break
                if ch == "/":
                    if saw_space:
                        break
                    saw_literal_slash = True
                    bwd -= 1
                    continue
                if ch == " " or ch == "\t":
                    saw_space = True
                    bwd -= 1
                    continue
                bwd -= 1

        replace_start = -1
        replace_end = last_start
        host_part = text[last_end:host_end]
        if dbl_pos != -1:
            userinfo = text[dbl_end:last_start]
            userinfo_low = userinfo.lower()
            has_red = REDACTED in userinfo_low
            if not userinfo or userinfo.strip("/") == "":
                pass
            elif saw_space and not (
                ":" in userinfo or "=" in userinfo or has_red
                or "%" in userinfo or "\\u00" in userinfo_low
            ):
                pass
            elif saw_literal_slash and not (
                ":" in userinfo or "=" in userinfo or has_red
                or "%" in userinfo or "\\u00" in userinfo_low
            ):
                first_slash = userinfo.find("/")
                before_slash = userinfo[:first_slash] if first_slash != -1 else userinfo
                if before_slash and _PLAIN_HOST_RE.match(before_slash):
                    pass
                else:
                    replace_start = dbl_end
                    while replace_start < last_start and text[replace_start] == "/":
                        replace_start += 1
                    if replace_start < last_start:
                        if host_part and not _PLAIN_HOST_RE.match(host_part) and not _is_already_redacted(host_part):
                            replace_end = host_end
            else:
                if userinfo_low == REDACTED and text[last_start:last_end] == "@":
                    if host_part and not _PLAIN_HOST_RE.match(host_part) and not _is_already_redacted(host_part):
                        out.append(text[emitted:last_end])
                        out.append(REDACTED)
                        emitted = host_end
                    floor = host_end
                    if floor >= n:
                        break
                    continue
                replace_start = dbl_end
                if host_part and not _PLAIN_HOST_RE.match(host_part) and not _is_already_redacted(host_part):
                    replace_end = host_end
        else:
            seg = text[bwd:last_start]
            if saw_space:
                last_ws = max(seg.rfind(" "), seg.rfind("\t"))
                seg_start = bwd + last_ws + 1
                seg = text[seg_start:last_start]
            else:
                seg_start = bwd
            if "=" in seg:
                eq_idx = seg.rfind("=")
                if not _has_uri_sep(seg[:eq_idx]):
                    seg_start = seg_start + eq_idx + 1
                    seg = text[seg_start:last_start]
            had_leading_slash = seg.startswith("/")
            if had_leading_slash:
                while seg_start < last_start and text[seg_start] == "/":
                    seg_start += 1
                seg = text[seg_start:last_start]
            seg_low = seg.lower()
            has_sep = had_leading_slash or _has_uri_sep(seg)
            if seg and seg_low != REDACTED and (last_start != at_start or has_sep):
                replace_start = seg_start
                if host_part and not _PLAIN_HOST_RE.match(host_part) and not _is_already_redacted(host_part):
                    replace_end = host_end
            elif seg_low == REDACTED and text[last_start:last_end] == "@":
                if host_part and not _is_already_redacted(host_part):
                    replace_start = seg_start
                    replace_end = host_end
            elif (
                host_part
                and not _PLAIN_HOST_RE.match(host_part)
                and not _is_already_redacted(host_part)
                and _starts_with_slash_sep(text, host_end)
            ):
                replace_start = last_end
                replace_end = host_end

        if replace_start != -1 and replace_start < replace_end:
            out.append(text[emitted:replace_start])
            out.append(REDACTED)
            emitted = replace_end
        floor = host_end
        if floor >= n:
            break

    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _is_smug_tok(tok: str, *, allow_url: bool = True) -> bool:
    if not tok or tok.endswith(":") or tok.startswith("-"):
        return False
    low = tok.lower()
    if low == REDACTED or low in _SMUG_PROSE_WORDS:
        return False
    if len(tok) <= 3 and tok.isascii() and tok.isalpha() and tok.islower():
        return False
    if _SMUG_NEXT_KV_RE.match(tok) is not None:
        return False
    if not allow_url and low.startswith(("http://", "https://")) and "@" not in tok:
        return False
    return True


def _redact_red_smug(text: str) -> str:
    """Close space/colon redaction-smuggling after `=/:/ // [redacted]` in strictly O(N) time."""
    out: list[str] = []
    emitted = 0
    floor = 0
    n = len(text)
    for m in _RED_SMUG_PREFIX_RE.finditer(text):
        start, end = m.start(), m.end()
        if start < floor or end >= n:
            continue
        ch = text[end]
        if ch in " \t":
            ws_end = end
            while ws_end < n and text[ws_end] in " \t":
                ws_end += 1
            tok_end = ws_end
            while tok_end < n and text[tok_end] not in _RED_SMUG_STOP:
                tok_end += 1
            tok = text[ws_end:tok_end]
            if not _is_smug_tok(tok):
                floor = ws_end
                continue
            out.append(text[emitted:end])
            emitted = tok_end
            floor = tok_end
        elif ch == ":":
            tok_start = end + 1
            tok_end = tok_start
            while tok_end < n and text[tok_end] not in _RED_SMUG_STOP:
                tok_end += 1
            tok = text[tok_start:tok_end]
            if not tok or tok.lower() == REDACTED:
                floor = tok_end
                continue
            if m.group(0).lstrip().startswith("//") and _RED_SMUG_PORT_RE.match(text[tok_start:]) is not None:
                floor = tok_end
                continue
            out.append(text[emitted:end])
            emitted = tok_end
            floor = tok_end
        else:
            floor = end
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _redact_headers(text: str) -> str:
    """Redact sensitive HTTP headers in O(N), stopping unquoted values before the next header."""
    out: list[str] = []
    emitted = 0
    floor = 0
    for m in _HDR_START_RE.finditer(text):
        if m.start() < floor:
            continue
        pos = m.end()
        qm = _HDR_Q_ESC_RE.match(text, pos)
        if qm is not None:
            val, end = qm.group(1), qm.end()
            if not _is_already_redacted(val):
                out.append(text[emitted:pos])
                out.append(f'\\"{REDACTED}\\"')
                emitted = end
            floor = end
            continue
        qm = _HDR_Q_DQ_RE.match(text, pos)
        if qm is not None:
            val, end = qm.group(1), qm.end()
            if not _is_already_redacted(val):
                out.append(text[emitted:pos])
                out.append(f'"{REDACTED}"')
                emitted = end
            floor = end
            continue
        qm = _HDR_Q_SQ_RE.match(text, pos)
        if qm is not None:
            val, end = qm.group(1), qm.end()
            if not _is_already_redacted(val):
                out.append(text[emitted:pos])
                out.append(f"'{REDACTED}'")
                emitted = end
            floor = end
            continue
        um = _HDR_UNQ_RE.match(text, pos)
        if um is None:
            continue
        end = um.end()
        for nm in _NEXT_HDR_NAME_RE.finditer(text, pos, end):
            if nm.start() > pos and text[nm.start() - 1] in " \t":
                ws_start = nm.start()
                while ws_start > pos and text[ws_start - 1] in " \t":
                    ws_start -= 1
                end = ws_start
                break
        val = text[pos:end]
        if not _is_already_redacted(val):
            out.append(text[emitted:pos])
            out.append(REDACTED)
            emitted = end
        floor = end
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _redact_enc_headers(text: str) -> str:
    """Redact percent-/JSON-encoded headers (incl. Bearer [REDACTED] <S>) in strictly O(N) time."""
    out: list[str] = []
    emitted = 0
    floor = 0
    for m in _ENC_HDR_START_RE.finditer(text):
        if m.start() < floor:
            continue
        val_start = m.end()
        pos = val_start
        sm = _ENC_HDR_SCHEME_RE.match(text, pos)
        if sm is not None:
            pos = sm.end()
        saw_red = False
        red_end = pos
        while True:
            rm = _ENC_HDR_RED_WS_RE.match(text, pos)
            if rm is None:
                break
            saw_red = True
            red_end = rm.start() + len(REDACTED)
            pos = rm.end()
        if saw_red:
            tm = _ENC_HDR_TOK_RE.match(text, pos)
            if tm is not None:
                tok = tm.group(0)
                if _is_smug_tok(tok) and _ENC_NEXT_HDR_RE.match(tok) is None:
                    out.append(text[emitted:val_start])
                    out.append(REDACTED)
                    emitted = tm.end()
                    floor = tm.end()
                    continue
            floor = red_end
            continue
        vm = _ENC_HDR_VAL_RE.match(text, pos)
        if vm is None:
            floor = pos
            continue
        end = vm.end()
        val = text[val_start:end]
        if not _is_already_redacted(val):
            out.append(text[emitted:val_start])
            out.append(REDACTED)
            emitted = end
        floor = end
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _redact_bearer_cb(m: re.Match[str]) -> str:
    prefix, red_run, val = m.group(1), m.group(2), m.group(3)
    if val is None:
        return m.group(0)
    if red_run is not None:
        return f"{prefix}{REDACTED}" if _is_smug_tok(val) else m.group(0)
    if _is_already_redacted(val) or val.lower() in _BEARER_PROSE_WORDS:
        return m.group(0)
    if any(c.isdigit() or c in "._~+/=-" for c in val):
        return f"{prefix}{REDACTED}"
    if len(val) >= 8 and any(c.isupper() for c in val):
        return f"{prefix}{REDACTED}"
    if len(val) >= 16:
        return f"{prefix}{REDACTED}"
    return m.group(0)


def _redact_basic_cb(m: re.Match[str]) -> str:
    prefix, red_run, val = m.group(1), m.group(2), m.group(3)
    if val is None:
        return m.group(0)
    if red_run is not None:
        return f"{prefix}{REDACTED}" if _is_smug_tok(val) else m.group(0)
    return m.group(0) if _is_already_redacted(val) else f"{prefix}{REDACTED}"


def _redact_prose_pw_cb(m: re.Match[str]) -> str:
    prefix = m.group(1)
    if m.group(2) is not None:
        val = m.group(2)
        return m.group(0) if _is_already_redacted(val) else f'{prefix}"{REDACTED}"'
    if m.group(3) is not None:
        val = m.group(3)
        return m.group(0) if _is_already_redacted(val) else f"{prefix}'{REDACTED}'"
    val = m.group(4)
    if _is_already_redacted(val) or val.lower() in _PW_PROSE_STOPWORDS:
        return m.group(0)
    return f"{prefix}{REDACTED}"


def _redact_kv_cb(m: re.Match[str]) -> str:
    prefix = m.group(1)
    if m.group(2) is not None:
        val = m.group(2)
        return m.group(0) if _is_already_redacted(val) else f'{prefix}\\"{REDACTED}\\"'
    if m.group(3) is not None:
        val = m.group(3)
        return m.group(0) if _is_already_redacted(val) else f'{prefix}"{REDACTED}"'
    if m.group(4) is not None:
        val = m.group(4)
        return m.group(0) if _is_already_redacted(val) else f"{prefix}'{REDACTED}'"
    val = m.group(5)
    if _is_already_redacted(val):
        return m.group(0)
    return f"{prefix}{REDACTED}"


def _split_cli_trail(val: str) -> tuple[str, str]:
    core = val.rstrip(_CLI_TRAIL_PUNCT)
    return core, val[len(core):]


def _redact_cli_flag_cb(m: re.Match[str]) -> str:
    flag = m.group(1)
    if m.group(2) is not None:
        val = m.group(2)
        return m.group(0) if _is_already_redacted(val) else f'{flag}"{REDACTED}"'
    if m.group(3) is not None:
        val = m.group(3)
        return m.group(0) if _is_already_redacted(val) else f"{flag}'{REDACTED}'"
    core, trail = _split_cli_trail(m.group(4))
    if not core or _is_already_redacted(core):
        return m.group(0)
    return f"{flag}{REDACTED}{trail}"


def _redact_cli_flag_red_smug_cb(m: re.Match[str]) -> str:
    flag, ws, tok = m.group(1), m.group(3), m.group(4)
    if ws is None or tok is None:
        return m.group(0)
    core, trail = _split_cli_trail(tok)
    if not _is_smug_tok(core, allow_url=False):
        return m.group(0)
    return f"{flag}{REDACTED}{trail}"


def _first_cmd_is_user_tool(segment: str) -> bool:
    for tok in segment.split():
        if _ENV_ASSIGN_RE.match(tok) or tok in ("env", "sudo", "command", "exec", "nohup", "timeout"):
            continue
        if tok.startswith("-"):
            continue
        return Path(tok).name.lower() in _USER_FLAG_CMDS
    return False


_CMD_SPLIT_RE = re.compile(r"[|;&\n]")


def _redact_short_u(text: str) -> str:
    """Redact `-u` (spaced, `=`, or attached) in O(N), preserving punctuation and `git push -u origin ...`."""
    if "-u" not in text:
        return text
    out: list[str] = []
    emitted = 0
    seg_start = 0
    scanned_to = 0
    cached_seg = -1
    cached_is_user_cmd = False
    for m in _CLI_SHORT_U_RE.finditer(text):
        start, end = m.start(), m.end()
        flag = m.group(1)
        is_attached = flag == "-u"
        if m.group(2) is not None:
            core, trail = m.group(2), ""
        elif m.group(3) is not None:
            core, trail = m.group(3), ""
        else:
            core, trail = _split_cli_trail(m.group(4))
        if not core or _is_already_redacted(core):
            continue
        if is_attached and core.startswith("-"):
            continue
        # Advance seg_start monotonically using C regex search so each char is visited at most once.
        if start > scanned_to:
            for sep in _CMD_SPLIT_RE.finditer(text, scanned_to, start):
                seg_start = sep.end()
            scanned_to = start
        if cached_seg != seg_start:
            cached_seg = seg_start
            cached_is_user_cmd = _first_cmd_is_user_tool(text[seg_start:start])
        has_user_pass = ":" in core and not core.lower().startswith(("http://", "https://"))
        if not has_user_pass and not cached_is_user_cmd:
            continue
        if m.group(2) is not None:
            repl = f'{flag}"{REDACTED}"'
        elif m.group(3) is not None:
            repl = f"{flag}'{REDACTED}'"
        else:
            repl = f"{flag}{REDACTED}{trail}"
        out.append(text[emitted:start])
        out.append(repl)
        emitted = end
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _redact_red_bare_at_cb(m: re.Match[str]) -> str:
    rhs = m.group(1)
    if _is_already_redacted(rhs):
        return m.group(0)
    if _PLAIN_HOST_RE.match(rhs):
        # Preserve redacted scheme URLs like https://[redacted]@example.com.
        start = m.start()
        if start >= 2 and m.string[start - 2:start] == "//":
            return m.group(0)
        if start >= 6 and m.string[start - 6:start].lower() == "%2f%2f":
            return m.group(0)
        if start >= 10 and m.string[start - 10:start].lower() == "%252f%252f":
            return m.group(0)
        if start >= 4 and m.string[start - 4:start] == "\\/\\/":
            return m.group(0)
        if start >= 12 and m.string[start - 12:start].lower() == "\\u002f\\u002f":
            return m.group(0)
    return REDACTED


def sanitize_diagnostic(text: Any) -> str:
    """Strip terminal/control/invisible chars and redact credentials in strictly linear O(N) time."""
    if not isinstance(text, str):
        text = str(text)
    if not text:
        return ""
    out = _STRIP_CTRL_RE.sub("", text) if _CTRL_DETECT_RE.search(text) is not None else text
    if "\r" in out:
        out = out.replace("\r\n", "\n").replace("\r", "\n")
    low = out.lower()
    changed = False
    if "begin " in low:
        out = _PEM_PGP_RE.sub(REDACTED, out)
        changed = True
    if "putty-user-key-file" in low:
        out = _PPK_FULL_RE.sub(REDACTED, out)
        changed = True
    if "private-lines" in low:
        out = _PPK_HEADERLESS_RE.sub(REDACTED, out)
        changed = True
    if "private-mac" in low or "private-hash" in low or "argon2-salt" in low:
        out = _PPK_MAC_ONLY_RE.sub(REDACTED, out)
        changed = True
    if any(m in out for m in _DER_MARKERS):
        out = _DER_PKCS8_RE.sub(REDACTED, out)
        changed = True
    if (
        "discord" in low or "hooks.slack" in low or "webhook.office" in low
        or "outlook.office" in low or "logic.azure." in low or "powerplatform.com" in low
    ):
        out = _WEBHOOK_RE.sub(REDACTED, out)
        changed = True
    if "telegram" in low or "bot" in low or ":aa" in low or "%3aaa" in low or "%253aaa" in low:
        out = _TELEGRAM_RE.sub(REDACTED, out)
        changed = True
    if changed:
        low = out.lower()
        changed = False
    if any(m in low for m in _TOK_MARKERS):
        out = _TOKEN_PREFIX_RE.sub(REDACTED, out)
        changed = True
    if "@" in out or "%40" in out or "%2540" in out or "\\u0040" in low:
        out = _redact_uri_at(out)
        changed = True
    if changed:
        low = out.lower()
        changed = False
    if "//=" in out:
        out = _DBL_SLASH_EQ_RED_RE.sub(
            lambda m: m.group(0) if _is_already_redacted(m.group(2)) else f"{m.group(1)}{REDACTED}",
            out,
        )
        changed = True
    if "[redacted]@" in low:
        out = _RED_BARE_AT_RE.sub(_redact_red_bare_at_cb, out)
        changed = True
    if changed:
        low = out.lower()
        changed = False
    if ":" in out and any(m in low for m in _HDR_MARKERS):
        out = _redact_headers(out)
        changed = True
    if (
        ("%3a" in low or "%253a" in low or "\\u003a" in low)
        and any(m in low for m in _HDR_MARKERS)
    ):
        out = _redact_enc_headers(out)
        changed = True
    if "digest" in low:
        out = _DIGEST_STANDALONE_RE.sub(lambda m: f"{m.group(1)}{REDACTED}", out)
        changed = True
    if "bearer" in low:
        out = _BEARER_RE.sub(_redact_bearer_cb, out)
        changed = True
    if "basic" in low:
        out = _BASIC_RE.sub(_redact_basic_cb, out)
        changed = True
    if (
        "?" in out or "&" in out or "%3f" in low or "%26" in low
        or "%253f" in low or "%2526" in low or "\\u003f" in low or "\\u0026" in low
    ):
        out = _QUERY_SECRET_RE.sub(
            lambda m: m.group(0) if _is_already_redacted(m.group(4)) else f"{m.group(1)}{m.group(2)}{m.group(3)}{REDACTED}",
            out,
        )
        changed = True
    if "--" in out:
        out = _CLI_FLAG_RE.sub(_redact_cli_flag_cb, out)
        if "[redacted]" in out.lower():
            out = _CLI_FLAG_RED_SMUG_RE.sub(_redact_cli_flag_red_smug_cb, out)
        changed = True
    if "-u" in out:
        out = _redact_short_u(out)
        changed = True
    if changed:
        low = out.lower()
    if (
        ":" in out or "=" in out or "%3a" in low or "%3d" in low
        or "%253" in low or "\\u003" in low
    ) and any(m in low for m in _KV_MARKERS):
        out = _KV_RE.sub(_redact_kv_cb, out)
        low = out.lower()
    if "[redacted]" in low:
        out = _redact_red_smug(out)
        low = out.lower()
    if "pass" in low:
        out = _PROSE_PW_RE.sub(_redact_prose_pw_cb, out)
    if "\n" in out or "\t" in out or "\u2028" in out or "\u2029" in out:
        out = _LINE_BREAK_WS_RE.sub(" ", out)
    return out


# Allowed keys per table. Anything else is an error: a typo (`mutate`, `offline-window`) must never drop a
# safety field silently.
KEYS = {
    "top level": {"schema", "project", "repo", "runbook", "lessons", "hold", "run", "quiet", "approvals", "order",
                  "hosts", "checks"},
    "[hold]": {"auto_lift", "conditions"},
    "hold.conditions": {"id", "describe"},
    "[run]": {"base"},
    "[quiet]": {"max_age_minutes", "listing", "pass_line", "override_line", "override", "allow"},
    "quiet.allow": {"id", "hosts", "process", "parent", "unit", "conditions", "terminated_by_restart", "ruling",
                    "expires"},
    "[approvals]": {"apply", "console_confirmation", "operator_channels", "secrets"},
    "[order]": {"exception", "ruling"},
    "hosts": {"name", "platform", "role", "order", "access", "service_account", "data_root", "run_base",
              "install_paths", "rollback_copy", "readiness", "quiet_override", "service", "kill_mode", "skip",
              "offline_window", "offline_recovery"},
    "readiness": {"kind", "run", "log", "log_pattern", "timeout_s", "poll_s", "warn_s", "fail_on_restart",
                  "capture", "rollback_capture", "rollback_run"},
    "checks": {"id", "phase", "hosts", "platforms", "run", "describe", "on_fail", "mutates", "offline_only",
               "approval"},
}


class Report:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []

    def error(self, message: str) -> None:
        self.errors.append(sanitize_diagnostic(message))

    def warn(self, message: str) -> None:
        self.warnings.append(sanitize_diagnostic(message))


def _check_toml_structure(data: Any) -> str | None:
    """Validate root type, string keys, finite floats, nesting depth, and node count iteratively."""
    if not isinstance(data, dict):
        return "root document must be a table"
    stack: list[tuple[Any, int]] = [(data, 0)]
    nodes = 0
    while stack:
        value, depth = stack.pop()
        nodes += 1
        if nodes > MAX_TOML_NODES:
            return f"document exceeds {MAX_TOML_NODES} nodes"
        if depth > MAX_TOML_DEPTH:
            return f"document nesting exceeds depth {MAX_TOML_DEPTH}"
        if isinstance(value, float) and not math.isfinite(value):
            return "non-finite float (NaN/Infinity) is not allowed"
        if isinstance(value, dict):
            for key, sub in value.items():
                if not isinstance(key, str):
                    return "table keys must be strings"
                if "\x00" in key:
                    return "table keys must not contain NUL bytes"
                stack.append((sub, depth + 1))
        elif isinstance(value, list):
            for sub in value:
                stack.append((sub, depth + 1))
    return None


def _strings(value: Any) -> list[str]:
    """Every string in a parsed TOML value (iterative, bounded), table keys included."""
    found: list[str] = []
    stack: list[tuple[Any, int]] = [(value, 0)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > MAX_TOML_NODES or depth > MAX_TOML_DEPTH:
            break
        if isinstance(current, str):
            found.append(current)
        elif isinstance(current, dict):
            for key, sub in current.items():
                if isinstance(key, str):
                    found.append(key)
                stack.append((sub, depth + 1))
        elif isinstance(current, list):
            for sub in current:
                stack.append((sub, depth + 1))
    return found


def credential_tables(data: dict[str, Any]) -> list[str]:
    """Top-level tables holding a credential-shaped key or value; nothing below the table is named."""
    found = []
    for key, value in data.items():
        if not isinstance(key, str):
            continue
        if any(shape.search(text) for text in (key, *_strings(value)) for shape in SECRET_SHAPES):
            found.append(key if key in KEYS["top level"] else "an unknown top-level key")
    return found


def _known_keys(table: dict[str, Any], kind: str, where: str, report: Report) -> None:
    allowed = KEYS[kind]
    for key in table:
        if key not in allowed:
            close = difflib.get_close_matches(key, sorted(allowed), n=1)
            hint = f" (did you mean `{close[0]}`?)" if close else ""
            shown = key if len(key) <= MAX_UNKNOWN_KEY_DISPLAY else f"{key[:MAX_UNKNOWN_KEY_DISPLAY]}..."
            report.error(f"{where}: unknown key `{shown}`{hint}; a typo must not drop a safety field")


def _text(table: dict[str, Any], key: str, where: str, report: Report, *, required: bool = True) -> str | None:
    value = table.get(key)
    if value is None:
        if required:
            report.error(f"{where}: missing `{key}`")
        return None
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        report.error(f"{where}: `{key}` must be a non-empty string")
        return None
    return value


def _choice(table: dict[str, Any], key: str, choices: tuple[str, ...], where: str, report: Report,
            default: Any = None) -> Any:
    value = table.get(key, default)
    if value not in choices:
        report.error(f"{where}: `{key}` must be one of {', '.join(choices)}")
        return None
    return value


def _string_list(table: dict[str, Any], key: str, where: str, report: Report) -> list[str]:
    value = table.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, str) and item and "\x00" not in item for item in value):
        report.error(f"{where}: `{key}` must be a list of non-empty strings")
        return []
    return value


def _int(table: dict[str, Any], key: str, low: int, high: int) -> int | None:
    value = table.get(key)
    if isinstance(value, int) and not isinstance(value, bool) and low <= value <= high:
        return value
    return None


SPLIT_AGAIN = re.compile(r"[\s;|&()<>]")
QUOTES = "`{}'\""


def _command_words_bounded(command: str, depth: int, budget: list[int]) -> list[str] | None:
    if "\x00" in command or len(command) > MAX_COMMAND_CHARS:
        return None
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    try:
        tokens = list(lexer)
    except ValueError:
        return None
    if len(tokens) > budget[0]:
        return None
    words: list[str] = []
    for token in tokens:
        if budget[0] <= 0:
            return None
        if depth < 4 and SPLIT_AGAIN.search(token):
            # A quoted argument (`sh -c '...'`, `python3 -c '...'`): split it again; code that is not shell
            # syntax falls back to a plain split on separators.
            inner = _command_words_bounded(token, depth + 1, budget)
            if inner is None:
                if "\x00" in token or len(token) > MAX_COMMAND_CHARS:
                    return None
                inner = [part.strip(QUOTES) for part in SPLIT_AGAIN.split(token) if part.strip(QUOTES)]
                if len(inner) > budget[0]:
                    return None
                budget[0] -= len(inner)
            words.extend(inner)
        elif token.strip(QUOTES):
            words.append(token.strip(QUOTES))
            budget[0] -= 1
    return words


def command_words(command: str, depth: int = 0) -> list[str] | None:
    """Shell-style tokens of `command`, quoted arguments (`sh -c '...'`, `python3 -c '...'`) split again.

    None when it does not parse or exceeds size/token bounds. Used only to refuse known-bad words; it never
    runs anything.
    """
    return _command_words_bounded(command, depth, [MAX_COMMAND_TOKENS])


# A readiness wait is the service's own publication, never "something listens" or "time passed".
NOT_READY_WORDS = {"sleep", "gsleep", "usleep", "socat", "ss", "lsof", "netstat", "curl", "wget", "telnet", "nmap",
                   "fuser", "ping", "ping6", "fping", "http", "https", "xh", "httpie", "wscat", "websocat"}
NET_TOOL = re.compile(r"\A(?:nc|ncat|netcat)(?:\.\w+)*\Z")  # nc, ncat, nc.openbsd, netcat.traditional
NOT_READY_TEXT = re.compile(
    r"/dev/(?:tcp|udp)/|\b(?:time|asyncio)\.sleep\b|\b(?:import|from)\s+(?:socket|requests|httpx|urllib|http)\b|"
    r"\bsocket\.(?:socket|create_connection|connect|getaddrinfo)\b|\bcreate_connection\b|\bsetTimeout\b|"
    r"\burllib\b|\bhttp\.client\b|\brequests\.(?:get|post|head|put|request|Session)\b|\bhttpx\.|"
    r"\b__import__\b|\bnet\.(?:connect|createConnection|Socket)\b|\brequire\(\s*['\"](?:net|http|https)['\"]|"
    r"\bfetch\(|\bTCPSocket\b|IO::Socket\b|Net::HTTP\b|\s-r\s*socket\b|\bread\s+-t\b|"
    r"\btail\s+-[A-EG-Za-eg-z0-9_]*f\w*\s+/dev/(?:null|zero)")
# A bare `<name>` in a `run` is a placeholder to a reader and a redirection to a shell: it would read stdin from a
# file `name` and redirect to a path at the filesystem root. Write an environment variable such as "$KIT" instead.
PLACEHOLDER = re.compile(r"<[A-Za-z][A-Za-z0-9_.-]*>")


def not_ready_reason(command: str) -> str | None:
    words = command_words(command)
    if words is None:
        return "does not parse as a command"
    names = [Path(word).name for word in words]
    if NOT_READY_TEXT.search(command) or any(name in NOT_READY_WORDS or NET_TOOL.match(name) for name in names):
        return "must be the service's own ready signal, not a port probe, HTTP poke or sleep"
    return None


def placeholder_reason(command: str) -> str | None:
    if PLACEHOLDER.search(command):
        return ("holds a `<placeholder>`, which a shell reads as a redirection; write an environment variable "
                'such as "$KIT" and document it in the file header')
    return None


BARE_VAR = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")


def _norm_target(path: str) -> str:
    """Normalize lexical path aliases (e.g. `$RUN/./a`, `${RUN}/a`, `$RUN/x/../a`) for equality checks."""
    return posixpath.normpath(BARE_VAR.sub(r"${\1}", path))


def redirect_target(words: list[str]) -> str | None:
    """The file the last `> FILE` (or `>> FILE`) of a tokenized command writes, if any."""
    for index in range(len(words) - 2, -1, -1):
        if words[index] in (">", ">>"):
            return words[index + 1]
    return None


def check_hold(data: dict[str, Any], report: Report) -> None:
    hold = data.get("hold")
    if not isinstance(hold, dict):
        report.error("[hold]: missing; a rollout starts on hold and lists its lift conditions")
        return
    _known_keys(hold, "[hold]", "[hold]", report)
    if not isinstance(hold.get("auto_lift"), bool):
        report.error("[hold]: `auto_lift` must be true or false")
    conditions = hold.get("conditions")
    if not isinstance(conditions, list) or not conditions:
        report.error("[hold]: `conditions` must list at least one lift condition")
        return
    seen = set()
    for index, condition in enumerate(conditions):
        where = f"hold.conditions[{index}]"
        if not isinstance(condition, dict):
            report.error(f"{where}: must be a table")
            continue
        _known_keys(condition, "hold.conditions", where, report)
        ident = _text(condition, "id", where, report)
        _text(condition, "describe", where, report)
        if ident is not None:
            if ident in seen:
                report.error(f"{where}: duplicate id {ident!r}")
            seen.add(ident)


def check_quiet(data: dict[str, Any], report: Report) -> None:
    quiet = data.get("quiet")
    if not isinstance(quiet, dict):
        report.error("[quiet]: missing; every host needs an ade-tell-all-local quiet gate")
        return
    _known_keys(quiet, "[quiet]", "[quiet]", report)
    if _int(quiet, "max_age_minutes", 1, 60) is None:
        report.error("[quiet]: `max_age_minutes` must be an integer from 1 to 60 (the receipt's time budget)")
    listing = _string_list(quiet, "listing", "[quiet]", report)
    words = [word for item in listing for word in item.split()]
    if not listing:
        report.error("[quiet]: `listing` must give the agent-listing argv the gate uses")
    elif any(Path(word).name == "paseo" for word in words) and "--background" not in words:
        report.error("[quiet]: a `paseo ls` listing must pass --background, or background agents are missed")
    pass_line = _text(quiet, "pass_line", "[quiet]", report)
    override_line = _text(quiet, "override_line", "[quiet]", report)
    if pass_line and override_line and pass_line in override_line:
        report.error("[quiet]: `override_line` must not contain `pass_line`; an override is never a pass")
    _choice(quiet, "override", OVERRIDES, "[quiet]", report)
    check_quiet_allow(quiet, report)


ALLOW_FIELDS = ("id", "process", "parent", "unit", "ruling")
# Glob and regular-expression syntax. A gate compares every allow field with `==`; this keeps a field from
# reading as a pattern to a gate author who reaches for fnmatch or re.
PATTERN_CHARS = set("*?[]\\^$|+(){}")


def check_quiet_allow(quiet: dict[str, Any], report: Report) -> None:
    """`[[quiet.allow]]`: narrow, per-project exceptions to the quiet gate, each backed by an operator ruling.

    Every field is an exact match: named hosts (never a platform or a wildcard), the exact process command,
    the exact parent in its chain, the service unit whose restart terminates it, and the conditions that must
    all hold. Anything that does not match every field still stops the host.
    """
    allows = quiet.get("allow", [])
    if not isinstance(allows, list):
        report.error("[quiet]: `allow` must be an array of tables ([[quiet.allow]])")
        return
    seen = set()
    for index, allow in enumerate(allows):
        where = f"quiet.allow[{index}]"
        if not isinstance(allow, dict):
            report.error(f"{where}: must be a table")
            continue
        if "platforms" in allow:
            report.error(f"{where}: name exact `hosts`; a platform-wide allow is a blanket exemption")
        _known_keys({k: v for k, v in allow.items() if k != "platforms"}, "quiet.allow", where, report)
        values = {key: _text(allow, key, where, report) for key in ALLOW_FIELDS}
        if values["id"] is not None and values["id"] in seen:
            report.error(f"{where}: duplicate id")
        seen.add(values["id"])
        hosts = _string_list(allow, "hosts", where, report)
        conditions = _string_list(allow, "conditions", where, report)
        if not hosts:
            report.error(f"{where}: `hosts` must name each host the ruling covers")
        if not conditions:
            report.error(f"{where}: `conditions` must list what must hold (for example idle, no agent id)")
        if allow.get("terminated_by_restart") is not True:
            report.error(f"{where}: `terminated_by_restart = true` is required; the ruling covers killing it")
        expires = allow.get("expires")
        if expires is not None and not isinstance(expires, datetime.date):
            report.error(f"{where}: `expires` must be a TOML date (for example 2027-01-31)")
        exact = [values[key] for key in ("process", "parent", "unit") if values[key]]
        for value in [*exact, *hosts, *conditions]:
            if PATTERN_CHARS & set(value) or value.strip().lower() in {"any", "all"}:
                report.error(f"{where}: wildcards and patterns are not allowed; every field is an exact match")
                break


def operator_message_used(data: dict[str, Any]) -> bool:
    quiet = data.get("quiet") if isinstance(data.get("quiet"), dict) else {}
    approvals = data.get("approvals") if isinstance(data.get("approvals"), dict) else {}
    hosts = [h for h in data.get("hosts", []) if isinstance(h, dict)] if isinstance(data.get("hosts"), list) else []
    checks = ([c for c in data.get("checks", []) if isinstance(c, dict)]
              if isinstance(data.get("checks"), list) else [])
    values = [quiet.get("override"), approvals.get("apply"), *(h.get("quiet_override") for h in hosts),
              *(c.get("approval") for c in checks)]
    return "operator-message" in values


def check_approvals(data: dict[str, Any], report: Report) -> str | None:
    approvals = data.get("approvals")
    if not isinstance(approvals, dict):
        report.error("[approvals]: missing")
        return None
    _known_keys(approvals, "[approvals]", "[approvals]", report)
    _choice(approvals, "apply", APPROVALS, "[approvals]", report)
    console = _choice(approvals, "console_confirmation", CONSOLE, "[approvals]", report)
    for key in _string_list(approvals, "secrets", "[approvals]", report):
        if not KEY_NAME.match(key):
            report.error("[approvals]: `secrets` lists sudo-secretspec key names only (UPPER_SNAKE_CASE)")
            break
    channels = _string_list(approvals, "operator_channels", "[approvals]", report)
    for channel in channels:
        if channel not in OPERATOR_CHANNELS:
            hint = ("; a Hermes/Telegram message is a notification only, since the lead can read it only through "
                    "the Hermes peer" if channel == "operator-hermes" else "")
            report.error(f"[approvals]: `operator_channels` takes only {', '.join(OPERATOR_CHANNELS)}; a peer "
                         f"agent's message never authenticates the operator{hint}")
            break
    if operator_message_used(data) and not channels:
        report.error("[approvals]: `operator-message` is used, so `operator_channels` must name the "
                     f"operator-authenticated channels it accepts ({', '.join(OPERATOR_CHANNELS)})")
    return console


def check_hosts(data: dict[str, Any], report: Report, console: str | None) -> list[dict[str, Any]]:
    hosts = data.get("hosts")
    if not isinstance(hosts, list) or not hosts:
        report.error("[[hosts]]: at least one host is required")
        return []
    valid, names, orders = [], set(), set()
    for index, host in enumerate(hosts):
        where = f"hosts[{index}]"
        if not isinstance(host, dict):
            report.error(f"{where}: must be a table")
            continue
        name = _text(host, "name", where, report)
        where = f"host {name!r}" if name else where
        _known_keys(host, "hosts", where, report)
        _text(host, "platform", where, report)
        role = _choice(host, "role", ROLES, where, report)
        order = host.get("order")
        if not isinstance(order, int) or isinstance(order, bool):
            report.error(f"{where}: `order` must be an integer")
            order = None
        if name is not None:
            if name in names:
                report.error(f"{where}: duplicate host name")
            names.add(name)
        if order is not None:
            if order in orders:
                report.error(f"{where}: duplicate order {order}")
            orders.add(order)
        skip = host.get("skip")
        if skip is not None and (not isinstance(skip, str) or not skip.strip() or "\x00" in skip):
            report.error(f"{where}: `skip` must be a non-empty reason")
        offline = host.get("offline_window", False)
        if not isinstance(offline, bool):
            report.error(f"{where}: `offline_window` must be true or false")
        _text(host, "run_base", where, report, required=False)
        service = _text(host, "service", where, report, required=False)
        kill_mode = _text(host, "kill_mode", where, report, required=False)
        if service and not kill_mode and not skip:
            report.error(f"{where}: `service` needs `kill_mode`; state what a restart of the unit terminates")
        if "quiet_override" in host:
            _choice(host, "quiet_override", OVERRIDES, where, report)
        if not skip:
            _text(host, "data_root", where, report)
            _text(host, "rollback_copy", where, report)
            check_readiness(host.get("readiness"), service, where, report)
            if offline:
                _text(host, "offline_recovery", where, report)
                if console == "none":
                    report.error(f"{where}: an offline window needs operator console confirmation")
            if role in CONSOLE_ROLES and console is not None and not (
                    console == "all" or (console == "offline-hosts" and offline is True)):
                report.error(f"{where}: a {role} host needs operator console confirmation: "
                             "console_confirmation = \"all\", or \"offline-hosts\" with offline_window = true")
        if name and role and order is not None:
            valid.append({"name": name, "role": role, "order": order, "skip": skip, "offline": offline is True,
                          "platform": host.get("platform"), "service": service,
                          "readiness": host.get("readiness")})
    return valid


def check_readiness(readiness: Any, service: str | None, where: str, report: Report) -> None:
    """`readiness`: how post-install and post-rollback verification knows the service is ready.

    The service's own publication, polled every `poll_s` up to `timeout_s`; never a listening port, an HTTP
    poke or a fixed sleep. Only the timeout is a failed check. A host with a `service`, and any host an apply or
    rollback check activates, needs a `command` wait with `fail_on_restart = true` and a pre-activation capture
    (`check_restart_evidence`): a log line cannot see a restart, and a wait without a capture cannot tell one that
    never happened.
    """
    if not isinstance(readiness, dict):
        report.error(f"{where}: `readiness` is required: the service's own ready signal and `timeout_s`")
        return
    here = f"{where} readiness"
    _known_keys(readiness, "readiness", here, report)
    kind = _choice(readiness, "kind", READINESS_KINDS, here, report)
    timeout = _int(readiness, "timeout_s", 1, 1800)
    if timeout is None:
        report.error(f"{here}: `timeout_s` must be an integer from 1 to 1800")
    for key, high in (("poll_s", 60), ("warn_s", 1800)):
        if key in readiness:
            value = _int(readiness, key, 1, high)
            if value is None or (timeout is not None and value >= timeout):
                report.error(f"{here}: `{key}` must be an integer from 1 to {high}, below `timeout_s`")
    restart = readiness.get("fail_on_restart", False)
    if not isinstance(restart, bool):
        report.error(f"{here}: `fail_on_restart` must be true or false")
    if kind == "command":
        run = _text(readiness, "run", here, report)
        for key in ("log", "log_pattern"):
            if key in readiness:
                report.error(f"{here}: `{key}` belongs to kind = \"log\"")
        commands = [run] if run else []
    elif kind == "log":
        log = _text(readiness, "log", here, report)
        _text(readiness, "log_pattern", here, report)
        if "run" in readiness:
            report.error(f"{here}: `run` belongs to kind = \"command\"")
        commands = [log] if log else []
    else:
        commands = []
    for command in commands:
        for reason in (not_ready_reason(command), placeholder_reason(command)):
            if reason:
                report.error(f"{here}: {reason}")
    if service and (kind != "command" or restart is not True):
        report.error(f"{here}: host has service {service!r}, so readiness needs kind = \"command\" with "
                     "fail_on_restart = true (a new supervisor identity measured against a pre-activation "
                     "capture, unchanged through the wait); a log line cannot see a later restart")
    check_restart_evidence(readiness, kind, restart is True, here, report)


EVIDENCE = (("capture", "run"), ("rollback_capture", "rollback_run"))


def check_restart_evidence(readiness: dict[str, Any], kind: Any, restart: bool, here: str, report: Report) -> None:
    """`fail_on_restart = true` is measured against a record taken just before the activation.

    A wait that learns the supervisor only when it starts passes against an old process that never restarted, or
    one that crash-looped earlier. So the hook names, for the rollout and again for each rollback, a `capture`
    command that writes the pre-activation record to a file (`> FILE`), and a wait that reads that file.
    """
    present = [key for key in ("capture", "rollback_capture", "rollback_run") if key in readiness]
    if not restart:
        if present:
            report.error(f"{here}: {', '.join(f'`{key}`' for key in present)} belong with fail_on_restart = true")
        return
    if kind != "command":
        report.error(f"{here}: fail_on_restart = true needs kind = \"command\"")
        return
    targets = []
    for capture_key, wait_key in EVIDENCE:
        capture = _text(readiness, capture_key, here, report)
        if wait_key == "run":  # already validated as the readiness command itself
            wait = readiness.get("run") if isinstance(readiness.get("run"), str) else None
        else:
            wait = _text(readiness, wait_key, here, report)
            for reason in (not_ready_reason(wait), placeholder_reason(wait)) if wait else ():
                if reason:
                    report.error(f"{here}: `{wait_key}` {reason}")
        if capture is None:
            continue
        for reason in (not_ready_reason(capture), placeholder_reason(capture)):
            if reason:
                report.error(f"{here}: `{capture_key}` {reason}")
        target = redirect_target(command_words(capture) or [])
        if target is None:
            report.error(f"{here}: `{capture_key}` must write the pre-activation record to a file (`> FILE`) "
                         "that the wait reads")
            continue
        targets.append(target)
        words = command_words(wait) if wait else None
        if words is not None and not any(word == target and (i == 0 or not words[i - 1].endswith(">"))
                                         for i, word in enumerate(words)):
            report.error(f"{here}: `{wait_key}` must read the file {target!r} that `{capture_key}` wrote "
                         "(for example `--before FILE`); a wait that does not read the capture cannot tell a "
                         "restart that never happened")
    if len(targets) == 2 and _norm_target(targets[0]) == _norm_target(targets[1]):
        report.error(f"{here}: `capture` and `rollback_capture` need separate files; a rollback must never "
                     "reuse the rollout's record")


def check_order(data: dict[str, Any], hosts: list[dict[str, Any]], report: Report) -> list[str]:
    live = sorted((h for h in hosts if not h["skip"]), key=lambda h: h["order"])
    if sum(h["role"] == "operator-mac" for h in live) > 1:
        report.error("[[hosts]]: at most one host is the operator's own Mac (role operator-mac)")
    table = data.get("order")
    exception = None
    if table is not None:
        if not isinstance(table, dict):
            report.error("[order]: must be a table")
        else:
            _known_keys(table, "[order]", "[order]", report)
            exception = _text(table, "exception", "[order]", report)
            _text(table, "ruling", "[order]", report)
            if exception and not (
                isinstance(table.get("ruling"), str) and table["ruling"].strip() and "\x00" not in table["ruling"]
            ):
                exception = None
    for before, after in zip(live[:-1], live[1:], strict=True):
        if ROLE_RANK[before["role"]] > ROLE_RANK[after["role"]]:
            message = (f"host order: {before['name']} ({before['role']}) runs before {after['name']} "
                       f"({after['role']}); remote hosts first, the operator's own Mac last")
            if exception:
                report.warn(f"{message} (allowed by [order] exception and its ruling)")
            else:
                report.error(message)
    return [h["name"] for h in live]


def _targets(check: dict[str, Any], hosts: list[dict[str, Any]], where: str, report: Report) -> list[dict[str, Any]]:
    names = check.get("hosts")
    platforms = check.get("platforms")
    if names is not None and platforms is not None:
        report.error(f"{where}: give `hosts` or `platforms`, not both")
        return []
    if names is None and platforms is None:
        report.error(f"{where}: `hosts` or `platforms` must say which hosts it covers")
        return []
    key, wanted = ("name", names) if names is not None else ("platform", platforms)
    if (
        not isinstance(wanted, list)
        or not wanted
        or not all(isinstance(item, str) and "\x00" not in item for item in wanted)
    ):
        report.error(f"{where}: `{'hosts' if key == 'name' else 'platforms'}` must be a non-empty list of strings")
        return []
    targets = [h for h in hosts if h[key] in wanted]
    for item in wanted:
        if not any(h[key] == item for h in hosts):
            report.error(f"{where}: no host has {key} {item!r}")
    return targets


SERVICE_VERBS = {"restart", "stop", "start", "kill", "reload", "bootout", "bootstrap", "kickstart", "load", "unload",
                 "try-restart", "reload-or-restart", "disable", "mask", "isolate"}
CONTAINER_VERBS = {"restart", "stop", "kill", "rm", "start", "pause", "down", "delete", "scale", "drain", "cordon"}
NETWORK_DOWN = {"down", "off", "-setairportpower", "-setnetworkserviceenabled", "-setv4off", "-setv6off"}
# (commands, a word that must come first or None, the verbs that stop, start, restart or take something down)
LIFECYCLE = (
    ({"systemctl", "launchctl", "service"}, None, SERVICE_VERBS),
    ({"paseo"}, "daemon", {"stop", "restart", "start", "kill"}),
    ({"brew"}, "services", {"start", "restart", "stop", "run", "kill", "cleanup"}),
    ({"docker", "podman", "nerdctl", "kubectl"}, None, CONTAINER_VERBS),
    ({"tailscale"}, None, {"down", "logout"}),
    ({"ifconfig", "ip", "nmcli", "networksetup", "wg-quick", "ifdown"}, None, NETWORK_DOWN),
)
KILL_WORDS = {"kill", "pkill", "killall", "reboot", "shutdown", "halt", "nixos-rebuild", "darwin-rebuild"}


def changes_lifecycle(names: list[str]) -> bool:
    """True when a tokenized command stops, starts, restarts, kills or removes something. A denylist, best effort:
    `mutates` is self-declared and the reviewer reads the rest."""
    for index, name in enumerate(names):
        later = names[index + 1:]
        if name == "rm" and any((w.startswith("-") and not w.startswith("--") and set(w[1:]) & set("rR"))
                                or w == "--recursive" for w in later):
            return True
        for commands, first, verbs in LIFECYCLE:
            if name in commands and (first is None or first in later):
                after = later if first is None else later[later.index(first) + 1:]
                if any(word in verbs for word in after):
                    return True
        if name in KILL_WORDS or name == "quit" or name == "ifdown":
            return True
    return False


def check_run(check: dict[str, Any], phase: str | None, mutates: Any, where: str, report: Report) -> None:
    """Refuse `run` strings that are not one exact command, or that mutate from a read-only phase."""
    run = check.get("run")
    if not isinstance(run, str) or not run.strip():
        return
    reason = placeholder_reason(run)
    if reason:
        report.error(f"{where}: `run` {reason}")
    words = command_words(run)
    if words is None:
        report.error(f"{where}: `run` does not parse as a command")
        return
    if any(word.startswith("[-") or (word.startswith("[") and word.endswith("]")) for word in words):
        report.error(f"{where}: `run` holds pseudo-syntax like `[--apply]`; write the exact command, one per check")
    applies = any("--apply" in word for word in words)
    if applies and mutates is not True:
        report.error(f"{where}: `run` passes --apply, so the check must say mutates = true with an approval")
    if applies and any(word in ("|", "|&") for word in words):
        report.error(f"{where}: `run` pipes an --apply; an apply command is never piped")
    if phase in READ_ONLY_PHASES:
        if changes_lifecycle([Path(word).name for word in words]):
            report.error(f"{where}: a {phase} check must be read-only, but `run` stops, starts, kills or quits")


def check_checks(data: dict[str, Any], hosts: list[dict[str, Any]], report: Report) -> set[str]:
    """Validate `[[checks]]`; returns the names of hosts that a mutating apply or rollback check activates."""
    checks = data.get("checks")
    activated: set[str] = set()
    if not isinstance(checks, list) or not checks:
        report.error("[[checks]]: at least one check is required")
        checks = []
    covered: dict[str, set[str]] = {h["name"]: set() for h in hosts}
    seen = set()
    for index, check in enumerate(checks):
        where = f"checks[{index}]"
        if not isinstance(check, dict):
            report.error(f"{where}: must be a table")
            continue
        ident = _text(check, "id", where, report)
        where = f"check {ident!r}" if ident else where
        _known_keys(check, "checks", where, report)
        if ident is not None:
            if ident in seen:
                report.error(f"{where}: duplicate id")
            seen.add(ident)
        phase = _choice(check, "phase", PHASES, where, report)
        _choice(check, "on_fail", ON_FAIL, where, report)
        if check.get("run") is None and check.get("describe") is None:
            report.error(f"{where}: needs `run` (a command) or `describe` (a manual step)")
        for key in ("run", "describe"):
            if key in check and (
                not isinstance(check[key], str) or not check[key].strip() or "\x00" in check[key]
            ):
                report.error(f"{where}: `{key}` must be a non-empty string")
        mutates = check.get("mutates", False)
        offline_only = check.get("offline_only", False)
        if not isinstance(mutates, bool) or not isinstance(offline_only, bool):
            report.error(f"{where}: `mutates` and `offline_only` must be true or false")
        if mutates is True:
            _choice(check, "approval", APPROVALS, where, report)
            if phase in READ_ONLY_PHASES:
                report.error(f"{where}: a {phase} check must be read-only (mutates = false)")
        elif "approval" in check:
            report.error(f"{where}: `approval` without mutates = true")
        check_run(check, phase, mutates, where, report)
        targets = _targets(check, hosts, where, report)
        if offline_only is True:
            for host in targets:
                if not host["offline"] and not host["skip"]:
                    report.error(f"{where}: offline_only, but host {host['name']!r} has no offline window")
        if phase:
            for host in targets:
                covered[host["name"]].add(phase)
                if mutates is True and phase in ("apply", "rollback"):
                    activated.add(host["name"])
    for host in hosts:
        if host["skip"]:
            continue
        missing = [phase for phase in REQUIRED_PHASES if phase not in covered[host["name"]]]
        if missing:
            report.error(f"host {host['name']!r}: no {', '.join(missing)} check; the core refuses to guess them")
    return activated


def check_activation_waits(hosts: list[dict[str, Any]], activated: set[str], report: Report) -> None:
    """A readiness wait that follows an activation (any mutating apply or rollback check) needs restart evidence.

    Without a pre-activation capture, a restart that never happened (an unchanged unit, a skipped activation,
    an old daemon that kept running) or a crash loop before the wait would pass it.
    """
    for host in hosts:
        readiness = host["readiness"]
        if host["skip"] or host["name"] not in activated or host["service"] or not isinstance(readiness, dict):
            continue  # a service host, or a missing or malformed readiness, already has its own error
        if readiness.get("kind") != "command" or readiness.get("fail_on_restart") is not True:
            report.error(f"host {host['name']!r}: an apply or rollback check activates it, so its readiness needs "
                         "kind = \"command\" with fail_on_restart = true and a pre-activation `capture`: a "
                         "restart that never happened must never pass the wait")


def validate(data: dict[str, Any]) -> tuple[Report, list[str]]:
    report = Report()
    struct_err = _check_toml_structure(data)
    if struct_err is not None:
        report.error(struct_err)
        return report, []
    leaked = credential_tables(data)
    if leaked:
        # Report only where, never what: no names, ids or order, since any of them could be the credential.
        for table in leaked:
            report.error(f"{table}: a key or value looks like a credential; a hook file names sudo-secretspec "
                         "keys only")
        return report, []
    _known_keys(data, "top level", "top level", report)
    schema = data.get("schema")
    if type(schema) is not int or schema != SCHEMA:
        report.error(f"`schema` must be {SCHEMA}")
    for key in ("project", "repo", "runbook"):
        _text(data, key, "top level", report)
    _text(data, "lessons", "top level", report, required=False)
    run = data.get("run")
    if not isinstance(run, dict):
        report.error("[run]: missing; `base` is the private directory every run is a direct child of")
    else:
        _known_keys(run, "[run]", "[run]", report)
        _text(run, "base", "[run]", report)
    check_hold(data, report)
    check_quiet(data, report)
    console = check_approvals(data, report)
    hosts = check_hosts(data, report, console)
    order = check_order(data, hosts, report)
    check_activation_waits(hosts, check_checks(data, hosts, report), report)
    quiet = data.get("quiet")
    allows = quiet.get("allow", []) if isinstance(quiet, dict) else []
    by_name = {h["name"]: h for h in hosts}
    for index, allow in enumerate(allows if isinstance(allows, list) else []):
        if not isinstance(allow, dict) or not isinstance(allow.get("hosts"), list):
            continue
        for name in allow["hosts"]:
            if not isinstance(name, str):
                continue
            if name not in by_name:
                report.error(f"quiet.allow[{index}]: no host named {name!r}")
            elif by_name[name]["service"] != allow.get("unit"):
                report.error(f"quiet.allow[{index}]: host {name!r} has no service {allow.get('unit')!r}; "
                             "an allow covers only processes a restart of that unit terminates")
    return report, order


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def _validated_home() -> Path:
    home = os.environ.get("HOME")
    if not home or not home.strip() or _has_control_chars(home):
        raise ValueError("HOME is unset or invalid")
    if not os.path.isabs(home):
        raise ValueError("HOME must be an absolute path")
    normalized = os.path.normpath(home)
    if normalized == "/":
        raise ValueError("HOME must not be /")
    return Path(normalized)


def _normalize_path_str(raw: str) -> Path:
    if not raw or not raw.strip() or _has_control_chars(raw):
        raise ValueError("path must be non-empty and free of control characters")
    if raw == "~":
        return _validated_home()
    if raw.startswith("~/"):
        return _validated_home() / raw[2:]
    if raw.startswith("~"):
        raise ValueError("named-user tilde paths are not supported")
    return Path(raw)


def _cli_path(raw: str) -> Path:
    try:
        return _normalize_path_str(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _read_bounded_fd(fd: int) -> bytes:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise OSError(errno.EINVAL, "hook path is not a regular file")
    if st.st_size > MAX_TOML_BYTES:
        raise ValueError(f"hook file exceeds {MAX_TOML_BYTES} bytes")
    chunks: list[bytes] = []
    total = 0
    while True:
        remaining = MAX_TOML_BYTES + 1 - total
        if remaining <= 0:
            raise ValueError(f"hook file exceeds {MAX_TOML_BYTES} bytes")
        data = os.read(fd, min(65_536, remaining))
        if not data:
            break
        chunks.append(data)
        total += len(data)
    if total > MAX_TOML_BYTES:
        raise ValueError(f"hook file exceeds {MAX_TOML_BYTES} bytes")
    return b"".join(chunks)


def _parse_toml_bytes(raw: bytes) -> dict[str, Any]:
    text = raw.decode("utf-8")
    data = tomllib.loads(text)
    struct_err = _check_toml_structure(data)
    if struct_err is not None:
        raise ValueError(struct_err)
    return data


def _open_file_flags() -> int:
    return (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )


def load(path: Path) -> dict[str, Any]:
    """Read and strictly parse a regular TOML hook file without following a symlink."""
    target = _normalize_path_str(str(path))
    fd = os.open(target, _open_file_flags())
    try:
        raw = _read_bounded_fd(fd)
    finally:
        os.close(fd)
    return _parse_toml_bytes(raw)


def _load_repo_hook(repo: Path) -> dict[str, Any]:
    """Open `<repo>/.ade/rollout.toml` using dir_fd with O_NOFOLLOW on `.ade` and `rollout.toml`."""
    repo_path = _normalize_path_str(str(repo))
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    nofollow_dir_flags = dir_flags | getattr(os, "O_NOFOLLOW", 0)
    repo_fd = os.open(repo_path, dir_flags)
    try:
        ade_fd = os.open(HOOK_REL.parent.name, nofollow_dir_flags, dir_fd=repo_fd)
        try:
            file_fd = os.open(HOOK_REL.name, _open_file_flags(), dir_fd=ade_fd)
            try:
                raw = _read_bounded_fd(file_fd)
            finally:
                os.close(file_fd)
        finally:
            os.close(ade_fd)
    finally:
        os.close(repo_fd)
    return _parse_toml_bytes(raw)


class _SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog}: error: {sanitize_diagnostic(message)}\n")


def main(argv: list[str] | None = None) -> int:
    try:
        parser = _SafeArgumentParser(description=next(iter((__doc__ or "").splitlines()), None))
        where = parser.add_mutually_exclusive_group()
        where.add_argument("--repo", type=_cli_path, help="project repository root (reads .ade/rollout.toml)")
        where.add_argument("--file", type=_cli_path,
                           help="an explicit hook file, e.g. a draft under skills/rollout/examples")
        parser.add_argument("--json", action="store_true")
        try:
            args = parser.parse_args(argv)
        except SystemExit as exc:
            return 2 if exc.code else 0
        errors: list[str] = []
        warnings: list[str] = []
        order: list[str] = []
        display_path = ""
        try:
            if args.file is not None:
                path = args.file
                display_path = sanitize_diagnostic(str(path))
                data = load(path)
            else:
                repo = args.repo if args.repo is not None else Path.cwd()
                path = repo / HOOK_REL
                display_path = sanitize_diagnostic(str(path))
                data = _load_repo_hook(repo)
            report, order = validate(data)
            errors, warnings = report.errors, report.warnings
            code = 0 if not errors else 1
        except FileNotFoundError:
            errors = [sanitize_diagnostic(
                f"no hook file at {display_path}; the rollout core refuses to guess project facts"
            )]
            code = 2
        except (OSError, ValueError, tomllib.TOMLDecodeError, UnicodeDecodeError, RecursionError) as exc:
            errors = [sanitize_diagnostic(f"cannot read {display_path} as TOML: {exc.__class__.__name__}")]
            code = 2
        if args.json:
            print(json.dumps({
                "file": display_path,
                "ok": code == 0,
                "errors": [sanitize_diagnostic(m) for m in errors],
                "warnings": [sanitize_diagnostic(m) for m in warnings],
                "order": [sanitize_diagnostic(h) for h in order],
            }, indent=2, allow_nan=False))
        else:
            for message in errors:
                print(f"ERROR {sanitize_diagnostic(message)}", file=sys.stderr)
            for message in warnings:
                print(f"WARN {sanitize_diagnostic(message)}", file=sys.stderr)
            if code == 0:
                print(f"OK {display_path}: host order {' -> '.join(sanitize_diagnostic(h) for h in order)}")
        return code
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130) from None
