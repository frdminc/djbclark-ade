#!/usr/bin/env python3
"""SessionStart: keep `alwaysLoad: true` on the graft entry in the project's
.mcp.json. graft's own SessionStart reconcile rewrites that entry to its stock
shape on every version upgrade (trailhq/Graft#118), which drops the flag and
puts the graft tools back behind ToolSearch. Only touches a file that already
has mcpServers.graft without the flag; silent otherwise."""
from __future__ import annotations

import errno
import io
import json
import os
import re
import secrets
import stat
import sys
import unicodedata
from collections.abc import Mapping
from typing import Any, NoReturn, TextIO

sys.dont_write_bytecode = True

MCP_FILENAME = ".mcp.json"
MAX_STDIN_BYTES = 1024 * 1024
MAX_MCP_JSON_BYTES = 4 * 1024 * 1024
MAX_JSON_DEPTH = 32
DEFAULT_FILE_MODE = 0o600
_REDACTED = "[REDACTED]"
_MAX_COMBINING_MARKS = 2
_MAX_TMP_ATTEMPTS = 16

_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

_ADDITIONAL_CONTEXT = (
    "[graft] restored alwaysLoad:true on mcpServers.graft in .mcp.json "
    "(a graft reconcile had dropped it); graft tools will load eagerly from the next session."
)


_EXTRA_IGNORABLES = frozenset((
    0x034F,  # COMBINING GRAPHEME JOINER
    0x115F,  # HANGUL CHOSEONG FILLER
    0x1160,  # HANGUL JUNGSEONG FILLER
    0x17B4,  # KHMER VOWEL INHERENT AQ
    0x17B5,  # KHMER VOWEL INHERENT AA
    0x180B,  # MONGOLIAN FREE VARIATION SELECTOR ONE
    0x180C,  # MONGOLIAN FREE VARIATION SELECTOR TWO
    0x180D,  # MONGOLIAN FREE VARIATION SELECTOR THREE
    0x180F,  # MONGOLIAN FREE VARIATION SELECTOR FOUR
    0x3164,  # HANGUL FILLER
    0xFFA0,  # HALFWIDTH HANGUL FILLER
))

_ANSI_OR_ESC_PATTERN = (
    r"\x1b\][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)"
    r"|\x9d[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)"
    r"|\x1b[PX^_][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)"
    r"|[\x90\x98\x9e\x9f][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]?"
    r"|\x9b[0-?]*[ -/]*[@-~]?"
    r"|\x1b[ -/]+[0-~]"
    r"|\x1b[0-~]"
    r"|\x1b"
)
_ANSI_OR_ESC_RE = re.compile(_ANSI_OR_ESC_PATTERN)

_RED_AT_SLASH_RE = re.compile(
    r"(?i)(\[REDACTED\])[ \t]*(?:@|%40|%2540)(?:/|%2f|%252f)+[^\s\"'`,;}\])@&?#]+"
)
_RED_SLASH_TRAIL_RE = re.compile(
    r"(?i)(\[REDACTED\])[ \t]*(?:/|%2f|%252f)+[ \t]*([^\s\"'`,;}\])@&?#]+)"
)
_DBL_SLASH_EQ_RED_RE = re.compile(
    r"(?i)(//[A-Za-z0-9._-]{0,40}=[ \t]*)\[REDACTED\](?:[ \t:-]*\[REDACTED\])*[ \t]+"
    r"(?![A-Za-z][A-Za-z0-9-]{0,40}:[ \t])[^\s\"'`,;}\])@&?#]+"
)
_FAST_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_NON_ASCII_RE = re.compile(r"[^\x00-\x7f]")

_PEM_BLOCK_RE = re.compile(
    r"(?i)-{3,}\s*BEGIN\s+(?:[A-Z0-9 ]{0,40}\s+)?"
    r"PRIVATE\s+KEY(?:\s+BLOCK)?\s*-{3,}[\s\S]*?"
    r"(?:-{3,}\s*END\s+(?:[A-Z0-9 ]{0,40}\s+)?PRIVATE\s+KEY(?:\s+BLOCK)?\s*-{3,}|$)"
)
_PPK_HEADER_RE = re.compile(
    r"(?i)PuTTY-User-Key-File-[23]\s*:[\s\S]*?"
    r"(?:Private-(?:MAC|Hash)\s*:\s*[0-9a-fA-F]+|(?=\n\s*\n)|$)"
)
_PPK_NL = r"(?:\\r\\n|\\n|\r?\n)"
_PPK_B64_LINE = _PPK_NL + r"[A-Za-z0-9+/=]{4,}(?=" + _PPK_NL + r"|$)"
_PPK_PUBLIC_LINES_RE = re.compile(
    r"(?i)Public-Lines\s*:\s*\d+(?:"
    + _PPK_B64_LINE
    + r")+(?:"
    + _PPK_NL
    + r"Private-Lines\s*:\s*\d+(?:"
    + _PPK_B64_LINE
    + r")*)*(?:"
    + _PPK_NL
    + r"Private-(?:MAC|Hash)\s*:\s*[0-9a-fA-F]+)?"
)
_PPK_PRIVATE_LINES_RE = re.compile(
    r"(?i)Private-Lines\s*:\s*\d+(?:"
    + _PPK_B64_LINE
    + r")+(?:"
    + _PPK_NL
    + r"Private-(?:MAC|Hash)\s*:\s*[0-9a-fA-F]+)?"
)
_PPK_MAC_ONLY_RE = re.compile(
    r"(?i)(Private-(?:MAC|Hash)\s*[:=]\s*(?:\\?[\"'])?)(?!\[REDACTED\](?:\s|$|[\"';,}\])\\]))[0-9a-fA-F]{8,}"
)
_ARGON2_SALT_RE = re.compile(
    r"(?i)(Argon2-Salt\s*[:=]\s*(?:\\?[\"'])?)(?!\[REDACTED\](?:\s|$|[\"';,}\])\\]))[0-9a-fA-F]{12,}"
)
_DER_PKCS8_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])MII[A-Za-z0-9+/=_-]{40,}(?:" + _PPK_NL + r"[A-Za-z0-9+/=_-]{16,})*"
)
_DER_ED25519_PKCS8_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])MC[48]CAQAw[A-Za-z0-9+/=_-]{40,}")

_EQ_DBL_SLASH_SINGLE_RED_RE = re.compile(
    r"(?i)(=[ \t]*//)[ \t]*\[REDACTED\][ \t]+(?!\[REDACTED\])(?![A-Za-z][A-Za-z0-9-]{0,40}:[ \t])[^\s\"'`,;}\])@&?#]+"
)

_SLASH_ENC = r"(?:/|%2[fF]|%252[fF])"
_WEBHOOK_SLACK_RE = re.compile(
    r"(?i)(hooks\.(?:slack\.com|slack-gov\.com|govslack\.com)"
    + _SLASH_ENC
    + r"(?:services|workflows|triggers)"
    + _SLASH_ENC
    + r")(?!\[REDACTED\](?:$|[\s\"',;}\])]))[A-Za-z0-9/_%-]+"
)
_WEBHOOK_DISCORD_RE = re.compile(
    r"(?i)((?:(?:canary|ptb)\.)?discord(?:app)?\.com"
    + _SLASH_ENC
    + r"api"
    + _SLASH_ENC
    + r"(?:v\d+"
    + _SLASH_ENC
    + r")?webhooks"
    + _SLASH_ENC
    + r")(?!\[REDACTED\](?:$|[\s\"',;}\])]))[0-9]{1,22}"
    + _SLASH_ENC
    + r"[A-Za-z0-9_./%-]*[A-Za-z0-9_%-]"
)
_WEBHOOK_TEAMS_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9.-])((?:[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,5}\.webhook\.office\.com"
    + _SLASH_ENC
    + r"webhookb2|outlook\.office(?:365)?\.com"
    + _SLASH_ENC
    + r"webhook|hooks\.zapier\.com"
    + _SLASH_ENC
    + r"hooks"
    + _SLASH_ENC
    + r"catch)"
    + _SLASH_ENC
    + r")(?!\[REDACTED\](?:$|[\s\"',;}\])]))[^\s\"',;}\])]*[^\s\"',;}\]).]"
)
_WEBHOOK_TELEGRAM_RE = re.compile(
    r"(?i)(api\.telegram\.org"
    + _SLASH_ENC
    + r"bot)(?!\[REDACTED\](?:$|[\s\"',;}\])]))[0-9]+(?::|%3[aA]|%253[aA])[A-Za-z0-9_-]+"
)

_SCHEME_URI_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])"
    r"([A-Za-z][A-Za-z0-9+.-]{1,15}(?::|%3[aA]|%253[aA])(?://|%2[fF]%2[fF]|%252[fF]%252[fF]))"
    r"([^\s\"'`,;}\])]+)"
)
_SCHEMELESS_URI_RE = re.compile(
    r"(?<![A-Za-z0-9+.:/-])(//|%2[fF]%2[fF]|%252[fF]%252[fF])([^\s\"'`,;}\])]+)"
)
_HAS_ENC_SCHEME_RE = re.compile(
    r"(?i)^[A-Za-z][A-Za-z0-9+.-]{1,15}(?:%3a|%253a)(?:%2f%2f|%252f%252f)"
)
_HTTP_HDR_BOUNDARY_RE = re.compile(r"[ \t]+[A-Za-z][A-Za-z0-9-]{0,40}:[ \t]")
_PCT_SLASH_RE = re.compile(r"%2[fF]|%252[fF]")
_PCT_SPECIAL_RE = re.compile(r"%(?:25)?(?:2[fF]|3[aA]|40)")
_HOST_PORT_RE = re.compile(r"^[A-Za-z0-9.-]+(?::[0-9]{1,5})?$")
_CLEAN_EMAIL_RE = re.compile(r"^[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_EMAIL_HEADER_PREFIXES = frozenset((
    "mailto", "from", "to", "cc", "bcc", "reply-to", "email", "author", "contact",
))
_SEP_EQ = r"(?:=|%3[dD]|%253[dD])"
_SEP_COLON = r"(?::|%3[aA]|%253[aA])"
_SEP_SPACE = r"(?:[ \t]|%20|%2520)"
_STD_AUTH_SCHEME_RE = re.compile(
    r"(?i)^((?:bearer|basic|digest|token|bot|apikey|ntlm|negotiate|oauth|aws4-hmac-sha256)"
    + _SEP_SPACE
    + r"+)"
)
_ENC_AMP_RE = re.compile(r"(?i)%2526|%26")

_COOKIE_HDR_IN_QUOTES_RE = re.compile(
    r"(?i)([\"'])((?:set-)?cookie[ \t]*"
    + _SEP_COLON
    + _SEP_SPACE
    + r"*)([^\"'\r\n]+)\1"
)
_COOKIE_HDR_QUOTED_RE = re.compile(
    r"(?i)((?:\\?[\"'])(?:set-)?cookie(?:\\?[\"'])\s*"
    + _SEP_COLON
    + r"\s*)(\\\"(?:[^\"\\]|\\(?!\"))*\\\"|\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*')"
)
_COOKIE_HDR_LINE_RE = re.compile(
    r"(?im)((?:(?<![A-Za-z0-9_-])|(?<=%26)|(?<=%2526)|(?<=%3[fF])|(?<=%253[fF])|(?<=%20)|(?<=%2520))(?:set-)?cookie[ \t]*"
    + _SEP_COLON
    + _SEP_SPACE
    + r"*)([^\r\n]+)"
)
_AUTH_HDR_IN_QUOTES_RE = re.compile(
    r"(?i)([\"'])((?:proxy-)?authorization[ \t]*"
    + _SEP_COLON
    + _SEP_SPACE
    + r"*)([^\"'\r\n]+)\1"
)
_AUTH_HDR_QUOTED_RE = re.compile(
    r"(?i)((?:\\?[\"'])(?:proxy-)?authorization(?:\\?[\"'])\s*"
    + _SEP_COLON
    + r"\s*)(\\\"(?:[^\"\\]|\\(?!\"))*\\\"|\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*')"
)
_AUTH_HDR_LINE_RE = re.compile(
    r"(?im)((?:(?<![A-Za-z0-9_-])|(?<=%26)|(?<=%2526)|(?<=%3[fF])|(?<=%253[fF])|(?<=%20)|(?<=%2520))(?:proxy-)?authorization[ \t]*"
    + _SEP_COLON
    + _SEP_SPACE
    + r"*)([^\r\n;}]+)"
)
_DIGEST_KV_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(digest"
    + _SEP_SPACE
    + r"+)(?=[^\r\n]{0,200}(?:nonce|response|realm|username|opaque)"
    + _SEP_EQ
    + r")(?:[a-z_]+(?:\s*"
    + _SEP_EQ
    + r"\s*(?:\"(?:\\.|[^\"\\])*\"|[^,\s;}\r\n]+))(?:\s*,\s*)?)+"
)
_TOK_VAL_BODY = r"(?:\[REDACTED\]|[^\s\"'`,;}\])\[\]])+"
_BASIC_STANDALONE_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(basic"
    + _SEP_SPACE
    + r"+)("
    + _TOK_VAL_BODY
    + r")"
)
_BEARER_STANDALONE_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(bearer"
    + _SEP_SPACE
    + r"+)("
    + _TOK_VAL_BODY
    + r")"
)
_SCHEME_ASSIGN_PREFIX_RE = re.compile(r"(?i)(?:type|scheme|mode|auth|format)[ \t]*[:=][ \t]*[\"']?$")
_PROSE_WORDS = frozenset((
    "a", "an", "and", "at", "auth", "authentication", "authorization", "be", "by",
    "can", "credential", "credentials", "empty", "expected", "expired", "failed",
    "flow", "for", "format", "found", "from", "header", "headers", "if", "in",
    "invalid", "is", "key", "may", "missing", "mode", "must", "not", "of", "on",
    "only", "or", "prefix", "present", "required", "scheme", "should", "string",
    "the", "to", "token", "tokens", "type", "used", "uses", "valid", "value",
    "was", "with", "without",
))
_STATUS_WORDS = frozenset((
    "absent", "denied", "empty", "expired", "false", "invalid", "missing", "none",
    "null", "ok", "omitted", "present", "redacted", "required", "true",
    "unavailable", "unset", "valid",
))
_JSON_LITERALS = frozenset(("true", "false", "null", _REDACTED.lower()))
_SAFE_AFTER_RED_WORDS = (
    _PROSE_WORDS
    | _STATUS_WORDS
    | _JSON_LITERALS
    | frozenset((
        "next", "done", "now", "here", "after", "before", "when", "then",
        "also", "still", "again", "see", "via", "use", "using", "retry",
        "error", "err", "info", "warn", "debug", "msg", "status", "code",
        "line", "file", "path", "host", "port", "user", "name", "http",
        "https", "curl", "wget", "git", "set", "changed", "updated", "reset",
    ))
)
_PROSE_AUTH_PW_RE = re.compile(
    r"(?i)\b((?:password|passwd|passphrase|pwd|pw)"
    r"[ \t]+(?:is|was|with|using|set[ \t]+to)[ \t]+"
    r"|(?:authenticated?|auth(?:entication|orization)?|login|logged[ \t]+in|sign(?:ed)?[ \t]+in|using|with|bad|wrong|invalid)"
    r"[ \t]+(?:(?:with|for|using|header|failed|as)[ \t]+)?(?:(?:with|for|using|header|failed|as)[ \t]+)?"
    r"(?:password|passwd|passphrase|pwd|pw|secret|token)[ \t]+)"
    + r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|"
    + _TOK_VAL_BODY
    + r")"
)

_CLI_FLAG_SET = frozenset((
    "token", "password", "passwd", "pass", "pw", "secret", "apikey",
    "accesstoken", "authtoken", "refreshtoken", "idtoken", "bearertoken",
    "privatetoken", "githubtoken", "gitlabtoken", "bottoken", "clientsecret",
    "apisecret", "sharedsecret", "consumerkey", "consumersecret",
    "applicationkey", "applicationsecret", "accesskey", "secretkey",
    "privatekey", "signingkey", "sessiontoken", "session", "csrftoken", "jwt",
    "oauthtoken", "authorization", "auth", "bearer", "proxyuser", "basicauth",
    "user", "cookie", "setcookie",
))
_CLI_FLAG_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_-])--([A-Za-z][A-Za-z0-9-]{1,24})(?:(=)|([ \t]+))"
)
_CLI_CURL_SHORT_U_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(-u[ \t]*)"
    + r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|"
    + _TOK_VAL_BODY
    + r":"
    + r"(?:\[REDACTED\]|[^\s\"'`,;}\])\[\]])*"
    + r"|\[REDACTED\]@"
    + _TOK_VAL_BODY
    + r")"
)
_CLI_CURL_CTX_U_RE = re.compile(
    r"(?i)\b((?:curl|wget|http|https)\b[^|;&\r\n]{0,200}[ \t]-[A-Za-z]{0,12}u[ \t]*)"
    + r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|"
    + _TOK_VAL_BODY
    + r")"
)
_CLI_SHORT_B_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(-b\s+)"
    + r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|"
    + _TOK_VAL_BODY
    + r"="
    + _TOK_VAL_BODY
    + r")"
)

_SECRET_KEY_SET = frozenset((
    "password", "passwd", "passphrase", "pass", "pwd", "pw",
    "clientsecret", "apisecret", "appsecret", "applicationsecret",
    "sharedsecret", "consumersecret", "webhooksecret", "signingsecret",
    "jwtsecret", "sessionsecret", "cookiesecret", "ovhapplicationsecret",
    "secretaccesskey", "awssecretaccesskey", "secretkey", "secret",
    "apikey", "xapikey", "accesskey", "authkey",
    "applicationkey", "ovhapplicationkey", "consumerkey",
    "ovhconsumerkey", "xovhconsumer", "xovhapplication", "xovhsignature",
    "encryptionkey", "masterkey", "privatekey", "signingkey", "licensekey",
    "adminkey", "servicekey", "servicerolekey",
    "authtoken", "accesstoken", "refreshtoken", "idtoken", "bearertoken",
    "apitoken", "privatetoken", "sessiontoken", "csrftoken", "xsrftoken",
    "bottoken", "clienttoken", "oauthtoken", "personalaccesstoken",
    "githubtoken", "ghtoken", "gitlabtoken", "gltoken", "hftoken",
    "slacktoken", "discordtoken", "npmtoken", "pypitoken", "vaulttoken",
    "servicetoken", "admintoken", "deploytoken", "runnertoken", "jobtoken",
    "cijobtoken", "triggertoken", "feedtoken", "proxytoken", "webhooktoken",
    "registrytoken", "jwttoken", "ovhaccesstoken", "xauthtoken", "xaccesstoken",
    "xgitlabtoken", "xgithubtoken", "xslacksignature", "xhubsignature",
    "xhubsignature256", "awssessiontoken", "token", "jwt", "pat",
    "sig", "signature", "xamzsignature", "xgoogsignature", "xamzsecuritytoken",
    "xamzcredential", "oauthsignature", "hmac", "sas",
    "sessionid", "sid", "credentials", "credential",
))
_KV_KEY_PLAIN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?:\\?[\"'])?([A-Za-z][A-Za-z0-9_-]{1,36})(?:\\?[\"'])?[ \t]*"
    r"(?:(=)|(:))[ \t]*"
)
_KV_KEY_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_-])|(?<=%26)|(?<=%2526)|(?<=%3[fF])|(?<=%253[fF])|(?<=%20)|(?<=%2520))"
    r"(?:\\?[\"'])?([A-Za-z][A-Za-z0-9_-]{1,36})(?:\\?[\"'])?[ \t]*"
    r"(?:(=|%3[dD]|%253[dD])|(:|%3[aA]|%253[aA]))[ \t]*"
)
_KV_VAL_RE = re.compile(
    r"(\\\"(?:[^\"\\]|\\(?!\"))*\\\"|\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|"
    + _TOK_VAL_BODY
    + r")"
)
_CLI_VAL_RE = re.compile(
    r"(?!-{1,2}[A-Za-z])(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|"
    + _TOK_VAL_BODY
    + r")"
)

_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9-])(?:"
    + r"sk-(?:proj|svcacct|admin|ant|or-v1|live|test)-[A-Za-z0-9_-]{12,}"
    + r"|sk-(?!redacted\b)[A-Za-z0-9_-]{20,}"
    + r"|AI" + r"za[0-9A-Za-z_-]{20,}"
    + r"|ya29\.[0-9A-Za-z._-]{20,}"
    + r"|GOCSPX-[0-9A-Za-z_-]{20,}"
    + r"|gl(?:pat|dt|rt|cbt|ptt|ft|soat|imt|agent|ffct|oas)-[A-Za-z0-9._-]{16,}"
    + r"|hf_[A-Za-z0-9]{16,}"
    + r"|gh[pousr]_[A-Za-z0-9_]{20,}"
    + r"|github_pat_[A-Za-z0-9_]{20,}"
    + r"|(?:AKIA|ASIA|AROA|AIDA|AGPA|ANPA|ANVA|APKA)[0-9A-Z]{16}(?![A-Za-z0-9])"
    + r"|xox[abprsec]-[A-Za-z0-9-]{10,}"
    + r"|xapp-[A-Za-z0-9-]{10,}"
    + r"|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}"
    + r"|whsec_[A-Za-z0-9]{16,}"
    + r"|npm_[A-Za-z0-9]{20,}"
    + r"|pypi-[A-Za-z0-9_-]{20,}"
    + r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    + r"|do[por]_v1_[a-f0-9]{32,}"
    + r"|dapi[a-f0-9]{32}"
    + r"|ntn_[A-Za-z0-9]{20,}"
    + r"|lin_api_[A-Za-z0-9]{20,}"
    + r"|pplx-[A-Za-z0-9]{20,}"
    + r"|r8_[A-Za-z0-9]{20,}"
    + r"|gsk_[A-Za-z0-9]{20,}"
    + r"|xai-[A-Za-z0-9]{20,}"
    + r"|cf[ua]t_[A-Za-z0-9_-]{20,}"
    + r"|S[AUOPAC][A-Z2-7]{56}(?![A-Z2-7])"
    + r"|eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{3,}\.[A-Za-z0-9_-]{6,}"
    + r"|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{6,}\."
    + r")"
)
_AGE_SECRET_RE = re.compile(r"(?i)(?<![A-Za-z0-9])AGE-SECRET-KEY-[0-9A-Z]{20,}")
_STANDALONE_RED_AT_TOK_RE = re.compile(
    r"(?<![:/A-Za-z0-9])\[REDACTED\](?:@|%40|%2540)(?!localhost(?:$|[:/\s\"',;}\])]))"
    r"([A-Za-z0-9_%+=-]{4,})(?=$|[\s\"',;}\]):])",
    re.I,
)


def _find_last_at(segment: str) -> tuple[int, str]:
    """Return `(index, matched_at_token)` for the rightmost `@` / `%40` / `%2540`, or `(-1, '')`."""
    best_idx = segment.rfind("@")
    best_tok = "@" if best_idx != -1 else ""
    if "%" in segment:
        low = segment.lower()
        for token in ("%40", "%2540"):
            idx = low.rfind(token)
            if idx > best_idx:
                best_idx = idx
                best_tok = segment[idx : idx + len(token)]
    return best_idx, best_tok


def _strip_unicode_smuggling(text: str) -> str:
    """Strip invisible/bidi/control/surrogate/variation chars in O(N)."""
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    if "\x1b" in text or "\x9b" in text or "\x9d" in text or any(c in text for c in "\x90\x98\x9e\x9f"):
        text = _ANSI_OR_ESC_RE.sub("", text)
    if text.isascii():
        return _FAST_CTRL_RE.sub("", text)
    text = _FAST_CTRL_RE.sub("", text)
    out: list[str] = []
    pos = 0
    marks = 0
    for m in _NON_ASCII_RE.finditer(text):
        start = m.start()
        if start > pos:
            out.append(text[pos:start])
            marks = 0
        ch = m.group(0)
        cp = ord(ch)
        cat = unicodedata.category(ch)
        if cat in ("Zl", "Zp") or cat == "Zs":
            marks = 0
            out.append(" ")
        elif (
            cat in ("Cc", "Cf", "Co", "Cs")
            or (0xFE00 <= cp <= 0xFE0F)
            or (0xE0100 <= cp <= 0xE01EF)
            or cp in _EXTRA_IGNORABLES
        ):
            pass
        elif cat in ("Mn", "Mc", "Me"):
            marks += 1
            if marks <= _MAX_COMBINING_MARKS:
                out.append(ch)
        else:
            marks = 0
            out.append(ch)
        pos = start + 1
    if pos < len(text):
        out.append(text[pos:])
    return "".join(out)


def _redact_der_pkcs8(match: re.Match[str]) -> str:
    raw = match.group(0)
    compact = raw.replace("\\r\\n", "").replace("\\n", "").replace("\r", "").replace("\n", "")
    if len(compact) >= 80:
        return _REDACTED
    return raw


def _is_bare_token_host(host: str) -> bool:
    if not host or "." in host or host.lower() == "localhost":
        return False
    return "_" in host or len(host) >= 16


def _is_smug_char(ch: str) -> bool:
    cp = ord(ch)
    if (cp < 0x20 and ch not in ("\n", "\r", "\t")) or (0x7F <= cp <= 0x9F):
        return True
    if cp < 0x80:
        return False
    cat = unicodedata.category(ch)
    return (
        cat in ("Cf", "Co", "Cs", "Zl", "Zp", "Zs", "Mn", "Mc", "Me")
        or (0xFE00 <= cp <= 0xFE0F)
        or (0xE0100 <= cp <= 0xE01EF)
        or cp in _EXTRA_IGNORABLES
    )


def _starts_with_enc_slash(text: str, pos: int = 0) -> bool:
    if pos >= len(text):
        return False
    ch = text[pos]
    if ch == "/":
        return True
    if ch != "%":
        return False
    low = text[pos : pos + 5].lower()
    return low.startswith(("%2f", "%252f"))


def _match_enc_at(text: str, pos: int) -> int:
    if pos >= len(text):
        return 0
    if text[pos] == "@":
        return 1
    low = text[pos : pos + 5].lower()
    if low.startswith("%2540"):
        return 5
    if low.startswith("%40"):
        return 3
    return 0


def _match_enc_slash(text: str, pos: int) -> int:
    if pos >= len(text):
        return 0
    if text[pos] == "/":
        return 1
    low = text[pos : pos + 5].lower()
    if low.startswith("%252f"):
        return 5
    if low.startswith("%2f"):
        return 3
    return 0


def _strip_red_smug_trail(text: str) -> str:
    """Linear O(N) stripping of ANSI/control/invisible smuggling + trailing token after `[REDACTED]`."""
    out: list[str] = []
    out_pos = 0
    search_from = 0
    n = len(text)
    red_len = len(_REDACTED)
    delims = " \t\r\n\"'`,;})]"
    while search_from < n:
        pos = text.find(_REDACTED, search_from)
        if pos == -1:
            break
        cur = pos + red_len
        mid = cur
        saw_smug = False
        while mid < n:
            ch = text[mid]
            if ch in (" ", "\t"):
                mid += 1
                continue
            if ch in ("\x1b", "\x9b", "\x9d", "\x90", "\x98", "\x9e", "\x9f"):
                m = _ANSI_OR_ESC_RE.match(text, mid)
                if m is not None and m.end() > mid:
                    saw_smug = True
                    mid = m.end()
                    continue
            if _is_smug_char(ch):
                saw_smug = True
                mid += 1
                continue
            break
        if not saw_smug:
            search_from = cur
            continue
        end = mid
        at_len = _match_enc_at(text, end)
        if at_len:
            sl_len = _match_enc_slash(text, end + at_len)
            if sl_len:
                end += at_len + sl_len
                while end < n:
                    extra_sl = _match_enc_slash(text, end)
                    if extra_sl:
                        end += extra_sl
                    elif text[end] in (" ", "\t"):
                        end += 1
                    else:
                        break
                while end < n and text[end] not in delims and text[end] != "@":
                    end += 1
            else:
                host_end = end + at_len
                while host_end < n and text[host_end] not in delims and text[host_end] not in "/@?":
                    host_end += 1
                host_seg = text[end + at_len : host_end]
                if host_seg and "." not in host_seg and host_seg.lower() != "localhost":
                    end = host_end
        else:
            while end < n:
                sl_len = _match_enc_slash(text, end)
                if sl_len:
                    end += sl_len
                elif text[end] in (" ", "\t"):
                    end += 1
                else:
                    break
            if end < n and text[end] in ('"', "'") and mid > cur:
                q = text[end]
                if end + 1 < n and text[end + 1] not in " \t\r\n,:}]":
                    close_q = text.find(q, end + 1)
                    nl_pos = text.find("\n", end + 1)
                    if close_q != -1 and (nl_pos == -1 or close_q < nl_pos):
                        end = close_q + 1
            else:
                tok_start = end
                while end < n and text[end] not in delims and text[end] != "@":
                    end += 1
                if end == tok_start:
                    end = mid
        out.append(text[out_pos:cur])
        out_pos = end
        search_from = end
    if out_pos == 0:
        return text
    if out_pos < n:
        out.append(text[out_pos:])
    return "".join(out)


def _redact_red_slash_trail(match: re.Match[str]) -> str:
    start = match.start()
    text = match.string
    if start > 0 and text[start - 1] == "/" and not (start >= 2 and text[start - 2] == "/"):
        return match.group(0)
    return match.group(1)


def _redact_dbl_slash_red_runs(text: str) -> str:
    """Linear O(N) collapse of `//[REDACTED] [REDACTED] secret` (incl. `url=//`, `Bearer //`, `--bearer //`)."""
    out: list[str] = []
    out_pos = 0
    pos = 0
    n = len(text)
    red_len = len(_REDACTED)
    delims = " \t\r\n\"'`,;})]"
    while pos < n:
        sl = text.find("//", pos)
        if sl == -1:
            break
        cur = sl + 2
        while cur < n and text[cur] in (" ", "\t"):
            cur += 1
        if not text.startswith(_REDACTED, cur):
            pos = cur
            continue
        run_end = cur + red_len
        count = 1
        while run_end < n:
            scan = run_end
            while scan < n and text[scan] in (" ", "\t", ":", "/", "-"):
                scan += 1
            if scan < n and text.startswith(_REDACTED, scan):
                run_end = scan + red_len
                count += 1
            else:
                break
        if count < 2:
            pos = run_end
            continue
        sp = run_end
        while sp < n and text[sp] in (" ", "\t"):
            sp += 1
        if sp == run_end or sp >= n or text[sp] in delims or text[sp] == "@":
            pos = run_end
            continue
        # Stop before HTTP header boundaries such as ` X-Ok: 1`.
        hdr_m = _HTTP_HDR_BOUNDARY_RE.match(text, run_end)
        if hdr_m is not None:
            pos = run_end
            continue
        end = sp
        while end < n and text[end] not in delims and text[end] != "@":
            end += 1
        if end == sp:
            pos = run_end
            continue
        # Keep scanning extra space-separated secret tokens after `=` + `//` (not headers).
        pre_eq = sl
        while pre_eq > 0 and text[pre_eq - 1] not in " \t\r\n=\"'`,;({[":
            pre_eq -= 1
        eq_scan = pre_eq
        while eq_scan > 0 and text[eq_scan - 1] in (" ", "\t"):
            eq_scan -= 1
        if eq_scan > 0 and text[eq_scan - 1] == "=":
            while end < n:
                nx = end
                while nx < n and text[nx] in (" ", "\t"):
                    nx += 1
                if nx == end or nx >= n or text[nx] in delims or text[nx] == "@":
                    break
                if _HTTP_HDR_BOUNDARY_RE.match(text, end) is not None:
                    break
                tok_end = nx
                while tok_end < n and text[tok_end] not in delims and text[tok_end] != "@":
                    tok_end += 1
                if tok_end == nx:
                    break
                end = tok_end
        out.append(text[out_pos:cur])
        out.append(_REDACTED)
        out_pos = end
        pos = end
    if out_pos == 0:
        return text
    if out_pos < n:
        out.append(text[out_pos:])
    return "".join(out)


def _redact_red_sp_trail(text: str) -> str:
    """Linear O(N) redaction of secrets smuggled after `[REDACTED] ` in key/URI/auth contexts."""
    out: list[str] = []
    out_pos = 0
    search_from = 0
    n = len(text)
    red_len = len(_REDACTED)
    delims = " \t\r\n\"'`,;})]&?#"
    while search_from < n:
        pos = text.find(_REDACTED, search_from)
        if pos == -1:
            break
        cur = pos + red_len
        sp = cur
        while sp < n and text[sp] in (" ", "\t"):
            sp += 1
        if sp == cur or sp >= n or text[sp] in delims or text[sp] in ("@", "-"):
            search_from = cur
            continue
        # Determine whether `[REDACTED]` sits in a credential context (`=`, `:`, `//`, `Bearer `, `Basic `, `[REDACTED] `).
        pre_end = pos
        while pre_end > 0 and text[pre_end - 1] in (" ", "\t"):
            pre_end -= 1
        is_dbl_slash = pre_end >= 2 and text[pre_end - 2 : pre_end] == "//"
        is_kv = pre_end > 0 and text[pre_end - 1] in ("=", ":")
        is_red_prev = pre_end >= red_len and text[pre_end - red_len : pre_end] == _REDACTED
        is_auth_prev = False
        for scheme_w in ("bearer", "basic"):
            w_len = len(scheme_w)
            if pre_end >= w_len and text[pre_end - w_len : pre_end].lower() == scheme_w:
                b_idx = pre_end - w_len - 1
                if b_idx < 0 or (not text[b_idx].isalnum() and text[b_idx] not in ("_", "-")):
                    is_auth_prev = True
                    break
        if not (is_dbl_slash or is_kv or is_red_prev or is_auth_prev):
            search_from = cur
            continue
        if text.startswith(_REDACTED, sp):
            search_from = sp
            continue
        end = sp
        while end < n and text[end] not in delims and text[end] != "@":
            end += 1
        if end == sp:
            search_from = cur
            continue
        tok = text[sp:end]
        # Preserve HTTP header boundaries (e.g. `Authorization: Bearer [REDACTED] X-Ok: 1`).
        if tok.endswith(":") and (end == n or text[end] in (" ", "\t", "\n")):
            search_from = end
            continue
        # Preserve non-secret `key=val` parameters and plain `http(s)://` URLs without userinfo.
        if "=" in tok:
            k_part = tok.split("=", 1)[0].lower().replace("-", "").replace("_", "")
            if k_part and k_part not in _SECRET_KEY_SET:
                search_from = end
                continue
        tok_low = tok.lower()
        if not is_dbl_slash and tok_low.startswith(("http://", "https://")):
            search_from = end
            continue
        if not is_dbl_slash and not is_red_prev and tok_low in _SAFE_AFTER_RED_WORDS:
            search_from = end
            continue
        out.append(text[out_pos:cur])
        out_pos = end
        search_from = end
    if out_pos == 0:
        return text
    if out_pos < n:
        out.append(text[out_pos:])
    return "".join(out)


def _redact_uri_body(prefix: str, rest: str) -> str:
    low_rest = rest.lower()
    if "@" not in rest and "%40" not in low_rest and "%2540" not in low_rest:
        return prefix + rest

    # Split query/fragment so query params remain visible for key=value redaction.
    q_idx = len(rest)
    for sep in ("?", "#"):
        idx = rest.find(sep)
        if idx != -1 and idx < q_idx:
            q_idx = idx
    auth_path = rest[:q_idx]
    tail = rest[q_idx:]

    slash_pos = auth_path.find("/")
    if slash_pos == -1:
        at_idx, at_tok = _find_last_at(auth_path)
        if at_idx == -1:
            return prefix + rest
        after = auth_path[at_idx + len(at_tok) :]
        if _starts_with_enc_slash(after):
            return prefix + _REDACTED + tail
        if _REDACTED in auth_path[:at_idx] and _is_bare_token_host(after):
            return prefix + _REDACTED + tail
        return prefix + _REDACTED + at_tok + after + tail

    before_slash = auth_path[:slash_pos]
    at_idx, at_tok = _find_last_at(before_slash)
    if at_idx != -1:
        after_at = auth_path[at_idx + len(at_tok) :]
        if _starts_with_enc_slash(after_at):
            return prefix + _REDACTED + tail
        host_part = after_at.split("/", 1)[0]
        if before_slash[:at_idx] == _REDACTED and _is_bare_token_host(host_part) and "/" not in after_at:
            return prefix + _REDACTED + tail
        return prefix + _REDACTED + at_tok + after_at + tail

    # Search forward from slash_pos for userinfo smuggled after `/` (e.g. `user:/pw@host` or `host/u:pw@h`),
    # while allowing clean `host/@user` paths (e.g. `https://medium.com/@alice/post`).
    suspicious_before = (
        before_slash == ""
        or before_slash == _REDACTED
        or "%" in before_slash
        or (":" in before_slash and not _HOST_PORT_RE.match(before_slash))
    )
    seg_start = slash_pos + 1
    while seg_start <= len(auth_path):
        next_slash = auth_path.find("/", seg_start)
        seg_end = len(auth_path) if next_slash == -1 else next_slash
        seg = auth_path[seg_start:seg_end]
        at_idx, at_tok = _find_last_at(seg)
        if at_idx != -1:
            after_at = auth_path[seg_start + at_idx + len(at_tok) :]
            if _starts_with_enc_slash(after_at):
                return prefix + _REDACTED + tail
            if not suspicious_before and at_idx == 0 and next_slash != -1 and seg_end > seg_start + len(at_tok):
                seg_start = next_slash + 1
                continue
            if not suspicious_before and at_idx == 0 and next_slash == -1 and len(seg) > len(at_tok):
                break
            return prefix + _REDACTED + at_tok + after_at + tail
        if next_slash == -1:
            break
        seg_start = next_slash + 1
    return prefix + rest


def _redact_bare_at_uris(text: str, low: str) -> str:
    delims = " \t\r\n\"'`,;})]"
    out: list[str] = []
    seen_end = 0
    n = len(text)
    red_len = len(_REDACTED)
    next_at = text.find("@", 0)
    next_40 = low.find("%40", 0)
    next_2540 = low.find("%2540", 0)
    while seen_end < n:
        if next_at != -1 and next_at < seen_end:
            next_at = text.find("@", seen_end)
        if next_40 != -1 and next_40 < seen_end:
            next_40 = low.find("%40", seen_end)
        if next_2540 != -1 and next_2540 < seen_end:
            next_2540 = low.find("%2540", seen_end)
        pos = -1
        at_tok = ""
        if next_at != -1:
            pos, at_tok = next_at, "@"
        if next_40 != -1 and (pos == -1 or next_40 < pos):
            pos, at_tok = next_40, text[next_40 : next_40 + 3]
        if next_2540 != -1 and (pos == -1 or next_2540 < pos):
            pos, at_tok = next_2540, text[next_2540 : next_2540 + 5]
        if pos == -1:
            break
        left = pos
        while left > seen_end:
            if text[left - 1] == "]" and left - seen_end >= red_len and text[left - red_len : left] == _REDACTED:
                left -= red_len
                continue
            if text[left - 1] in delims:
                break
            left -= 1
        right = pos + len(at_tok)
        while right < n and text[right] not in delims:
            right += 1
        if left > seen_end:
            out.append(text[seen_end:left])
        tok = text[left:right]
        seen_end = right
        if "://" in tok or ("%" in tok and _HAS_ENC_SCHEME_RE.match(tok)):
            out.append(tok)
            continue
        out.append(_redact_one_bare_at(tok))
    if seen_end < n:
        out.append(text[seen_end:])
    return "".join(out)


def _redact_one_bare_at(tok: str) -> str:
    if "?" in tok or "#" in tok:
        q_idx = len(tok)
        for sep in ("?", "#"):
            idx = tok.find(sep)
            if idx != -1 and idx < q_idx:
                q_idx = idx
        auth_path = tok[:q_idx]
        tail = tok[q_idx:]
    else:
        auth_path = tok
        tail = ""
    at_idx, at_tok = _find_last_at(auth_path)
    if at_idx == -1:
        return tok
    prefix = auth_path[:at_idx]
    after = auth_path[at_idx + len(at_tok) :]

    if _starts_with_enc_slash(after):
        return _REDACTED + tail

    has_pct = "%" in auth_path
    if prefix.endswith(_REDACTED):
        low_pre = prefix[: -len(_REDACTED)].lower()
        if low_pre == "":
            host_part = after.split("/", 1)[0]
            if (
                "/" not in after
                and host_part
                and host_part.lower() != "localhost"
                and "." not in host_part
                and ":" not in host_part
            ):
                return _REDACTED + tail
            return tok
        if low_pre.endswith(("//", "%2f%2f", "%252f%252f")):
            return tok

    if "@" in prefix:
        return _REDACTED + at_tok + after + tail
    if has_pct:
        low_prefix = prefix.lower()
        if "%40" in low_prefix or "%2540" in low_prefix:
            return _REDACTED + at_tok + after + tail

    if ":" in prefix:
        head, rest = prefix.split(":", 1)
        if (
            head.lower() in _EMAIL_HEADER_PREFIXES
            and ":" not in rest
            and "/" not in rest
            and "%" not in rest
            and _CLEAN_EMAIL_RE.match(rest + "@" + after)
        ):
            return tok
        return _REDACTED + at_tok + after + tail

    if has_pct:
        after_host = after[: after.find("/") if "/" in after else len(after)]
        if _PCT_SPECIAL_RE.search(prefix) or _PCT_SLASH_RE.search(after_host):
            return _REDACTED + at_tok + after + tail

    if "/" in prefix:
        if prefix.endswith("/") and ":" not in prefix and not has_pct:
            first_seg = prefix.split("/", 1)[0]
            if first_seg and "." in first_seg:
                return tok
        return _REDACTED + at_tok + after + tail

    return tok


def _redact_quoted_inner(raw_val: str) -> str:
    if raw_val.startswith('\\"') and raw_val.endswith('\\"') and len(raw_val) >= 4:
        inner = raw_val[2:-2]
        if inner == _REDACTED:
            return raw_val
        return f'\\"{_REDACTED}\\"'
    if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ("'", '"'):
        q = raw_val[0]
        inner = raw_val[1:-1]
        if inner == _REDACTED:
            return raw_val
        return f"{q}{_REDACTED}{q}"
    return _REDACTED


def _redact_quoted_auth(match: re.Match[str]) -> str:
    prefix, raw_val = match.group(1), match.group(2)
    if raw_val.startswith('\\"') and raw_val.endswith('\\"') and len(raw_val) >= 4:
        inner = raw_val[2:-2]
        q_open, q_close = '\\"', '\\"'
    elif len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ("'", '"'):
        inner = raw_val[1:-1]
        q_open = q_close = raw_val[0]
    else:
        return prefix + _REDACTED
    if inner == _REDACTED:
        return match.group(0)
    scheme_m = _STD_AUTH_SCHEME_RE.match(inner)
    if scheme_m:
        scheme = scheme_m.group(1)
        rest = inner[len(scheme) :]
        if rest == _REDACTED:
            return match.group(0)
        return f"{prefix}{q_open}{scheme}{_REDACTED}{q_close}"
    return f"{prefix}{q_open}{_REDACTED}{q_close}"


def _redact_cookie_in_quotes(match: re.Match[str]) -> str:
    quote, prefix, val = match.group(1), match.group(2), match.group(3)
    if val.strip() == _REDACTED:
        return match.group(0)
    return f"{quote}{prefix}{_REDACTED}{quote}"


def _split_hdr_tail(val: str) -> tuple[str, str]:
    """Split off a trailing flattened HTTP header (e.g. ` X-Ok: 1`) outside quotes."""
    in_dq = False
    in_sq = False
    scan = 0
    for m in _HTTP_HDR_BOUNDARY_RE.finditer(val):
        start = m.start()
        while scan < start:
            ch = val[scan]
            if ch == "\\" and (in_dq or in_sq):
                scan += 2
                continue
            if ch == '"' and not in_sq:
                in_dq = not in_dq
            elif ch == "'" and not in_dq:
                in_sq = not in_sq
            scan += 1
        if not in_dq and not in_sq:
            return val[:start], val[start:]
    return val, ""


def _redact_cookie_line(match: re.Match[str]) -> str:
    start = match.start()
    if start > 0 and match.string[start - 1] in ('"', "'"):
        return match.group(0)
    prefix, val = match.group(1), match.group(2)
    head, tail = _split_hdr_tail(val)
    if head.strip() == _REDACTED:
        return match.group(0)
    return prefix + _REDACTED + tail


def _redact_auth_in_quotes(match: re.Match[str]) -> str:
    quote, prefix, val = match.group(1), match.group(2), match.group(3)
    if val.strip() == _REDACTED:
        return match.group(0)
    scheme_m = _STD_AUTH_SCHEME_RE.match(val)
    if scheme_m:
        scheme = scheme_m.group(1)
        rest = val[len(scheme) :]
        if rest.strip() == _REDACTED:
            return match.group(0)
        return f"{quote}{prefix}{scheme}{_REDACTED}{quote}"
    return f"{quote}{prefix}{_REDACTED}{quote}"


def _redact_auth_line(match: re.Match[str]) -> str:
    start = match.start()
    if start > 0 and match.string[start - 1] in ('"', "'"):
        return match.group(0)
    prefix, val = match.group(1), match.group(2)
    head, tail = _split_hdr_tail(val)
    if head.strip() == _REDACTED:
        return match.group(0)
    scheme_m = _STD_AUTH_SCHEME_RE.match(head)
    if scheme_m:
        scheme = scheme_m.group(1)
        rest = head[len(scheme) :]
        if rest.strip() == _REDACTED:
            return match.group(0)
        return f"{prefix}{scheme}{_REDACTED}{tail}"
    return f"{prefix}{_REDACTED}{tail}"


def _redact_basic_standalone(match: re.Match[str]) -> str:
    prefix, val = match.group(1), match.group(2)
    if val == _REDACTED:
        return match.group(0)
    before = match.string[max(0, match.start() - 24) : match.start()]
    if _SCHEME_ASSIGN_PREFIX_RE.search(before):
        return match.group(0)
    if val.isalpha() and (val.islower() or val.istitle()):
        return match.group(0)
    return prefix + _REDACTED


def _redact_bearer_standalone(match: re.Match[str]) -> str:
    prefix, val = match.group(1), match.group(2)
    if val == _REDACTED:
        return match.group(0)
    before = match.string[max(0, match.start() - 24) : match.start()]
    if _SCHEME_ASSIGN_PREFIX_RE.search(before):
        return match.group(0)
    low = val.lower()
    if low in _PROSE_WORDS:
        return match.group(0)
    if val.isalpha() and (val.islower() or val.istitle()) and len(val) < 16:
        return match.group(0)
    return prefix + _REDACTED


def _redact_prose_auth_pw(match: re.Match[str]) -> str:
    prefix, raw_val = match.group(1), match.group(2)
    if raw_val.startswith(('"', "'")):
        return prefix + _redact_quoted_inner(raw_val)
    if raw_val == _REDACTED:
        return match.group(0)
    low_val = raw_val.lower()
    if low_val in _PROSE_WORDS or low_val in _STATUS_WORDS or low_val in _JSON_LITERALS:
        return match.group(0)
    return prefix + _REDACTED


def _split_trailing_dot(raw_val: str) -> tuple[str, str]:
    stripped = raw_val.rstrip(".")
    if not stripped:
        return raw_val, ""
    return stripped, raw_val[len(stripped) :]


def _redact_cli_flags(text: str) -> str:
    out: list[str] = []
    pos = 0
    for m in _CLI_FLAG_KEY_RE.finditer(text):
        if m.start() < pos:
            continue
        norm_flag = m.group(1).lower().replace("-", "")
        if norm_flag not in _CLI_FLAG_SET:
            continue
        val_m = _CLI_VAL_RE.match(text, m.end())
        if val_m is None:
            continue
        raw_val = val_m.group(1)
        if raw_val.startswith(('"', "'")):
            repl = _redact_quoted_inner(raw_val)
            if repl == raw_val:
                continue
        else:
            core, trail_dot = _split_trailing_dot(raw_val)
            if core == _REDACTED:
                continue
            repl = _REDACTED + trail_dot
        out.append(text[pos : m.end()])
        out.append(repl)
        pos = val_m.end()
    if pos == 0:
        return text
    if pos < len(text):
        out.append(text[pos:])
    return "".join(out)


def _redact_cli_short(match: re.Match[str]) -> str:
    prefix, raw_val = match.group(1), match.group(2)
    if raw_val.startswith(('"', "'")):
        return prefix + _redact_quoted_inner(raw_val)
    core, trail_dot = _split_trailing_dot(raw_val)
    if core == _REDACTED:
        return match.group(0)
    return prefix + _REDACTED + trail_dot


def _redact_kv_assignments(text: str) -> str:
    key_re = _KV_KEY_RE if "%" in text else _KV_KEY_PLAIN_RE
    out: list[str] = []
    pos = 0
    for m in key_re.finditer(text):
        if m.start() < pos:
            continue
        norm_key = m.group(1).lower().replace("-", "").replace("_", "")
        if norm_key not in _SECRET_KEY_SET:
            continue
        val_m = _KV_VAL_RE.match(text, m.end())
        if val_m is None:
            continue
        raw_val = val_m.group(1)
        if raw_val.startswith(('"', "'", '\\"')):
            repl = _redact_quoted_inner(raw_val)
            if repl == raw_val:
                continue
        else:
            if raw_val == _REDACTED or raw_val.lower() in _JSON_LITERALS:
                continue
            if m.group(2) is None and raw_val.lower() in _STATUS_WORDS:
                continue
            enc_amp = _ENC_AMP_RE.search(raw_val)
            repl = (_REDACTED + raw_val[enc_amp.start() :]) if enc_amp else _REDACTED
        out.append(text[pos : m.end()])
        out.append(repl)
        pos = val_m.end()
    if pos == 0:
        return text
    if pos < len(text):
        out.append(text[pos:])
    return "".join(out)


def _has_token_prefix_candidate(text: str, low: str) -> bool:
    for needle in (
        "sk-", "aiza", "ya29.", "gocspx-", "gl", "hf_", "gh", "github_pat_",
        "akia", "asia", "aroa", "aida", "agpa", "anpa", "anva", "apka",
        "xox", "xapp-", "rk_", "pk_", "whsec_", "npm_", "pypi-", "sg.",
        "do", "dapi", "ntn_", "lin_api_", "pplx-", "r8_", "gsk_", "xai-",
        "cfut_", "cfat_", "eyj",
    ):
        if needle in low:
            return True
    return len(text) >= 58 and any(p in text for p in ("SA", "SU", "SO", "SP", "SC"))


def sanitize_diagnostic(raw: object, limit: int | None = None) -> str:
    """Sanitize untrusted diagnostic text in linear O(N) time."""
    if raw is None:
        return ""
    text = raw if isinstance(raw, str) else str(raw)
    if not text:
        return ""

    # Pre-strip smuggling/ANSI/control runs immediately after `[REDACTED]` so trailing tokens cannot evade redaction.
    if _REDACTED in text and (not text.isascii() or "\x1b" in text or _FAST_CTRL_RE.search(text) is not None):
        text = _strip_red_smug_trail(text)
    text = _strip_unicode_smuggling(text)
    low = text.lower()

    # Multi-line / structured private keys before flattening newlines.
    if "begin" in low and "private" in low:
        text = _PEM_BLOCK_RE.sub(_REDACTED, text)
        low = text.lower()
    if "putty-user-key-file" in low:
        text = _PPK_HEADER_RE.sub(_REDACTED, text)
        low = text.lower()
    if "public-lines" in low:
        text = _PPK_PUBLIC_LINES_RE.sub(_REDACTED, text)
        low = text.lower()
    if "private-lines" in low:
        text = _PPK_PRIVATE_LINES_RE.sub(_REDACTED, text)
        low = text.lower()
    if "private-mac" in low or "private-hash" in low:
        text = _PPK_MAC_ONLY_RE.sub(r"\1" + _REDACTED, text)
    if "argon2-salt" in low:
        text = _ARGON2_SALT_RE.sub(r"\1" + _REDACTED, text)
    if "MII" in text:
        text = _DER_PKCS8_RE.sub(_redact_der_pkcs8, text)
    if "MC4CAQAw" in text or "MC8CAQAw" in text:
        text = _DER_ED25519_PKCS8_RE.sub(_REDACTED, text)

    # Redacted smuggling (`[REDACTED]@/s`, `[REDACTED]/s`, `//k=[REDACTED] s`, `//[REDACTED] [REDACTED] s`, `=[REDACTED] s`).
    if _REDACTED in text:
        if "@" in text or "%40" in low or "%2540" in low:
            text = _RED_AT_SLASH_RE.sub(r"\1", text)
        if "//" in text:
            text = _redact_dbl_slash_red_runs(text)
            if "=" in text:
                text = _DBL_SLASH_EQ_RED_RE.sub(r"\1" + _REDACTED, text)
                text = _EQ_DBL_SLASH_SINGLE_RED_RE.sub(r"\1" + _REDACTED, text)
        if "/" in text or "%2f" in low or "%252f" in low:
            text = _RED_SLASH_TRAIL_RE.sub(_redact_red_slash_trail, text)
        if " " in text or "\t" in text:
            text = _redact_red_sp_trail(text)
        low = text.lower()
    if "hooks.slack" in low or "govslack.com" in low:
        text = _WEBHOOK_SLACK_RE.sub(r"\1" + _REDACTED, text)
    if "discord" in low:
        text = _WEBHOOK_DISCORD_RE.sub(r"\1" + _REDACTED, text)
    if "webhook" in low or "hooks.zapier" in low:
        text = _WEBHOOK_TEAMS_RE.sub(r"\1" + _REDACTED, text)
    if "api.telegram.org" in low:
        text = _WEBHOOK_TELEGRAM_RE.sub(r"\1" + _REDACTED, text)

    # URIs with userinfo (scheme, schemeless //, and bare @ credentials).
    if "@" in text or "%40" in low or "%2540" in low:
        if "://" in text or "%2f%2f" in low or "%252f%252f" in low:
            text = _SCHEME_URI_RE.sub(lambda m: _redact_uri_body(m.group(1), m.group(2)), text)
            text = _SCHEMELESS_URI_RE.sub(lambda m: _redact_uri_body(m.group(1), m.group(2)), text)
            low = text.lower()
        text = _redact_bare_at_uris(text, low)
        low = text.lower()

    # Headers, auth schemes, CLI flags, prose auth passwords, and key/value (incl. env, JSON, enc1, enc2).
    if "cookie" in low:
        text = _COOKIE_HDR_QUOTED_RE.sub(lambda m: m.group(1) + _redact_quoted_inner(m.group(2)), text)
        text = _COOKIE_HDR_IN_QUOTES_RE.sub(_redact_cookie_in_quotes, text)
        text = _COOKIE_HDR_LINE_RE.sub(_redact_cookie_line, text)
        low = text.lower()
    if "authorization" in low:
        text = _AUTH_HDR_QUOTED_RE.sub(_redact_quoted_auth, text)
        text = _AUTH_HDR_IN_QUOTES_RE.sub(_redact_auth_in_quotes, text)
        text = _AUTH_HDR_LINE_RE.sub(_redact_auth_line, text)
        low = text.lower()
    if "digest" in low:
        text = _DIGEST_KV_RE.sub(r"\1" + _REDACTED, text)
    if "basic" in low:
        text = _BASIC_STANDALONE_RE.sub(_redact_basic_standalone, text)
    if "bearer" in low:
        text = _BEARER_STANDALONE_RE.sub(_redact_bearer_standalone, text)
    if "--" in text:
        text = _redact_cli_flags(text)
    if "-" in text and ("-u" in low or ("u" in low and ("curl" in low or "wget" in low or "http" in low))):
        if "-u" in low:
            text = _CLI_CURL_SHORT_U_RE.sub(_redact_cli_short, text)
        text = _CLI_CURL_CTX_U_RE.sub(_redact_cli_short, text)
    if "-b" in low:
        text = _CLI_SHORT_B_RE.sub(_redact_cli_short, text)
    if "=" in text or ":" in text or "%3d" in low or "%3a" in low or "%253d" in low or "%253a" in low:
        text = _redact_kv_assignments(text)
        low = text.lower()
    if "password" in low or "passwd" in low or "passphrase" in low or "pwd" in low or "pw " in low or "secret" in low or "token" in low:
        text = _PROSE_AUTH_PW_RE.sub(_redact_prose_auth_pw, text)
        low = text.lower()

    # Standalone token prefixes and age secret keys.
    if _has_token_prefix_candidate(text, low):
        text = _TOKEN_PREFIX_RE.sub(_REDACTED, text)
    if "age-secret-key-" in low:
        text = _AGE_SECRET_RE.sub(_REDACTED, text)
    if _REDACTED in text and ("@" in text or "%40" in low or "%2540" in low):
        text = _STANDALONE_RED_AT_TOK_RE.sub(_REDACTED, text)

    # Single-line diagnostic output.
    if "\n" in text or "\t" in text:
        text = text.replace("\n", " ").replace("\t", " ")
    if limit is not None and len(text) > max(limit, 0):
        return text[: max(limit, 0)]
    return text


_JSON_OUT_RE = re.compile(r'["{}\[\]]')
_JSON_STR_RE = re.compile(r'["\\]')


def _check_json_depth(raw_text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Raise ValueError if JSON object/array nesting exceeds `max_depth`."""
    depth = 0
    pos = 0
    n = len(raw_text)
    in_str = False
    while pos < n:
        if in_str:
            m = _JSON_STR_RE.search(raw_text, pos)
            if m is None:
                return
            if m.group(0) == "\\":
                pos = m.end() + 1
            else:
                in_str = False
                pos = m.end()
            continue
        m = _JSON_OUT_RE.search(raw_text, pos)
        if m is None:
            return
        ch = m.group(0)
        pos = m.end()
        if ch == '"':
            in_str = True
        elif ch in ("{", "["):
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting exceeds max depth {max_depth}")
        elif depth > 0:
            depth -= 1


def _reject_json_constant(val: str) -> NoReturn:
    raise ValueError(f"invalid JSON constant: {sanitize_diagnostic(val, 32)}")


def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {sanitize_diagnostic(key, 64)}")
        obj[key] = value
    return obj


def _strict_json_loads(raw_text: str) -> Any:
    _check_json_depth(raw_text)
    return json.loads(
        raw_text,
        parse_constant=_reject_json_constant,
        object_pairs_hook=_strict_object_pairs_hook,
    )


def _read_bounded_stdin(stream: Any, max_bytes: int = MAX_STDIN_BYTES) -> str | None:
    if stream is None:
        return None
    try:
        buf = getattr(stream, "buffer", None) if isinstance(stream, io.TextIOWrapper) else None
        if buf is not None:
            raw: Any = buf.read(max_bytes + 1)
        else:
            raw = stream.read(max_bytes + 1)
    except (OSError, ValueError, TypeError):
        return None
    if isinstance(raw, (bytes, bytearray, memoryview)):
        raw_bytes = bytes(raw)
        if len(raw_bytes) > max_bytes:
            return None
        try:
            return raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return None
    if isinstance(raw, str):
        if len(raw) > max_bytes:
            return None
        try:
            if len(raw.encode("utf-8")) > max_bytes:
                return None
        except UnicodeEncodeError:
            return None
        return raw
    return None


def _has_invalid_path_chars(path: str) -> bool:
    for ch in path:
        cp = ord(ch)
        if cp < 0x20 or cp == 0x7F:
            return True
        if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            return True
    return False


def _validate_root_path(raw: str, environ: Mapping[str, str], *, allow_tilde: bool = True) -> str | None:
    if not isinstance(raw, str) or not raw or not raw.strip():
        return None
    if _has_invalid_path_chars(raw):
        return None
    path = raw
    if path.startswith("~"):
        if not allow_tilde:
            return None
        if path != "~" and not path.startswith("~/"):
            return None
        home = environ.get("HOME")
        if (
            not isinstance(home, str)
            or not home
            or not home.strip()
            or _has_invalid_path_chars(home)
            or home.startswith("~")
            or not os.path.isabs(home)
        ):
            return None
        path = home if path == "~" else os.path.join(home, path[2:])
    try:
        os.fsencode(path)
    except (OSError, ValueError, UnicodeEncodeError):
        return None
    return path


def _resolve_project_root(data: dict[str, Any], environ: Mapping[str, str]) -> str | None:
    if "cwd" in data and data["cwd"] is not None:
        raw_cwd = data["cwd"]
        if not isinstance(raw_cwd, str):
            return None
        if raw_cwd != "":
            return _validate_root_path(raw_cwd, environ)

    raw_env = environ.get("CLAUDE_PROJECT_DIR")
    if raw_env is not None:
        if not isinstance(raw_env, str):
            return None
        if raw_env != "":
            return _validate_root_path(raw_env, environ)

    try:
        cwd = os.getcwd()
    except OSError:
        return None
    return _validate_root_path(cwd, environ, allow_tilde=False)


def _open_dir_pinned(root: str) -> int:
    dir_fd = os.open(root, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    try:
        if not stat.S_ISDIR(os.fstat(dir_fd).st_mode):
            os.close(dir_fd)
            raise OSError(errno.ENOTDIR, "not a directory")
    except OSError:
        try:
            os.close(dir_fd)
        except OSError:
            pass
        raise
    return dir_fd


def _read_mcp_json_at(dir_fd: int) -> tuple[dict[str, Any], int, int, int] | None:
    """Read `.mcp.json` via pinned `dir_fd`, returning `(doc, dev, ino, mode)` or `None`."""
    fd = -1
    try:
        fd = os.open(
            MCP_FILENAME,
            os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
            dir_fd=dir_fd,
        )
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_MCP_JSON_BYTES:
            return None
        orig_dev = st.st_dev
        orig_ino = st.st_ino
        orig_mode = st.st_mode & 0o777
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw_bytes = fh.read(MAX_MCP_JSON_BYTES + 1)
        if len(raw_bytes) > MAX_MCP_JSON_BYTES:
            return None
        raw_text = raw_bytes.decode("utf-8")
        doc = _strict_json_loads(raw_text)
    except (OSError, ValueError, TypeError, RecursionError, UnicodeDecodeError):
        return None
    finally:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
    if not isinstance(doc, dict):
        return None
    return doc, orig_dev, orig_ino, orig_mode


def _verify_target_unchanged(dir_fd: int, orig_dev: int, orig_ino: int) -> bool:
    try:
        st = os.stat(MCP_FILENAME, dir_fd=dir_fd, follow_symlinks=False)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_dev == orig_dev and st.st_ino == orig_ino


def _atomic_write_json_at(
    dir_fd: int,
    payload_bytes: bytes,
    orig_dev: int,
    orig_ino: int,
    mode: int | None,
) -> bool:
    if not _verify_target_unchanged(dir_fd, orig_dev, orig_ino):
        return False
    target_mode = (mode & 0o777) if mode is not None else DEFAULT_FILE_MODE
    tmp_name: str | None = None
    tmp_fd = -1
    for _ in range(_MAX_TMP_ATTEMPTS):
        candidate = f"{MCP_FILENAME}.{os.getpid()}.{secrets.token_hex(12)}.tmp"
        try:
            tmp_fd = os.open(
                candidate,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC,
                DEFAULT_FILE_MODE,
                dir_fd=dir_fd,
            )
            tmp_name = candidate
            break
        except FileExistsError:
            continue
    if tmp_fd == -1 or tmp_name is None:
        return False

    replaced = False
    try:
        with os.fdopen(tmp_fd, "wb") as fh:
            tmp_fd = -1
            fh.write(payload_bytes)
            fh.flush()
            os.fchmod(fh.fileno(), target_mode)
            os.fsync(fh.fileno())
        if not _verify_target_unchanged(dir_fd, orig_dev, orig_ino):
            return False
        os.replace(tmp_name, MCP_FILENAME, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
        return True
    finally:
        if tmp_fd != -1:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        if not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass


def _run(stdin: Any, environ: Mapping[str, str], stdout: TextIO) -> int:
    raw_stdin = _read_bounded_stdin(stdin)
    if raw_stdin is None:
        return 0
    try:
        data = _strict_json_loads(raw_stdin)
    except (ValueError, TypeError, RecursionError):
        return 0
    if not isinstance(data, dict):
        return 0

    root = _resolve_project_root(data, environ)
    if root is None:
        return 0

    try:
        dir_fd = _open_dir_pinned(root)
    except OSError:
        return 0

    try:
        loaded = _read_mcp_json_at(dir_fd)
        if loaded is None:
            return 0
        doc, orig_dev, orig_ino, orig_mode = loaded
        servers = doc.get("mcpServers")
        entry = servers.get("graft") if isinstance(servers, dict) else None
        if not isinstance(entry, dict) or entry.get("alwaysLoad") is True:
            return 0
        entry["alwaysLoad"] = True
        try:
            payload_bytes = (json.dumps(doc, indent=2, allow_nan=False) + "\n").encode("utf-8")
        except (ValueError, TypeError, RecursionError, UnicodeEncodeError):
            return 0
        if len(payload_bytes) > MAX_MCP_JSON_BYTES:
            return 0
        try:
            updated = _atomic_write_json_at(dir_fd, payload_bytes, orig_dev, orig_ino, orig_mode)
        except OSError:
            return 0
        if not updated:
            return 0
    finally:
        try:
            os.close(dir_fd)
        except OSError:
            pass

    output = json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "SessionStart",
            "additionalContext": _ADDITIONAL_CONTEXT,
        }
    }) + "\n"
    try:
        stdout.write(output)
        stdout.flush()
    except (OSError, ValueError):
        return 0
    return 0


def main(
    stdin: Any = None,
    environ: Mapping[str, str] | None = None,
    stdout: TextIO | None = None,
) -> int:
    """SessionStart hook entry point (fail-open, exit 130 on KeyboardInterrupt)."""
    in_stream = sys.stdin if stdin is None else stdin
    env = os.environ if environ is None else environ
    out_stream = sys.stdout if stdout is None else stdout
    try:
        return _run(in_stream, env, out_stream)
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, TypeError, RecursionError, UnicodeDecodeError):
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
