#!/usr/bin/env python3
"""Managed-consumer hop: retain only this consumer's credential and safe runtime env."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import json
import os
import re
import sys
from typing import NoReturn, TextIO
import unicodedata

ALLOWED_ENV: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "XDG_CONFIG_HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TMPDIR",
        "TMP",
        "TEMP",
        "ADE_NATS_URL",
        "ADE_NATS_TOKEN",
    }
)
TARGET_URL_ENV = "ADE_COORD_TARGET_URL"
NATS_URL_ENV = "ADE_NATS_URL"
NATS_TOKEN_ENV = "ADE_NATS_TOKEN"

REDACTION = "[REDACTED]"
DEFAULT_MAX_DIAG_CHARS = 512

# Terminal escape stripping (linear, disjoint prefixes before generic 2-byte / nF ESC).
_ANSI_RE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|\Z)"
    r"|(?:\x1b[PX^_]|\x90|\x98|\x9e|\x9f)[^\x1b\x9c]*(?:\x1b\\|\x9c|\Z)"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?"
    r"|\x1b(?:[ -/]+[0-~]|[@-~0-9=><\\])"
    r"|\x1b"
)

# Line-break control chars normalized to LF before multi-line secret redaction.
_LINEBREAK_RE = re.compile(r"\r\n|\r|[\x0b\x0c\x85\u2028\u2029]")

# Remaining C0/DEL/C1 controls (except \t and \n), Cf (incl. ZWSP, bidi, ALM),
# variation selectors, Unicode tags, Hangul/Mongolian fillers, and lone surrogates.
_UNICODE_CF_ZL_ZP = (
    r"\u00ad\u0600-\u0605\u061c\u06dd\u070f\u0890-\u0891\u08e2"
    r"\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f"
    r"\ufeff\ufff9-\ufffb"
    r"\U000110bd\U000110cd\U00013430-\U0001343f"
    r"\U0001bca0-\U0001bca3\U0001d173-\U0001d17a"
    r"\U000e0000-\U000e007f"
)

_CTRL_HIDDEN_RE = re.compile(
    r"[\x00-\x08\x0e-\x1f\x7f-\x84\x86-\x9f"
    + _UNICODE_CF_ZL_ZP
    + r"\u034f\u115f\u1160\u17b4\u17b5\u3164\ufe00-\ufe0f\uffa0"
    r"\ud800-\udfff\U000e0100-\U000e01ef]"
)

_INVALID_ENV_CHAR_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f" + _UNICODE_CF_ZL_ZP + r"\ud800-\udfff]"
)
_INVALID_SECRET_OR_URL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f" + _UNICODE_CF_ZL_ZP + r"\ud800-\udfff]"
)

# PEM private key blocks (raw or escaped newlines, including truncated blocks).
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----"
    r"[\s\S]*?"
    r"(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----|\Z)"
)

# PuTTY PPK (full header raw or escaped, headerless escaped Private-Lines, and MAC/Hash-only).
_PPK_SEP = r"(?:\\r\\n|\\n|\\r|\n)+"
_PPK_LINE_VAL = r"(?:\\(?![rn])|[^\n\\])*"
_PPK_B64_LINE = r"(?:[A-Za-z0-9+/=]{16,}|[A-Za-z0-9+/=]*[0-9+/=][A-Za-z0-9+/=]*)"
_PPK_FIELD = r"(?:Encryption|Comment|Public-Lines|Key-Derivation|Argon2-[A-Za-z]+)"
_PPK_TRAILER_VAL = r"(?:[A-Za-z0-9-]{1,16}:)?(?:[0-9A-Fa-f]{8,}|[A-Za-z0-9+/=]{16,})"
_PPK_FULL_RE = re.compile(
    r"(?i)PuTTY-User-Key-File-\d+:"
    + _PPK_LINE_VAL
    + r"(?:" + _PPK_SEP + _PPK_FIELD + r":" + _PPK_LINE_VAL + r")*"
    + r"(?:" + _PPK_SEP + r"Private-Lines\s*:\s*\d+(?:" + _PPK_SEP + _PPK_B64_LINE + r")+)?"
    + r"(?:" + _PPK_SEP + r"Private-(?:MAC|Hash)\s*:\s*" + _PPK_TRAILER_VAL + r")?"
)
_PPK_HEADERLESS_RE = re.compile(
    r"(?i)Private-Lines\s*:\s*\d+(?:"
    + _PPK_SEP
    + _PPK_B64_LINE
    + r")+(?:"
    + _PPK_SEP
    + r"Private-(?:MAC|Hash)\s*:\s*"
    + _PPK_TRAILER_VAL
    + r")?"
)
_PPK_MAC_ONLY_RE = re.compile(
    r"(?i)Private-(?:MAC|Hash)\s*:\s*" + _PPK_TRAILER_VAL
)

# URI authority helpers (split linearly around @ / %40 / %2540 to guarantee O(N)).
_NON_CRED_SCHEMES: frozenset[str] = frozenset({"mailto", "tel", "urn", "data", "javascript", "about"})
_HOST_PORT_PATH_RE = re.compile(
    r"^(?:localhost|\[[^\]]+\]|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})(?::\d{1,5})?/"
)
_PCT_BYTE_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_RED_SMUG_FIND_RE = re.compile(r"\[REDACTED\]")
_EMAIL_PROSE_CUES: frozenset[str] = frozenset({"contact", "email", "mailto"})
_RAW_DELIMS = frozenset(" \t\n\"'<>=,;()[]{}")
_RAW_CHAIN_BREAK = frozenset(" \t\n\"'<>,;()[]{}")
_ENC1_AT_SPLIT_RE = re.compile(r"(%40)", re.IGNORECASE)
_ENC2_AT_SPLIT_RE = re.compile(r"(%2540)", re.IGNORECASE)
_ENC1_SCHEME_RE = re.compile(r"%3a%2f%2f", re.IGNORECASE)
_ENC2_SCHEME_RE = re.compile(r"%253a%252f%252f", re.IGNORECASE)
_ENC1_DBL_SLASH_RE = re.compile(r"%2f%2f", re.IGNORECASE)
_ENC2_DBL_SLASH_RE = re.compile(r"%252f%252f", re.IGNORECASE)
_ENC_CHAIN_BREAK_RE = re.compile(
    r"\s|[\"'>,<;(){}\[\]]|%(?:25)?(?:20|0[ad]|22|27|26|3b|3c|3e)", re.IGNORECASE
)
_ENC1_DELIM_RE = re.compile(
    r"[\s\"'<>=,;(){}\[\]]|%(?:20|0[ad]|22|27|26|3b|3c|3e|3d|3f)|\+", re.IGNORECASE
)
_ENC2_DELIM_RE = re.compile(
    r"[\s\"'<>=,;(){}\[\]]|%25(?:20|0[ad]|22|27|26|3b|3c|3e|3d|3f)|\+", re.IGNORECASE
)
_ENC1_COLON_RE = re.compile(r"%3a", re.IGNORECASE)
_ENC2_COLON_RE = re.compile(r"%253a", re.IGNORECASE)
_ENC1_SLASH_RE = re.compile(r"%2f", re.IGNORECASE)
_ENC2_SLASH_RE = re.compile(r"%252f", re.IGNORECASE)
_ENC1_RED_MARKERS: tuple[str, ...] = ("[redacted]", "%5bredacted%5d")
_ENC2_RED_MARKERS: tuple[str, ...] = ("[redacted]", "%255bredacted%255d")
_ENC1_SMUG_SEPS: tuple[str, ...] = ("%3a", "%2f", "%20", "+")
_ENC2_SMUG_SEPS: tuple[str, ...] = ("%253a", "%252f", "%2520", "+")

# Webhook URLs (no leading unbounded subdomain quantifier -> strictly O(N)).
_WH_SEP = r"(?:\\?/|%2[Ff]|%252[Ff])"
_WEBHOOK_RE = re.compile(
    r"(?i)"
    r"(discord(?:app)?\.com" + _WH_SEP + r"api"
    + r"(?:" + _WH_SEP + r"v\d+)?" + _WH_SEP + r"webhooks" + _WH_SEP + r")[0-9]{1,22}" + _WH_SEP + r"[A-Za-z0-9._-]+"
    r"|(hooks\.slack(?:-gov|-edge)?\.com" + _WH_SEP
    + r"(?:services|triggers|workflows)" + _WH_SEP + r")[A-Za-z0-9_-]+" + _WH_SEP + r"[A-Za-z0-9_-]+" + _WH_SEP + r"[A-Za-z0-9_-]+"
    r"|((?:webhook\.office\.com|outlook\.office(?:365)?\.com|teams\.microsoft\.com)"
    + _WH_SEP + r"webhook(?:b2)?" + _WH_SEP
    + r"[A-Za-z0-9._~+-]+(?:(?:@|%40|%2540)[A-Za-z0-9._~+-]+)?"
    + _WH_SEP + r"IncomingWebhook" + _WH_SEP + r")[A-Za-z0-9._~+-]+" + _WH_SEP + r"[A-Za-z0-9._~+-]+"
    r"|(\bbot)[0-9]{6,15}(?::|%3[Aa]|%253[Aa])[A-Za-z0-9_-]{25,}"
)

# HTTP headers (Authorization, Proxy-Authorization, Cookie, Set-Cookie, vendor/OVH auth headers).
_ENC_WS = r"(?:%2520|%20|%09|\+|[ \t])"
_ENC_COLON = r"(?:%253[Aa]|%3[Aa]|:)"
_ENC_EQ = r"(?:%253[Dd]|%3[Dd]|=)"
_ENC_STOP_LOOKAHEAD = r"(?!%25(?:26|3[Bb]|22|27|0[AaDd])|%(?:26|3[Bb]|22|27|0[AaDd]))"
_ENC_LINE_BODY = r"(?:%(?!25(?:26|0[AaDd])|26|0[AaDd])|[^\n&%])+"
_RAW_VAL_ATOM = r"(?:\[REDACTED\]|\[(?!REDACTED\])|[^\s\"',;)\]}<>&\[])+"
_ENC_VAL_ATOM = (
    r"(?:\[REDACTED\]|\[(?!REDACTED\])|(?:" + _ENC_STOP_LOOKAHEAD + r"[^\s\"',;)\]}<>&\[]))+"
)
_AUTH_SCHEMES: frozenset[str] = frozenset(
    {"bearer", "basic", "digest", "token", "ntlm", "negotiate", "ovh", "apikey", "aws4-hmac-sha256"}
)

_COOKIE_JSON_RE = re.compile(
    r"(?i)([\"'](?:set-)?cookie[\"']\s*:\s*[\"'])((?:\\.|[^\"'\\\n])+)([\"'])"
)
_COOKIE_HDR_QUOTED_RE = re.compile(
    r"(?i)(?<=(?P<q>[\"']))"
    r"((?:set-)?cookie" + _ENC_WS + r"*" + _ENC_COLON + _ENC_WS + r"*)"
    r"((?:(?!%(?:25)?(?:26|0[AaDd]))[^\n&\"'])+)"
)
_COOKIE_HDR_RAW_RE = re.compile(
    r"(?i)(^|[\s(\[{<>]|%(?:25)?(?:20|22|27|0[ad]|3f|26))"
    r"((?:set-)?cookie" + _ENC_WS + r"*" + _ENC_COLON + _ENC_WS + r"*)"
    r"((?:%(?!25(?:26|0[AaDd])|26|0[AaDd])|[^\n&%])+)"
)
_AUTH_JSON_RE = re.compile(
    r"(?i)([\"'](?:proxy-)?authorization[\"']\s*:\s*[\"'])"
    r"((?:bearer|basic|digest|token|ntlm|negotiate|ovh|apikey)\s+)?"
    r"((?:\\.|[^\"'\\\n])+)"
    r"([\"'])"
)
_AUTH_DIGEST_HDR_RE = re.compile(
    r"(?i)((?:proxy-)?authorization" + _ENC_WS + r"*" + _ENC_COLON + _ENC_WS + r"*digest" + _ENC_WS + r"+)"
    r"(" + _ENC_LINE_BODY + r")"
)
_AUTH_SCHEME_HDR_RE = re.compile(
    r"(?i)((?:proxy-)?authorization" + _ENC_WS + r"*" + _ENC_COLON + _ENC_WS + r"*"
    r"(?:bearer|basic|token|ntlm|negotiate|ovh|apikey|aws4-hmac-sha256)" + _ENC_WS + r"+)"
    + r"(" + _ENC_VAL_ATOM + r")"
)
_BARE_DIGEST_RE = re.compile(
    r"(?i)\b(digest[ \t]+)(?=(?:username|realm|nonce|uri|qop|nc|cnonce|response|opaque|algorithm)\s*=)"
    r"((?:[A-Za-z0-9_-]+\s*=\s*(?:\"[^\n\"]*\"|'[^\n']*'|[^\s,\n;]+)(?:,\s*|\s+)?)+)"
)
_VENDOR_HDR_RE = re.compile(
    r"(?i)(^|[\s\"'(\[{<>]|%(?:25)?(?:20|22|27|0[ad]|3f|26))"
    r"((?:x-(?:api-key|auth-token|access-token|session-token|csrf-token|secret|"
    r"ovh-consumer|ovh-application|ovh-signature|gitlab-token|hub-signature(?:-256)?|"
    r"slack-signature|amz-security-token)|private-token)"
    + _ENC_WS + r"*" + _ENC_COLON + _ENC_WS + r"*)"
    + r"(" + _ENC_VAL_ATOM + r")"
)

# CLI flags (trailing value safe, never breaks `git push -u origin main`).
_CLI_FLAG_NAMES = (
    r"token|password|passwd|pass|passphrase|secret|api[-_]?key|apikey|"
    r"auth[-_]?token|access[-_]?token|refresh[-_]?token|id[-_]?token|"
    r"session[-_]?token|bearer[-_]?token|csrf[-_]?token|client[-_]?secret|"
    r"webhook[-_]?secret|signing[-_]?secret|private[-_]?key|credential|credentials|"
    r"cred|creds|nkey|seed|bearer|auth|authorization|cookie|set[-_]?cookie|"
    r"(?:ovh[-_])?(?:consumer[-_]?key|application[-_]?key|application[-_]?secret|app[-_]?secret)|"
    r"master[-_]?key|bot[-_]?token|jwt|pat"
)
_CLI_VAL_ATOM = r"(?:\[REDACTED\]|\[(?!REDACTED\])|[^\s\"',;)\]}\[])+"
_CLI_FLAG_RE = re.compile(
    r"(?i)(--(?:" + _CLI_FLAG_NAMES + r"))"
    r"([= \t]+)"
    r"(\"[^\n\"]*\"|'[^\n']*'|(?!--[A-Za-z]|-[A-Za-z]{1,2}(?:[\s=]|$))" + _CLI_VAL_ATOM + r")"
)
_CLI_USERPASS_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(-[uU]|--(?:proxy-)?user)([= \t]*)"
    r"(\"[^\s\":\n]*:[^\n\"]*\"|'[^\s':\n]*:[^\n']*'"
    r"|(?:\[REDACTED\]|\[(?!REDACTED\])|[^\s\"':,;)\]}\[])*:"
    + _CLI_VAL_ATOM
    + r")"
)
_DBL_STOP_CHARS: frozenset[str] = frozenset(" \t\n\"',;()[]{}")
_DBL_SEP_CHARS: frozenset[str] = frozenset(":/=")
_ENC_AUTH_SCHEME_PREFIX_RE = re.compile(
    r"(?i)(?:bearer|basic|digest|token|ntlm|negotiate|ovh|apikey|aws4-hmac-sha256)"
    r"(?:%2520|%20|%09|\+|[ \t])+"
)
_DOMAIN_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$"
)
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_VERSION_WORD_RE = re.compile(r"^v\d+(?:\.\d+)*$", re.IGNORECASE)
_AUTH_HDR_KEYS: frozenset[str] = frozenset({"authorization", "proxy-authorization", "auth"})

# Key-value secrets (env vars, query params, OVH keys, signatures, JSON fields, enc1/enc2).
_KV_KEY_NAMES = (
    r"ovh[-_]?(?:application|app|consumer|cons|client)[-_]?(?:key|secret|token|ak|as|ck)|"
    r"ovh_(?:token|ak|as|ck)|"
    r"ovh(?:Consumer|Cons|Application|App)(?:Key|Secret)|"
    r"(?:consumer|cons)(?:[-_](?:key|secret)|(?:Key|Secret))|"
    r"application(?:[-_](?:key|secret)|Key|Secret)|app(?:[-_](?:key|secret)|Key|Secret)|"
    r"x[-_]amz[-_](?:signature|security[-_]token|credential)|"
    r"x[-_]goog[-_](?:signature|credential)|"
    r"awsaccesskeyid|googleaccessid|"
    r"oauth[-_](?:signature|token[-_]secret|token)|"
    r"(?:auth|hmac)[-_]sig|hmac|signature|sig|"
    r"(?:api|access|secret|private|encryption|master|service|signing|webhook|client|session|auth|refresh|id|bearer|csrf|bot|nats)[-_]?"
    r"(?:key|token|secret)|"
    r"apikey|authtoken|accesstoken|refreshtoken|idtoken|clientsecret|privatekey|"
    r"ade_nats_token|nats_token|github_token|gh_token|gitlab_token|hf_token|openai_api_key|"
    r"anthropic_api_key|google_api_key|aws_secret_access_key|aws_session_token|slack_token|discord_token|"
    r"password|passwd|pwd|passphrase|pass|pw|secret|token|tok|nkey|seed|cred|creds|credential|credentials|"
    r"proxy-authorization|authorization|auth|set-cookie|cookie"
)
_KV_FAST_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])([\"']?(?:" + _KV_KEY_NAMES + r")[\"']?[ \t]*[=:][ \t]*)"
    r"(\"[^\n\"]*\"|'[^\n']*'|" + _RAW_VAL_ATOM + r")"
)
_KV_QUOTE_ENC = r"(?:%2522|%22|\\\"|\"|')"
_KV_ENC_RE = re.compile(
    r"(?i)(^|[\s\"'=(,;\[{<>]|%(?:25)?(?:20|22|27|26|3[bf]|0[ad])|\?)"
    r"(" + _KV_QUOTE_ENC + r"?(?:" + _KV_KEY_NAMES + r")" + _KV_QUOTE_ENC + r"?"
    + _ENC_WS + r"*(?:" + _ENC_EQ + r"|" + _ENC_COLON + r")" + _ENC_WS + r"*)"
    r"(\\\"[^\n]*?\\\"|\"[^\n\"]*\"|'[^\n']*'"
    r"|(?:%2522|%22)(?:(?!%2522|%22)[^\n])*(?:%2522|%22)"
    r"|(?:%2527|%27)(?:(?!%2527|%27)[^\n])*(?:%2527|%27)"
    r"|" + _ENC_VAL_ATOM + r")"
)

# Prose stopwords preserved after bare space-separated `Bearer <word>` / `token <word>`.
_PROSE_WORDS: frozenset[str] = frozenset(
    {
        "a", "an", "and", "absent", "accepted", "access", "account", "age", "already",
        "are", "as", "at", "attempt", "attempts", "auth", "authenticated", "authentication",
        "authorization", "available", "bad", "bare", "basic", "be", "bearer", "because",
        "been", "before", "being", "blank", "both", "budget", "but", "by", "cache", "can",
        "cannot", "changed", "check", "checks", "claim", "claims", "client", "complexity",
        "config", "configured", "conflict", "contact", "count", "credential", "credentials",
        "default", "denied", "digest", "disabled", "email", "empty", "enabled", "encoded",
        "encrypted", "entropy", "env", "error", "errors", "exchange", "exp", "expected",
        "expired", "expires", "expiry", "failed", "failure", "field", "file", "flow", "for",
        "format", "found", "from", "grant", "handler", "has", "hash", "have", "header",
        "headers", "http", "https", "id", "in", "incorrect", "invalid", "is", "it", "its",
        "key", "keys", "length", "limit", "limits", "locked", "login", "long", "mail",
        "mailto", "malformed", "manager", "match", "matched", "may", "method", "mismatch",
        "mismatched", "missing", "mode", "must", "name", "needed", "new", "no", "none", "not",
        "null", "of", "ok", "old", "omitted", "on", "only", "optional", "or", "pair", "param",
        "parameter", "pass", "passphrase", "passwd", "password", "path", "plaintext", "policy",
        "pool", "prefix", "present", "prompt", "provided", "pw", "pwd", "quota", "rate", "raw",
        "received", "redacted", "refresh", "rejected", "required", "reset", "revoked",
        "rotate", "rotated", "rotation", "salt", "scheme", "scope", "scopes", "secret", "seen",
        "set", "short", "should", "size", "slot", "state", "status", "store", "string",
        "strong", "succeeded", "success", "supported", "that", "the", "this", "timeout", "to",
        "tok", "token", "tokens", "too", "truncated", "ttl", "type", "unavailable", "unknown",
        "unset", "unsupported", "updated", "usage", "used", "user", "username", "using",
        "valid", "validation", "value", "var", "variable", "vault", "verification", "was",
        "weak", "were", "will", "with", "wrong",
    }
)
_BARE_BEARER_FAST_RE = re.compile(
    r"(?i)\b(bearer[ \t]+)(" + _RAW_VAL_ATOM + r")"
)
_BARE_BEARER_ENC_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(bearer" + _ENC_WS + r"+)(" + _ENC_VAL_ATOM + r")"
)
_BARE_TOKEN_RE = re.compile(
    r"(?i)\b(token[ \t]+)(\[REDACTED\]|[A-Za-z0-9+/=._-]{6,})"
)
_BARE_PROSE_PW_RE = re.compile(
    r"(?i)\b((?:password|passwd|pwd|passphrase|pw|secret)(?:[ \t]+(?:is|was))?[ \t]+"
    r"|pass[ \t]+(?:is|was)[ \t]+)"
    r"(\"[^\n\"]+\"|'[^\n']+'|\[REDACTED\]|[A-Za-z0-9+/=._!@#$%^&*:-]{4,})"
)
_BARE_PROSE_AUTH_RE = re.compile(
    r"(?i)\b((?:authorization|auth)"
    r"(?:[ \t]+(?:failed|rejected|denied|error|invalid|bad|mismatch))?"
    r"(?:[ \t]+(?:is|was|for|with|using))?[ \t]+)"
    r"(\"[^\n\"]+\"|'[^\n']+'|\[REDACTED\]|[A-Za-z0-9+/=._!@#$%^&*:-]{4,})"
)

# Standalone token signatures (OpenAI, Google, GitLab, HF, JWT, age, DER PKCS#8 >=80, etc.).
_JWT_DOT = r"(?:\.|%2[Ee]|%252[Ee])"
_STANDALONE_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"sk-(?:ant|proj|svcacct|admin|or-v1)-[A-Za-z0-9_-]{16,}"
    r"|sk-[A-Za-z0-9_-]{20,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|gl(?:pat|oas|dt|rt|cbt|soat|ffct|imt|agent)-[A-Za-z0-9._-]{16,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}(?![A-Za-z0-9])"
    r"|xox[bparseco]-[0-9A-Za-z-]{16,}"
    r"|xapp-[0-9A-Za-z-]{16,}"
    r"|(?:sk|rk|pk)_(?:live|test)_[0-9A-Za-z]{16,}"
    r"|npm_[A-Za-z0-9]{20,}"
    r"|pypi-[A-Za-z0-9_-]{20,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|S[AUO][A-Z2-7]{50,60}(?![A-Za-z0-9_])"
    r"|do[opr]_v1_[0-9a-f]{32,}"
    r"|SK[0-9a-fA-F]{32}(?![A-Za-z0-9_])"
    r"|(?i:age-secret-key-1)[A-Za-z0-9]{20,}"
    r"|eyJ[A-Za-z0-9_-]{6,}"
    + _JWT_DOT
    + r"[A-Za-z0-9_-]{6,}"
    + _JWT_DOT
    + r"[A-Za-z0-9_-]{6,}"
    + r"(?:"
    + _JWT_DOT
    + r"[A-Za-z0-9_-]{6,}"
    + _JWT_DOT
    + r"[A-Za-z0-9_-]{6,})?"
    + r"|eyJ[A-Za-z0-9_-]{6,}"
    + _JWT_DOT
    + r"eyJ[A-Za-z0-9_-]{6,}"
    + _JWT_DOT
    + r"|(?<![+/])(?:MII|MIG)[A-Za-z0-9+/=_-]{77,}"
    r"|(?<![+/])MC4CAQAw[A-Za-z0-9+/=_-]{40,}"
    r"|(?<![+/])MHcCAQEE[A-Za-z0-9+/=_-]{32,}"
    r"|3082[0-9a-fA-F]{4}020100(?:30|02)[0-9a-fA-F]{64,}"
    r"|3081[0-9a-fA-F]{2}02010030[0-9a-fA-F]{66,}"
    r")"
)
_BARE_BASIC_RE = re.compile(
    r"(?i)\b(basic[ \t]+)([A-Za-z0-9+/]{8,}={0,2})(?![A-Za-z0-9+/=_-])"
)
_WS_COLLAPSE_RE = re.compile(r"\s+")
_TOKEN_PUNCT_HINT_RE = re.compile(r"[0-9_./+=-]")
_STRONG_SECRET_HINT_RE = re.compile(r"[0-9_+=]")
_PORT_RE = re.compile(r"^\d{1,5}(?:[/?#]|$)")
_AUTH_HDR_NAME_CLEAN_RE = re.compile(r"[^a-z-]")


def _has_token_secret_hint(val: str) -> bool:
    if _TOKEN_PUNCT_HINT_RE.search(val) is not None:
        return True
    if val.isupper() or val.islower():
        return False
    return any(c.isupper() for c in val) and any(c.islower() for c in val)


def _is_host_like(val: str) -> bool:
    low = val.lower()
    if low == "localhost" or (low.startswith("[") and low.endswith("]")):
        return True
    if "." not in val:
        return False
    if len(val) <= 253 and _DOMAIN_RE.match(val) is not None:
        return True
    return _IPV4_RE.match(val) is not None


def _has_secret_non_domain_hint(val: str) -> bool:
    if not val or _is_host_like(val):
        return False
    if _VERSION_WORD_RE.match(val) is not None:
        return False
    if _STRONG_SECRET_HINT_RE.search(val) is not None:
        return True
    if any(c.isupper() for c in val) and any(c.islower() for c in val):
        return True
    return len(val) >= 16


def _is_protected_trailing_tok(token: str) -> bool:
    if not token or token.startswith("-") or "://" in token:
        return True
    low = token.lower()
    if low.endswith((":", "%3a", "%253a")):
        return True
    if "=" in token and not token.startswith("="):
        return True
    return low.rstrip(".") in _PROSE_WORDS


def _last_delim_index_skip_red(text: str, start: int, delims: frozenset[str]) -> int:
    idx = len(text) - 1
    rlen = len(REDACTION)
    while idx >= start:
        if text[idx] == "]" and idx - rlen + 1 >= start and text[idx - rlen + 1 : idx + 1] == REDACTION:
            idx -= rlen
            continue
        if text[idx] in delims:
            return idx
        idx -= 1
    return start - 1


def _has_smuggled_slash_userinfo(userinfo: str) -> bool:
    if REDACTION in userinfo:
        return True
    if _PCT_BYTE_RE.search(userinfo):
        return True
    if not _HOST_PORT_PATH_RE.match(userinfo):
        return True
    return ":" in userinfo.split("/", 1)[1]


def _is_redacted_smuggle_userinfo(userinfo: str) -> bool:
    pos = userinfo.find(REDACTION)
    if pos == -1:
        return False
    prefix = userinfo[:pos]
    if "/" in prefix or any(ch.isspace() for ch in prefix):
        return False
    rest = userinfo[pos:]
    if "\n" in rest or any(ch in rest for ch in "\"'<>,;"):
        return False
    stripped = rest.strip()
    if stripped == REDACTION:
        return False
    tokens = stripped.split()
    if len(tokens) == 1:
        # e.g. `[REDACTED]/secret`, `[REDACTED]:secret`, or `[REDACTED]:[REDACTED]`
        return stripped != REDACTION
    if any(tok.lower().rstrip(":;,.") in _EMAIL_PROSE_CUES for tok in tokens):
        return False
    return True


def _maybe_collapse_scheme_red(cleaned: str, s_pos: int) -> str:
    if s_pos != -1 and REDACTION in cleaned[s_pos + 3 :]:
        after = cleaned[s_pos + 3 :]
        if not any(ch.isspace() for ch in after) and not any(ch in after for ch in "\"'<>"):
            return cleaned[: s_pos + 3] + REDACTION
    return cleaned


def _sanitize_raw_at_segment(seg: str, *, chained: bool) -> str:
    line_start = seg.rfind("\n") + 1
    s_pos = seg.rfind("://", line_start)
    if s_pos != -1:
        userinfo = seg[s_pos + 3 :]
        if userinfo == REDACTION:
            return seg
        if "\n" not in userinfo and not any(ch in userinfo for ch in "\"'<>"):
            if _is_redacted_smuggle_userinfo(userinfo):
                return seg[: s_pos + 3] + REDACTION
            if not any(ch.isspace() for ch in userinfo):
                if chained or "/" not in userinfo or _has_smuggled_slash_userinfo(userinfo):
                    return seg[: s_pos + 3] + REDACTION
        # Fall through after last slash so `https://a.com/user:pass@b.com` still gets caught.
        slash_after = seg.rfind("/")
        if slash_after > s_pos + 2:
            if not (chained or (":" in seg[slash_after + 1 :] and not _HOST_PORT_PATH_RE.match(userinfo))):
                cleaned = _sanitize_bare_at_tail(seg, max(line_start, slash_after + 1), chained=False)
                return _maybe_collapse_scheme_red(cleaned, s_pos)

    d_pos = seg.rfind("//", line_start)
    if d_pos != -1 and (
        d_pos == line_start or seg[d_pos - 1] in _RAW_DELIMS or seg[d_pos - 1] in "&?|"
    ):
        userinfo = seg[d_pos + 2 :]
        if userinfo == REDACTION:
            return seg
        if not any(ch in userinfo for ch in "\"'<>"):
            if _is_redacted_smuggle_userinfo(userinfo):
                return _maybe_collapse_scheme_red(seg[: d_pos + 2] + REDACTION, s_pos)
            if not any(ch.isspace() for ch in userinfo):
                if chained or "/" not in userinfo or _has_smuggled_slash_userinfo(userinfo):
                    return _maybe_collapse_scheme_red(seg[: d_pos + 2] + REDACTION, s_pos)

    return _maybe_collapse_scheme_red(_sanitize_bare_at_tail(seg, line_start, chained=chained), s_pos)


def _sanitize_bare_at_tail(seg: str, floor: int, *, chained: bool) -> str:
    if REDACTION in seg[floor:]:
        tail_floor = floor
        for ch in ("\"", "'", "<", ">", ";", ",", "?", "&", "|"):
            pos = seg.rfind(ch, tail_floor)
            if pos != -1:
                tail_floor = pos + 1
        smug = _RED_SMUG_FIND_RE.search(seg, tail_floor)
        if (
            smug is not None
            and (
                smug.start() == floor
                or smug.start() == tail_floor
                or seg[smug.start() - 1] in _RAW_DELIMS
                or seg[smug.start() - 1] in ":/?&|"
            )
            and _is_redacted_smuggle_userinfo(seg[smug.start() :])
        ):
            return seg[: smug.start()] + REDACTION

    delim = _last_delim_index_skip_red(seg, floor, _RAW_DELIMS)
    bare = seg[delim + 1 :]
    if not bare or bare == REDACTION:
        return seg
    if chained:
        return seg[: delim + 1] + REDACTION
    if ":" in bare:
        head, rest = bare.split(":", 1)
        if head.lower() in _NON_CRED_SCHEMES and ":" not in rest and "/" not in rest:
            return seg
        return seg[: delim + 1] + REDACTION
    if "/" in bare:
        return seg[: delim + 1] + REDACTION
    if "%" in bare and _PCT_BYTE_RE.search(bare):
        lower_bare = bare.lower()
        if "%2f" in lower_bare or "%3a" in lower_bare or "%40" in lower_bare or "%2540" in lower_bare:
            return seg[: delim + 1] + REDACTION
    return seg


def _consume_at_ws(text: str, pos: int, enc_level: int) -> int:
    n = len(text)
    low = text.lower() if enc_level else text
    seps: tuple[str, ...] = (
        (" ", "\t")
        if enc_level == 0
        else (("%20", "+", " ", "\t") if enc_level == 1 else ("%2520", "%20", "+", " ", "\t"))
    )
    while pos < n:
        matched = False
        for sep in seps:
            if low.startswith(sep, pos):
                pos += len(sep)
                matched = True
                break
        if not matched:
            break
    return pos


def _match_prefix(low: str, pos: int, prefixes: tuple[str, ...]) -> str:
    for pfx in prefixes:
        if low.startswith(pfx, pos):
            return pfx
    return ""


def _read_at_tok_end(text: str, pos: int, enc_level: int) -> int:
    n = len(text)
    low = text.lower() if enc_level else text
    stop_seps: tuple[str, ...] = (
        ()
        if enc_level == 0
        else (("%20", "%0a", "%0d", "%22", "%27", "%26", "%3b", "%3c", "%3e") if enc_level == 1 else ("%2520", "%250a", "%250d", "%2522", "%2527", "%2526", "%253b", "%253c", "%253e", "%20"))
    )
    cur = pos
    while cur < n:
        ch = text[cur]
        if ch == "[" and text.startswith(REDACTION, cur):
            if cur > pos:
                break
            return cur + len(REDACTION)
        if ch in " \t\n\"'<>,;()[]{}" or (enc_level and ch == "+"):
            break
        if enc_level and ch == "%" and _match_prefix(low, cur, stop_seps):
            break
        cur += 1
    return cur


def _split_first_sep(tok: str, seps: tuple[str, ...]) -> tuple[str, str, str]:
    low = tok.lower()
    best = -1
    best_sep = ""
    for sep in seps:
        idx = low.find(sep)
        if idx != -1 and (best == -1 or idx < best):
            best = idx
            best_sep = tok[idx : idx + len(sep)]
    if best == -1:
        return tok, "", ""
    return tok[:best], best_sep, tok[best + len(best_sep) :]


def _has_bare_at_slash_secret(first: str, after_first: str) -> bool:
    if not first or first == REDACTION or _is_host_like(first):
        return False
    if _is_host_like(after_first):
        return first.lower() not in _PROSE_WORDS
    return _has_secret_non_domain_hint(first)


def _redact_bare_at_slash_tail(tail: str, *, enc_level: int = 0) -> str:
    if not tail:
        return tail
    slash_seps: tuple[str, ...] = (
        ("/", "%2f", "%252f")
        if enc_level == 0
        else (("%2f", "%252f", "/") if enc_level == 1 else ("%252f", "%2f", "/"))
    )
    tok_end = _read_at_tok_end(tail, 0, enc_level)
    if tok_end == 0:
        return tail
    tok = tail[:tok_end]
    first, sep, rest = _split_first_sep(tok, slash_seps)
    if not sep:
        return tail
    if not first:
        # e.g. `@/<S>` or `%40%2F<S>`
        after, _, _ = _split_first_sep(rest, slash_seps + (":", "%3a", "%253a", "?", "#"))
        if after and _has_secret_non_domain_hint(after):
            return REDACTION + tail[tok_end:]
        return tail
    if first == REDACTION:
        return tail
    after_first, _, _ = _split_first_sep(rest, slash_seps + (":", "%3a", "%253a", "?", "#"))
    if _has_bare_at_slash_secret(first, after_first):
        return REDACTION + sep + rest + tail[tok_end:]
    return tail


def _redact_post_redacted_at_tail(tail: str, *, enc_level: int = 0) -> str:
    if not tail:
        return tail
    n = len(tail)
    ws_end = _consume_at_ws(tail, 0, enc_level)
    ws = tail[:ws_end]
    if ws_end >= n:
        return tail
    low = tail.lower() if enc_level else tail
    lead_seps: tuple[str, ...] = (
        ("/", ":")
        if enc_level == 0
        else (("%2f", "%3a", "/", ":") if enc_level == 1 else ("%252f", "%253a", "%2f", "%3a", "/", ":"))
    )
    slash_seps: tuple[str, ...] = (
        ("/", "%2f", "%252f")
        if enc_level == 0
        else (("%2f", "%252f", "/") if enc_level == 1 else ("%252f", "%2f", "/"))
    )
    colon_seps: tuple[str, ...] = (
        (":", "%3a", "%253a")
        if enc_level == 0
        else (("%3a", "%253a", ":") if enc_level == 1 else ("%253a", "%3a", ":"))
    )

    def _consume_red_chain(start: int) -> tuple[int, bool]:
        cur = start
        if not tail.startswith(REDACTION, cur):
            return cur, False
        cur += len(REDACTION)
        while cur < n:
            k = _consume_at_ws(tail, cur, enc_level)
            sep_hit = _match_prefix(low, k, lead_seps)
            if sep_hit:
                k2 = k + len(sep_hit)
                k3 = _consume_at_ws(tail, k2, enc_level)
                if tail.startswith(REDACTION, k3):
                    cur = k3 + len(REDACTION)
                    continue
                end = _read_at_tok_end(tail, k3, enc_level)
                if end > k3:
                    return end, True
                return k, True
            if k > cur:
                if tail.startswith(REDACTION, k):
                    cur = k + len(REDACTION)
                    continue
                end = _read_at_tok_end(tail, k, enc_level)
                tok = tail[k:end]
                if tok and not _is_protected_trailing_tok(tok):
                    return end, True
            break
        return cur, True

    # Case 1: leading `/` or `:` (or encoded) immediately after `[REDACTED]@`
    if _match_prefix(low, ws_end, lead_seps):
        end = _read_at_tok_end(tail, ws_end, enc_level)
        if end > ws_end:
            tok = tail[ws_end:end]
            if tok not in ("/", ":") and tok.lower() not in ("%2f", "%3a", "%252f", "%253a"):
                # Also swallow trailing non-protected secret token if `tok` ended at `[REDACTED]` or was `/<S> <S2>`.
                nxt = _consume_at_ws(tail, end, enc_level)
                if nxt > end and nxt < n:
                    if tail.startswith(REDACTION, nxt):
                        end2, _ = _consume_red_chain(nxt)
                        end = end2
                    else:
                        end2 = _read_at_tok_end(tail, nxt, enc_level)
                        tok2 = tail[nxt:end2]
                        if tok2 and not _is_protected_trailing_tok(tok2) and _has_secret_non_domain_hint(tok2.rstrip(".")):
                            end = end2
                return ws + REDACTION + tail[end:]
        return tail

    # Case 2: `[REDACTED]@[REDACTED]...`
    if tail.startswith(REDACTION, ws_end):
        end, _ = _consume_red_chain(ws_end)
        if end > ws_end + len(REDACTION):
            return ws + REDACTION + tail[end:]
        return tail

    # Case 3: `[REDACTED]@<tok>` bare secret, `<tok>/...`, or `<non-host>:<non-port>`
    tok_end = _read_at_tok_end(tail, ws_end, enc_level)
    if tok_end <= ws_end:
        return tail
    tok = tail[ws_end:tok_end]
    if _is_protected_trailing_tok(tok):
        return tail
    core = tok.rstrip(".")
    trailing = tok[len(core) :] if core else ""
    first, sep, rest = _split_first_sep(core, slash_seps + colon_seps)
    if sep:
        if sep.lower() in colon_seps:
            # Preserve `host:8080` or `example.com:443/p`; redact `foo:<S>` or `<S>:1234`.
            if _PORT_RE.match(rest) and (_is_host_like(first) or not _has_secret_non_domain_hint(first)):
                return tail
            return ws + REDACTION + trailing + tail[tok_end:]
        # Slash separator after first label.
        if _is_host_like(first):
            return tail
        after_first, _, _ = _split_first_sep(rest, slash_seps + colon_seps + ("?", "#"))
        if _has_bare_at_slash_secret(first, after_first) or (
            len(first) <= 2 and _has_secret_non_domain_hint(after_first)
        ):
            return ws + REDACTION + trailing + tail[tok_end:]
        return tail
    # No slash/colon: keep dotted domains / localhost / short plain hostnames; redact secret tokens.
    if _is_host_like(core):
        return tail
    if _has_secret_non_domain_hint(core):
        return ws + REDACTION + trailing + tail[tok_end:]
    return tail


def _redact_raw_at(text: str) -> str:
    if "@" not in text:
        return text
    parts = text.split("@")
    out: list[str] = []
    i = 0
    last = len(parts) - 1
    prev_red = False
    while i < last:
        seg = parts[i]
        if prev_red:
            seg = _redact_post_redacted_at_tail(seg, enc_level=0)
        elif i > 0:
            seg = _redact_bare_at_slash_tail(seg, enc_level=0)
        seg_is_red = seg.rstrip().endswith(REDACTION)
        end = i
        while end < last - 1:
            mid = parts[end + 1]
            if any(ch in _RAW_CHAIN_BREAK for ch in mid):
                stripped_mid = mid.strip(" \t")
                check_mid = stripped_mid.replace(REDACTION, "") if "[" in stripped_mid else stripped_mid
                if not stripped_mid or any(ch in "\n\"'<>,;()[]{}" for ch in check_mid):
                    break
                if seg_is_red:
                    words = stripped_mid.split()
                    if any(w.lower().rstrip(":;,.") in _EMAIL_PROSE_CUES for w in words):
                        break
                    first_w_host = words[0].split("/", 1)[0].split(":", 1)[0]
                    if len(words) > 1 and (
                        _is_host_like(first_w_host)
                        or any(
                            w.lower() in ("and", "or", "for", "from", "to", "with", "at", "by", "on", "in")
                            for w in words[1:]
                        )
                    ):
                        break
                elif not stripped_mid.startswith("/"):
                    break
            end += 1
        chained = end > i
        cleaned = _sanitize_raw_at_segment(seg, chained=chained)
        prev_red = cleaned.rstrip().endswith(REDACTION)
        out.append(cleaned)
        out.append("@")
        i = end + 1
    tail = parts[last]
    if prev_red:
        tail = _redact_post_redacted_at_tail(tail, enc_level=0)
    else:
        tail = _redact_bare_at_slash_tail(tail, enc_level=0)
    out.append(tail)
    return "".join(out)


def _last_match_end_skip_red(pattern: re.Pattern[str], text: str, start: int) -> int:
    end = start
    if "[" not in text[start:]:
        for match in pattern.finditer(text, start):
            end = match.end()
        return end
    r_ranges: list[tuple[int, int]] = []
    rlen = len(REDACTION)
    pos = text.find(REDACTION, start)
    while pos != -1:
        r_ranges.append((pos, pos + rlen))
        pos = text.find(REDACTION, pos + rlen)
    ri = 0
    for match in pattern.finditer(text, start):
        mstart = match.start()
        while ri < len(r_ranges) and r_ranges[ri][1] <= mstart:
            ri += 1
        if ri < len(r_ranges) and r_ranges[ri][0] <= mstart < r_ranges[ri][1]:
            continue
        end = match.end()
    return end


def _last_match(pattern: re.Pattern[str], text: str, start: int) -> re.Match[str] | None:
    found: re.Match[str] | None = None
    for match in pattern.finditer(text, start):
        found = match
    return found


def _find_enc_red_smug(
    seg: str,
    line_start: int,
    markers: tuple[str, ...],
    seps: tuple[str, ...],
) -> int:
    low = seg.lower()
    active = [mk for mk in markers if low.find(mk, line_start) != -1]
    if not active:
        return -1
    n = len(seg)
    pos = line_start
    while pos < n:
        best = -1
        best_len = 0
        for mk in active:
            idx = low.find(mk, pos)
            if idx != -1 and (best == -1 or idx < best):
                best = idx
                best_len = len(mk)
        if best == -1:
            return -1
        cur = best + best_len
        saw_sep = False
        while cur < n:
            if low[cur] in " \t":
                saw_sep = True
                cur += 1
                continue
            matched_sep = False
            for sep in seps:
                if low.startswith(sep, cur):
                    saw_sep = True
                    cur += len(sep)
                    matched_sep = True
                    break
            if matched_sep:
                continue
            matched_mk = False
            if saw_sep:
                for mk in active:
                    if low.startswith(mk, cur):
                        cur += len(mk)
                        matched_mk = True
                        break
            if matched_mk:
                continue
            break
        if saw_sep and cur < n:
            tail = seg[cur:].rstrip()
            if tail and not any(ch in tail for ch in "\n\"'<>"):
                return best
        pos = cur if cur > best else best + 1
    return -1


def _redact_encoded_at(
    text: str,
    *,
    enc_level: int,
    at_split_re: re.Pattern[str],
    scheme_re: re.Pattern[str],
    dbl_slash_re: re.Pattern[str],
    delim_re: re.Pattern[str],
    chain_break_re: re.Pattern[str],
    colon_re: re.Pattern[str],
    slash_re: re.Pattern[str],
    markers: tuple[str, ...],
    smug_seps: tuple[str, ...],
) -> str:
    tokens = at_split_re.split(text)
    if len(tokens) == 1:
        return text
    out: list[str] = []
    i = 0
    num_ats = len(tokens) // 2
    prev_red = False
    while i < num_ats:
        seg = tokens[2 * i]
        if prev_red:
            seg = _redact_post_redacted_at_tail(seg, enc_level=enc_level)
        elif i > 0:
            seg = _redact_bare_at_slash_tail(seg, enc_level=enc_level)
        at_tok = tokens[2 * i + 1]
        end = i
        while end < num_ats - 1:
            mid = tokens[2 * (end + 1)]
            if not mid or chain_break_re.search(mid):
                break
            end += 1
        chained = end > i
        cleaned = _sanitize_encoded_at_segment(
            seg,
            chained=chained,
            scheme_re=scheme_re,
            dbl_slash_re=dbl_slash_re,
            delim_re=delim_re,
            colon_re=colon_re,
            slash_re=slash_re,
            markers=markers,
            smug_seps=smug_seps,
        )
        prev_red = cleaned.rstrip().endswith(REDACTION)
        out.append(cleaned)
        out.append(at_tok)
        i = end + 1
    tail = tokens[2 * num_ats]
    if prev_red:
        tail = _redact_post_redacted_at_tail(tail, enc_level=enc_level)
    else:
        tail = _redact_bare_at_slash_tail(tail, enc_level=enc_level)
    out.append(tail)
    return "".join(out)


def _sanitize_encoded_at_segment(
    seg: str,
    *,
    chained: bool,
    scheme_re: re.Pattern[str],
    dbl_slash_re: re.Pattern[str],
    delim_re: re.Pattern[str],
    colon_re: re.Pattern[str],
    slash_re: re.Pattern[str],
    markers: tuple[str, ...],
    smug_seps: tuple[str, ...],
) -> str:
    line_start = seg.rfind("\n") + 1
    s_match = _last_match(scheme_re, seg, line_start)
    if s_match is not None:
        userinfo = seg[s_match.end() :]
        if userinfo == REDACTION:
            return seg
        if userinfo and not any(ch in userinfo for ch in "\n\"'<>"):
            return seg[: s_match.end()] + REDACTION

    d_match = _last_match(dbl_slash_re, seg, line_start)
    if d_match is not None:
        before = seg[max(line_start, d_match.start() - 5) : d_match.start()]
        before_ok = d_match.start() == line_start or bool(
            delim_re.match(before[-1:]) or delim_re.search(before[-5:])
        )
        if before_ok:
            userinfo = seg[d_match.end() :]
            if userinfo == REDACTION:
                return seg
            if userinfo and not any(ch in userinfo for ch in "\n\"'<>"):
                return seg[: d_match.end()] + REDACTION

    if "REDACTED" in seg[line_start:]:
        smug_pos = _find_enc_red_smug(seg, line_start, markers, smug_seps)
        if smug_pos != -1:
            return seg[:smug_pos] + REDACTION

    tail_start = _last_match_end_skip_red(delim_re, seg, line_start)
    bare = seg[tail_start:]
    if not bare or bare == REDACTION:
        return seg
    if bare.endswith(REDACTION) and "://" in bare and bare[bare.rfind("://") + 3 :] == REDACTION:
        return seg
    if chained:
        return seg[:tail_start] + REDACTION
    if colon_re.search(bare) or ":" in bare:
        return seg[:tail_start] + REDACTION
    if "/" in bare or "@" in bare:
        return seg[:tail_start] + REDACTION
    lower_bare = bare.lower()
    if "%40" in lower_bare or "%2540" in lower_bare:
        return seg[:tail_start] + REDACTION
    if slash_re.search(bare) and _PCT_BYTE_RE.search(bare):
        return seg[:tail_start] + REDACTION
    return seg


def _redact_uri_userinfo(text: str) -> str:
    if "@" in text:
        text = _redact_raw_at(text)
    if "%" in text:
        lower = text.lower()
        if "%40" in lower:
            text = _redact_encoded_at(
                text,
                enc_level=1,
                at_split_re=_ENC1_AT_SPLIT_RE,
                scheme_re=_ENC1_SCHEME_RE,
                dbl_slash_re=_ENC1_DBL_SLASH_RE,
                delim_re=_ENC1_DELIM_RE,
                chain_break_re=_ENC_CHAIN_BREAK_RE,
                colon_re=_ENC1_COLON_RE,
                slash_re=_ENC1_SLASH_RE,
                markers=_ENC1_RED_MARKERS,
                smug_seps=_ENC1_SMUG_SEPS,
            )
        if "%2540" in lower:
            text = _redact_encoded_at(
                text,
                enc_level=2,
                at_split_re=_ENC2_AT_SPLIT_RE,
                scheme_re=_ENC2_SCHEME_RE,
                dbl_slash_re=_ENC2_DBL_SLASH_RE,
                delim_re=_ENC2_DELIM_RE,
                chain_break_re=_ENC_CHAIN_BREAK_RE,
                colon_re=_ENC2_COLON_RE,
                slash_re=_ENC2_SLASH_RE,
                markers=_ENC2_RED_MARKERS,
                smug_seps=_ENC2_SMUG_SEPS,
            )
    return text


def _replace_quoted_or_raw(value: str) -> str:
    if value == REDACTION:
        return REDACTION
    for quote in ('\\"', '"', "'", "%2522", "%22", "%2527", "%27"):
        qlen = len(quote)
        if len(value) >= 2 * qlen and value.lower().startswith(quote.lower()) and value.lower().endswith(quote.lower()):
            return value[:qlen] + REDACTION + value[-qlen:]
    return REDACTION


def _webhook_sub(match: re.Match[str]) -> str:
    for group in match.groups():
        if group is not None:
            return group + REDACTION
    return REDACTION


def _cookie_json_sub(match: re.Match[str]) -> str:
    return match.group(1) + REDACTION + match.group(3)


def _cookie_hdr_raw_sub(match: re.Match[str]) -> str:
    return match.group(1) + match.group(2) + _replace_quoted_or_raw(match.group(3))


def _cookie_hdr_quoted_sub(match: re.Match[str]) -> str:
    return match.group(2) + REDACTION


def _auth_json_sub(match: re.Match[str]) -> str:
    return match.group(1) + (match.group(2) or "") + REDACTION + match.group(4)


def _vendor_hdr_sub(match: re.Match[str]) -> str:
    return match.group(1) + match.group(2) + _replace_quoted_or_raw(match.group(3))


def _replace_cli_val(value: str) -> str:
    if value == REDACTION:
        return REDACTION
    for quote in ('\\"', '"', "'", "%2522", "%22", "%2527", "%27"):
        qlen = len(quote)
        if len(value) >= 2 * qlen and value.lower().startswith(quote.lower()) and value.lower().endswith(quote.lower()):
            return value[:qlen] + REDACTION + value[-qlen:]
    stripped = value.rstrip(".")
    if stripped and len(stripped) < len(value):
        return REDACTION + value[len(stripped) :]
    return REDACTION


def _cli_sub(match: re.Match[str]) -> str:
    return match.group(1) + match.group(2) + _replace_cli_val(match.group(3))


def _cli_up_sub(match: re.Match[str]) -> str:
    return match.group(1) + match.group(2) + _replace_cli_val(match.group(3))


def _read_red_or_atom(text: str, pos: int, n: int) -> tuple[str, int]:
    rlen = len(REDACTION)
    if text.startswith(REDACTION, pos):
        return REDACTION, pos + rlen
    end = pos
    while end < n:
        ch = text[end]
        if ch == "[" and text.startswith(REDACTION, end):
            if end > pos:
                break
            return REDACTION, end + rlen
        if ch in _DBL_STOP_CHARS:
            break
        end += 1
    return text[pos:end], end


def _collapse_dbl_slash_redacted(text: str) -> str:
    if "//" not in text or REDACTION not in text:
        return text
    n = len(text)
    rlen = len(REDACTION)
    out: list[str] = []
    pos = 0
    while pos < n:
        idx = text.find("//", pos)
        if idx == -1:
            out.append(text[pos:])
            break
        j = idx + 2
        has_eq_prefix = False
        while j < n and text[j] in _DBL_SEP_CHARS:
            if text[j] == "=":
                has_eq_prefix = True
            j += 1
        if has_eq_prefix:
            k = j
            while k < n and text[k] in " \t":
                k += 1
            if text.startswith(REDACTION, k):
                j = k
        user_colon_red = False
        if not text.startswith(REDACTION, j):
            # Also handle `https://u:[REDACTED] <S>` and `url=//<S>=[REDACTED] <S>`.
            u = j
            while u < n and text[u] not in _DBL_STOP_CHARS and text[u] not in ":/=":
                u += 1
            if u > j and u < n and text[u] in ":=" and text.startswith(REDACTION, u + 1):
                j = u + 1
                user_colon_red = True
            else:
                out.append(text[pos:j])
                pos = j
                continue

        preceded_by_eq = idx > 0 and text[idx - 1] == "="
        cur = j + rlen
        red_count = 1
        saw_pair_or_eq = has_eq_prefix
        while cur < n:
            k = cur
            saw_sep = False
            saw_ws = False
            while k < n and (text[k] in _DBL_SEP_CHARS or text[k] in " \t"):
                if text[k] in _DBL_SEP_CHARS:
                    saw_sep = True
                    if text[k] == "=":
                        saw_pair_or_eq = True
                else:
                    saw_ws = True
                k += 1
            if (saw_sep or saw_ws) and text.startswith(REDACTION, k):
                cur = k + rlen
                red_count += 1
                saw_pair_or_eq = True
                continue
            break

        sep_start = cur
        k = cur
        saw_sep = False
        saw_ws = False
        saw_eq_after = False
        while k < n and (text[k] in _DBL_SEP_CHARS or text[k] in " \t"):
            if text[k] in _DBL_SEP_CHARS:
                saw_sep = True
                if text[k] == "=":
                    saw_eq_after = True
            else:
                saw_ws = True
            k += 1

        if not (saw_sep or saw_ws) or k >= n or text[k] in _DBL_STOP_CHARS:
            if red_count > 1 or has_eq_prefix or user_colon_red:
                out.append(text[pos:idx])
                out.append("//" + REDACTION)
                out.append(text[sep_start:k])
            else:
                out.append(text[pos:k])
            pos = k
            continue

        tok, tok_end = _read_red_or_atom(text, k, n)
        if not tok:
            out.append(text[pos:k])
            pos = k
            continue

        allow_eat = False
        if (saw_pair_or_eq or saw_eq_after or preceded_by_eq) and not _is_protected_trailing_tok(tok):
            allow_eat = True
        elif saw_ws and not saw_sep and not _is_protected_trailing_tok(tok):
            if _has_secret_non_domain_hint(tok.rstrip(".")):
                allow_eat = True

        # Allow one short non-email-cue filler word before a secret token (e.g. `//[REDACTED]:[REDACTED] tok <S>`).
        if not allow_eat and (saw_pair_or_eq or preceded_by_eq or (saw_ws and not saw_sep)) and saw_ws:
            core = tok.rstrip(".")
            if (
                core
                and core.lower() not in _EMAIL_PROSE_CUES
                and not tok.startswith("-")
                and "://" not in tok
                and not tok.lower().endswith((":", "%3a", "%253a"))
                and "=" not in tok
            ):
                k2 = tok_end
                while k2 < n and text[k2] in " \t":
                    k2 += 1
                if k2 > tok_end and k2 < n and text[k2] not in _DBL_STOP_CHARS:
                    tok2, tok2_end = _read_red_or_atom(text, k2, n)
                    core2 = tok2.rstrip(".")
                    if (
                        tok2
                        and not _is_protected_trailing_tok(tok2)
                        and len(core2) >= 6
                        and _has_secret_non_domain_hint(core2)
                    ):
                        tok = tok2
                        tok_end = tok2_end
                        allow_eat = True

        if allow_eat:
            stripped = tok.rstrip(".")
            trailing = tok[len(stripped) :] if stripped else ""
            out.append(text[pos:idx])
            out.append("//" + REDACTION)
            pos = tok_end
            if trailing:
                out.append(trailing)
            while pos < n and not trailing and text[pos] in _DBL_SEP_CHARS:
                m = pos
                while m < n and text[m] in _DBL_SEP_CHARS:
                    m += 1
                ntok, nend = _read_red_or_atom(text, m, n)
                if ntok and not _is_protected_trailing_tok(ntok):
                    nstripped = ntok.rstrip(".")
                    trailing = ntok[len(nstripped) :] if nstripped else ""
                    pos = nend
                    if trailing:
                        out.append(trailing)
                    continue
                break
        elif red_count > 1 or has_eq_prefix or user_colon_red:
            out.append(text[pos:idx])
            out.append("//" + REDACTION)
            out.append(text[sep_start:k])
            pos = k
        else:
            out.append(text[pos:k])
            pos = k
    return "".join(out)


_RED_MARKER_RE = re.compile(r"(?i)\[REDACTED\]|%5bREDACTED%5d|%255bREDACTED%255d")


def _redact_slash_colon_redacted(text: str) -> str:
    low = text.lower()
    if "[redacted]" not in low and "%5bredacted%5d" not in low and "%255bredacted%255d" not in low:
        return text
    if (
        ":" not in text
        and "/" not in text
        and "=" not in text
        and "%3a" not in low
        and "%2f" not in low
        and "%3d" not in low
        and "%253a" not in low
        and "%252f" not in low
        and "%253d" not in low
    ):
        return text
    out: list[str] = []
    emit_pos = 0
    scan_pos = 0
    colon_seps = ("%253a", "%3a", ":")
    slash_seps = ("%252f", "%2f", "/")
    eq_seps = ("%253d", "%3d", "=")

    for match in _RED_MARKER_RE.finditer(text):
        idx = match.start()
        if idx < scan_pos:
            continue
        m_end = match.end()
        scan_pos = m_end

        # Match separator immediately preceding marker (bounded check).
        sep2 = ""
        sep2_kind = ""
        for kind, seps in (("colon", colon_seps), ("slash", slash_seps), ("eq", eq_seps)):
            for sep in seps:
                if idx - len(sep) >= emit_pos and low.startswith(sep, idx - len(sep)):
                    sep2 = sep
                    sep2_kind = kind
                    break
            if sep2:
                break
        if not sep2:
            continue

        sep2_start = idx - len(sep2)
        # Scan backward within the current token down to emit_pos (strictly O(N) total).
        tok_start = sep2_start
        while tok_start > emit_pos and text[tok_start - 1] not in _DBL_STOP_CHARS:
            tok_start -= 1
        before = text[tok_start:sep2_start]
        before_low = low[tok_start:sep2_start]
        if not before:
            continue

        rep_start = -1
        if sep2_kind == "colon":
            # e.g. `u/<S>:[REDACTED]`, `:/<S>:[REDACTED]`, `u%2F<S>%3A[REDACTED]`
            best_pos = -1
            best_len = 0
            for sep in slash_seps:
                p = before_low.rfind(sep)
                if p != -1 and p + len(sep) > best_pos + best_len:
                    best_pos = p
                    best_len = len(sep)
            if best_pos != -1:
                secret = before[best_pos + best_len :]
                if (
                    secret
                    and secret != REDACTION
                    and secret.lower() not in _PROSE_WORDS
                    and not _is_host_like(secret)
                ):
                    rep_start = tok_start + best_pos + best_len
        elif sep2_kind == "slash":
            # e.g. `u:<S>/[REDACTED]`, `:<S>/[REDACTED]`, `u%3A<S>%2F[REDACTED]`
            best_pos = -1
            best_len = 0
            for sep in colon_seps:
                p = before_low.rfind(sep)
                if p != -1 and p + len(sep) > best_pos + best_len:
                    best_pos = p
                    best_len = len(sep)
            if best_pos != -1:
                secret = before[best_pos + best_len :]
                secret_low = secret.lower()
                if (
                    secret
                    and secret != REDACTION
                    and "/" not in secret
                    and "%2f" not in secret_low
                    and "%252f" not in secret_low
                    and secret_low not in _PROSE_WORDS
                    and not _is_host_like(secret)
                ):
                    rep_start = tok_start + best_pos + best_len
        elif sep2_kind == "eq":
            # e.g. `url=//<S>=[REDACTED]`
            p = before.rfind("//")
            if p != -1:
                secret = before[p + 2 :]
                secret_low = secret.lower()
                if (
                    secret
                    and secret != REDACTION
                    and "/" not in secret
                    and ":" not in secret
                    and "%2f" not in secret_low
                    and "%252f" not in secret_low
                    and "%3a" not in secret_low
                    and "%253a" not in secret_low
                    and secret_low not in _PROSE_WORDS
                    and not _is_host_like(secret)
                ):
                    rep_start = tok_start + p + 2

        if rep_start != -1:
            out.append(text[emit_pos:rep_start])
            out.append(REDACTION)
            emit_pos = m_end

    if emit_pos == 0:
        return text
    out.append(text[emit_pos:])
    return "".join(out)


def _consume_post_red_secret_tail(
    text: str,
    pos: int,
    *,
    strict_hint: bool,
    allow_enc_ws: bool,
) -> int:
    n = len(text)
    low = text.lower() if allow_enc_ws else text
    seps: tuple[str, ...] = ("%2520", "%20", "+", " ", "\t") if allow_enc_ws else (" ", "\t")
    cur = pos
    while cur < n:
        k = cur
        saw_ws = False
        while k < n:
            matched = False
            for sep in seps:
                if low.startswith(sep, k):
                    k += len(sep)
                    saw_ws = True
                    matched = True
                    break
            if not matched:
                break
        if not saw_ws or k >= n:
            break
        if text.startswith(REDACTION, k):
            cur = k + len(REDACTION)
            continue
        end = _read_at_tok_end(text, k, 1 if allow_enc_ws else 0)
        tok = text[k:end]
        if not tok or _is_protected_trailing_tok(tok):
            break
        core = tok.rstrip(".")
        if _is_host_like(core):
            break
        if strict_hint and not _has_secret_non_domain_hint(core):
            break
        cur = end
    return cur


def _redact_auth_scheme_headers(text: str) -> str:
    cursor = 0
    out: list[str] = []
    for match in _AUTH_SCHEME_HDR_RE.finditer(text):
        if match.start() < cursor:
            continue
        out.append(text[cursor : match.start()])
        out.append(match.group(1))
        out.append(REDACTION)
        cursor = _consume_post_red_secret_tail(
            text,
            match.end(),
            strict_hint=False,
            allow_enc_ws=True,
        )
    if not out:
        return text
    out.append(text[cursor:])
    return "".join(out)


_POST_RED_BEARER_CTX_RE = re.compile(
    r"(?i)(?:^|[\s\"'(\[{<>,;&?]|%(?:25)?(?:20|22|27|26|3[ab]|0[ad]))"
    r"bearer(?:%2520|%20|%09|\+|[ \t])+$"
)
_POST_RED_CLI_KV_CTX_RE = re.compile(
    r"(?i)(?:(?:^|[\s\"'(\[{<>,;&?]|%(?:25)?(?:20|22|27|26|3[bf]|0[ad]))"
    r"(?:--(?:" + _CLI_FLAG_NAMES + r")[= \t]+"
    r"|-(?:u)[ \t]*"
    r"|--(?:proxy-)?user[= \t]*"
    r"|(?:tok|token|password|passwd|pwd|pass|pw|secret|api[-_]?key|apikey|"
    r"auth[-_]?token|access[-_]?token|client[-_]?secret|ovh[-_]?(?:cons|consumer|app|application)[-_]?(?:key|secret))"
    r"(?:%2520|%20|\+|[ \t])*(?:%253[DdAa]|%3[DdAa]|[=:])(?:%2520|%20|\+|[ \t])*))$"
)


def _collapse_post_redacted_kv_cli_bearer(text: str) -> str:
    if REDACTION not in text:
        return text
    n = len(text)
    rlen = len(REDACTION)
    out: list[str] = []
    emit_pos = 0
    pos = 0
    has_pct = "%" in text
    while pos < n:
        idx = text.find(REDACTION, pos)
        if idx == -1:
            break
        ctx = text[max(emit_pos, idx - 48) : idx]
        is_bearer = _POST_RED_BEARER_CTX_RE.search(ctx) is not None
        is_kv_cli = (not is_bearer) and _POST_RED_CLI_KV_CTX_RE.search(ctx) is not None
        if not (is_bearer or is_kv_cli):
            pos = idx + rlen
            continue
        end = _consume_post_red_secret_tail(
            text,
            idx + rlen,
            strict_hint=not is_bearer,
            allow_enc_ws=has_pct,
        )
        if end > idx + rlen:
            # Preserve trailing dots on the consumed token when present.
            trailing_dots_start = end
            while trailing_dots_start > idx + rlen and text[trailing_dots_start - 1] == ".":
                trailing_dots_start -= 1
            out.append(text[emit_pos : idx + rlen])
            if trailing_dots_start < end:
                out.append(text[trailing_dots_start:end])
            emit_pos = end
            pos = end
        else:
            pos = idx + rlen
    if emit_pos == 0:
        return text
    out.append(text[emit_pos:])
    return "".join(out)


def _clean_auth_hdr_key(key_part: str) -> str:
    raw = _PCT_BYTE_RE.sub("", key_part) if "%" in key_part else key_part
    return _AUTH_HDR_NAME_CLEAN_RE.sub("", raw.lower())


def _is_auth_scheme_prefix(key_part: str, value: str, end_pos: int, full: str) -> bool:
    key_clean = _clean_auth_hdr_key(key_part)
    if key_clean not in _AUTH_HDR_KEYS:
        return False
    return value.lower() in _AUTH_SCHEMES and end_pos < len(full) and full[end_pos] == " "


def _is_auth_colon_prose(key_part: str, value: str) -> bool:
    if ":" not in key_part:
        return False
    return _clean_auth_hdr_key(key_part) == "auth" and value.lower() in _PROSE_WORDS


def _kv_fast_sub(match: re.Match[str]) -> str:
    key_part, val = match.group(1), match.group(2)
    if _is_auth_scheme_prefix(key_part, val, match.end(), match.string):
        return match.group(0)
    if _is_auth_colon_prose(key_part, val):
        return match.group(0)
    return key_part + _replace_quoted_or_raw(val)


def _kv_enc_sub(match: re.Match[str]) -> str:
    lead, key_part, val = match.group(1), match.group(2), match.group(3)
    if _is_auth_scheme_prefix(key_part, val, match.end(), match.string):
        return match.group(0)
    if _is_auth_colon_prose(key_part, val):
        return match.group(0)
    if _clean_auth_hdr_key(key_part) in _AUTH_HDR_KEYS:
        scheme_m = _ENC_AUTH_SCHEME_PREFIX_RE.match(val)
        if scheme_m is not None:
            return lead + key_part + scheme_m.group(0) + REDACTION
    return lead + key_part + _replace_quoted_or_raw(val)


def _bare_bearer_sub(match: re.Match[str]) -> str:
    prefix, val = match.group(1), match.group(2)
    if val == REDACTION or val.lower() in _PROSE_WORDS:
        return match.group(0)
    if val.isascii() and val.isalpha() and val.islower() and len(val) < 12:
        return match.group(0)
    return prefix + REDACTION


def _bare_token_sub(match: re.Match[str]) -> str:
    prefix, val = match.group(1), match.group(2)
    if val == REDACTION or val.lower() in _PROSE_WORDS:
        return match.group(0)
    if _has_token_secret_hint(val) or len(val) >= 16:
        return prefix + REDACTION
    return match.group(0)


def _bare_basic_sub(match: re.Match[str]) -> str:
    prefix, val = match.group(1), match.group(2)
    if val.lower() in _PROSE_WORDS:
        return match.group(0)
    if _has_token_secret_hint(val):
        return prefix + REDACTION
    return match.group(0)


def _bare_prose_pw_sub(match: re.Match[str]) -> str:
    prefix, val = match.group(1), match.group(2)
    if val == REDACTION:
        return match.group(0)
    if len(val) >= 2 and val[0] in ("\"", "'") and val[-1] == val[0]:
        return prefix + _replace_quoted_or_raw(val)
    core = val.rstrip(".")
    trailing = val[len(core) :] if core else ""
    if core == REDACTION or core.lower() in _PROSE_WORDS:
        return match.group(0)
    lower_prefix = prefix.lower()
    if " is " in lower_prefix or " was " in lower_prefix or _has_token_secret_hint(core) or len(core) >= 10:
        return prefix + REDACTION + trailing
    return match.group(0)


def _bare_prose_auth_sub(match: re.Match[str]) -> str:
    prefix, val = match.group(1), match.group(2)
    if val == REDACTION:
        return match.group(0)
    if len(val) >= 2 and val[0] in ("\"", "'") and val[-1] == val[0]:
        return prefix + _replace_quoted_or_raw(val)
    core = val.rstrip(".")
    trailing = val[len(core) :] if core else ""
    if core == REDACTION or core.lower() in _PROSE_WORDS:
        return match.group(0)
    if _has_token_secret_hint(core) or len(core) >= 12:
        return prefix + REDACTION + trailing
    return match.group(0)


def sanitize_diagnostic(raw: object, max_len: int | None = None) -> str:
    """Redact credentials/URIs/keys and strip terminal escapes in linear O(N) time."""
    if isinstance(raw, bytes):
        text = raw.decode("utf-8", errors="replace")
    elif isinstance(raw, str):
        text = raw
    else:
        text = str(raw)
    if not text:
        return ""

    is_ascii = text.isascii()
    if not is_ascii or "\x1b" in text:
        if "\x1b" in text or "\x9b" in text or "\x9d" in text or "\x90" in text or "\x98" in text or "\x9e" in text or "\x9f" in text:
            text = _ANSI_RE.sub("", text)
    if not is_ascii or "\r" in text or "\x0b" in text or "\x0c" in text:
        text = _LINEBREAK_RE.sub("\n", text)
    text = _CTRL_HIDDEN_RE.sub("", text)

    if "PRIVATE KEY" in text:
        text = _PEM_RE.sub(REDACTION, text)
    lower = text.lower()
    if "putty-user-key-file-" in lower:
        text = _PPK_FULL_RE.sub(REDACTION, text)
        lower = text.lower()
    if "private-lines" in lower:
        text = _PPK_HEADERLESS_RE.sub(REDACTION, text)
        lower = text.lower()
    if "private-mac" in lower or "private-hash" in lower:
        text = _PPK_MAC_ONLY_RE.sub(REDACTION, text)
        lower = text.lower()

    if "discord" in lower or "slack" in lower or "incomingwebhook" in lower or "bot" in lower:
        updated = _WEBHOOK_RE.sub(_webhook_sub, text)
        if updated != text:
            text = updated
            lower = text.lower()

    if "@" in text or "%" in text:
        updated = _redact_uri_userinfo(text)
        if updated is not text and updated != text:
            text = updated
            lower = text.lower()
    if "//" in text and REDACTION in text:
        updated = _collapse_dbl_slash_redacted(text)
        if updated != text:
            text = updated
            lower = text.lower()
    if "redacted" in lower:
        updated = _redact_slash_colon_redacted(text)
        if updated != text:
            text = updated
            lower = text.lower()
    has_pct = "%" in text

    if "authorization" in lower:
        text = _AUTH_JSON_RE.sub(_auth_json_sub, text)
        text = _AUTH_DIGEST_HDR_RE.sub(lambda m: m.group(1) + REDACTION, text)
        text = _redact_auth_scheme_headers(text)
    if "cookie" in lower:
        text = _COOKIE_JSON_RE.sub(_cookie_json_sub, text)
        text = _COOKIE_HDR_QUOTED_RE.sub(_cookie_hdr_quoted_sub, text)
        text = _COOKIE_HDR_RAW_RE.sub(_cookie_hdr_raw_sub, text)
    if "digest" in lower:
        text = _BARE_DIGEST_RE.sub(lambda m: m.group(1) + REDACTION, text)
    if "x-" in lower or "private-token" in lower:
        text = _VENDOR_HDR_RE.sub(_vendor_hdr_sub, text)

    if "-u" in lower or "--user" in lower or "--proxy-user" in lower:
        text = _CLI_USERPASS_RE.sub(_cli_up_sub, text)
    if "--" in text:
        text = _CLI_FLAG_RE.sub(_cli_sub, text)

    if has_pct or '\\"' in text:
        text = _KV_ENC_RE.sub(_kv_enc_sub, text)
    elif "=" in text or ":" in text:
        text = _KV_FAST_RE.sub(_kv_fast_sub, text)

    if REDACTION in text:
        text = _collapse_post_redacted_kv_cli_bearer(text)

    if "bearer" in lower:
        if has_pct:
            text = _BARE_BEARER_ENC_RE.sub(_bare_bearer_sub, text)
        else:
            text = _BARE_BEARER_FAST_RE.sub(_bare_bearer_sub, text)
    if "token" in lower:
        text = _BARE_TOKEN_RE.sub(_bare_token_sub, text)
    if "basic" in lower:
        text = _BARE_BASIC_RE.sub(_bare_basic_sub, text)
    if "pass" in lower or "pwd" in lower or "pw" in lower or "secret" in lower:
        text = _BARE_PROSE_PW_RE.sub(_bare_prose_pw_sub, text)
    if "auth" in lower:
        text = _BARE_PROSE_AUTH_RE.sub(_bare_prose_auth_sub, text)

    text = _STANDALONE_TOKEN_RE.sub(REDACTION, text)

    if "\n" in text or "\t" in text or "  " in text or (text and (text[0].isspace() or text[-1].isspace())):
        text = _WS_COLLAPSE_RE.sub(" ", text).strip()
    if max_len is not None and len(text) > max_len:
        if max_len <= 3:
            return text[:max_len]
        return text[: max_len - 3] + "..."
    return text


_INVALID_UNICODE_CATS: frozenset[str] = frozenset({"Cf", "Zl", "Zp"})


def _has_invalid_env_char(value: str) -> bool:
    if _INVALID_ENV_CHAR_RE.search(value) is not None:
        return True
    if value.isascii():
        return False
    return any(unicodedata.category(ch) in _INVALID_UNICODE_CATS for ch in value)


def _has_invalid_secret_or_url_char(value: str) -> bool:
    if _INVALID_SECRET_OR_URL_RE.search(value) is not None:
        return True
    if value.isascii():
        return False
    return any(unicodedata.category(ch) in _INVALID_UNICODE_CATS for ch in value)


def _is_valid_token(value: object) -> bool:
    return (
        isinstance(value, str)
        and bool(value.strip())
        and not _has_invalid_secret_or_url_char(value)
    )


def _validate_url(name: str, value: object) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    if _has_invalid_secret_or_url_char(value) or any(ch.isspace() for ch in value):
        raise ValueError(f"{name} must not contain NUL, control characters, or whitespace")
    return value


def build_env(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return the filtered, validated child environment for the managed consumer."""
    src: Mapping[str, object] = os.environ if environ is None else environ
    env: dict[str, str] = {}
    for key in ALLOWED_ENV:
        if key not in src or key in (NATS_TOKEN_ENV, NATS_URL_ENV):
            continue
        value = src[key]
        if isinstance(value, str) and not _has_invalid_env_char(value):
            env[key] = value

    token = src.get(NATS_TOKEN_ENV)
    if _is_valid_token(token) and isinstance(token, str):
        env[NATS_TOKEN_ENV] = token

    raw_url = src.get(NATS_URL_ENV)
    validated_url: str | None = None
    if raw_url is not None and raw_url != "":
        validated_url = _validate_url(NATS_URL_ENV, raw_url)

    raw_target = src.get(TARGET_URL_ENV)
    validated_target: str | None = None
    if raw_target is not None and raw_target != "":
        validated_target = _validate_url(TARGET_URL_ENV, raw_target)

    if validated_target is not None:
        env[NATS_URL_ENV] = validated_target
    elif validated_url is not None:
        env[NATS_URL_ENV] = validated_url

    return env


def _emit_json_error(
    stream: TextIO,
    code: str,
    message: str | None = None,
) -> None:
    error: dict[str, str] = {"code": code}
    if message is not None:
        error["message"] = message
    stream.write(json.dumps({"ok": False, "error": error}, allow_nan=False) + "\n")


def _validate_argv(argv: object) -> list[str] | None:
    if isinstance(argv, (str, bytes)) or not isinstance(argv, Sequence):
        return None
    cmd = list(argv)
    if not cmd:
        return None
    first = cmd[0]
    if not isinstance(first, str) or not first.strip() or _has_invalid_env_char(first):
        return None
    for arg in cmd:
        if not isinstance(arg, str) or "\x00" in arg or any(0xD800 <= ord(ch) <= 0xDFFF for ch in arg):
            return None
    return cmd


def _scrub_known_values(message: str, secrets: Sequence[str]) -> str:
    for secret in secrets:
        if len(secret) >= 4 and secret in message:
            message = message.replace(secret, REDACTION)
    return message


def main(
    argv: Sequence[str] | None = None,
    environ: Mapping[str, str] | None = None,
    exec_fn: Callable[[str, list[str], dict[str, str]], NoReturn] | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Validate inputs, build the minimal env, and exec the target command."""
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    src_env = os.environ if environ is None else environ
    cmd_in = sys.argv[1:] if argv is None else argv
    runner = os.execvpe if exec_fn is None else exec_fn

    try:
        env = build_env(src_env)
    except ValueError as exc:
        _emit_json_error(out, "INVALID_NATS_URL", sanitize_diagnostic(str(exc), max_len=DEFAULT_MAX_DIAG_CHARS))
        return 1

    if not env.get(NATS_TOKEN_ENV):
        _emit_json_error(out, "MANAGED_CREDENTIAL_MISSING")
        return 1

    cmd = _validate_argv(cmd_in)
    if cmd is None:
        err.write("error: invalid command arguments\n")
        return 2

    known_secrets = [
        val
        for val in (
            env.get(NATS_TOKEN_ENV, ""),
            env.get(NATS_URL_ENV, ""),
            src_env.get(TARGET_URL_ENV, "") if isinstance(src_env.get(TARGET_URL_ENV), str) else "",
        )
        if val
    ]

    try:
        runner(cmd[0], cmd, env)
    except FileNotFoundError as exc:
        raw_msg = exc.strerror if exc.strerror else f"{type(exc).__name__}: {exc}"
        msg = sanitize_diagnostic(_scrub_known_values(raw_msg, known_secrets), max_len=DEFAULT_MAX_DIAG_CHARS)
        _emit_json_error(out, "EXEC_FAILED", msg)
        return 127
    except PermissionError as exc:
        raw_msg = exc.strerror if exc.strerror else f"{type(exc).__name__}: {exc}"
        msg = sanitize_diagnostic(_scrub_known_values(raw_msg, known_secrets), max_len=DEFAULT_MAX_DIAG_CHARS)
        _emit_json_error(out, "EXEC_FAILED", msg)
        return 126
    except (OSError, ValueError) as exc:
        raw_msg = exc.strerror if isinstance(exc, OSError) and exc.strerror else f"{type(exc).__name__}: {exc}"
        msg = sanitize_diagnostic(_scrub_known_values(raw_msg, known_secrets), max_len=DEFAULT_MAX_DIAG_CHARS)
        _emit_json_error(out, "EXEC_FAILED", msg)
        return 126
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130) from None
