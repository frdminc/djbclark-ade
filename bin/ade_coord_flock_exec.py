#!/usr/bin/env python3
"""Acquire an exclusive non-blocking flock on <state_dir>/daemon.lock and exec target daemon."""
from __future__ import annotations

import argparse
import errno
import fcntl
import os
from pathlib import Path
import re
import stat
import sys
from typing import NoReturn
import unicodedata

EXIT_LOCKED = 75
MAX_PATH_LEN = 4096
MAX_HOME_LEN = 4096
MAX_DIAG_LEN = 1024
LOCK_FILENAME = "daemon.lock"
MAX_LOCK_OPEN_ATTEMPTS = 3

# --- Diagnostic sanitizer (strictly O(N), zero backtracking hazards) ---

_ANSI_OSC_RE = re.compile(
    r"(?:\x1b[\]PX^_]|[\x90\x98\x9d\x9e\x9f])"
    r"[^\x07\x1b\x9c]*"
    r"(?:\x1b(?!\\)[^\x07\x1b\x9c]*)*"
    r"(?:\x07|\x1b\\|\x9c|$)"
)
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*(?:[@-~]|$)")
_ANSI_ESC_RE = re.compile(r"\x1b[\x20-\x2f]+[0-\x7e]|\x1b[\x30-\x7e]")
_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    r"\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]+"
)
_WS_CTRL_RE = re.compile(r"[\r\n\t]+")

_PEM_BEGIN_RE = re.compile(
    r"-----BEGIN [A-Z0-9 _-]{0,64}PRIVATE KEY(?: BLOCK)?-----"
)
_PEM_END_RE = re.compile(
    r"-----END [A-Z0-9 _-]{0,64}PRIVATE KEY(?: BLOCK)?-----"
)
_PPK_BEGIN_RE = re.compile(r"PuTTY-User-Key-File-\d+:")
_PPK_MAC_RE = re.compile(r"Private-MAC:\s*[0-9A-Fa-f]+")
_PPK_ORPHAN_MAC_RE = re.compile(r"\bPrivate-MAC:\s*[0-9A-Fa-f]{16,}")
_AGE_SECRET_RE = re.compile(r"(?<![A-Za-z0-9_-])AGE-SECRET-KEY-1[A-Z0-9]{10,}")

_SLASH_PAT = r"(?:/|%2[fF]|%252[fF])"
_COLON_PAT = r"(?::|%3[aA]|%253[aA])"
_AT_PAT = r"(?:@|%40|%2540)"
_EQ_PAT = r"(?:=|%3[dD]|%253[dD])"
_SPACE_PAT = r"(?:[ \t]|%20|%2520)+"

_DISCORD_WEBHOOK_RE = re.compile(
    r"(?i)((?:canary\.|ptb\.)?discord(?:app)?\.com"
    + _SLASH_PAT
    + r"api"
    + _SLASH_PAT
    + r"(?:v\d+"
    + _SLASH_PAT
    + r")?webhooks"
    + _SLASH_PAT
    + r")[0-9]+"
    + _SLASH_PAT
    + r"(?!\[REDACTED\])[^\s\"'<>&#?;,)\]\[]+"
)
_SLACK_WEBHOOK_RE = re.compile(
    r"(?i)(hooks\.slack(?:-gov)?\.com"
    + _SLASH_PAT
    + r"(?:services|triggers|workflows)"
    + _SLASH_PAT
    + r")(?!\[REDACTED\])[A-Za-z0-9_-]+"
    + _SLASH_PAT
    + r"[A-Za-z0-9_-]+"
    + _SLASH_PAT
    + r"[A-Za-z0-9_-]+"
)

_SCHEME_SEP_RE = re.compile(r"(?i):" + _SLASH_PAT + _SLASH_PAT + r"|%3a%2f%2f|%253a%252f%252f")
_AT_SEP_RE = re.compile(r"(?i)" + _AT_PAT)
_COLON_SEP_RE = re.compile(r"(?i)" + _COLON_PAT)
_SLASH_SEP_RE = re.compile(r"(?i)" + _SLASH_PAT)
_TOKEN_RE = re.compile(r"[^\s\"'<>(),;]+")
_TRAILING_COLON_DIGITS_SLASH_RE = re.compile(
    r"(?i)^([^:/%]+)(?:" + _COLON_PAT + r")([0-9]+)(?:" + _SLASH_PAT + r")$"
)

_C1_START_RE = re.compile(r"[\x90\x98\x9b\x9c\x9d\x9e\x9f]")
_REDACTED_END_RE = re.compile(r"(?i)\[+REDACTED\]+$")
_NEXT_USERINFO_RE = re.compile(
    r"(?i)^(?:[^\s\"'<>@#?%]+|%(?!40|2540))+(?=" + _AT_PAT + r")"
)
_SCHEME_SP_USERINFO_RE = re.compile(
    r"(?i)([A-Za-z][A-Za-z0-9+.-]*:"
    + _SLASH_PAT
    + _SLASH_PAT
    + r"|%3a%2f%2f|%253a%252f%252f)"
    r"([ \t]+)"
    r"(?P<ui>(?:[^\s\"'<>@?#/%]|%(?!40|2540)|/(?!@))+"
    r"(?:" + _COLON_PAT + r"[ \t]+(?:[^\s\"'<>@?#/%]|%(?!40|2540))+)?"
    r")(?=" + _AT_PAT + r")"
)
_RED_AT_BARE_TOK_RE = re.compile(
    r"(?i)(\[+REDACTED\]+)([ \t]*)("
    + _AT_PAT
    + r")("
    + _SLASH_PAT
    + r"?)(?!\[REDACTED\])([^\s\"'<>&#?;,)/@]+)"
)

_RED_ATOM = r"\[+REDACTED\]+"
_RED_SEP_CHAR = r"(?:[ \t]|//|%2[fF]%2[fF]|%252[fF]%252[fF])*"
_RED_RUN = _RED_ATOM + r"(?:" + _RED_SEP_CHAR + _RED_ATOM + r")*"
_RED_TSEP = r"(?:[ \t]|//|%2[fF]%2[fF]|%252[fF]%252[fF])+"
_SLASH_LEAD = r"(?://[ \t]*|%2[fF]%2[fF][ \t]*|%252[fF]%252[fF][ \t]*)*"

_PROSE_STOPWORDS = frozenset({
    "a", "an", "the", "is", "are", "was", "were", "be", "been", "being",
    "has", "have", "had", "do", "does", "did", "not", "no", "of", "in",
    "on", "at", "to", "for", "from", "with", "by", "as", "into", "or",
    "and", "if", "when", "while", "after", "before", "during", "because",
    "that", "this", "these", "those", "it", "its", "can", "cannot", "may",
    "must", "should", "could", "would", "will", "ok", "done", "sent",
    "used", "bad", "got", "see", "try", "use", "run", "set", "get",
    "failed", "fail", "error", "errors", "warning", "warn", "info", "debug",
    "fatal", "panic", "denied", "invalid", "missing", "expired", "required",
    "rejected", "received", "returned", "found", "seen", "unauthorized",
    "forbidden", "timeout", "timed", "out", "refused", "reset", "closed",
    "eof", "empty", "none", "null", "true", "false", "usage", "help",
    "mode", "format", "check", "file", "line", "parse", "type", "value",
    "values", "key", "keys", "name", "field", "param", "flag", "option",
    "auth", "authentication", "authorization", "header", "headers", "token",
    "tokens", "request", "response", "server", "client", "connection",
    "host", "port", "path", "dir", "lock", "lockfile", "command", "argv",
    "args", "char", "chars", "byte", "bytes", "len", "length", "expected",
    "actual", "http", "https", "url", "uri", "curl", "wget", "git",
    "python", "node", "exit", "rc", "pid", "uid", "gid", "perm", "perms",
    "permission", "permissions", "untrusted", "absolute", "relative",
    "please", "retry", "note", "status", "code", "attribute", "summary",
    "notes", "report", "logs", "log", "message", "started", "stopped",
    "contacting", "connecting", "writing", "reading", "opening", "closing",
    "good", "news", "arrived", "bucket", "buckets", "exceeded", "exhausted",
    "depleted", "refill", "refilled", "refilling", "refresh", "refreshed",
    "refreshing", "remaining", "available", "consumed", "acquired", "released",
    "allocated", "quota", "burst", "budget", "count", "counter", "rate",
    "limit", "limits", "limited", "throttled", "window", "windows", "pool",
    "pools", "resets", "resetting", "revoked", "rotated", "rotation",
    "renewed", "issued", "minted", "cached", "stored", "saved", "loaded",
    "cleared", "deleted", "removed", "updated", "created", "hit",
    "hits", "miss", "misses", "slot", "slots", "wait", "delay", "flow",
    "cost", "step", "unit", "units", "algorithm", "capacity", "state",
    "level", "low", "high", "full", "ready", "active", "inactive", "stale",
    "fresh", "valid", "blank", "short", "long", "reached", "blocked",
    "allowed", "dropped", "skipped", "ignored", "paused", "present",
    "absent", "provided", "supplied", "accepted", "matched", "mismatch",
    "mismatched", "unknown", "unsupported", "malformed", "corrupt",
    "truncated", "needed", "granted", "drain", "drained", "fill", "filled",
    "starved", "starvation", "backpressure", "policy", "metric", "metrics",
    "end", "next", "start", "begin", "prev", "last", "first", "back",
    "here", "there", "then", "also", "only", "more", "less", "again",
    "still", "now", "later",
})

_DIGEST_PARAM_NAMES = (
    r"(?:username\*?|realm|nonce|cnonce|uri|response|opaque|algorithm|"
    r"qop|nc|userhash|domain|stale|nextnonce|rspauth|charset)"
)
_DIGEST_PAIR_PAT = _DIGEST_PARAM_NAMES + r"=(?:\"(?:[^\"\\]|\\.)*\"|[^\s,;\"<>)]+)"
_DIGEST_RFC7616_RE = re.compile(
    r"(?i)\b(Digest)(?P<sep>"
    + _SPACE_PAT
    + r"|:[ \t]*)(?:"
    + _DIGEST_PAIR_PAT
    + r"(?:[ \t]*,[ \t]*"
    + _DIGEST_PAIR_PAT
    + r")*"
    + r"|"
    + _RED_RUN
    + r"|\[\[[^\s,;\"'<>)\]]+\]\])"
)
_DIGEST_REDACTED_RE = re.compile(
    r"(?i)\b(Digest)(?P<sep>"
    + _SPACE_PAT
    + r"|:[ \t]*)(?P<q>[\"']?)"
    + _RED_RUN
    + r"(?P=q)(?:(?:"
    + _RED_TSEP
    + r"(?:"
    + _DIGEST_PAIR_PAT
    + r"|[^\s,;\"'<>)]+)|[ \t]*,[ \t]*"
    + _DIGEST_PAIR_PAT
    + r")(?:[ \t]*,[ \t]*"
    + _DIGEST_PAIR_PAT
    + r")*)?"
)

_AUTH_SCHEME_RE = re.compile(
    r"(?i)\b(Bearer|Token|Basic)"
    + r"(?P<sep>"
    + _SPACE_PAT
    + r"|"
    + _EQ_PAT
    + r"[ \t]*)"
    + r"(?:\"+|'+)?"
    + r"(?P<lead>"
    + _SLASH_LEAD
    + r")"
    + r"(?P<val>(?:"
    + _RED_RUN
    + r"[^\s\"'<>&#?;,)]*|[^\s\"'<>&#?;,)\]]+))"
)
_AUTH_SCHEME_TAIL_RE = re.compile(
    r"(?i)\b(Bearer|Token|Basic|Digest)"
    + r"(?P<sep>"
    + _SPACE_PAT
    + r"|"
    + _EQ_PAT
    + r"[ \t]*|"
    + _COLON_PAT
    + r"[ \t]*)"
    + r"(?P<q>[\"']?)"
    + r"(?:"
    + _SLASH_LEAD
    + r")"
    + _RED_RUN
    + _RED_TSEP
    + r"(?P<tail>[^\s\"'<>&#?;,)\]]+)"
)

_HEADER_EXACT_SET = frozenset({
    "authorization", "proxy-authorization",
    "api-key", "api_key", "apikey",
    "private-token", "private_token",
    "auth-token", "auth_token",
    "access-token", "access_token",
    "x-ovh-application", "x-ovh-consumer",
    "x-ovh-app-key", "x-ovh-application-secret",
    "x-ovh-consumer-key",
})
_HEADER_X_MARKERS = (
    "api-key", "api_key", "apikey",
    "auth-token", "auth_token",
    "access-token", "access_token",
    "session-token", "session_token",
    "csrf-token", "csrf_token",
    "xsrf-token", "xsrf_token",
    "private-token", "private_token",
    "secret", "token", "signature", "credential",
)
_HEADER_SCAN_RE = re.compile(r"([A-Za-z][A-Za-z0-9_-]*)")
_HEADER_SEP_VAL_RE = re.compile(
    r"(?i)(?P<sep>[ \t]*[:=][ \t]*|"
    + _SPACE_PAT
    + r")(?!(?:Bearer|Token|Basic|Digest)\b)"
    + r"(?P<lead>"
    + _SLASH_LEAD
    + r")"
    + r"(?P<val>(?:AWS4-HMAC-SHA256[ \t]+[^\n\"'<>]+|"
    + _RED_RUN
    + r"|[^\s\"'<>&#?;,)\]]+))"
)
_HEADER_TAIL_AFTER_RE = re.compile(
    r"(?i)(?P<sep>[ \t]*[:=][ \t]*|[ \t]+)"
    r"(?:"
    + _SLASH_LEAD
    + r")"
    + _RED_RUN
    + _RED_TSEP
    + r"(?P<tail>[^\s\"'<>&#?;,)\]]+)"
)
_COOKIE_HEADER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])((?:set-)?cookie)([ \t]*:[ \t]*)"
    r"(?P<val>[^\"'\r\n<>}]+)"
)

_CLI_FLAG_NAMES = (
    r"(?:access[-_]token|refresh[-_]token|id[-_]token|auth[-_]token|api[-_]token|"
    r"bot[-_]token|session[-_]token|bearer[-_]token|bearer|oauth[-_]token|"
    r"csrf[-_]token|xsrf[-_]token|token|api[-_]key|apikey|x[-_]api[-_]key|"
    r"secret[-_]key|client[-_]secret|app[-_]secret|webhook[-_]secret|"
    r"signing[-_]secret|shared[-_]secret|private[-_]key|secret|"
    r"aws[-_]secret[-_]access[-_]key|aws[-_]session[-_]token|"
    r"password|passwd|passphrase|pwd|pass|authorization|auth|"
    r"credential|credentials|cred|cookie|webhook[-_]url|webhook|sig|signature|hmac)"
)
_CLI_FLAG_KV_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(--"
    + _CLI_FLAG_NAMES
    + r")(=[ \t]*|[ \t]+)"
    + r"(?:\"(?P<dq>(?:[^\"\\]|\\.)*)\"|'(?P<sq>(?:[^'\\]|\\.)*)'|(?P<lead>"
    + _SLASH_LEAD
    + r")(?P<uq>"
    + _RED_RUN
    + r"|[^\s\"'<>&#?;,)]+))"
)
_CLI_FLAG_TAIL_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(--"
    + _CLI_FLAG_NAMES
    + r")(=[ \t]*|[ \t]+)"
    + r"(?P<q>[\"']?)"
    + r"(?:"
    + _SLASH_LEAD
    + r")"
    + _RED_RUN
    + _RED_TSEP
    + r"(?P<tail>[^\s\"'<>&#?;,)]+)"
)
_CLI_USER_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(--(?:proxy-)?user|-u|-U)(=[ \t]*|[ \t]+)"
    r"(?:\"(?P<dq>(?:[^\"\\]|\\.)*)\"|'(?P<sq>(?:[^'\\]|\\.)*)'|"
    r"(?P<uq>[^\s\"'<>&#?;,)]*:(?:\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|[^\s\"'<>&#?;,)]*)))"
)
_CLI_USER_TAIL_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(--(?:proxy-)?user|-u|-U)(=[ \t]*|[ \t]+)"
    r"(?P<q>[\"']?)"
    + r"(?:"
    + _SLASH_LEAD
    + r")"
    + _RED_RUN
    + _RED_TSEP
    + r"(?P<tail>[^\s\"'<>&#?;,)]+)"
)

_SECRET_PARAM_SET = frozenset({
    "access_token", "access-token", "refresh_token", "refresh-token",
    "id_token", "id-token", "auth_token", "auth-token",
    "api_token", "api-token", "session_token", "session-token",
    "csrf_token", "csrf-token", "xsrf_token", "xsrf-token",
    "oauth_token", "oauth-token", "bot_token", "bot-token",
    "webhook_token", "webhook-token", "bearer_token", "bearer-token",
    "private_token", "private-token", "slack_token", "slack-token",
    "github_token", "github-token", "gitlab_token", "gitlab-token",
    "npm_token", "npm-token", "pypi_token", "pypi-token",
    "hf_token", "hf-token", "aws_session_token", "aws-session-token",
    "x-amz-security-token", "x_amz_security_token",
    "x-amz-signature", "x_amz_signature",
    "x-amz-credential", "x_amz_credential",
    "x-goog-signature", "x_goog_signature",
    "x-goog-credential", "x_goog_credential",
    "x-goog-api-key", "x_goog_api_key",
    "x-api-key", "x_api_key", "x-auth-token", "x_auth_token",
    "x-access-token", "x_access_token",
    "aws_secret_access_key", "aws-secret-access-key",
    "api_key", "api-key", "apikey", "secret_key", "secret-key",
    "private_key", "private-key", "signing_key", "signing-key",
    "access_key", "access-key", "auth_key", "auth-key",
    "client_secret", "client-secret", "app_secret", "app-secret",
    "webhook_secret", "webhook-secret", "signing_secret", "signing-secret",
    "shared_secret", "shared-secret", "secret", "token",
    "proxy-authorization", "proxy_authorization", "authorization", "auth",
    "db_password", "db-password", "user_password", "user-password",
    "admin_password", "admin-password", "smtp_password", "smtp-password",
    "redis_password", "redis-password", "password", "passwd",
    "passphrase", "pwd", "pass", "credential", "credentials", "cred",
    "set-cookie", "set_cookie", "cookie",
    "session_id", "session-id", "sessionid", "session", "sid",
    "signature", "sig", "sas",
    "ovh_application", "ovh-application", "ovh_consumer", "ovh-consumer",
    "ovh_application_key", "ovh-application-key",
    "ovh_application_secret", "ovh-application-secret",
    "ovh_consumer_key", "ovh-consumer-key",
    "redirect_uri", "redirect-uri", "redirect_url", "redirect-url",
    "return_url", "return-url", "next_url", "next-url",
    "callback_url", "callback-url", "webhook_url", "webhook-url",
    "callback", "redirect", "href", "url",
})
_SECRET_NAME_SUFFIXES = (
    "_token", "-token",
    "_secret", "-secret",
    "_password", "-password",
    "_passwd", "-passwd",
    "_passphrase", "-passphrase",
    "_pwd", "-pwd",
    "_pass", "-pass",
    "_pw", "-pw",
    "_api_key", "-api-key",
    "_apikey", "-apikey",
    "_access_key", "-access-key",
    "_secret_key", "-secret-key",
    "_private_key", "-private-key",
    "_signing_key", "-signing-key",
    "_auth_key", "-auth-key",
    "_app_key", "-app-key",
    "_application_key", "-application-key",
    "_application_secret", "-application-secret",
    "_consumer_key", "-consumer-key",
    "_credential", "-credential",
    "_credentials", "-credentials",
    "_signature", "-signature",
    "_hmac", "-hmac",
)
_COLON_KV_SKIP_SET = frozenset({
    "authorization", "proxy-authorization",
    "cookie", "set-cookie", "set_cookie",
    "url", "uri", "href", "callback", "redirect",
    "redirect_uri", "redirect-uri", "redirect_url", "redirect-url",
    "return_url", "return-url", "next_url", "next-url",
    "callback_url", "callback-url",
})
_COLON_KV_TRIGGERS = (
    "token", "secret", "pass", "pwd", "_pw", "-pw", "key",
    "cred", "sig", "hmac", "session", "sid", "sas", "auth", "ovh",
    "webhook",
)
_QUERY_KV_TRIGGERS = _COLON_KV_TRIGGERS + (
    "url", "href", "callback", "redirect", "cookie",
)
_VAL_STOP = r"(?:(?!%26|%2526|%3[bB]|%253[bB])[^\s\"'<>&#;),])+"
_QUERY_KEY_RE = re.compile(
    r"(?i)(%25(?:26|3[fFbB])|%(?:26|3[fFbB])|[?&;])?([A-Za-z0-9_-]+)(" + _EQ_PAT + r")"
)
_QUERY_VAL_TAIL_RE = re.compile(
    r"(?i)[ \t]*(?:"
    + r"\"(?P<dq>(?:[^\"\\]|\\.)*)\""
    + r"|'(?P<sq>(?:[^'\\]|\\.)*)'"
    + r"|(?P<lead>"
    + _SLASH_LEAD
    + r")(?P<val>(?:"
    + _RED_RUN
    + r"(?:"
    + _RED_TSEP
    + r"(?P<tail>[^\s\"'<>&#?;,)\]]+)|(?=$|[\s\"'<>&#;,)]))"
    + r"|"
    + _VAL_STOP
    + r")))"
)
_COLON_KEY_RE = re.compile(r"(?i)([A-Za-z0-9_-]+)(" + _COLON_PAT + r"[ \t]*)")
_COLON_VAL_TAIL_RE = re.compile(
    r"(?i)(?:"
    + r"\"(?P<dq>(?:[^\"\\]|\\.)*)\""
    + r"|'(?P<sq>(?:[^'\\]|\\.)*)'"
    + r"|(?P<lead>"
    + _SLASH_LEAD
    + r")(?P<val>(?:"
    + _RED_RUN
    + r"(?:"
    + _RED_TSEP
    + r"(?P<tail>[^\s\"'<>&#?;,)\]]+)|(?=$|[\s\"'<>&#;,)]))"
    + r"|"
    + r"[^\s\"'<>&#;,)]+"
    + r")))"
)
_JSON_KV_RE = re.compile(r'"([A-Za-z0-9_-]+)"([ \t]*:[ \t]*")((?:[^"\\]|\\.)*)(")')
_JSON_ESC_KV_RE = re.compile(
    r'(?P<pre>(?P<bs>\\+)"(?P<key>[A-Za-z0-9_-]+)(?P=bs)"[ \t]*:[ \t]*(?P=bs)")'
    r'(?P<val>(?:[^"\\]|\\\\|\\(?!"))*)'
    r'(?P<end>(?P=bs)")'
)

_CHAINED_SLASH_RE = re.compile(
    r"(?i)(//|%2[fF]%2[fF]|%252[fF]%252[fF])"
    r"[ \t]*("
    + _RED_RUN
    + r")"
    + _RED_TSEP
    + r"([^\s\"'<>&#?;,)\]]+)"
)
_CHAINED_SLASH_BARE_RE = re.compile(
    r"(?i)(//|%2[fF]%2[fF]|%252[fF]%252[fF])"
    r"[ \t]+("
    + _RED_RUN
    + r")"
)

_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]{8,})?|"
    r"github_pat_[A-Za-z0-9_]{12,}|"
    r"gh[pousr]_[A-Za-z0-9_]{10,}|"
    r"sk-ant-[A-Za-z0-9_-]{10,}|"
    r"sk-proj-[A-Za-z0-9_-]{10,}|"
    r"sk-svcacct-[A-Za-z0-9_-]{10,}|"
    r"sk-admin-[A-Za-z0-9_-]{10,}|"
    r"sk_(?:live|test)_[A-Za-z0-9]{12,}|"
    r"rk_(?:live|test)_[A-Za-z0-9]{12,}|"
    r"whsec_[A-Za-z0-9]{12,}|"
    r"sk-[A-Za-z0-9_-]{16,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"xapp-\d-[A-Za-z0-9-]{12,}|"
    r"(?:AKIA|ASIA|AROA|AIDA|AGPA|ANPA|ANVA)[A-Z0-9]{16}(?![A-Z0-9])|"
    r"AIza[A-Za-z0-9_-]{20,}|"
    r"ya29\.[A-Za-z0-9._-]{16,}|"
    r"gl(?:pat|dt|rt)-[A-Za-z0-9_-]{10,}|"
    r"hf_[A-Za-z0-9]{10,}|"
    r"npm_[A-Za-z0-9]{10,}|"
    r"pypi-[A-Za-z0-9_-]{10,}|"
    r"do[por]_v1_[A-Fa-f0-9]{16,}|"
    r"lin_api_[A-Za-z0-9]{10,}|"
    r"ntn_[A-Za-z0-9]{16,}|"
    r"pscale_tkn_[A-Za-z0-9_]{12,}|"
    r"sbp_[A-Za-z0-9]{16,}|"
    r"r8_[A-Za-z0-9]{16,}|"
    r"gsk_[A-Za-z0-9]{16,}|"
    r"pplx-[A-Za-z0-9]{16,}|"
    r"xai-[A-Za-z0-9]{16,}|"
    r"cfut_[A-Za-z0-9_-]{16,}|"
    r"dapi[0-9a-f]{32}(?![0-9a-f])|"
    r"shpat_[0-9a-f]{32}(?![0-9a-f])|"
    r"LTAI[A-Za-z0-9]{16,}|"
    r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|"
    r"[0-9]{8,12}:AA[A-Za-z0-9_-]{20,}"
    r")"
)
_DER_PRIVKEY_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])(?:"
    r"MII[A-Za-z0-9+/_-]{50,}={0,2}|"
    r"MIGH[A-Za-z0-9+/_-]{40,}={0,2}|"
    r"MHcC[A-Za-z0-9+/_-]{40,}={0,2}|"
    r"MC4C[A-Za-z0-9+/_-]{36,}={0,2}"
    r")"
)

_BRACKET_COLLAPSE_RE = re.compile(r"\[+REDACTED\]+")
_ADJ_REDACTED_RE = re.compile(r"(?:\[REDACTED\]){2,}")


def _is_tail_secret(word: str) -> bool:
    """Return True if word may be a smuggled secret tail rather than prose."""
    if not word:
        return False
    if word.startswith("--"):
        return False
    if _BRACKET_COLLAPSE_RE.fullmatch(word):
        return False
    stripped = word.strip(".,:;!?'\")(")
    if not stripped:
        return False
    if stripped.lower() in _PROSE_STOPWORDS:
        return False
    return True


def _is_redacted_marker(val: str) -> bool:
    if not val or val[0] != "[" or val[-1] != "]":
        return False
    if val == "[REDACTED]":
        return True
    return bool(_BRACKET_COLLAPSE_RE.fullmatch(val))


def _redact_pem_and_ppk(text: str) -> str:
    """Redact PEM/OpenSSH private key blocks and PuTTY PPK blocks in O(N)."""
    out: list[str] = []
    pos = 0
    length = len(text)
    while pos < length:
        pem_m = _PEM_BEGIN_RE.search(text, pos)
        ppk_m = _PPK_BEGIN_RE.search(text, pos)
        if pem_m is None and ppk_m is None:
            out.append(text[pos:])
            break
        if pem_m is not None and (ppk_m is None or pem_m.start() <= ppk_m.start()):
            out.append(text[pos:pem_m.start()])
            out.append("[REDACTED]")
            end_m = _PEM_END_RE.search(text, pem_m.end())
            if end_m is None:
                pos = length
                break
            pos = end_m.end()
        elif ppk_m is not None:
            out.append(text[pos:ppk_m.start()])
            out.append("[REDACTED]")
            mac_m = _PPK_MAC_RE.search(text, ppk_m.end())
            if mac_m is None:
                pos = length
                break
            pos = mac_m.end()
    result = "".join(out)
    result = _PEM_END_RE.sub("[REDACTED]", result)
    result = _PPK_ORPHAN_MAC_RE.sub("Private-MAC: [REDACTED]", result)
    return _AGE_SECRET_RE.sub("[REDACTED]", result)


def _split_authority_and_rest(seg: str) -> tuple[str, str]:
    """Split a post-scheme segment into authority-prefix and path/query tail."""
    slash_m = _SLASH_SEP_RE.search(seg)
    cut = len(seg)
    if slash_m is not None:
        cut = slash_m.start()
        before_slash = seg[:cut]
        if before_slash and "?" not in before_slash and "#" not in before_slash:
            at_after = _AT_SEP_RE.match(seg, slash_m.end())
            if at_after is not None:
                if _COLON_SEP_RE.search(before_slash) is not None and _SLASH_SEP_RE.search(before_slash) is None:
                    port_m = _TRAILING_COLON_DIGITS_SLASH_RE.match(seg[:slash_m.end()])
                    if port_m is not None:
                        host_like = port_m.group(1)
                        if "." in host_like or host_like.lower() == "localhost":
                            return seg[:cut], seg[cut:]
                    return seg[:at_after.end()], seg[at_after.end():]
                if "." not in before_slash and before_slash.lower() != "localhost" and "=" not in before_slash:
                    return seg[:at_after.end()], seg[at_after.end():]
            else:
                has_colon = _COLON_SEP_RE.search(before_slash) is not None
                is_port = False
                if has_colon:
                    port_m = _TRAILING_COLON_DIGITS_SLASH_RE.match(seg[:slash_m.end()])
                    if port_m is not None:
                        host_like = port_m.group(1)
                        is_port = "." in host_like or host_like.lower() == "localhost"
                bare_auth_like = (
                    not has_colon
                    and "." not in before_slash
                    and before_slash.lower() != "localhost"
                    and "=" not in before_slash
                )
                if (has_colon and not is_port) or bare_auth_like:
                    at_later = _AT_SEP_RE.search(seg, slash_m.end())
                    if at_later is not None:
                        q_idx = seg.find("?", slash_m.end(), at_later.start())
                        h_idx = seg.find("#", slash_m.end(), at_later.start())
                        if q_idx < 0 and h_idx < 0:
                            return seg[:at_later.end()], seg[at_later.end():]
    for ch_idx in range(cut):
        if seg[ch_idx] in "?#":
            return seg[:ch_idx], seg[ch_idx:]
    return seg[:cut], seg[cut:]


def _last_sep_span(text_lower: str, seps: tuple[str, ...]) -> tuple[int, int]:
    """Return (start, end) of the rightmost separator match, or (-1, -1)."""
    best_start = -1
    best_end = -1
    for sep in seps:
        idx = text_lower.rfind(sep)
        if idx > best_start or (idx == best_start and idx >= 0 and idx + len(sep) > best_end):
            best_start = idx
            best_end = idx + len(sep)
    return best_start, best_end


def _last_sep_end(text_lower: str, seps: tuple[str, ...]) -> int:
    """Return end index after the rightmost separator match, or -1."""
    return _last_sep_span(text_lower, seps)[1]


def _first_sep_span(text_lower: str, seps: tuple[str, ...]) -> tuple[int, int]:
    """Return (start, end) of leftmost separator match, or (-1, -1)."""
    best_start = -1
    best_end = -1
    for sep in seps:
        idx = text_lower.find(sep)
        if idx >= 0 and (best_start < 0 or idx < best_start or (idx == best_start and idx + len(sep) > best_end)):
            best_start = idx
            best_end = idx + len(sep)
    return best_start, best_end


_EQ_SEPS = ("%253d", "%3d", "=")
_SLASH_SEPS = ("%252f", "%2f", "/")
_COLON_SEPS = ("%253a", "%3a", ":")


def _ends_with_colon_slash(body_lower: str) -> str | None:
    """If body_lower ends with colon+slash (raw/1x/2x pct-encoded), return that suffix."""
    for sl in _SLASH_SEPS:
        if body_lower.endswith(sl):
            before = body_lower[:-len(sl)]
            for col in _COLON_SEPS:
                if before.endswith(col):
                    return col + sl
    return None


def _is_benign_at_host(val: str) -> bool:
    """Return True if val after `[REDACTED]@` looks like a host/domain rather than a bare token."""
    vl = val.lower()
    if vl.startswith("["):
        return True
    if "." in val:
        return True
    if vl == "localhost" or vl.startswith("localhost:"):
        return True
    return False


def _redact_bare_userinfo_segment(seg: str) -> str:
    """Redact bare user:pw@host, user:/@host, user/pw@host, //user@host, and secret@/ in O(N)."""
    if not seg:
        return seg
    seg_lower = seg.lower()
    seg_len = len(seg)
    has_pct = "%" in seg_lower
    out: list[str] = []
    append = out.append
    cursor = 0
    for m in _AT_SEP_RE.finditer(seg):
        at_start = m.start()
        at_end = m.end()
        if at_start == cursor:
            append(seg[at_start:at_end])
            cursor = at_end
            continue
        body = seg[cursor:at_start]
        body_lower = seg_lower[cursor:at_start]
        if body_lower == "[redacted]":
            append(body)
            append(seg[at_start:at_end])
            cursor = at_end
            continue

        prefix = ""
        b0 = body_lower[0]
        dbl_len = 0
        if b0 == "/" and body_lower.startswith("//"):
            dbl_len = 2
        elif has_pct and b0 == "%":
            if body_lower.startswith("%2f%2f"):
                dbl_len = 6
            elif body_lower.startswith("%252f%252f"):
                dbl_len = 10

        if dbl_len:
            prefix = body[:dbl_len]
            body = body[dbl_len:]
            body_lower = body_lower[dbl_len:]
            if body and not _is_redacted_marker(body):
                if _first_sep_span(body_lower, _SLASH_SEPS)[0] < 0 or _ends_with_colon_slash(body_lower) is not None:
                    append(prefix)
                    append("[REDACTED]")
                    append(seg[at_start:at_end])
                    cursor = at_end
                    continue
            elif body:
                append(prefix)
                append(body)
                append(seg[at_start:at_end])
                cursor = at_end
                continue

        if "=" in body or (has_pct and ("%3d" in body_lower or "%253d" in body_lower)):
            eq_end = _last_sep_end(body_lower, _EQ_SEPS)
            if eq_end >= 0:
                prefix += body[:eq_end]
                body = body[eq_end:]
                body_lower = body_lower[eq_end:]

        if not body or _is_redacted_marker(body):
            append(prefix)
            append(body)
            append(seg[at_start:at_end])
            cursor = at_end
            continue

        after_slash = False
        if at_end < seg_len:
            nc = seg_lower[at_end]
            if nc == "/":
                after_slash = True
            elif has_pct and nc == "%":
                after_slash = seg_lower.startswith("%2f", at_end) or seg_lower.startswith("%252f", at_end)

        col_slash = None
        if body_lower[-1] == "/" or (has_pct and body_lower[-1] == "f"):
            col_slash = _ends_with_colon_slash(body_lower)

        if after_slash:
            if col_slash is not None:
                append(prefix)
                append("[REDACTED]")
                append(seg[at_start:at_end])
                cursor = at_end
                continue
            if "/" in body or (has_pct and ("%2f" in body_lower or "%252f" in body_lower)):
                sl_end = _last_sep_end(body_lower, _SLASH_SEPS)
                if sl_end >= 0:
                    prefix += body[:sl_end]
                    body = body[sl_end:]
                    body_lower = body_lower[sl_end:]
            if body and not _is_redacted_marker(body):
                append(prefix)
                append("[REDACTED]")
                append(seg[at_start:at_end])
                cursor = at_end
                continue

        if col_slash is not None:
            trimmed_prefix = ""
            if len(body_lower) > len(col_slash):
                before_last_sl = body_lower[:-len(col_slash)]
                if "/" in before_last_sl or (has_pct and ("%2f" in before_last_sl or "%252f" in before_last_sl)):
                    sl_end = _last_sep_end(before_last_sl, _SLASH_SEPS)
                    if sl_end >= 0 and _first_sep_span(body_lower[sl_end:], _COLON_SEPS)[0] >= 0:
                        trimmed_prefix = body[:sl_end]
            append(prefix)
            if trimmed_prefix:
                append(trimmed_prefix)
            append("[REDACTED]")
            append(seg[at_start:at_end])
            cursor = at_end
            continue

        if "/" in body or (has_pct and ("%2f" in body_lower or "%252f" in body_lower)):
            sl_start, sl_end = _last_sep_span(body_lower, _SLASH_SEPS)
            if sl_start >= 0:
                before_sl_lower = body_lower[:sl_start]
                after_sl = body[sl_end:]
                starts_with_slash = body_lower.startswith("/") or (
                    has_pct and (body_lower.startswith("%2f") or body_lower.startswith("%252f"))
                )
                if (
                    before_sl_lower.endswith("]")
                    and _REDACTED_END_RE.search(before_sl_lower) is not None
                    and after_sl
                    and not _is_redacted_marker(after_sl)
                ):
                    append(prefix)
                    append(body[:sl_end])
                    append("[REDACTED]")
                    append(seg[at_start:at_end])
                    cursor = at_end
                    continue
                if (
                    not after_sl
                    and before_sl_lower
                    and not starts_with_slash
                    and not _is_redacted_marker(body[:sl_start])
                    and "." not in before_sl_lower
                    and before_sl_lower != "localhost"
                ):
                    append(prefix)
                    append("[REDACTED]")
                    append(body[sl_start:sl_end])
                    append(seg[at_start:at_end])
                    cursor = at_end
                    continue
                if (
                    after_sl
                    and before_sl_lower
                    and not starts_with_slash
                    and not _is_redacted_marker(after_sl)
                ):
                    append(prefix)
                    append("[REDACTED]")
                    append(seg[at_start:at_end])
                    cursor = at_end
                    continue
                prefix += body[:sl_end]
                body = body[sl_end:]
                body_lower = body_lower[sl_end:]

        if ":" in body or (has_pct and ("%3a" in body_lower or "%253a" in body_lower)):
            c_start, c_end = _first_sep_span(body_lower, _COLON_SEPS)
            if c_start >= 0:
                before_col = body_lower[:c_start]
                after_col = body[c_end:]
                if before_col == "mailto" or (not after_col and c_end != len(body)):
                    append(prefix)
                    append(body)
                    append(seg[at_start:at_end])
                    cursor = at_end
                    continue
                append(prefix)
                append("[REDACTED]" if not _is_redacted_marker(body) else body)
                append(seg[at_start:at_end])
                cursor = at_end
                continue

        append(prefix)
        append(body)
        append(seg[at_start:at_end])
        cursor = at_end

    append(seg[cursor:])
    return "".join(out)


def _redact_scheme_segment(seg: str) -> str:
    """Redact userinfo in the authority section immediately following scheme://."""
    auth, rest = _split_authority_and_rest(seg)
    at_matches = list(_AT_SEP_RE.finditer(auth))
    if at_matches:
        last_at = at_matches[-1]
        userinfo = auth[:last_at.start()]
        if userinfo and not _is_redacted_marker(userinfo):
            auth = "[REDACTED]" + auth[last_at.start():]
    if rest:
        rest = _redact_bare_userinfo_segment(rest)
    return auth + rest


def _redact_userinfo_in_token(tok: str) -> str:
    if len(tok) <= 1:
        return tok
    has_pct = "%" in tok
    if "@" not in tok:
        if not has_pct:
            return tok
        tl = tok.lower()
        if "%40" not in tl and "%2540" not in tl:
            return tok
    else:
        tl = tok.lower() if has_pct else ""
    if ":" not in tok and not (has_pct and ("%3a" in tl or "%253a" in tl)):
        return _redact_bare_userinfo_segment(tok)
    schemes = list(_SCHEME_SEP_RE.finditer(tok))
    if not schemes:
        return _redact_bare_userinfo_segment(tok)
    out: list[str] = [_redact_bare_userinfo_segment(tok[:schemes[0].start()])]
    for idx, sm in enumerate(schemes):
        out.append(sm.group(0))
        seg_end = schemes[idx + 1].start() if idx + 1 < len(schemes) else len(tok)
        out.append(_redact_scheme_segment(tok[sm.end():seg_end]))
    return "".join(out)


def _sub_userinfo_token(m: re.Match[str]) -> str:
    tok = m.group(0)
    if len(tok) <= 1:
        return tok
    if "@" not in tok:
        if "%" not in tok:
            return tok
        tl = tok.lower()
        if "%40" not in tl and "%2540" not in tl:
            return tok
    return _redact_userinfo_in_token(tok)


def _replace_scheme_sp_userinfo(m: re.Match[str]) -> str:
    ui = m.group("ui")
    if _is_redacted_marker(ui):
        return m.group(0)
    return m.group(1) + m.group(2) + "[REDACTED]"


def _replace_red_at_bare_tok(m: re.Match[str]) -> str:
    red = m.group(1)
    sp = m.group(2)
    at = m.group(3)
    sl = m.group(4)
    val = m.group(5)
    if _is_redacted_marker(val):
        return m.group(0)
    if sl:
        if not sp and val.strip(".,:;!?'\")(").lower() in _PROSE_STOPWORDS:
            return m.group(0)
        return f"{red}{sp}{at}{sl}[REDACTED]"
    vl = val.lower()
    if "%2f" in vl or "%252f" in vl:
        sl_start, _ = _last_sep_span(vl, ("%252f", "%2f"))
        if sl_start == 0:
            return f"{red}{sp}{at}{val}"
        host = val[:sl_start]
        if _is_redacted_marker(host) or _is_benign_at_host(host):
            return m.group(0)
        return f"{red}{sp}{at}[REDACTED]{val[sl_start:]}"
    if _is_benign_at_host(val):
        return m.group(0)
    return f"{red}{sp}{at}[REDACTED]"


def _redact_spaced_userinfo(text: str) -> str:
    """Collapse spaced `[REDACTED] <S>@host` and `[REDACTED] <S> @/` in O(N)."""
    if (" " not in text and "\t" not in text) or "REDACTED" not in text.upper():
        return text
    toks = list(_TOKEN_RE.finditer(text))
    if len(toks) < 2:
        return text
    out: list[str] = []
    pos = 0
    i = 0
    n = len(toks)
    while i < n:
        tok_text = toks[i].group(0)
        end_m = _REDACTED_END_RE.search(tok_text)
        if end_m is None:
            i += 1
            continue
        run_start = toks[i].start() + end_m.start()
        j = i + 1
        while j < n:
            gap = text[toks[j - 1].end():toks[j].start()]
            if not gap or any(ch not in " \t" for ch in gap):
                break
            if not _is_redacted_marker(toks[j].group(0)):
                break
            j += 1
        if j < n:
            gap = text[toks[j - 1].end():toks[j].start()]
            if gap and all(ch in " \t" for ch in gap):
                next_tok = toks[j].group(0)
                um = _NEXT_USERINFO_RE.match(next_tok)
                if um is not None:
                    out.append(text[pos:run_start])
                    out.append("[REDACTED]")
                    pos = toks[j].start() + um.end()
                    i = j + 1
                    continue
                if j + 1 < n and _is_tail_secret(next_tok):
                    gap2 = text[toks[j].end():toks[j + 1].start()]
                    if gap2 and all(ch in " \t" for ch in gap2):
                        nt2 = toks[j + 1].group(0).lower()
                        if nt2.startswith(("@/", "@%2f", "@%252f", "%40/", "%40%2f", "%2540/", "%2540%252f")):
                            out.append(text[pos:run_start])
                            out.append("[REDACTED]")
                            pos = toks[j + 1].start()
                            i = j + 2
                            continue
        i = j
    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_userinfo(text: str) -> str:
    lower = text.lower()
    if "@" not in text and "%40" not in lower and "%2540" not in lower:
        return text
    if (" " in text or "\t" in text) and ("://" in text or "%2f%2f" in lower or "%252f%252f" in lower):
        text = _SCHEME_SP_USERINFO_RE.sub(_replace_scheme_sp_userinfo, text)
    text = _redact_spaced_userinfo(text)
    return _TOKEN_RE.sub(_sub_userinfo_token, text)


def _replace_digest_redacted(m: re.Match[str]) -> str:
    if m.end(0) == m.end("q") or m.group(0).endswith("[REDACTED]"):
        return m.group(1) + m.group("sep") + m.group("q") + "[REDACTED]" + m.group("q")
    return m.group(1) + m.group("sep") + "[REDACTED]"


def _replace_auth_scheme(m: re.Match[str]) -> str:
    scheme = m.group(1)
    sep = m.group("sep")
    lead = m.group("lead")
    val = m.group("val")
    if _is_redacted_marker(val) and not lead:
        return m.group(0)
    sep_l = sep.lower()
    if scheme.lower() in ("bearer", "token", "basic"):
        if ":" not in sep and "=" not in sep and "%3d" not in sep_l and "%253d" not in sep_l:
            pre = m.string[max(0, m.start() - 24):m.start()].lower().rstrip()
            if not pre.endswith(("authorization:", "authorization=")):
                stripped = val.strip(".,:;!?'\")(")
                if stripped.lower() in _PROSE_STOPWORDS:
                    return m.group(0)
    span = m.group(0)
    lstart = m.start("lead") - m.start(0)
    vend = m.end("val") - m.start(0)
    trail_dot = ""
    if (
        len(val) > 1
        and val.endswith(".")
        and not val.endswith("..")
        and m.end("val") < len(m.string)
        and m.string[m.end("val")] in " \t"
    ):
        trail_dot = "."
    return span[:lstart] + "[REDACTED]" + trail_dot + span[vend:]


def _replace_auth_scheme_tail(m: re.Match[str]) -> str:
    tail = m.group("tail")
    if not _is_tail_secret(tail):
        return m.group(0)
    return m.group(1) + m.group("sep") + m.group("q") + "[REDACTED]"


def _is_secret_header_name(name_lower: str) -> bool:
    if name_lower in _HEADER_EXACT_SET:
        return True
    if name_lower.startswith("x-"):
        return any(marker in name_lower for marker in _HEADER_X_MARKERS)
    return False


def _is_secret_param_name(name_lower: str) -> bool:
    if name_lower in _SECRET_PARAM_SET:
        return True
    if name_lower.endswith("password") and len(name_lower) >= 8:
        return True
    return name_lower.endswith(_SECRET_NAME_SUFFIXES)


def _redact_headers(text: str, *, tail_only: bool = False) -> str:
    """Redact colon/equals and no-colon API-key headers in O(N)."""
    out: list[str] = []
    pos = 0
    for m in _HEADER_SCAN_RE.finditer(text):
        if m.start() < pos:
            continue
        if m.start() > 0 and text[m.start() - 1] in "0123456789_-":
            continue
        name = m.group(1)
        if not _is_secret_header_name(name.lower()):
            continue
        if not tail_only:
            vm = _HEADER_SEP_VAL_RE.match(text, m.end())
            if vm is not None:
                val = vm.group("val")
                lead = vm.group("lead")
                sep_part = vm.group("sep")
                if not _is_redacted_marker(val) or lead:
                    if ":" not in sep_part and "=" not in sep_part:
                        if not lead and val.strip(".,:;!?'\")(").lower() in _PROSE_STOPWORDS:
                            continue
                    out.append(text[pos:m.start()])
                    out.append(name + sep_part + "[REDACTED]")
                    pos = vm.end()
                    continue
        tm = _HEADER_TAIL_AFTER_RE.match(text, m.end())
        if tm is not None and _is_tail_secret(tm.group("tail")):
            out.append(text[pos:m.start()])
            out.append(name + tm.group("sep") + "[REDACTED]")
            pos = tm.end()
    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


def _replace_cli_flag(m: re.Match[str]) -> str:
    flag = m.group(1)
    sep = m.group(2)
    if m.group("dq") is not None:
        inner = m.group("dq")
        if _is_redacted_marker(inner):
            return m.group(0)
        return f'{flag}{sep}"[REDACTED]"'
    if m.group("sq") is not None:
        inner = m.group("sq")
        if _is_redacted_marker(inner):
            return m.group(0)
        return f"{flag}{sep}'[REDACTED]'"
    lead = m.group("lead")
    uq = m.group("uq")
    if _is_redacted_marker(uq) and not lead:
        return m.group(0)
    return f"{flag}{sep}[REDACTED]"


def _replace_cli_flag_tail(m: re.Match[str]) -> str:
    tail = m.group("tail")
    if not _is_tail_secret(tail):
        return m.group(0)
    q = m.group("q")
    return f"{m.group(1)}{m.group(2)}{q}[REDACTED]"


def _replace_cli_user_flag(m: re.Match[str]) -> str:
    flag = m.group(1)
    sep = m.group(2)
    if m.group("dq") is not None:
        inner = m.group("dq")
        if _is_redacted_marker(inner) or ":" not in inner:
            return m.group(0)
        if inner.lower().startswith(("http://", "https://")):
            return m.group(0)
        return f'{flag}{sep}"[REDACTED]"'
    if m.group("sq") is not None:
        inner = m.group("sq")
        if _is_redacted_marker(inner) or ":" not in inner:
            return m.group(0)
        if inner.lower().startswith(("http://", "https://")):
            return m.group(0)
        return f"{flag}{sep}'[REDACTED]'"
    uq = m.group("uq")
    if uq.lower().startswith(("http://", "https://")):
        return m.group(0)
    return f"{flag}{sep}[REDACTED]"


def _replace_cli_user_tail(m: re.Match[str]) -> str:
    tail = m.group("tail")
    if tail.startswith("-"):
        return m.group(0)
    if tail.lower().startswith(("http://", "https://", "ftp://", "ssh://", "ws://", "wss://")):
        return m.group(0)
    if not _is_tail_secret(tail):
        return m.group(0)
    q = m.group("q")
    return f"{m.group(1)}{m.group(2)}{q}[REDACTED]"


def _redact_query_match(prefix: str, vm: re.Match[str]) -> str:
    if vm.group("dq") is not None:
        inner = vm.group("dq")
        if not inner or _is_redacted_marker(inner):
            return prefix + vm.group(0)
        return f'{prefix}"[REDACTED]"'
    if vm.group("sq") is not None:
        inner = vm.group("sq")
        if not inner or _is_redacted_marker(inner):
            return prefix + vm.group(0)
        return f"{prefix}'[REDACTED]'"
    val = vm.group("val")
    tail = vm.group("tail")
    if tail is not None and not _is_tail_secret(tail):
        return prefix + "[REDACTED] " + tail
    if _is_redacted_marker(val) and not vm.group("lead"):
        return prefix + "[REDACTED]"
    trail_dot = ""
    if (
        tail is None
        and len(val) > 1
        and val.endswith(".")
        and not val.endswith("..")
        and vm.end("val") < len(vm.string)
        and vm.string[vm.end("val")] in " \t"
    ):
        trail_dot = "."
    return prefix + "[REDACTED]" + trail_dot


def _redact_query_params(text: str) -> str:
    """Redact secret query/param and shell export pairs in O(N)."""
    out: list[str] = []
    pos = 0
    for m in _QUERY_KEY_RE.finditer(text):
        if m.start() < pos:
            continue
        delim = m.group(1) or ""
        key = m.group(2)
        eq = m.group(3)
        kl = key.lower()
        if not delim and m.start() > 0:
            prev = text[m.start() - 1]
            if prev.isalnum() or prev in "_-":
                # Check for pct-encoded delimiter immediately before key (%2F, etc.).
                prev3 = text[max(0, m.start() - 3):m.start()].lower()
                prev5 = text[max(0, m.start() - 5):m.start()].lower()
                if prev3 not in ("%2f",) and prev5 not in ("%252f",):
                    continue
        if not _is_secret_param_name(kl):
            if not (kl == "key" and delim):
                continue
        vm = _QUERY_VAL_TAIL_RE.match(text, m.end())
        if vm is None:
            continue
        out.append(text[pos:m.start()])
        out.append(_redact_query_match(delim + key + eq, vm))
        pos = vm.end()
    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_colon_kv(text: str) -> str:
    """Redact YAML/colon-separated secret pairs (incl. double-bracket markers) in O(N)."""
    out: list[str] = []
    pos = 0
    for m in _COLON_KEY_RE.finditer(text):
        if m.start() < pos:
            continue
        if m.start() > 0 and text[m.start() - 1] in "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_-\\":
            continue
        key = m.group(1)
        sep = m.group(2)
        kl = key.lower()
        if kl in _COLON_KV_SKIP_SET or not _is_secret_param_name(kl):
            continue
        if text.startswith("/", m.end()) or text[m.end():m.end() + 5].lower().startswith(("%2f", "%252f")):
            continue
        vm = _COLON_VAL_TAIL_RE.match(text, m.end())
        if vm is None:
            continue
        if kl == "auth" and vm.group("dq") is None and vm.group("sq") is None:
            raw_val = vm.group("val")
            if raw_val.strip(".,:;!?'\")(").lower() in _PROSE_STOPWORDS:
                continue
        out.append(text[pos:m.start()])
        out.append(_redact_query_match(key + sep, vm))
        pos = vm.end()
    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


def _replace_json_secret(m: re.Match[str]) -> str:
    key = m.group(1)
    val = m.group(3)
    if not _is_secret_param_name(key.lower()) or not val or _is_redacted_marker(val):
        return m.group(0)
    return f'"{key}"{m.group(2)}[REDACTED]{m.group(4)}'


def _replace_json_esc_secret(m: re.Match[str]) -> str:
    key = m.group("key")
    val = m.group("val")
    if not _is_secret_param_name(key.lower()) or not val or _is_redacted_marker(val):
        return m.group(0)
    return f'{m.group("pre")}[REDACTED]{m.group("end")}'


def _replace_chained_slash(m: re.Match[str]) -> str:
    if not _is_tail_secret(m.group(3)):
        return m.group(0)
    return m.group(1) + "[REDACTED]"


def _sanitize_diag(text: object) -> str:
    """Strip ANSI/controls and redact secrets in strictly O(N) time."""
    if not isinstance(text, str):
        text = str(text)
    if not text:
        return ""

    s = text
    # 1. Strip 7-bit + 8-bit C1 ANSI sequences, ISO-2022 escapes, and controls.
    if "\x1b" in s or _C1_START_RE.search(s) is not None:
        s = _ANSI_OSC_RE.sub("", s)
        s = _ANSI_CSI_RE.sub("", s)
        s = _ANSI_ESC_RE.sub("", s)
    s = _CTRL_RE.sub("", s)

    # 2. Redact multi-line PEM/OpenSSH/PuTTY PPK private key blocks.
    if "-----" in s or "PuTTY" in s or "Private-MAC" in s or "AGE-SECRET-KEY-" in s:
        s = _redact_pem_and_ppk(s)

    # 3. Flatten CR/LF/TAB to single spaces so line-injection is impossible.
    if "\r" in s or "\n" in s or "\t" in s:
        s = _WS_CTRL_RE.sub(" ", s)

    sl = s.lower()

    # 4. Redact Discord (v10/v9/unversioned) and Slack (incl. 12-char) webhooks.
    if "discord" in sl:
        s = _DISCORD_WEBHOOK_RE.sub(r"\1[REDACTED]", s)
    if "slack" in sl:
        s = _SLACK_WEBHOOK_RE.sub(r"\1[REDACTED]", s)

    # 5. Redact raw + 1x/2x pct-encoded URI/bare userinfo and spaced [REDACTED] <S>@host.
    if "@" in s or "%40" in sl or "%2540" in sl:
        s = _redact_userinfo(s)
        sl = s.lower()

    # 6. Redact RFC 7616 Digest, Bearer/Token/Basic, API-key headers, and cookies.
    has_digest = "digest" in sl
    has_auth_word = "bearer" in sl or "token" in sl or "basic" in sl
    if has_digest:
        s = _DIGEST_RFC7616_RE.sub(r"\1\g<sep>[REDACTED]", s)
        s = _DIGEST_REDACTED_RE.sub(_replace_digest_redacted, s)
    if has_auth_word:
        s = _AUTH_SCHEME_RE.sub(_replace_auth_scheme, s)
        s = _AUTH_SCHEME_TAIL_RE.sub(_replace_auth_scheme_tail, s)
    if "cookie" in sl:
        s = _COOKIE_HEADER_RE.sub(r"\1\2[REDACTED]", s)
    if (
        "authorization" in sl
        or "api-key" in sl
        or "api_key" in sl
        or "apikey" in sl
        or "token" in sl
        or "secret" in sl
        or "signature" in sl
        or "credential" in sl
        or "ovh" in sl
    ):
        s = _redact_headers(s)

    # 7. Redact CLI secret flags (incl. quoted/spaced -u and chained tails).
    if "--" in s or "-u" in s or "-U" in s:
        s = _CLI_USER_FLAG_RE.sub(_replace_cli_user_flag, s)
        s = _CLI_USER_TAIL_RE.sub(_replace_cli_user_tail, s)
        s = _CLI_FLAG_KV_RE.sub(_replace_cli_flag, s)
        s = _CLI_FLAG_TAIL_RE.sub(_replace_cli_flag_tail, s)

    # 8. Redact JSON (raw + escaped), query/export params, and YAML/colon-KV secret fields.
    if '"' in s and ":" in s:
        if '\\"' in s:
            s = _JSON_ESC_KV_RE.sub(_replace_json_esc_secret, s)
        s = _JSON_KV_RE.sub(_replace_json_secret, s)
    if ("=" in s or "%3d" in sl or "%253d" in sl) and any(k in sl for k in _QUERY_KV_TRIGGERS):
        s = _redact_query_params(s)
    if (":" in s or "%3a" in sl or "%253a" in sl) and any(k in sl for k in _COLON_KV_TRIGGERS):
        s = _redact_colon_kv(s)

    # 9. Redact standalone chained smuggled tails (`// [REDACTED] <S>`).
    if "redacted" in s.lower() and ("//" in s or "%2f%2f" in sl or "%252f%252f" in sl):
        s = _CHAINED_SLASH_RE.sub(_replace_chained_slash, s)
        s = _CHAINED_SLASH_BARE_RE.sub(r"\1[REDACTED]", s)

    # 10. Redact known secret token prefixes, JWTs, and base64 DER private keys.
    if (
        "eyJ" in s
        or "_" in s
        or "-" in s
        or "AIza" in s
        or "ya29." in s
        or "AKIA" in s
        or "ASIA" in s
        or "AROA" in s
        or "AIDA" in s
        or "AGPA" in s
        or "ANPA" in s
        or "ANVA" in s
        or "dapi" in s
        or "LTAI" in s
        or "SG." in s
        or ":AA" in s
    ):
        s = _TOKEN_PREFIX_RE.sub("[REDACTED]", s)
    if "MII" in s or "MIGH" in s or "MHcC" in s or "MC4C" in s:
        s = _DER_PRIVKEY_RE.sub("[REDACTED]", s)

    # 11. Re-run spaced userinfo, bare `[REDACTED]@<S>`, and chained-tail cleanup.
    if "redacted" in s.lower():
        sl2 = s.lower()
        if "@" in s or "%40" in sl2 or "%2540" in sl2:
            s = _redact_spaced_userinfo(s)
            s = _RED_AT_BARE_TOK_RE.sub(_replace_red_at_bare_tok, s)
        if "bearer" in sl2 or "token" in sl2 or "basic" in sl2 or "digest" in sl2:
            s = _AUTH_SCHEME_TAIL_RE.sub(_replace_auth_scheme_tail, s)
        if (
            "authorization" in sl2
            or "api-key" in sl2
            or "api_key" in sl2
            or "apikey" in sl2
            or "token" in sl2
            or "secret" in sl2
            or "signature" in sl2
            or "credential" in sl2
            or "ovh" in sl2
        ):
            s = _redact_headers(s, tail_only=True)
        if "-u" in s or "-U" in s or "--user" in sl2 or "--proxy-user" in sl2:
            s = _CLI_USER_TAIL_RE.sub(_replace_cli_user_tail, s)
        if "//" in s or "%2f%2f" in sl2 or "%252f%252f" in sl2:
            s = _CHAINED_SLASH_RE.sub(_replace_chained_slash, s)

        # 12. Defer bracket-collapse to the end for idempotency.
        if "[[" in s or "]]" in s:
            s = _BRACKET_COLLAPSE_RE.sub("[REDACTED]", s)
        if "][" in s:
            s = _ADJ_REDACTED_RE.sub("[REDACTED]", s)
    return s


def _write_stderr(message: str) -> None:
    clean = _sanitize_diag(message)
    if len(clean) > MAX_DIAG_LEN:
        clean = clean[:MAX_DIAG_LEN]
    try:
        sys.stderr.write(clean + "\n")
        sys.stderr.flush()
    except OSError:
        pass


def _has_control_char(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code < 0x20 or (0x7F <= code <= 0x9F) or (0xD800 <= code <= 0xDFFF):
            return True
        if unicodedata.category(ch) in ("Cf", "Zl", "Zp"):
            return True
    return False


class _SanitizingArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that sanitizes all diagnostic output before writing."""

    def _print_message(self, message: str | None, file=None) -> None:
        if not message:
            return
        clean = _sanitize_diag(message)
        target = file if file is not None else sys.stderr
        try:
            target.write(clean + "\n")
            target.flush()
        except OSError:
            pass

    def error(self, message: str) -> NoReturn:
        _write_stderr(f"ade_coord_flock_exec: {message}")
        raise SystemExit(2)


def _validate_home_env() -> bool:
    home = os.environ.get("HOME")
    if home is None:
        return True
    if _has_control_char(home) or len(home) > MAX_HOME_LEN:
        _write_stderr("ade_coord_flock_exec: invalid HOME environment value")
        return False
    try:
        home_bytes = home.encode("utf-8")
    except UnicodeEncodeError:
        _write_stderr("ade_coord_flock_exec: invalid HOME environment value")
        return False
    if len(home_bytes) > MAX_HOME_LEN:
        _write_stderr("ade_coord_flock_exec: invalid HOME environment value")
        return False
    return True


def _open_trusted_state_dir(state_dir: Path) -> tuple[int, int]:
    """Return (dir_fd, exit_code). dir_fd >= 0 iff exit_code == 0."""
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        dir_fd = os.open(state_dir, dir_flags)
    except FileNotFoundError:
        try:
            state_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        except FileExistsError:
            pass
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                _write_stderr("ade_coord_flock_exec: state_dir untrusted")
                return -1, 2
            _write_stderr(f"ade_coord_flock_exec: state_dir error: {exc.strerror or exc}")
            return -1, 1
        try:
            dir_fd = os.open(state_dir, dir_flags)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                _write_stderr("ade_coord_flock_exec: state_dir untrusted")
                return -1, 2
            _write_stderr(f"ade_coord_flock_exec: state_dir error: {exc.strerror or exc}")
            return -1, 1
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            _write_stderr("ade_coord_flock_exec: state_dir untrusted")
            return -1, 2
        _write_stderr(f"ade_coord_flock_exec: state_dir error: {exc.strerror or exc}")
        return -1, 1

    try:
        st = os.fstat(dir_fd)
    except OSError as exc:
        os.close(dir_fd)
        _write_stderr(f"ade_coord_flock_exec: state_dir stat error: {exc.strerror or exc}")
        return -1, 1

    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
        os.close(dir_fd)
        _write_stderr("ade_coord_flock_exec: state_dir untrusted")
        return -1, 2

    try:
        os.fchmod(dir_fd, 0o700)
    except OSError as exc:
        os.close(dir_fd)
        _write_stderr(f"ade_coord_flock_exec: state_dir chmod error: {exc.strerror or exc}")
        return -1, 1

    return dir_fd, 0


def _acquire_lock_fd(dir_fd: int) -> tuple[int, int]:
    """Open, validate, lock, and verify daemon.lock inside dir_fd.

    Returns (lock_fd, exit_code). lock_fd >= 0 iff exit_code == 0.
    """
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    euid = os.geteuid()

    for _ in range(MAX_LOCK_OPEN_ATTEMPTS):
        try:
            lock_fd = os.open(LOCK_FILENAME, flags, 0o600, dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EISDIR):
                _write_stderr("ade_coord_flock_exec: lockfile untrusted")
                return -1, 2
            _write_stderr(f"ade_coord_flock_exec: lockfile open error: {exc.strerror or exc}")
            return -1, 1

        try:
            lst = os.fstat(lock_fd)
        except OSError as exc:
            os.close(lock_fd)
            _write_stderr(f"ade_coord_flock_exec: lockfile stat error: {exc.strerror or exc}")
            return -1, 1

        if (
            not stat.S_ISREG(lst.st_mode)
            or lst.st_uid != euid
            or lst.st_nlink != 1
        ):
            os.close(lock_fd)
            _write_stderr("ade_coord_flock_exec: lockfile untrusted")
            return -1, 2

        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(lock_fd)
            return -1, EXIT_LOCKED
        except TimeoutError as exc:
            os.close(lock_fd)
            _write_stderr(f"ade_coord_flock_exec: flock timeout: {exc}")
            return -1, 1
        except OSError as exc:
            os.close(lock_fd)
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                return -1, EXIT_LOCKED
            _write_stderr(f"ade_coord_flock_exec: flock error: {exc.strerror or exc}")
            return -1, 1

        try:
            path_st = os.stat(LOCK_FILENAME, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            os.close(lock_fd)
            continue
        except OSError as exc:
            os.close(lock_fd)
            _write_stderr(f"ade_coord_flock_exec: lockfile re-stat error: {exc.strerror or exc}")
            return -1, 1

        if (
            not stat.S_ISREG(path_st.st_mode)
            or path_st.st_uid != euid
            or path_st.st_nlink != 1
        ):
            os.close(lock_fd)
            _write_stderr("ade_coord_flock_exec: lockfile untrusted")
            return -1, 2

        if path_st.st_dev != lst.st_dev or path_st.st_ino != lst.st_ino:
            os.close(lock_fd)
            continue

        return lock_fd, 0

    _write_stderr("ade_coord_flock_exec: lockfile changed repeatedly while locking")
    return -1, 1


def _write_pid_to_lock(lock_fd: int) -> None:
    cur_flags = fcntl.fcntl(lock_fd, fcntl.F_GETFL)
    if cur_flags & os.O_NONBLOCK:
        fcntl.fcntl(lock_fd, fcntl.F_SETFL, cur_flags & ~os.O_NONBLOCK)
    os.fchmod(lock_fd, 0o600)
    os.ftruncate(lock_fd, 0)
    os.lseek(lock_fd, 0, os.SEEK_SET)
    payload = f"{os.getpid()}\n".encode("ascii")
    view = memoryview(payload)
    written = 0
    while written < len(view):
        n = os.write(lock_fd, view[written:])
        if n <= 0:
            raise OSError(errno.EIO, "short write to lockfile")
        written += n


def main(argv: list[str] | None = None) -> int:
    parser = _SanitizingArgumentParser(prog="ade_coord_flock_exec", description=__doc__)
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("argv", nargs=argparse.REMAINDER)
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2

    if not _validate_home_env():
        return 2

    cmd = list(args.argv)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        _write_stderr("ade_coord_flock_exec: absolute command path required")
        return 2
    for item in cmd:
        if not isinstance(item, str) or "\x00" in item:
            _write_stderr("ade_coord_flock_exec: invalid command argument")
            return 2
    if (
        not cmd[0]
        or len(cmd[0]) > MAX_PATH_LEN
        or _has_control_char(cmd[0])
        or not os.path.isabs(cmd[0])
    ):
        _write_stderr("ade_coord_flock_exec: absolute command path required")
        return 2

    raw_state_dir = args.state_dir
    if (
        not isinstance(raw_state_dir, str)
        or not raw_state_dir
        or len(raw_state_dir) > MAX_PATH_LEN
        or _has_control_char(raw_state_dir)
        or not os.path.isabs(raw_state_dir)
    ):
        _write_stderr("ade_coord_flock_exec: absolute state_dir required")
        return 2

    state_dir = Path(raw_state_dir)
    if ".." in state_dir.parts or state_dir.parent == state_dir:
        _write_stderr("ade_coord_flock_exec: state_dir untrusted")
        return 2

    dir_fd = -1
    lock_fd = -1
    try:
        dir_fd, rc = _open_trusted_state_dir(state_dir)
        if rc != 0:
            return rc

        lock_fd, rc = _acquire_lock_fd(dir_fd)
        if rc != 0:
            return rc

        try:
            _write_pid_to_lock(lock_fd)
        except OSError as exc:
            _write_stderr(f"ade_coord_flock_exec: lockfile write error: {exc.strerror or exc}")
            return 1

        os.close(dir_fd)
        dir_fd = -1
        os.set_inheritable(lock_fd, True)
        try:
            os.execv(cmd[0], cmd)
        except (OSError, ValueError) as exc:
            _write_stderr(f"ade_coord_flock_exec: exec failed: {exc}")
            return 1
        return 1
    finally:
        if lock_fd >= 0:
            try:
                os.close(lock_fd)
            except OSError:
                pass
        if dir_fd >= 0:
            try:
                os.close(dir_fd)
            except OSError:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
