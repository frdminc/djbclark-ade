#!/usr/bin/env python3
"""quota_nudge.py — tell a Claude session what the quota guard's level means for it.

Registered under UserPromptSubmit next to context_size_nudge.py. Claude Code surfaces
UserPromptSubmit stdout to the model as a system-reminder. Reads ONLY the state file that
bin/claude-quota-guard writes (never runs aiuse; no subprocess, no network) and prints that
level's `advice`, prefixed `[quota-guard <level>]`, once per (session id, level): again
when the level rises, and again after a drop followed by a rise.

Silent when the state file is missing, unreadable, older than MAX_AGE_SECONDS (a stopped
guard must not keep nagging) or at level `ok`.

Separately, once per session it prints "[quota-guard unreadable] aiuse unreadable since <when>:
check `aiuse --available --json`" while the guard reports a real, current unreadable episode:
`last_unreadable_pinged_at` is set (the guard failed at least twice in a row and pinged) AND
`last_unreadable_at` is within MAX_AGE_SECONDS (the guard is still running and still failing).
A single hiccup, or a guard that stopped running, prints nothing. It does not depend on the
age of the level part of the state.

The once-per-session memory (~/.claude/state/quota-nudges.json) is read, updated and written
under an exclusive flock on <file>.lock (non-blocking, LOCK_RETRIES x LOCK_WAIT_S), so two
sessions' prompts never overwrite each other's acknowledgement; if the lock cannot be had the
hook prints nothing and changes nothing.

While the guard state names an unexpired gate profile (`profile`: {name, until}, bin/gate-profile, 2026-10-26) it also prints, once per
session per America/New_York day (any level, `ok` included), "[gates] <name> profile active until <time>; gate-profile clear restores
normal routing". The state already holds it: no extra file is read. When the state's `frontier_allowance.judged` is true (2026-10-27: the
guard found the effective gate, standing baseline or profile, allowing judged frontier use, level ok/watch-for-weekly, cap floor held)
the line says the frontier model is allowed where the agent judges it significantly better, with a one-line `frontier-reason`, and the
per-day Agent-tool cap; with no profile active that is its own once-per-day line, "[gates] frontier allowance: ...".

History: 2026-10-23, after the Claude weekly window ran out 2.6 days early on 2026-10-20
with a `conserve` alert unread for 11 hours. docs/model-routing.md "Quota guard".

MUST always exit 0 and finish in well under 100 ms. Python 3 stdlib only.
"""
# Every failure is swallowed on purpose: a hook error must never block a prompt.
# ruff: noqa: BLE001, S110
from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import math
import os
import re
import stat
import sys
import tempfile
import time
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

LEVELS = ("ok", "watch", "tight", "critical")
FRONTIER1, JUDGMENT = "Fable 5.2", "Opus 5.5"   # the literal names S3 replaces with role lookups (docs/history/model-tiers-design.md)
MAX_AGE_SECONDS = 2 * 3600
GUARD_STATE_MAX_AGE_S = 30 * 60   # the frontier hook's and ade_gates launch path's limit (ade_gates.GUARD_STATE_MAX_AGE_S); a test pins them equal
MAX_SESSIONS = 200
LOCK_RETRIES = 10
LOCK_WAIT_S = 0.02

MAX_STDIN_BYTES = 256 * 1024
MAX_GUARD_BYTES = 256 * 1024
MAX_NUDGE_BYTES = 256 * 1024
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 50_000
MAX_JSON_INT_DIGITS = 64
MAX_JSON_EXP_DIGITS = 10
MAX_SESSION_ID_LEN = 256
MAX_TIMESTAMP_LEN = 64
MAX_ADVICE_LEN = 4096
MAX_NUDGE_KEY_LEN = 300
MAX_NUDGE_VAL_LEN = 128

_READ_CHUNK_BYTES = 65_536
_DIR_OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
_FILE_READ_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
_LOCK_OPEN_FLAGS = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
_FSYNC_IGNORABLE_ERRNOS = frozenset(
    getattr(errno, _name)
    for _name in ("EINVAL", "EROFS", "EBADF", "ENOTSUP", "EOPNOTSUPP")
    if hasattr(errno, _name)
)

_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_BAD_CTRL_RE = re.compile(r"[\x00-\x1f\x7f\x80-\x9f]")
_BAD_UNICODE_CATS = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_PROFILE_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}\Z", re.ASCII)

_JSON_STR_SCAN_RE = re.compile(r'["\\\x00-\x1f\ud800-\udfff]')
_JSON_WS = frozenset(" \t\n\r")
_JSON_HEX = frozenset("0123456789abcdefABCDEF")
_JSON_SIMPLE_ESCAPES = frozenset('"\\/bfnrt')
_JSON_DIGITS = frozenset("0123456789")

# -- Sanitizer patterns (linear O(N), zero backtracking) -------------------

_REDACTED = "[REDACTED]"
_ANSI_ESC_RE = re.compile(
    r"\x1b\][^\x07\x1b\x9c\n]*(?:\x07|\x1b\\|\x9c)?"
    r"|\x1b[PX^_][^\x1b\x9c]*(?:\x1b\\|\x9c)?"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b[@-Z\\-_]"
    r"|\x9d[^\x07\x9c\n]*\x9c?"
    r"|[\x90\x98\x9e\x9f][^\x9c]*\x9c?"
    r"|\x9b[0-?]*[ -/]*[@-~]"
)
_PEM_BEGIN_RE = re.compile(
    r"-----BEGIN [A-Z0-9 _-]{0,64}(?:PRIVATE KEY|CERTIFICATE|PUBLIC KEY|PGP PRIVATE KEY BLOCK|ENCRYPTED PRIVATE KEY|EC PARAMETERS|SECRET|TOKEN)-----",
)
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 _-]{1,64}-----")
_PEM_HDR_LINE_RE = re.compile(
    r"(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset|MessageID):[ \t][^\n]*\Z"
)
_PEM_B64_LINE_RE = re.compile(r"[A-Za-z0-9+/=_-]+[ \t]*\Z")
_PPK_INLINE_RE = re.compile(r"(?i)PuTTY-User-Key-File-\d+[ \t]*:")
_PPK_PRIV_LINES_RE = re.compile(r"(?im)^[ \t]*Private-Lines[ \t]*:[ \t]*\d+[ \t]*$")
_PPK_HDR_LINE_RE = re.compile(
    r"(?i)(?:Encryption|Comment|Public-Lines|Private-Lines|Private-MAC|Private-Hash"
    r"|Key-Derivation|Argon2-[A-Za-z0-9-]+)[ \t]*:[^\n]*\Z"
)
_PPK_TERM_RE = re.compile(r"(?i)(?:Private-MAC|Private-Hash)[ \t]*:")
_PPK_B64_LINE_RE = re.compile(r"[A-Za-z0-9+/=_-]{4,}[ \t]*\Z")
_YAML_BLOCK_IND_RE = re.compile(r"[|>](?:[+-]?\d*|\d+[+-])(?:\s+#.*)?\Z")
_DER_B64_RE = re.compile(r"(?<![A-Za-z0-9])MII[A-Za-z0-9+/=_-]{48,}")

_HDR_NAME_SET = frozenset({
    "proxy-authorization", "authorization", "set-cookie", "cookie",
    "x-goog-iam-authorization-token", "x-goog-api-key", "x-goog-signature",
    "x-amz-security-token", "x-amz-credential", "x-amz-signature",
    "x-private-token", "private-token", "x-secret-token", "x-access-token",
    "x-auth-token", "x-csrf-token", "x-xsrf-token", "x-gitlab-token", "x-github-token",
    "x-api-token", "api-token", "x-api-key", "api-key", "api key", "apikey",
    "private-mac", "private-hash",
})
_HDR_JSON_RE = re.compile(
    r'(?P<q>\\"|["\'])(?P<hdr>[A-Za-z][A-Za-z0-9 _-]{2,35})(?P=q)[ \t]*:[ \t]*(?P<vq>\\"|["\'])',
)
_HDR_QUOTED_INLINE_RE = re.compile(
    r'(?P<wrap>\\"|["\'])(?P<hdr>[A-Za-z][A-Za-z0-9 _-]{2,35})[ \t]*:[ \t]*',
)
_CLI_HDR_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:-H[ \t]*|(?i:--header)(?:=|[ \t]+))(?P<hdr>[A-Za-z][A-Za-z0-9_-]{2,35})[ \t]*:[ \t]*",
)
_HDR_LINE_RE = re.compile(
    r"(?m)(?:^|(?<=\\n))(?P<indent>[ \t]*)(?P<hdr>[A-Za-z][A-Za-z0-9 _-]{2,35})[ \t]*:(?!//)[ \t]*",
)

_BEARER_RE = re.compile(r"(?<![A-Za-z0-9_-])(?P<scheme>Bearer)[ \t]+", re.IGNORECASE)
_BASIC_RE = re.compile(r"(?<![A-Za-z0-9_-])(?P<scheme>Basic)[ \t]+", re.IGNORECASE)
_BASIC_LIKELY_RE = re.compile(r"(?:[0-9+/=_:-]|(?:[a-z][A-Z]|[A-Z].*[A-Z]).{4,}|.{12,})")
_SCHEME_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<scheme>Digest|Hawk|AWS4-HMAC-SHA256)[ \t]+"
    r"(?=[A-Za-z0-9_-]+[ \t]*=)",
    re.IGNORECASE,
)

_SECRET_KEY_SET = frozenset({
    "aws_secret_access_key", "aws_session_token", "aws-secret-access-key", "aws-session-token",
    "x_goog_api_key", "x-goog-api-key", "x_goog_signature", "x-goog-signature", "x_goog_sig", "x-goog-sig",
    "x_amz_signature", "x-amz-signature", "x_amz_security_token", "x-amz-security-token",
    "x_amz_credential", "x-amz-credential", "x_api_key", "x-api-key",
    "proxy_authorization", "proxy-authorization", "authorization_code", "authorization",
    "database_password", "db_password", "smtp_password", "encryption_key", "master_key",
    "client_secret", "client-secret", "clientsecret", "webhook_secret", "webhook-secret",
    "webhook_token", "webhook-token", "signing_secret", "signing-secret", "signing_key", "signing-key",
    "secret_key", "secret-key", "api_secret", "api-secret", "app_secret", "app-secret",
    "access_key", "access-key", "oauth_token", "oauth-token", "csrf_token", "csrf-token",
    "xsrf_token", "xsrf-token", "access_token", "access-token", "accesstoken",
    "refresh_token", "refresh-token", "refreshtoken", "session_token", "session-token",
    "bearer_token", "bearer-token", "private_token", "private-token", "api_token", "api-token", "apitoken",
    "auth_token", "auth-token", "authtoken", "bot_token", "bot-token", "id_token", "id-token",
    "private_key", "private-key", "ssh_key", "key_pem", "api_key", "api-key", "api key", "apikey",
    "set_cookie", "set-cookie", "cookie", "credentials", "credential",
    "private_mac", "private-mac", "private_hash", "private-hash",
    "passphrase", "password", "passwd", "pwd", "secret", "auth_code", "hmac", "totp", "otp", "token",
})
_JSON_SECRET_RE = re.compile(
    r'(?P<q>\\"|["\'])(?P<key>[A-Za-z][A-Za-z0-9 _-]{2,35})(?P=q)[ \t]*:[ \t]*',
)
_YAML_BLOCK_RE = re.compile(
    r"(?m)^(?P<lead>[ \t]*)(?P<dash>-[ \t]+)?(?P<key>[A-Za-z][A-Za-z0-9_-]{2,35})[ \t]*:[ \t]*"
    r"(?P<ind>[|>][+-]?\d*|\|\d*[+-]|>\d*[+-])(?:[ \t]+#[^\n]*)?[ \t]*$",
)
_YAML_SCALAR_RE = re.compile(
    r"(?m)(?:^|(?<=[\{, \t])|(?<=\\n))(?P<key>[A-Za-z][A-Za-z0-9_-]{2,35}(?:[ \t]+(?i:key))?)[ \t]*:(?!//)[ \t]*",
)

_CLI_FLAG_NAMES = frozenset({
    "oauth2-bearer", "oauth2_bearer", "bearer", "bearer-token", "bearer_token",
    "api-key", "api_key", "apikey", "api-token", "api_token", "apitoken",
    "access-token", "access_token", "refresh-token", "refresh_token",
    "id-token", "id_token", "auth-token", "auth_token", "private-token", "private_token",
    "oauth-token", "oauth_token", "bot-token", "bot_token", "session-token", "session_token",
    "webhook-token", "webhook_token", "client-secret", "client_secret",
    "webhook-secret", "webhook_secret", "signing-secret", "signing_secret",
    "signing-key", "signing_key", "secret-key", "secret_key", "api-secret", "api_secret",
    "app-secret", "app_secret", "access-key", "access_key", "private-key", "private_key",
    "passphrase", "password", "passwd", "pwd", "secret", "token", "cookie", "authorization",
})
_CLI_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_-])--(?P<name>[A-Za-z][A-Za-z0-9_-]{2,24})(?P<sep>=|[ \t]+)",
)
_CLI_USER_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<flag>--proxy-user|--user|-u|-U)(?P<sep>=|[ \t]+)?",
)

_SLACK_WEBHOOK_RE = re.compile(
    r"(?i)(https?(?::\\?/\\?/|%3a%2f%2f|%253a%252f%252f)hooks\.slack\.com(?:\\?/|%2f|%252f)services(?:\\?/|%2f|%252f))"
    r"[A-Za-z0-9_/%-]{12,}"
)
_DISCORD_WEBHOOK_RE = re.compile(
    r"(?i)(https?(?::\\?/\\?/|%3a%2f%2f|%253a%252f%252f)(?:(?:ptb|canary)\.)?discord(?:app)?\.com"
    r"(?:\\?/|%2f|%252f)api(?:(?:\\?/|%2f|%252f)v\d+)?(?:\\?/|%2f|%252f)webhooks(?:\\?/|%2f|%252f))"
    r"[0-9A-Za-z_-]{4,25}(?:\\?/|%2f|%252f)[A-Za-z0-9_.-]{16,}"
)
_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"github_pat_[A-Za-z0-9_]{20,}"
    r"|gh[pousr]_[A-Za-z0-9_]{20,}"
    r"|glpat-[A-Za-z0-9_-]{16,}"
    r"|pypi-AgE[A-Za-z0-9_-]{12,}"
    r"|sk-(?:ant|proj|or|[A-Za-z0-9])-[A-Za-z0-9_-]{12,}"
    r"|sk-[A-Za-z0-9_-]{16,}"
    r"|(?:sk|rk|pk)_live_[A-Za-z0-9]{16,}"
    r"|(?:sk|rk)_test_[A-Za-z0-9]{16,}"
    r"|whsec_[A-Za-z0-9]{16,}"
    r"|(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{30,}"
    r"|ya29\.[0-9A-Za-z_.-]{20,}"
    r"|xox[baprs]-[0-9A-Za-z-]{10,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|SK[0-9a-fA-F]{32}"
    r"|key-[0-9a-fA-F]{32}"
    r"|mfa\.[A-Za-z0-9_-]{20,}"
    r"|[MNO][A-Za-z0-9_-]{17,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}"
    r"|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r")(?![A-Za-z0-9])"
)
_ENTROPY_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:(?:hf|npm)_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{16,})(?![A-Za-z0-9])"
)

_URI_PREFIX_RE = re.compile(
    r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]{0,31})?(?P<sep>"
    r":\\/\\/|://|%3[aA]%2[fF]%2[fF]|%253[aA]%252[fF]%252[fF]"
    r"|\\/\\/|(?<![A-Za-z0-9_.:/-])//|%2[fF]%2[fF]|%252[fF]%252[fF]"
    r")"
)
_URI_AUTH_STOP_RE = re.compile(r"[\s/?#\"'<>(){}\[\]\\]")
_URI_AUTH_NEEDLES = (
    "%2f", "%3f", "%23", "%26", "%3b", "%0a", "%0d", "%09", "%22", "%27", "%3c", "%3e",
    "%252f", "%253f", "%2523", "%2526", "%253b", "%250a", "%250d",
)
_URI_SLASH_STOP_RE = re.compile(r"[\s?#\"'<>(){}\[\]\\]")
_URI_SLASH_NEEDLES = (
    "%3f", "%23", "%26", "%3b", "%0a", "%0d", "%09", "%22", "%27", "%3c", "%3e",
    "%253f", "%2523", "%2526", "%253b", "%250a", "%250d",
)
_URI_AT_NEEDLES = ("@", "%40", "%2540")
_URI_COLON_NEEDLES = (":", "%3a", "%253a")
_BARE_BREAK_CHARS_NO_SLASH = frozenset(" \t\n\r\v\f\"',;<>(){}[]\\=?&#")
_SKIP_USERINFO_SCHEMES = ("mailto:", "sip:", "sips:", "xmpp:", "acct:", "tel:")
_GIT_SSH_SCHEMES = frozenset({"ssh", "git+ssh"})

_BARE_PARAM_SET = frozenset({
    "aws_secret_access_key", "aws_session_token", "aws-secret-access-key", "aws-session-token",
    "x-goog-api-key", "x_goog_api_key", "x-goog-signature", "x_goog_signature", "x-goog-sig", "x_goog_sig",
    "x-amz-signature", "x_amz_signature", "x-amz-security-token", "x_amz_security_token",
    "x-amz-credential", "x_amz_credential", "x-api-key", "x_api_key",
    "proxy_authorization", "proxy-authorization", "authorization_code", "authorization",
    "auth_code", "oauth_signature", "oauth_verifier", "oauth_token", "oauth-token",
    "access_token", "access-token", "refresh_token", "refresh-token", "session_token", "session-token",
    "private_token", "private-token", "api_token", "api-token", "apitoken",
    "client_secret", "client-secret", "auth_token", "auth-token", "id_token", "id-token",
    "api_key", "api-key", "apikey", "secret_key", "secret-key", "api_secret", "api-secret",
    "app_secret", "app-secret", "access_key", "access-key", "webhook_token", "webhook-token",
    "webhook_secret", "webhook-secret", "signing_secret", "signing-secret", "signing_key", "signing-key",
    "csrf_token", "csrf-token", "xsrf_token", "xsrf-token", "jsessionid", "phpsessid",
    "session_id", "sessionid", "passphrase", "password", "passwd", "pwd", "secret",
    "signature", "sig", "hmac", "token", "totp", "otp",
})
_QUERY_ONLY_PARAM_SET = frozenset({
    "session", "pass", "pin", "auth", "cookie", "credential", "csrf", "xsrf",
    "jwt", "bearer", "sid", "key", "code", "next",
})
_PARAM_EQ_FAST_RE = re.compile(
    r"(?<![A-Za-z0-9])(?P<key>[A-Za-z][A-Za-z0-9_-]{2,31})(?P<eq>[ \t]*=)"
)
_PARAM_EQ_PCT_RE = re.compile(
    r"(?:(?P<pdelim>%25(?:3[fFbB]|2[36])|%(?:3[fFbB]|2[36]))|(?<![A-Za-z0-9]))"
    r"(?P<key>[A-Za-z][A-Za-z0-9_-]{2,31})(?P<eq>[ \t]*=|%3[dD]|%253[dD])"
)
_PARAM_STOP_RE = re.compile(r"[\s&#;\"'<>(){}\[\]\\]")
_PARAM_STOP_NEEDLES = (
    "%26", "%3b", "%23", "%2526", "%253b", "%2523",
    "%0a", "%0d", "%09", "%22", "%27", "%3c", "%3e",
)
_DBL_BRACKET_REDACTED_RE = re.compile(r"(?<!\[)\[{2,}REDACTED\]{2,}")


class _NeedleFinder:
    """Monotonic multi-needle earliest-index finder using cached str.find positions."""

    def __init__(self, text: str, needles: tuple[str, ...], *, gate_char: str = "") -> None:
        self._text = text
        self._active = list(needles)
        self._gate_char = gate_char
        self._gate_pos = -2
        self._cache: dict[str, int] = {}

    def earliest(self, start: int, end: int) -> tuple[int, str]:
        active = self._active
        if not active:
            return -1, ""
        text = self._text
        gate = self._gate_char
        if gate:
            gp = self._gate_pos
            if gp != -1 and gp < start:
                gp = text.find(gate, start)
                self._gate_pos = gp
            if gp == -1 or gp >= end:
                return -1, ""
        best = end
        found = ""
        cache = self._cache
        dead: list[str] | None = None
        for needle in active:
            pos = cache.get(needle, -2)
            if pos < start:
                pos = text.find(needle, start)
                if pos == -1:
                    if dead is None:
                        dead = [needle]
                    else:
                        dead.append(needle)
                    continue
                cache[needle] = pos
            if pos < best:
                best = pos
                found = needle
        if dead is not None:
            for needle in dead:
                active.remove(needle)
        return (best, found) if found else (-1, "")


_NON_ASCII_RE = re.compile(r"[^\x00-\x7f]")
_ASCII_BAD_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_HOST_START_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-[")


class _RegexStopCache:
    """Monotonic single-pattern earliest-index cache (true O(N) across repeated searches)."""

    def __init__(self, text: str, pattern: re.Pattern[str]) -> None:
        self._text = text
        self._pattern = pattern
        self._pos = -2
        self._end = len(text)

    def next_start(self, start: int) -> int:
        pos = self._pos
        if pos != -1 and pos < start:
            m = self._pattern.search(self._text, start)
            pos = m.start() if m is not None else -1
            self._pos = pos
        return self._end if pos == -1 else pos


def _norm_key_name(raw: str) -> str:
    low = raw.lower()
    if " " in low or "\t" in low:
        return " ".join(low.split())
    return low


def _is_high_entropy_secret(tok: str) -> bool:
    if len(tok) < 8:
        return False
    has_digit = False
    has_upper = False
    has_lower = False
    has_sym = False
    transitions = 0
    prev_cls = 0
    for ch in tok:
        if "0" <= ch <= "9":
            has_digit = True
            cls = 1
        elif "A" <= ch <= "Z":
            has_upper = True
            cls = 2
        elif "a" <= ch <= "z":
            has_lower = True
            cls = 3
        else:
            if ch in "+/=_-!":
                has_sym = True
            cls = 4
        if prev_cls and cls != prev_cls:
            transitions += 1
        prev_cls = cls
    if has_digit and has_upper and has_lower:
        return True
    if len(tok) >= 12 and has_digit and (has_upper or has_lower):
        return True
    if len(tok) >= 12 and has_upper and has_lower and (has_sym or transitions >= 3):
        return True
    if has_digit and (has_upper or has_lower) and any("0" <= ch <= "9" for ch in tok[:-2]):
        return True
    return False


_SMUG_STOP_CHARS = frozenset(" \t\n\r\"'<>(){}[]\\&;#,")
_SMUG_BAD_LEAD = frozenset("-\n\r\"'<>(){}[]\\&;#=:")


def _peek_smuggled_secret_after_space(text: str, pos: int) -> int:
    """If whitespace (plus optional '// ') after [REDACTED] precedes a high-entropy secret, return its end."""
    n = len(text)
    if pos >= n or text[pos] not in " \t":
        return -1
    i = pos
    while i < n and text[i] in " \t":
        i += 1
    if i >= n:
        return -1
    if text.startswith("//", i):
        j = i + 2
        while j < n and text[j] in " \t":
            j += 1
        i = j
        if i >= n:
            return -1
    if text[i] in _SMUG_BAD_LEAD:
        return -1
    end = i
    stop_chars = _SMUG_STOP_CHARS
    while end < n and text[end] not in stop_chars:
        end += 1
    if end - i < 8:
        return -1
    tok = text[i:end]
    if "=" in tok.rstrip("=") or ":" in tok or tok.startswith("/"):
        return -1
    return end if _is_high_entropy_secret(tok) else -1


def _has_bad_control(text: str) -> bool:
    if _BAD_CTRL_RE.search(text):
        return True
    return any(unicodedata.category(ch) in _BAD_UNICODE_CATS for ch in text)


def _strip_controls_keep_nl_tab(text: str) -> str:
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    if "\x1b" in text or _NON_ASCII_RE.search(text) is not None:
        text = _ANSI_ESC_RE.sub("", text)
    if _NON_ASCII_RE.search(text) is None:
        return _ASCII_BAD_CTRL_RE.sub("", text)
    out: list[str] = []
    for ch in text:
        if ch == "\n" or ch == "\t":
            out.append(ch)
            continue
        code = ord(ch)
        if code < 0x20 or 0x7F <= code <= 0x9F:
            continue
        if unicodedata.category(ch) in _BAD_UNICODE_CATS:
            continue
        out.append(ch)
    return "".join(out)


def _scan_quoted(text: str, start: int, quote: str) -> int:
    """Return index immediately after matching closing quote, or len(text) if unclosed."""
    n = len(text)
    i = start + len(quote)
    escaped_quote = quote == '\\"'
    while i < n:
        ch = text[i]
        if escaped_quote:
            if ch == "\\" and i + 1 < n:
                if text[i + 1] == '"':
                    return i + 2
                i += 2
                continue
        else:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                return i + 1
        i += 1
    return n


def _redact_http_headers(text: str) -> str:
    hdr_set = _HDR_NAME_SET
    has_quotes = '"' in text or "'" in text

    # 1. Quoted / JSON-escaped header key-value pairs first.
    if has_quotes:
        out: list[str] = []
        pos = 0
        n = len(text)
        for m in _HDR_JSON_RE.finditer(text):
            if m.start() < pos:
                continue
            if _norm_key_name(m.group("hdr")) not in hdr_set:
                continue
            vq = m.group("vq")
            val_start = m.end()
            end = _scan_quoted(text, val_start - len(vq), vq)
            close_len = len(vq) if end <= n and text[end - len(vq):end] == vq else 0
            out.append(text[pos:val_start])
            out.append(_REDACTED)
            if close_len:
                out.append(vq)
            pos = end
        if pos:
            out.append(text[pos:])
            text = "".join(out)

        # 2. Inline / CLI quoted headers (e.g., curl -H 'X-API-Key: ...', "Authorization: Bearer ...").
        out = []
        pos = 0
        n = len(text)
        for m in _HDR_QUOTED_INLINE_RE.finditer(text):
            if m.start() < pos:
                continue
            if _norm_key_name(m.group("hdr")) not in hdr_set:
                continue
            wrap = m.group("wrap")
            val_start = m.end()
            end = _scan_quoted(text, m.start(), wrap)
            closed = end <= n and text.endswith(wrap, val_start, end)
            if not closed:
                line_end = text.find("\n", val_start)
                if line_end != -1 and line_end < end:
                    end = line_end
            close_len = len(wrap) if closed else 0
            inner_end = end - close_len
            if text[val_start:inner_end] == _REDACTED:
                continue
            out.append(text[pos:val_start])
            out.append(_REDACTED)
            if close_len:
                out.append(wrap)
            pos = end
        if pos:
            out.append(text[pos:])
            text = "".join(out)

    # 3. Unquoted CLI -H / --header flags (e.g., curl -H X-API-Key:secret).
    if "-H" in text or "--header" in text.lower():
        out = []
        pos = 0
        n = len(text)
        for m in _CLI_HDR_RE.finditer(text):
            if m.start() < pos:
                continue
            if _norm_key_name(m.group("hdr")) not in hdr_set:
                continue
            val_start = m.end()
            if val_start >= n or text[val_start] in ('"', "'", "\n"):
                continue
            end = val_start
            while end < n:
                if text.startswith(_REDACTED, end):
                    end += len(_REDACTED)
                    continue
                sm = _CLI_ARG_STOP_RE.search(text, end)
                nxt = sm.start() if sm is not None else n
                if nxt == end:
                    break
                end = nxt
            if end == val_start or text[val_start:end] == _REDACTED:
                continue
            out.append(text[pos:val_start])
            out.append(_REDACTED)
            pos = end
        if pos:
            out.append(text[pos:])
            text = "".join(out)

    # 4. Raw, multi-space, obs-fold, and multiline headers at line start or escaped \n.
    out = []
    pos = 0
    n = len(text)
    for m in _HDR_LINE_RE.finditer(text):
        if m.start() < pos:
            continue
        if _norm_key_name(m.group("hdr")) not in hdr_set:
            continue
        val_start = m.end()
        base_indent = len(m.group("indent"))
        line_end = text.find("\n", val_start)
        if line_end == -1:
            line_end = n
        esc_nl = text.find("\\n", val_start, line_end)
        if esc_nl != -1:
            line_end = esc_nl
        end = line_end
        # Consume RFC 7230 obs-fold / indented multiline continuations.
        if esc_nl == -1:
            scan = end
            while scan < n and text[scan] == "\n":
                nxt = scan + 1
                ws = nxt
                while ws < n and text[ws] in " \t":
                    ws += 1
                cont_indent = ws - nxt
                if ws >= n or text[ws] == "\n":
                    break
                if base_indent == 0:
                    if cont_indent == 0:
                        break
                elif cont_indent <= base_indent:
                    break
                cont_end = text.find("\n", ws)
                end = n if cont_end == -1 else cont_end
                scan = end
        if text[val_start:end] == _REDACTED:
            continue
        out.append(text[pos:val_start])
        out.append(_REDACTED)
        pos = end
    if not pos:
        return text
    out.append(text[pos:])
    return "".join(out)


_SCHEME_TOK_STOP_RE = re.compile(r"[\s\"',;\\}\[\]]")


def _consume_scheme_token(text: str, val_start: int, has_bracket: bool) -> tuple[int, str, str]:
    n = len(text)
    if val_start >= n:
        return val_start, "", ""
    ch = text[val_start]
    if ch == "\\" and val_start + 1 < n and text[val_start + 1] == '"':
        end = _scan_quoted(text, val_start, '\\"')
        return end, '\\"', ('\\"' if text.endswith('\\"', val_start, end) else "")
    if ch in ('"', "'"):
        end = _scan_quoted(text, val_start, ch)
        return end, ch, (ch if text.endswith(ch, val_start, end) else "")
    if not has_bracket:
        m = _SCHEME_TOK_STOP_RE.search(text, val_start)
        return (m.start() if m is not None else n), "", ""
    end = val_start
    while end < n:
        if text.startswith(_REDACTED, end):
            end += len(_REDACTED)
            continue
        m = _SCHEME_TOK_STOP_RE.search(text, end)
        next_end = m.start() if m is not None else n
        if next_end == end:
            break
        end = next_end
    return end, "", ""


def _redact_auth_schemes(text: str, text_low: str) -> str:
    has_bearer = "bearer" in text_low
    has_basic = "basic" in text_low
    has_kv = "digest" in text_low or "hawk" in text_low or "aws4-hmac-sha256" in text_low
    if not (has_bearer or has_basic or has_kv):
        return text

    for enabled, pat, check_basic in (
        (has_bearer, _BEARER_RE, False),
        (has_basic, _BASIC_RE, True),
    ):
        if not enabled:
            continue
        has_bracket = "[" in text
        out: list[str] = []
        pos = 0
        for m in pat.finditer(text):
            if m.start() < pos:
                continue
            val_start = m.end()
            end, oq, cq = _consume_scheme_token(text, val_start, has_bracket)
            if end == val_start:
                continue
            inner = text[val_start + len(oq):end - len(cq)]
            if inner == _REDACTED:
                if not oq:
                    smug_end = _peek_smuggled_secret_after_space(text, end)
                    if smug_end != -1:
                        out.append(text[pos:val_start])
                        out.append(_REDACTED)
                        pos = smug_end
                continue
            if check_basic and not _BASIC_LIKELY_RE.search(inner):
                continue
            out.append(text[pos:val_start])
            out.append(f"{oq}{_REDACTED}{cq}")
            pos = end
        if pos:
            out.append(text[pos:])
            text = "".join(out)

    if not has_kv:
        return text

    out = []
    pos = 0
    n = len(text)
    for m in _SCHEME_KV_RE.finditer(text):
        if m.start() < pos:
            continue
        val_start = m.end()
        scan = val_start
        while scan < n:
            if text[scan] == "\n":
                nxt = scan + 1
                while nxt < n and text[nxt] in " \t":
                    nxt += 1
                if nxt == scan + 1 or nxt >= n or text[nxt] == "\n":
                    break
                scan = nxt
                continue
            if text[scan] == "\\" and scan + 1 < n and text[scan + 1] in ("n", "r"):
                break
            if text[scan] in ('"', "'"):
                scan = _scan_quoted(text, scan, text[scan])
                continue
            if text[scan] == "\\" and scan + 1 < n and text[scan + 1] == '"':
                scan = _scan_quoted(text, scan, '\\"')
                continue
            if text[scan] in ("}", "]", ";"):
                break
            if text[scan] in " \t":
                j = scan
                while j < n and text[j] in " \t":
                    j += 1
                if j >= n or text[j] in ("\n", "}", "]", ";"):
                    break
                eq_chk = text.find("=", j, min(n, j + 40))
                sp_chk = text.find(" ", j, min(n, j + 40))
                if eq_chk != -1 and (sp_chk == -1 or eq_chk < sp_chk):
                    scan = j
                    continue
                if text[j] == ",":
                    scan = j + 1
                    continue
                break
            scan += 1
        out.append(text[pos:val_start])
        out.append(_REDACTED)
        pos = scan
    if not pos:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_yaml_json_secrets(text: str) -> str:
    key_set = _SECRET_KEY_SET

    # 1. JSON / quoted key-value secrets (handles escaped quotes and numeric/scalar values).
    if '"' in text or "'" in text:
        out: list[str] = []
        pos = 0
        n = len(text)
        for m in _JSON_SECRET_RE.finditer(text):
            if m.start() < pos:
                continue
            if _norm_key_name(m.group("key")) not in key_set:
                continue
            val_start = m.end()
            if val_start >= n:
                continue
            if text.startswith('\\"', val_start):
                end = _scan_quoted(text, val_start, '\\"')
                closed = end <= n and text.endswith('\\"', val_start, end)
                out.append(text[pos:val_start])
                out.append(f'\\"{_REDACTED}\\"' if closed else f'\\"{_REDACTED}')
                pos = end
            elif text[val_start] in ('"', "'"):
                q = text[val_start]
                end = _scan_quoted(text, val_start, q)
                closed = end <= n and text.endswith(q, val_start, end)
                out.append(text[pos:val_start])
                out.append(f"{q}{_REDACTED}{q}" if closed else f"{q}{_REDACTED}")
                pos = end
            elif text[val_start] in "{[":
                continue
            else:
                scan = val_start
                while scan < n and text[scan] not in ",}]\\\n\t ":
                    scan += 1
                raw_val = text[val_start:scan]
                if raw_val in ("null", "true", "false", ""):
                    continue
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                pos = scan
        if pos:
            out.append(text[pos:])
            text = "".join(out)

    # 2. YAML block scalars (|, |-, |+, >, >-, >+).
    if "|" in text or ">" in text:
        out = []
        pos = 0
        n = len(text)
        for m in _YAML_BLOCK_RE.finditer(text):
            if m.start() < pos:
                continue
            if m.group("key").lower() not in key_set:
                continue
            base_indent = len(m.group("lead")) + len(m.group("dash") or "")
            hdr_end = m.end()
            scan = hdr_end
            last_body_end = hdr_end
            saw_body = False
            while scan < n and text[scan] == "\n":
                line_start = scan + 1
                line_end = text.find("\n", line_start)
                if line_end == -1:
                    line_end = n
                ws = line_start
                while ws < line_end and text[ws] in " \t":
                    ws += 1
                if ws == line_end:
                    scan = line_end
                    continue
                if (ws - line_start) <= base_indent:
                    break
                saw_body = True
                last_body_end = line_end
                scan = line_end
            if not saw_body:
                continue
            out.append(text[pos:hdr_end])
            out.append(f"\n{' ' * (base_indent + 2)}{_REDACTED}")
            pos = last_body_end
        if pos:
            out.append(text[pos:])
            text = "".join(out)

    # 3. Unquoted / single-line YAML & key: value secrets.
    out = []
    pos = 0
    n = len(text)
    for m in _YAML_SCALAR_RE.finditer(text):
        if m.start() < pos:
            continue
        if _norm_key_name(m.group("key")) not in key_set:
            continue
        val_start = m.end()
        if val_start >= n or text[val_start] in "\n{":
            continue
        if text[val_start] == "[" and not text.startswith(_REDACTED, val_start):
            continue
        # Leave YAML block-scalar indicators handled above untouched.
        if text[val_start] in "|>":
            line_end = text.find("\n", val_start)
            tail = text[val_start:(n if line_end == -1 else line_end)].strip()
            if _YAML_BLOCK_IND_RE.fullmatch(tail):
                continue
        if text.startswith('\\"', val_start):
            end = _scan_quoted(text, val_start, '\\"')
            closed = end <= n and text.endswith('\\"', val_start, end)
            out.append(text[pos:val_start])
            out.append(f'\\"{_REDACTED}\\"' if closed else f'\\"{_REDACTED}')
            pos = end
            continue
        if text[val_start] in ('"', "'"):
            q = text[val_start]
            end = _scan_quoted(text, val_start, q)
            closed = end <= n and text.endswith(q, val_start, end)
            out.append(text[pos:val_start])
            out.append(f"{q}{_REDACTED}{q}" if closed else f"{q}{_REDACTED}")
            pos = end
            continue
        line_end = text.find("\n", val_start)
        if line_end == -1:
            line_end = n
        end = line_end
        esc_nl = text.find("\\n", val_start, end)
        if esc_nl != -1:
            end = esc_nl
        search_from = val_start
        while text.startswith(_REDACTED, search_from):
            search_from += len(_REDACTED)
        for stop_ch in (",", "}", "]", '"'):
            idx = text.find(stop_ch, search_from, end)
            if idx != -1:
                end = idx
        raw_val = text[val_start:end].strip()
        if raw_val in ("", "null", "~", "true", "false", _REDACTED):
            continue
        out.append(text[pos:val_start])
        out.append(_REDACTED)
        pos = end
    if not pos:
        return text
    out.append(text[pos:])
    return "".join(out)


_CLI_ARG_STOP_RE = re.compile(r"[\s;&|)<>\[\]}]|\\[nrt]")


def _redact_cli_flags(text: str) -> str:
    n = len(text)

    def _consume_arg(src: str, val_start: int, src_len: int, has_bracket: bool) -> tuple[int, str, str]:
        if val_start >= src_len:
            return val_start, "", ""
        ch = src[val_start]
        if ch == "\\" and val_start + 1 < src_len and src[val_start + 1] == '"':
            end = _scan_quoted(src, val_start, '\\"')
            return end, '\\"', ('\\"' if src.endswith('\\"', val_start, end) else "")
        if ch in ('"', "'"):
            end = _scan_quoted(src, val_start, ch)
            return end, ch, (ch if src.endswith(ch, val_start, end) else "")
        if not has_bracket:
            sm = _CLI_ARG_STOP_RE.search(src, val_start)
            return (sm.start() if sm is not None else src_len), "", ""
        end = val_start
        while end < src_len:
            if src.startswith(_REDACTED, end):
                end += len(_REDACTED)
                continue
            sm = _CLI_ARG_STOP_RE.search(src, end)
            next_end = sm.start() if sm is not None else src_len
            if next_end == end:
                break
            end = next_end
        return end, "", ""

    if "--" in text:
        flag_names = _CLI_FLAG_NAMES
        has_bracket = "[" in text
        out: list[str] = []
        pos = 0
        for m in _CLI_FLAG_RE.finditer(text):
            if m.start() < pos:
                continue
            if m.group("name").lower() not in flag_names:
                continue
            val_start = m.end()
            end, oq, cq = _consume_arg(text, val_start, n, has_bracket)
            if end == val_start:
                continue
            if text[val_start + len(oq):end - len(cq)] == _REDACTED:
                if not oq:
                    smug_end = _peek_smuggled_secret_after_space(text, end)
                    if smug_end != -1:
                        out.append(text[pos:val_start])
                        out.append(_REDACTED)
                        pos = smug_end
                continue
            out.append(text[pos:val_start])
            out.append(f"{oq}{_REDACTED}{cq}")
            pos = end
        if pos:
            out.append(text[pos:])
            text = "".join(out)
            n = len(text)

    next_colon = text.find(":")
    if next_colon == -1:
        return text

    has_bracket = "[" in text
    if '"' not in text and "'" not in text:
        out = []
        pos = 0
        c_pos = next_colon
        tok_break = frozenset(" \t\n\r;&|)<>{}[]")
        while c_pos != -1:
            tok_lo = c_pos
            while tok_lo > pos and text[tok_lo - 1] not in tok_break:
                tok_lo -= 1
            ws_lo = tok_lo
            while ws_lo > pos and text[ws_lo - 1] in " \t":
                ws_lo -= 1
            search_lo = max(pos, ws_lo - 16)
            m = _CLI_USER_RE.search(text, search_lo, c_pos)
            redacted = False
            while m is not None:
                flag = m.group("flag")
                sep = m.group("sep") or ""
                val_start = m.end()
                if (sep or flag in ("-u", "-U")) and val_start <= c_pos:
                    end, _, _ = _consume_arg(text, val_start, n, has_bracket)
                    if val_start < c_pos < end:
                        val_inner = text[val_start:end]
                        colon_idx = val_inner.find(":")
                        if colon_idx > 0 and not (not sep and flag in ("-u", "-U") and "=" in val_inner[:colon_idx]):
                            out.append(text[pos:val_start])
                            out.append(_REDACTED)
                            pos = end
                            redacted = True
                            break
                m = _CLI_USER_RE.search(text, m.end(), c_pos)
            if redacted:
                c_pos = text.find(":", pos)
            else:
                tok_hi = c_pos + 1
                while tok_hi < n and text[tok_hi] not in tok_break:
                    tok_hi += 1
                c_pos = text.find(":", tok_hi)
        if not pos:
            return text
        out.append(text[pos:])
        return "".join(out)

    out = []
    pos = 0
    for m in _CLI_USER_RE.finditer(text):
        if m.start() < pos:
            continue
        flag = m.group("flag")
        sep = m.group("sep") or ""
        if not sep and flag not in ("-u", "-U"):
            continue
        val_start = m.end()
        if next_colon < val_start:
            next_colon = text.find(":", val_start)
            if next_colon == -1:
                break
        end, oq, cq = _consume_arg(text, val_start, n, has_bracket)
        if end == val_start or next_colon >= end:
            continue
        val_inner = text[val_start + len(oq):end - len(cq)]
        colon_idx = val_inner.find(":")
        if colon_idx <= 0:
            continue
        if not sep and flag in ("-u", "-U") and "=" in val_inner[:colon_idx]:
            continue
        out.append(text[pos:val_start])
        out.append(f"{oq}{_REDACTED}{cq}")
        pos = end
    if not pos:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_known_tokens(text: str, text_low: str) -> str:
    if "slack.com" in text_low:
        text = _SLACK_WEBHOOK_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
    if "discord" in text_low:
        text = _DISCORD_WEBHOOK_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
    text = _TOKEN_PREFIX_RE.sub(_REDACTED, text)
    if "hf_" in text or "npm_" in text or "pypi-" in text:
        def _entropy_sub(m: re.Match[str]) -> str:
            tok = m.group(0)
            body = tok[5:] if tok.startswith("pypi-") else tok.split("_", 1)[1]
            has_digit = any(ch.isdigit() for ch in body)
            has_upper = any(ch.isupper() for ch in body)
            has_lower = any(ch.islower() for ch in body)
            if has_digit or (has_upper and has_lower):
                return _REDACTED
            return tok

        text = _ENTROPY_TOKEN_RE.sub(_entropy_sub, text)
    return text


def _has_non_port_colon_slice(text_low: str, start: int, end: int, has_pct: bool) -> bool:
    if start >= end:
        return False
    if text_low[start] == "[" and text_low.find("]", start, end) != -1:
        return False
    cur_end = end
    while cur_end > start:
        last_pos = text_low.rfind(":", start, cur_end)
        last_len = 1 if last_pos != -1 else 0
        if has_pct:
            p1 = text_low.rfind("%3a", start, cur_end)
            if p1 > last_pos:
                last_pos, last_len = p1, 3
            p2 = text_low.rfind("%253a", start, cur_end)
            if p2 > last_pos:
                last_pos, last_len = p2, 5
        if last_pos == -1:
            return False
        # Ignore scheme delimiter colon immediately followed by //, %2f%2f, or %252f%252f.
        after = last_pos + last_len
        if after == end and (
            text_low.startswith("//", end)
            or (has_pct and (text_low.startswith("%2f%2f", end) or text_low.startswith("%252f%252f", end)))
        ):
            cur_end = last_pos
            continue
        rhs = text_low[after:end]
        return not (rhs.isdigit() and len(rhs) <= 5)
    return False


_URI_FAST_RE = re.compile(
    r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]{0,31})?(?P<sep>://|(?<![A-Za-z0-9_.:/-])//)"
    r"(?P<rest>(?:[^\s?#\"'<>(){}\[\]\\]|\[REDACTED\])*)"
)


class _UriSpanCache:
    """Monotonic O(N) URI span cache that skips literal '[REDACTED]' (and optional '\\/')."""

    def __init__(
        self,
        text: str,
        text_low: str,
        stop_cache: _RegexStopCache,
        finder: _NeedleFinder | None,
        *,
        has_bracket: bool,
        skip_esc_slash: bool,
        has_pct: bool,
        has_raw_at: bool = True,
        has_pct_at: bool = False,
        has_pct2_at: bool = False,
    ) -> None:
        self._text = text
        self._text_low = text_low
        self._stop = stop_cache
        self._finder = finder
        self._has_bracket = has_bracket
        self._skip_esc_slash = skip_esc_slash
        self._has_pct = has_pct
        self._has_raw_at = has_raw_at
        self._has_pct_at = has_pct_at
        self._has_pct2_at = has_pct2_at
        self._span_start = -1
        self._span_end = -1
        self._at_computed = False
        self._last_at = -1
        self._last_at_len = 0
        self._last_non_slash_at = -1

    def boundary(self, start: int) -> int:
        if self._span_start <= start < self._span_end:
            return self._span_end
        text = self._text
        n = len(text)
        finder = self._finder
        has_bracket = self._has_bracket
        skip_esc_slash = self._skip_esc_slash
        cur = start
        end = start
        while cur < n:
            end = self._stop.next_start(cur)
            if finder is not None:
                n_pos, _ = finder.earliest(cur, end)
                if n_pos != -1:
                    end = n_pos
                    break
            if end < n:
                if has_bracket and text[end] == "[" and text.startswith(_REDACTED, end):
                    cur = end + len(_REDACTED)
                    continue
                if skip_esc_slash and text[end] == "\\" and end + 1 < n and text[end + 1] == "/":
                    cur = end + 2
                    continue
            break
        self._span_start = start
        self._span_end = end
        self._at_computed = False
        return end

    def _is_preceded_by_slash(self, pos: int, lo: int) -> bool:
        if pos > lo and self._text[pos - 1] == "/":
            return True
        if self._has_pct:
            tl = self._text_low
            if pos >= lo + 3 and tl[pos - 3:pos] == "%2f":
                return True
            if pos >= lo + 5 and tl[pos - 5:pos] == "%252f":
                return True
        return False

    def span_ats(self, start: int) -> tuple[int, int, int, int]:
        """Return (end, last_at, last_at_len, last_non_slash_at) for [start, end) in amortized O(1)."""
        end = self.boundary(start)
        if not self._at_computed:
            s0 = self._span_start
            if not self._has_pct:
                t = self._text
                la = t.rfind("@", s0, end)
                la_len = 1 if la != -1 else 0
                cur = la
                while cur > s0 and t[cur - 1] == "/":
                    cur = t.rfind("@", s0, cur)
            else:
                tl = self._text_low
                p0 = tl.rfind("@", s0, end) if self._has_raw_at else -1
                p1 = tl.rfind("%40", s0, end) if self._has_pct_at else -1
                p2 = tl.rfind("%2540", s0, end) if self._has_pct2_at else -1
                la = -1
                la_len = 0
                if p0 > la:
                    la, la_len = p0, 1
                if p1 > la:
                    la, la_len = p1, 3
                if p2 > la:
                    la, la_len = p2, 5
                cur = la
                while cur > s0 and self._is_preceded_by_slash(cur, s0):
                    if cur == p0:
                        p0 = tl.rfind("@", s0, cur)
                    if cur == p1:
                        p1 = tl.rfind("%40", s0, cur)
                    if cur == p2:
                        p2 = tl.rfind("%2540", s0, cur)
                    cur = -1
                    if p0 > cur:
                        cur = p0
                    if p1 > cur:
                        cur = p1
                    if p2 > cur:
                        cur = p2
            self._last_at = la
            self._last_at_len = la_len
            self._last_non_slash_at = cur
            self._at_computed = True
        la = self._last_at if self._last_at >= start else -1
        la_len = self._last_at_len if la != -1 else 0
        lns = self._last_non_slash_at if self._last_non_slash_at >= start else -1
        return end, la, la_len, lns


def _redact_pem_blocks(text: str) -> str:
    n = len(text)
    out: list[str] = []
    pos = 0
    end_search_exhausted = False
    cached_end_start = -1
    cached_end_stop = -1
    for m in _PEM_BEGIN_RE.finditer(text):
        if m.start() < pos:
            continue
        out.append(text[pos:m.start()])
        out.append(_REDACTED)
        after_begin = m.end()
        if not end_search_exhausted:
            if cached_end_start < after_begin:
                em = _PEM_END_RE.search(text, after_begin)
                if em is None:
                    end_search_exhausted = True
                    cached_end_start = -1
                else:
                    cached_end_start = em.start()
                    cached_end_stop = em.end()
            if not end_search_exhausted:
                pos = cached_end_stop
                continue
        # Truncated PEM / PGP block: consume contiguous armor headers and base64 lines in O(N).
        scan = after_begin
        saw_header = False
        while scan < n and text[scan] == "\n":
            line_start = scan + 1
            line_end = text.find("\n", line_start)
            if line_end == -1:
                line_end = n
            line = text[line_start:line_end]
            if not line.strip():
                if saw_header and line_end < n:
                    nxt_end = text.find("\n", line_end + 1)
                    if nxt_end == -1:
                        nxt_end = n
                    if _PEM_B64_LINE_RE.match(text[line_end + 1:nxt_end]):
                        saw_header = False
                        scan = line_end
                        continue
                break
            if _PEM_HDR_LINE_RE.match(line):
                saw_header = True
                scan = line_end
                continue
            if not _PEM_B64_LINE_RE.match(line):
                break
            saw_header = False
            scan = line_end
        if scan == after_begin and text.startswith("\\n", scan):
            while text.startswith("\\n", scan):
                seg_start = scan + 2
                seg_end = text.find("\\n", seg_start)
                if seg_end == -1:
                    q_end = text.find('"', seg_start)
                    seg_end = q_end if q_end != -1 else n
                if not _PEM_B64_LINE_RE.match(text[seg_start:seg_end]):
                    break
                scan = seg_end
        pos = scan
    if not pos:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_putty_ppk(text: str) -> str:
    n = len(text)
    out: list[str] = []
    pos = 0
    for m in _PPK_INLINE_RE.finditer(text):
        if m.start() < pos:
            continue
        start = m.start()
        # Check for JSON-escaped \n serialized PPK block.
        line_end = text.find("\n", m.end())
        if line_end == -1:
            line_end = n
        esc_nl = text.find("\\n", m.end(), line_end)
        if esc_nl != -1:
            scan = esc_nl
            while text.startswith("\\n", scan):
                seg_start = scan + 2
                next_esc = text.find("\\n", seg_start, line_end)
                seg_end = next_esc if next_esc != -1 else line_end
                q_idx = text.find('"', seg_start, seg_end)
                if q_idx != -1:
                    seg_end = q_idx
                seg = text[seg_start:seg_end].lstrip(" \t")
                if _PPK_TERM_RE.match(seg):
                    scan = seg_end
                    break
                if _PPK_HDR_LINE_RE.match(seg) or _PPK_B64_LINE_RE.match(seg):
                    scan = seg_end
                    if q_idx != -1:
                        break
                    continue
                break
            out.append(text[pos:start])
            out.append(_REDACTED)
            pos = scan
            continue
        scan = line_end
        while scan < n and text[scan] == "\n":
            ls = scan + 1
            le = text.find("\n", ls)
            if le == -1:
                le = n
            line = text[ls:le].lstrip(" \t")
            if _PPK_TERM_RE.match(line):
                scan = le
                break
            if _PPK_HDR_LINE_RE.match(line) or _PPK_B64_LINE_RE.match(line):
                scan = le
                continue
            break
        out.append(text[pos:start])
        out.append(_REDACTED)
        pos = scan
    if pos:
        out.append(text[pos:])
        text = "".join(out)

    # Also catch partial PPK snippets starting at Private-Lines:.
    if "private-lines:" not in text.lower():
        return text
    n = len(text)
    out = []
    pos = 0
    for m in _PPK_PRIV_LINES_RE.finditer(text):
        if m.start() < pos:
            continue
        scan = m.end()
        saw_body = False
        while scan < n and text[scan] == "\n":
            ls = scan + 1
            le = text.find("\n", ls)
            if le == -1:
                le = n
            line = text[ls:le].lstrip(" \t")
            if _PPK_TERM_RE.match(line):
                saw_body = True
                scan = le
                break
            if _PPK_B64_LINE_RE.match(line):
                saw_body = True
                scan = le
                continue
            break
        if not saw_body:
            continue
        out.append(text[pos:m.start()])
        out.append(f"Private-Lines: {_REDACTED}")
        pos = scan
    if not pos:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_uri_userinfo_fast(text: str) -> str:
    """Fast deterministic O(N) path when no '%' and no JSON-escaped '\\/' appear."""
    n = len(text)
    has_bracket = "[" in text
    rfind = text.rfind
    find = text.find
    out: list[str] = []
    pos = 0
    for m in _URI_FAST_RE.finditer(text):
        if m.start() < pos:
            continue
        auth_start = m.start("rest")
        ext_end = m.end("rest")
        last_at = rfind("@", auth_start, ext_end)
        if last_at == -1:
            if has_bracket:
                sp = auth_start
                lead_space = False
                if sp < n and text[sp] in " \t":
                    lead_space = True
                    while sp < n and text[sp] in " \t":
                        sp += 1
                if text.startswith(_REDACTED, sp):
                    after_red = sp + len(_REDACTED)
                    if after_red < n and text[after_red] in " \t":
                        tok2 = after_red
                        while tok2 < n and text[tok2] in " \t":
                            tok2 += 1
                        if tok2 < n and not text[tok2:tok2 + 8].lower().startswith(_SKIP_USERINFO_SCHEMES):
                            sm = _URI_SLASH_STOP_RE.search(text, tok2)
                            t2_end = sm.start() if sm is not None else n
                            t2_at = rfind("@", tok2, t2_end)
                            while t2_at > tok2 and text[t2_at - 1] == "/":
                                t2_at = rfind("@", tok2, t2_at)
                            if t2_at != -1 and t2_at + 1 < t2_end and text[t2_at + 1] in _HOST_START_CHARS:
                                seg = text[tok2:t2_at]
                                if not lead_space or ":" in seg or _is_high_entropy_secret(seg):
                                    out.append(text[pos:auth_start])
                                    out.append(_REDACTED)
                                    pos = t2_at
                                    continue
            continue

        cur = last_at
        while cur > auth_start and text[cur - 1] == "/":
            cur = rfind("@", auth_start, cur)
        redact_start = auth_start
        at_pos = -1
        if cur != -1:
            at_pos = cur
        else:
            auth_end = find("/", auth_start, ext_end)
            if auth_end == -1:
                auth_end = ext_end
            if auth_end == auth_start:
                if last_at > auth_start + 1:
                    at_pos = last_at
            elif _has_non_port_colon_slice(text, auth_start, auth_end, False):
                at_pos = last_at
            else:
                left_seg = text[auth_start:auth_end]
                host_start = last_at + 1
                host_end = find("/", host_start, ext_end)
                if host_end == -1:
                    host_end = ext_end
                if "." not in left_seg and "." in text[host_start:host_end]:
                    at_pos = last_at
                else:
                    # Check nested inner scheme:// immediately before last_at (e.g., .../https://user:/@host).
                    inner = rfind("://", auth_start, last_at)
                    if inner != -1:
                        in_start = inner + 3
                        in_end = find("/", in_start, last_at)
                        if in_end != -1 and _has_non_port_colon_slice(text, in_start, in_end, False):
                            redact_start = in_start
                            at_pos = last_at
        if at_pos == -1:
            continue
        userinfo = text[redact_start:at_pos]
        if not userinfo or userinfo == _REDACTED:
            continue
        scheme = (m.group("scheme") or "").lower()
        if redact_start == auth_start and scheme in _GIT_SSH_SCHEMES and userinfo == "git":
            continue
        out.append(text[pos:redact_start])
        out.append(_REDACTED)
        pos = at_pos
    if not pos:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_uri_userinfo(text: str) -> str:
    has_at = "@" in text
    has_pct = "%" in text
    if not has_at and not has_pct:
        return text
    if not has_pct and "\\/" not in text:
        return _redact_uri_userinfo_fast(text)
    text_low = text.translate(_ASCII_LOWER) if has_pct else ""
    has_pct_at = has_pct and "%40" in text_low
    has_pct2_at = has_pct and "%2540" in text_low
    if not has_at and not has_pct_at and not has_pct2_at:
        return text

    n = len(text)
    has_bracket = "[" in text
    auth_stop = _RegexStopCache(text, _URI_AUTH_STOP_RE)
    slash_stop = _RegexStopCache(text, _URI_SLASH_STOP_RE)
    auth_finder = _NeedleFinder(text_low, _URI_AUTH_NEEDLES, gate_char="%") if has_pct else None
    slash_finder = _NeedleFinder(text_low, _URI_SLASH_NEEDLES, gate_char="%") if has_pct else None
    auth_span = _UriSpanCache(
        text, text_low, auth_stop, auth_finder,
        has_bracket=has_bracket, skip_esc_slash=False, has_pct=has_pct,
        has_raw_at=has_at, has_pct_at=has_pct_at, has_pct2_at=has_pct2_at,
    )
    slash_span = _UriSpanCache(
        text, text_low, slash_stop, slash_finder,
        has_bracket=has_bracket, skip_esc_slash=True, has_pct=has_pct,
        has_raw_at=has_at, has_pct_at=has_pct_at, has_pct2_at=has_pct2_at,
    )
    src_low = text_low if has_pct else text

    out: list[str] = []
    pos = 0
    for m in _URI_PREFIX_RE.finditer(text):
        if m.start() < pos:
            continue
        scheme = (m.group("scheme") or "").lower()
        auth_start = m.end()
        if auth_start >= n:
            continue
        ext_end, last_at, last_at_len, last_non_slash = slash_span.span_ats(auth_start)
        if last_at == -1:
            if has_bracket:
                sp = auth_start
                lead_space = False
                if sp < n and text[sp] in " \t":
                    lead_space = True
                    while sp < n and text[sp] in " \t":
                        sp += 1
                if text.startswith(_REDACTED, sp):
                    after_red = sp + len(_REDACTED)
                    if after_red < n and text[after_red] in " \t":
                        tok2 = after_red
                        while tok2 < n and text[tok2] in " \t":
                            tok2 += 1
                        if tok2 < n and not text[tok2:tok2 + 8].lower().startswith(_SKIP_USERINFO_SCHEMES):
                            t2_end, _, _, t2_at = slash_span.span_ats(tok2)
                            if t2_at != -1 and t2_at + 1 < t2_end and text[t2_at + 1] in _HOST_START_CHARS:
                                seg = text[tok2:t2_at]
                                if not lead_space or ":" in seg or _is_high_entropy_secret(seg):
                                    out.append(text[pos:auth_start])
                                    out.append(_REDACTED)
                                    pos = t2_at
                                    continue
            continue

        at_pos = -1
        if last_non_slash != -1:
            at_pos = last_non_slash
        elif text[auth_start] == "@" or (has_pct and (text_low.startswith("%40", auth_start) or text_low.startswith("%2540", auth_start))):
            continue
        else:
            auth_end = auth_span.boundary(auth_start)
            if auth_end == auth_start:
                if last_at > auth_start + 1:
                    at_pos = last_at
            elif _has_non_port_colon_slice(src_low, auth_start, auth_end, has_pct):
                at_pos = last_at
            else:
                left_seg = text[auth_start:auth_end]
                host_start = last_at + last_at_len
                host_end = text.find("/", host_start, ext_end)
                if host_end == -1:
                    host_end = ext_end
                right_seg = text[host_start:host_end]
                if "." not in left_seg and "." in right_seg:
                    at_pos = last_at
        if at_pos == -1:
            continue
        userinfo = text[auth_start:at_pos]
        if not userinfo or userinfo == _REDACTED:
            continue
        if scheme in _GIT_SSH_SCHEMES and userinfo == "git":
            continue
        out.append(text[pos:auth_start])
        out.append(_REDACTED)
        pos = at_pos
    if not pos:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_bare_userinfo(text: str) -> str:
    has_at = "@" in text
    has_pct = "%" in text
    if not has_at and not has_pct:
        return text
    text_low = text.translate(_ASCII_LOWER) if has_pct else ""
    if has_pct and not has_at and "%40" not in text_low and "%2540" not in text_low:
        return text
    has_colon = (":" in text) or (has_pct and ("%3a" in text_low or "%253a" in text_low))
    has_at_slash = ("@/" in text) or (has_pct and ("%40%2f" in text_low or "%40/" in text_low))
    if not has_colon and not has_at_slash:
        return text

    n = len(text)
    has_bracket = "[" in text
    at_finder = _NeedleFinder(text_low, _URI_AT_NEEDLES) if has_pct else None
    colon_finder = _NeedleFinder(text_low, _URI_COLON_NEEDLES) if has_pct else None
    host_chars = _HOST_START_CHARS
    break_chars = _BARE_BREAK_CHARS_NO_SLASH
    red_len = len(_REDACTED)

    out: list[str] = []
    emit_pos = 0
    scan = 0
    while scan < n:
        if at_finder is not None:
            at_pos, at_needle = at_finder.earliest(scan, n)
            if at_pos == -1:
                break
            at_len = len(at_needle)
        else:
            at_pos = text.find("@", scan)
            if at_pos == -1:
                break
            at_len = 1
        at_end = at_pos + at_len
        scan = at_end
        if at_end >= n or text[at_end] not in host_chars:
            continue
        if at_pos >= 2 and text[at_pos - 1] == "/" and text[at_pos - 2] == "/":
            continue
        if (
            has_bracket
            and at_pos >= red_len + 2
            and text[at_pos - 1] == "]"
            and text[at_pos - red_len:at_pos] == _REDACTED
            and text[at_pos - red_len - 2:at_pos - red_len] == "//"
        ):
            continue
        if has_pct and (
            (at_pos >= 6 and text_low[at_pos - 6:at_pos] == "%2f%2f")
            or (at_pos >= 10 and text_low[at_pos - 10:at_pos] == "%252f%252f")
        ):
            continue
        # Walk left to token boundary, crossing single '/' and '[REDACTED]', stopping at '//' / '%2f%2f' and break chars.
        tok_start = at_pos
        hit_dbl_slash = False
        while tok_start > emit_pos:
            prev_ch = text[tok_start - 1]
            if prev_ch == "]" and has_bracket and tok_start >= red_len and text[tok_start - red_len:tok_start] == _REDACTED:
                tok_start -= red_len
                continue
            if prev_ch == "/":
                if tok_start >= 2 and text[tok_start - 2] == "/":
                    hit_dbl_slash = True
                    break
                tok_start -= 1
                continue
            if has_pct and (prev_ch == "f" or prev_ch == "F"):
                if (tok_start >= 6 and text_low[tok_start - 6:tok_start] == "%2f%2f") or (
                    tok_start >= 10 and text_low[tok_start - 10:tok_start] == "%252f%252f"
                ):
                    hit_dbl_slash = True
                    break
            if prev_ch in break_chars:
                break
            tok_start -= 1
        if hit_dbl_slash or tok_start >= at_pos:
            continue
        # Skip mailto:/sip:/... prefixes and already-redacted tokens.
        left_raw = text[tok_start:at_pos]
        if left_raw == _REDACTED:
            continue
        left_low = text_low[tok_start:at_pos] if has_pct else left_raw.lower()
        if left_low.startswith(_SKIP_USERINFO_SCHEMES):
            continue
        # Must contain a colon separator (raw or encoded) or an earlier '@' (e.g., foo@/secret@host).
        should_redact = False
        if colon_finder is not None:
            c_pos, c_needle = colon_finder.earliest(tok_start, at_pos)
            if c_pos != -1 and c_pos > tok_start and c_pos + len(c_needle) < at_pos:
                should_redact = True
            elif c_pos != -1 and c_pos > tok_start and text[at_pos - 1] == "/":
                should_redact = True
        else:
            c_idx = left_raw.find(":")
            if c_idx > 0 and (c_idx + 1 < len(left_raw) or left_raw.endswith("/")):
                should_redact = True
        if not should_redact and ("@" in left_raw or (has_pct and "%40" in left_low)):
            should_redact = True
        if not should_redact:
            continue
        out.append(text[emit_pos:tok_start])
        out.append(_REDACTED)
        emit_pos = at_pos
    if not emit_pos:
        return text
    out.append(text[emit_pos:])
    return "".join(out)


def _classify_param_key(key_low: str) -> int:
    """Return 2 for bare secret param, 1 for query-only secret param, 0 otherwise."""
    if key_low in _BARE_PARAM_SET:
        return 2
    if key_low in _QUERY_ONLY_PARAM_SET:
        return 1
    if "_" in key_low or "-" in key_low:
        norm = key_low.replace("-", "_")
        parts = norm.split("_")
        if parts[-1] in _BARE_PARAM_SET:
            return 2
        if len(parts) >= 2 and f"{parts[-2]}_{parts[-1]}" in _BARE_PARAM_SET:
            return 2
    return 0


def _redact_query_and_bare_params(text: str) -> str:
    has_eq = "=" in text
    has_pct = "%" in text
    if not has_eq and not has_pct:
        return text
    text_low = text.translate(_ASCII_LOWER) if has_pct else ""
    if has_pct and not has_eq and "%3d" not in text_low and "%253d" not in text_low:
        return text

    n = len(text)
    has_bracket = "[" in text
    has_quote = '"' in text or "'" in text
    stop_cache = _RegexStopCache(text, _PARAM_STOP_RE)
    finder = _NeedleFinder(text_low, _PARAM_STOP_NEEDLES, gate_char="%") if has_pct else None
    pattern = _PARAM_EQ_PCT_RE if has_pct else _PARAM_EQ_FAST_RE

    out: list[str] = []
    pos = 0
    for m in pattern.finditer(text):
        if m.start() < pos:
            continue
        key_low = m.group("key").lower()
        key_cls = _classify_param_key(key_low)
        if key_cls == 0:
            continue
        val_start = m.end()
        if val_start >= n:
            continue
        if key_cls == 1:
            is_q = False
            if has_pct and m.group("pdelim") is not None:
                is_q = True
            else:
                ks = m.start("key")
                if ks > 0 and text[ks - 1] in "?&;#":
                    is_q = True
            if not is_q:
                if not (
                    text.startswith("//", val_start)
                    or (has_pct and (text_low.startswith("%2f%2f", val_start) or text_low.startswith("%252f%252f", val_start)))
                ):
                    continue
        else:
            # For bare params, allow spaces after '=' when followed by a value or [REDACTED]secret.
            if text[val_start] in " \t":
                if not m.group("eq").endswith("="):
                    continue
                sp = val_start
                while sp < n and text[sp] in " \t":
                    sp += 1
                if sp >= n or text[sp] in "\n\r-&;#":
                    continue
                if text.startswith(_REDACTED, sp) or text[sp] in ('"', "'", "\\"):
                    val_start = sp
                else:
                    tok_end = stop_cache.next_start(sp)
                    if tok_end > sp and "=" not in text[sp:tok_end]:
                        val_start = sp
                    else:
                        continue

        # Handle quoted param values (e.g., authorization="secret", token='secret').
        if has_quote:
            if text.startswith('\\"', val_start):
                end = _scan_quoted(text, val_start, '\\"')
                closed = end <= n and text.endswith('\\"', val_start, end)
                inner = text[val_start + 2:(end - 2 if closed else end)]
                if inner == _REDACTED:
                    continue
                out.append(text[pos:val_start])
                out.append(f'\\"{_REDACTED}\\"' if closed else f'\\"{_REDACTED}')
                pos = end
                continue
            if text[val_start] in ('"', "'"):
                q = text[val_start]
                end = _scan_quoted(text, val_start, q)
                closed = end <= n and text.endswith(q, val_start, end)
                inner = text[val_start + 1:(end - 1 if closed else end)]
                if inner == _REDACTED:
                    continue
                out.append(text[pos:val_start])
                out.append(f"{q}{_REDACTED}{q}" if closed else f"{q}{_REDACTED}")
                pos = end
                continue

        raw_end = stop_cache.next_start(val_start)
        if finder is not None:
            n_pos, _ = finder.earliest(val_start, raw_end)
            val_end = n_pos if n_pos != -1 else raw_end
        else:
            val_end = raw_end

        if has_bracket:
            if val_end == val_start:
                if text.startswith(_REDACTED, val_start):
                    after = val_start + len(_REDACTED)
                    raw_after = stop_cache.next_start(after)
                    if finder is not None:
                        na_pos, _ = finder.earliest(after, raw_after)
                        end_after = na_pos if na_pos != -1 else raw_after
                    else:
                        end_after = raw_after
                    if end_after == after:
                        smug_end = _peek_smuggled_secret_after_space(text, after)
                        if smug_end != -1:
                            out.append(text[pos:val_start])
                            out.append(_REDACTED)
                            pos = smug_end
                        continue
                    out.append(text[pos:val_start])
                    out.append(_REDACTED)
                    pos = end_after
                continue
            if text[val_start:val_end] == _REDACTED:
                continue
            while text.startswith(_REDACTED, val_end):
                after = val_end + len(_REDACTED)
                raw_after = stop_cache.next_start(after)
                if finder is not None:
                    na_pos, _ = finder.earliest(after, raw_after)
                    val_end = na_pos if na_pos != -1 else raw_after
                else:
                    val_end = raw_after
            # Handle token=//[REDACTED] s3cr3t or token=// [REDACTED]s3cr3t.
            if text[val_start:val_end] == "//":
                sp = val_end
                while sp < n and text[sp] in " \t":
                    sp += 1
                if sp > val_end and text.startswith(_REDACTED, sp):
                    after = sp + len(_REDACTED)
                    raw_after = stop_cache.next_start(after)
                    if finder is not None:
                        na_pos, _ = finder.earliest(after, raw_after)
                        end_after = na_pos if na_pos != -1 else raw_after
                    else:
                        end_after = raw_after
                    if end_after > after:
                        val_end = end_after
                    else:
                        smug_end = _peek_smuggled_secret_after_space(text, after)
                        val_end = smug_end if smug_end != -1 else after
            elif val_end >= len(_REDACTED) and text[val_end - len(_REDACTED):val_end] == _REDACTED:
                smug_end = _peek_smuggled_secret_after_space(text, val_end)
                if smug_end != -1:
                    val_end = smug_end
        elif val_end == val_start:
            continue
        out.append(text[pos:val_start])
        out.append(_REDACTED)
        pos = val_end
    if not pos:
        return text
    out.append(text[pos:])
    return "".join(out)


def _sanitize_diag(text: str) -> str:
    """Day-1 O(N) idempotent diagnostic sanitizer for stdout nudge text."""
    if not text:
        return ""
    text = _strip_controls_keep_nl_tab(text)
    if not text:
        return ""
    if "[[REDACTED]]" in text:
        text = _DBL_BRACKET_REDACTED_RE.sub(_REDACTED, text)
    if "-----BEGIN " in text:
        text = _redact_pem_blocks(text)
    text_low = text.translate(_ASCII_LOWER)
    if "putty-user-key-file-" in text_low or "private-lines:" in text_low:
        text = _redact_putty_ppk(text)
        text_low = text.translate(_ASCII_LOWER)
    if "MII" in text:
        text = _DER_B64_RE.sub(_REDACTED, text)
    if ":" in text:
        text = _redact_http_headers(text)
    text = _redact_auth_schemes(text, text_low)
    if ":" in text:
        text = _redact_yaml_json_secrets(text)
    if "-" in text:
        text = _redact_cli_flags(text)
    text = _redact_known_tokens(text, text_low)
    if "[[REDACTED]]" in text:
        text = _DBL_BRACKET_REDACTED_RE.sub(_REDACTED, text)
    text = _redact_uri_userinfo(text)
    text = _redact_bare_userinfo(text)
    text = _redact_query_and_bare_params(text)
    return text


# -- Strict iterative O(N) JSON pre-parse ----------------------------------

def _scan_json_string(text: str, pos: int, n: int) -> tuple[str, int]:
    """Scan and decode one RFC 8259 string starting at opening quote; reject surrogates and raw controls."""
    pos += 1
    parts: list[str] = []
    chunk_start = pos
    while pos < n:
        m = _JSON_STR_SCAN_RE.search(text, pos)
        if m is None:
            raise ValueError("unterminated string")
        hit = m.start()
        ch = text[hit]
        if ch == '"':
            parts.append(text[chunk_start:hit])
            return "".join(parts), hit + 1
        if ch == "\\":
            parts.append(text[chunk_start:hit])
            esc_pos = hit + 1
            if esc_pos >= n:
                raise ValueError("unterminated escape")
            esc = text[esc_pos]
            if esc in _JSON_SIMPLE_ESCAPES:
                if esc == '"':
                    parts.append('"')
                elif esc == "\\":
                    parts.append("\\")
                elif esc == "/":
                    parts.append("/")
                elif esc == "b":
                    parts.append("\b")
                elif esc == "f":
                    parts.append("\f")
                elif esc == "n":
                    parts.append("\n")
                else:
                    parts.append("\r" if esc == "r" else "\t")
                pos = esc_pos + 1
                chunk_start = pos
                continue
            if esc != "u":
                raise ValueError("invalid escape")
            hex_end = esc_pos + 5
            if hex_end > n:
                raise ValueError("short unicode escape")
            hex_digits = text[esc_pos + 1:hex_end]
            if not all(h in _JSON_HEX for h in hex_digits):
                raise ValueError("invalid unicode escape")
            code = int(hex_digits, 16)
            if 0xD800 <= code <= 0xDBFF:
                if hex_end + 6 > n or text[hex_end:hex_end + 2] != "\\u":
                    raise ValueError("lone high surrogate")
                low_hex = text[hex_end + 2:hex_end + 6]
                if not all(h in _JSON_HEX for h in low_hex):
                    raise ValueError("invalid low surrogate escape")
                low = int(low_hex, 16)
                if not (0xDC00 <= low <= 0xDFFF):
                    raise ValueError("invalid surrogate pair")
                cp = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)
                parts.append(chr(cp))
                pos = hex_end + 6
                chunk_start = pos
                continue
            if 0xDC00 <= code <= 0xDFFF:
                raise ValueError("lone low surrogate")
            parts.append(chr(code))
            pos = hex_end
            chunk_start = pos
            continue
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("raw lone surrogate")
        raise ValueError("raw control character in string")
    raise ValueError("unterminated string")


def _scan_json_number(text: str, pos: int, n: int, max_int_digits: int) -> int:
    start = pos
    if text[pos] == "-":
        pos += 1
        if pos >= n:
            raise ValueError("incomplete number")
    if text[pos] == "0":
        pos += 1
        int_digits = 1
    elif text[pos] in _JSON_DIGITS:
        d_start = pos
        while pos < n and text[pos] in _JSON_DIGITS:
            pos += 1
        int_digits = pos - d_start
    else:
        raise ValueError("invalid number")
    if int_digits > max_int_digits:
        raise ValueError("integer digit bound exceeded")
    is_float = False
    if pos < n and text[pos] == ".":
        is_float = True
        pos += 1
        f_start = pos
        while pos < n and text[pos] in _JSON_DIGITS:
            pos += 1
        if pos == f_start:
            raise ValueError("missing fractional digits")
    if pos < n and text[pos] in "eE":
        is_float = True
        pos += 1
        if pos < n and text[pos] in "+-":
            pos += 1
        e_start = pos
        while pos < n and text[pos] in _JSON_DIGITS:
            pos += 1
        e_len = pos - e_start
        if e_len == 0:
            raise ValueError("missing exponent digits")
        if e_len > MAX_JSON_EXP_DIGITS:
            raise ValueError("exponent digit bound exceeded")
    if is_float:
        val = float(text[start:pos])
        if not math.isfinite(val):
            raise ValueError("non-finite float")
    return pos


def _prescan_json_strict(
    text: str,
    *,
    max_bytes: int,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
    max_int_digits: int = MAX_JSON_INT_DIGITS,
) -> None:
    """Iterative O(N) RFC 8259 validator rejecting depth/node/digit/surrogate/dup_key/non-finite flaws."""
    if type(text) is not str:
        raise ValueError("json input must be exact str")
    if len(text.encode("utf-8", errors="strict")) > max_bytes:
        raise ValueError("json byte limit exceeded")
    n = len(text)
    pos = 0
    nodes = 0
    # Frame: [kind ('{' or '['), state, seen_keys_set_or_None]
    # Object states: 'key_or_end', 'key', 'colon', 'val', 'comma_or_end'
    # Array states:  'val_or_end', 'val', 'comma_or_end'
    stack: list[list[Any]] = []
    expect_root = True

    while True:
        while pos < n and text[pos] in _JSON_WS:
            pos += 1
        if not stack and not expect_root:
            if pos != n:
                raise ValueError("trailing json data")
            return
        if pos >= n:
            raise ValueError("unexpected end of json")

        ch = text[pos]
        if stack:
            frame = stack[-1]
            kind, state = frame[0], frame[1]
            if kind == "{":
                if state in ("key_or_end", "key"):
                    if state == "key_or_end" and ch == "}":
                        stack.pop()
                        pos += 1
                        continue
                    if ch != '"':
                        raise ValueError("expected object key string")
                    nodes += 1
                    if nodes > max_nodes:
                        raise ValueError("json node limit exceeded")
                    key, pos = _scan_json_string(text, pos, n)
                    seen: set[str] = frame[2]
                    if key in seen:
                        raise ValueError("dup_key")
                    seen.add(key)
                    frame[1] = "colon"
                    continue
                if state == "colon":
                    if ch != ":":
                        raise ValueError("expected colon")
                    pos += 1
                    frame[1] = "val"
                    continue
                if state == "comma_or_end":
                    if ch == ",":
                        pos += 1
                        frame[1] = "key"
                        continue
                    if ch == "}":
                        stack.pop()
                        pos += 1
                        continue
                    raise ValueError("expected comma or closing brace")
                frame[1] = "comma_or_end"
            else:
                if state == "val_or_end" and ch == "]":
                    stack.pop()
                    pos += 1
                    continue
                if state == "comma_or_end":
                    if ch == ",":
                        pos += 1
                        frame[1] = "val"
                        continue
                    if ch == "]":
                        stack.pop()
                        pos += 1
                        continue
                    raise ValueError("expected comma or closing bracket")
                frame[1] = "comma_or_end"
        else:
            expect_root = False

        nodes += 1
        if nodes > max_nodes:
            raise ValueError("json node limit exceeded")

        if ch == "{":
            if len(stack) >= max_depth:
                raise ValueError("json depth limit exceeded")
            stack.append(["{", "key_or_end", set()])
            pos += 1
        elif ch == "[":
            if len(stack) >= max_depth:
                raise ValueError("json depth limit exceeded")
            stack.append(["[", "val_or_end", None])
            pos += 1
        elif ch == '"':
            _, pos = _scan_json_string(text, pos, n)
        elif ch == "-" or ch in _JSON_DIGITS:
            pos = _scan_json_number(text, pos, n, max_int_digits)
        elif text.startswith("true", pos):
            pos += 4
        elif text.startswith("false", pos):
            pos += 5
        elif text.startswith("null", pos):
            pos += 4
        else:
            raise ValueError("invalid json token")


def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("dup_key")
        out[k] = v
    return out


def _reject_json_constant(_value: str) -> Any:
    raise ValueError("non-finite json constant")


def _parse_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite float")
    return val


def _parse_json_strict(raw: bytes | str, *, max_bytes: int) -> Any:
    if type(raw) is bytes:
        if len(raw) > max_bytes:
            raise ValueError("json byte limit exceeded")
        text = raw.decode("utf-8", errors="strict")
    elif type(raw) is str:
        text = raw
    else:
        raise ValueError("json input must be bytes or str")
    _prescan_json_strict(text, max_bytes=max_bytes)
    return json.loads(
        text,
        object_pairs_hook=_reject_dup_keys,
        parse_constant=_reject_json_constant,
        parse_float=_parse_finite_float,
    )


# -- Safe path & file I/O helpers ------------------------------------------

def _validate_abs_path(raw: str) -> Path | None:
    if type(raw) is not str or not raw or raw != raw.strip():
        return None
    if _has_bad_control(raw) or not os.path.isabs(raw):
        return None
    if ".." in raw.split("/"):
        return None
    p = Path(raw)
    if p.name in ("", ".", ".."):
        return None
    return p


def _validate_home() -> Path | None:
    home = os.environ.get("HOME")
    if type(home) is not str or not home or home != home.strip():
        return None
    if _has_bad_control(home) or not os.path.isabs(home):
        return None
    if ".." in home.split("/"):
        return None
    return Path(home)


def _resolve_state_path(env_name: str, rel_default: str) -> Path | None:
    if env_name in os.environ:
        raw = os.environ[env_name]
        if raw == "":
            pass
        else:
            return _validate_abs_path(raw)
    home = _validate_home()
    if home is None:
        return None
    return _validate_abs_path(str(home / rel_default))


def _state_file() -> Path | None:
    return _resolve_state_path("CLAUDE_QUOTA_GUARD_STATE", ".local/state/ade/quota-guard.json")


def _nudge_file() -> Path | None:
    return _resolve_state_path("CLAUDE_QUOTA_NUDGE_STATE", ".claude/state/quota-nudges.json")


def _fsync_ignore_unsupported(fd: int) -> None:
    try:
        os.fsync(fd)
    except OSError as exc:
        if exc.errno not in _FSYNC_IGNORABLE_ERRNOS:
            raise


def _open_parent_dir(parent: Path, *, create: bool = False) -> int:
    """Open `parent` without following symlinks at `parent` or any newly created tail component."""
    if not create:
        return os.open(str(parent), _DIR_OPEN_FLAGS)
    missing: list[str] = []
    cur = parent
    while True:
        try:
            cur_fd = os.open(str(cur), _DIR_OPEN_FLAGS)
            break
        except FileNotFoundError:
            if cur.parent == cur or cur.name in ("", ".", ".."):
                raise
            missing.append(cur.name)
            cur = cur.parent
    try:
        for comp in reversed(missing):
            if comp in ("", ".", "..") or "/" in comp or _has_bad_control(comp):
                raise ValueError("invalid directory component")
            try:
                os.mkdir(comp, 0o700, dir_fd=cur_fd)
            except FileExistsError:
                pass
            nxt_fd = os.open(comp, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt_fd
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _read_regular_file_bounded(path: Path, max_bytes: int) -> bytes:
    """Read a regular singly-linked non-symlink file with bounded size."""
    if path.name in ("", ".", "..") or "/" in path.name or _has_bad_control(path.name):
        raise ValueError("invalid filename")
    dir_fd = _open_parent_dir(path.parent, create=False)
    try:
        fd = os.open(path.name, _FILE_READ_FLAGS, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError("target is not a regular singly-linked file")
        if st.st_size > max_bytes:
            raise ValueError("file exceeds byte limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            want = min(_READ_CHUNK_BYTES, max_bytes + 1 - total)
            buf = os.read(fd, want)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise ValueError("file grew past byte limit")
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _read_stdin_bounded(max_bytes: int) -> str | None:
    """Drain stdin up to max_bytes and require strict UTF-8."""
    stream = sys.stdin
    buf_stream = getattr(stream, "buffer", None)
    if buf_stream is not None:
        chunks: list[bytes] = []
        total = 0
        while True:
            want = min(_READ_CHUNK_BYTES, max_bytes + 1 - total)
            chunk = buf_stream.read(want)
            if not chunk:
                break
            if type(chunk) is not bytes:
                return None
            total += len(chunk)
            if total > max_bytes:
                return None
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", errors="strict")
    text_chunks: list[str] = []
    chars = 0
    while True:
        chunk = stream.read(min(_READ_CHUNK_BYTES, max_bytes + 1 - chars))
        if not chunk:
            break
        if type(chunk) is not str:
            return None
        chars += len(chunk)
        if chars > max_bytes:
            return None
        text_chunks.append(chunk)
    text = "".join(text_chunks)
    if len(text.encode("utf-8", errors="strict")) > max_bytes:
        return None
    return text


def _verify_replace_target_safe(dir_fd: int, name: str) -> None:
    try:
        st = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        return
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise ValueError("refusing to replace symlink, special, or multi-linked target")


def _atomic_write_json(path: Path, state: dict[str, Any], max_bytes: int) -> None:
    payload = json.dumps(state, allow_nan=False).encode("utf-8", errors="strict")
    if len(payload) > max_bytes:
        raise ValueError("serialized state exceeds byte limit")
    dir_fd = _open_parent_dir(path.parent, create=True)
    tmp_path: str | None = None
    tmp_name: str | None = None
    try:
        _verify_replace_target_safe(dir_fd, path.name)
        dir_st = os.fstat(dir_fd)
        parent_st = os.lstat(str(path.parent))
        if (parent_st.st_dev, parent_st.st_ino) != (dir_st.st_dev, dir_st.st_ino):
            raise OSError(errno.ELOOP, "parent directory changed during write")
        fd, tmp_path = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
        tmp_name = os.path.basename(tmp_path)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as f:
                fd = -1
                f.write(payload)
                f.flush()
                _fsync_ignore_unsupported(f.fileno())
        finally:
            if fd >= 0:
                os.close(fd)
        _verify_replace_target_safe(dir_fd, path.name)
        os.replace(tmp_name, path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_path = None
        tmp_name = None
        _fsync_ignore_unsupported(dir_fd)
    except BaseException:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        elif tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise
    finally:
        os.close(dir_fd)


# -- Time & state helpers --------------------------------------------------

def _parse(text: Any) -> datetime | None:
    if type(text) is not str or not text or len(text) > MAX_TIMESTAMP_LEN:
        return None
    if text != text.strip() or _has_bad_control(text):
        return None
    norm = f"{text[:-1]}+00:00" if text.endswith("Z") else text
    try:
        d = datetime.fromisoformat(norm)
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _age_seconds(now_dt: datetime, then_dt: datetime) -> float | None:
    try:
        return (now_dt - then_dt).total_seconds()
    except OverflowError:
        return None


def _now() -> datetime:
    raw = os.environ.get("CLAUDE_QUOTA_GUARD_NOW")
    if raw:
        parsed = _parse(raw)
        if parsed is not None:
            return parsed
    return datetime.now(timezone.utc)


def _load_guard_state() -> dict[str, Any] | None:
    path = _state_file()
    if path is None:
        return None
    try:
        raw = _read_regular_file_bounded(path, MAX_GUARD_BYTES)
        st = _parse_json_strict(raw, max_bytes=MAX_GUARD_BYTES)
    except Exception:
        return None
    return st if type(st) is dict else None


def _filter_fresh_guard_state(st: dict[str, Any] | None, *, now: datetime | None = None) -> dict[str, Any] | None:
    if type(st) is not dict:
        return None
    checked = _parse(st.get("checked_at"))
    if checked is None:
        return None
    age = _age_seconds(now if now is not None else _now(), checked)
    if age is None or age > MAX_AGE_SECONDS:
        return None
    return st


def _fresh_guard_state() -> dict[str, Any] | None:
    return _filter_fresh_guard_state(_load_guard_state())


def _load_nudges() -> dict[str, str]:
    path = _nudge_file()
    if path is None:
        return {}
    try:
        raw = _read_regular_file_bounded(path, MAX_NUDGE_BYTES)
        d = _parse_json_strict(raw, max_bytes=MAX_NUDGE_BYTES)
    except Exception:
        return {}
    if type(d) is not dict:
        return {}
    out: dict[str, str] = {}
    for k, v in d.items():
        if (
            type(k) is str and 0 < len(k) <= MAX_NUDGE_KEY_LEN and not _has_bad_control(k)
            and type(v) is str and 0 < len(v) <= MAX_NUDGE_VAL_LEN and not _has_bad_control(v)
        ):
            out[k] = v
    return out


def _save_nudges(state: dict[str, Any]) -> None:
    path = _nudge_file()
    if path is None or type(state) is not dict:
        return
    _atomic_write_json(path, state, MAX_NUDGE_BYTES)


@contextlib.contextmanager
def _nudge_lock():
    """Exclusive flock on <nudge file>.lock around the whole read-modify-write. Yields True when
    held, False when it could not be had (bounded non-blocking retry, 0.2 s at most)."""
    fd = -1
    held = False
    try:
        p = _nudge_file()
        if p is not None:
            dir_fd = _open_parent_dir(p.parent, create=True)
            try:
                fd = os.open(p.name + ".lock", _LOCK_OPEN_FLAGS, 0o600, dir_fd=dir_fd)
            finally:
                os.close(dir_fd)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise ValueError("unsafe lock target")
            os.fchmod(fd, 0o600)
            for _ in range(LOCK_RETRIES):
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    held = True
                    break
                except BlockingIOError:
                    time.sleep(LOCK_WAIT_S)
    except Exception:
        held = False
    try:
        yield held
    finally:
        if fd >= 0:
            try:
                os.close(fd)  # closing the descriptor drops the flock
            except OSError:
                pass


# -- Nudge emitters --------------------------------------------------------

def _unreadable_nudge(raw: Any, session_id: str, nudges: dict[str, str], *, now: datetime | None = None) -> bool:
    """See the module docstring for the gate. True when `nudges` changed."""
    if type(raw) is not dict:
        return False
    if _parse(raw.get("last_unreadable_pinged_at")) is None:
        return False
    since = _parse(raw.get("unreadable_since"))
    last = _parse(raw.get("last_unreadable_at"))
    if since is None or last is None:
        return False
    age = _age_seconds(now if now is not None else _now(), last)
    if age is None or age > MAX_AGE_SECONDS:
        return False
    stamp = since.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    key = f"{session_id}#unreadable"
    if nudges.get(key) == stamp:
        return False
    print(f"[quota-guard unreadable] aiuse unreadable since {stamp}: check `aiuse --available --json`",
          flush=True)
    nudges.pop(key, None)
    nudges[key] = stamp
    return True


def _frontier_text(st: Any, *, now: datetime | None = None) -> str | None:
    """The sentence saying the frontier model is allowed, or None unless the guard state says judged use is in force right now
    (`frontier_allowance.judged`: the effective gate, level ok/watch-for-weekly and the cap floor all hold) and the state's `checked_at`
    is within GUARD_STATE_MAX_AGE_S (30 min, not this hook's 2 h): the same freshness the gate itself demands."""
    if type(st) is not dict:
        return None
    checked = _parse(st.get("checked_at"))
    if checked is None:
        return None
    age = _age_seconds(now if now is not None else _now(), checked)
    if age is None or not -60 <= age <= GUARD_STATE_MAX_AGE_S:
        return None        # the hook and the frontier gate ask on a state this old, so this line must not say "allowed" (adversary 2026-10-27 P3c)
    allow = st.get("frontier_allowance")
    if type(allow) is not dict or allow.get("judged") is not True:
        return None
    calls = allow.get("agent_calls_per_day")
    if type(calls) is not int or calls < 0:
        return None
    cap = f"at most {calls} Agent-tool calls today" if calls > 0 else "no Agent-tool call without asking"
    return (f"{FRONTIER1} (frontier) is allowed where you judge it significantly "
            f"better than {JUDGMENT}; give the reason in one line "
            f"(Agent/Task tool: a \"frontier-reason: ...\" prompt line — the "
            f"frontier PreToolUse gate enforces that path only; a Bash/`paseo run` "
            f"frontier slice is admitted by ade_gates / config/ade.toml [gates.frontier] instead, "
            f"not by PreToolUse), {cap}")


def _profile_nudge(st: Any, session_id: str, nudges: dict[str, str], *, now: datetime | None = None) -> bool:
    """One line per session per New York day: while the guard state names an unexpired gate profile, that; with no profile, the frontier
    allowance line when the standing baseline allows judged use (2026-10-27). True when `nudges` changed."""
    if type(st) is not dict:
        return False
    cur_now = now if now is not None else _now()
    prof = st.get("profile")
    raw_name = prof.get("name") if type(prof) is dict else None
    raw_until = prof.get("until") if type(prof) is dict else None
    until = _parse(raw_until) if type(raw_name) is str and not _has_bad_control(raw_name) else None
    try:
        from zoneinfo import ZoneInfo
        ny = ZoneInfo("America/New_York")
        today = cur_now.astimezone(ny).date().isoformat()
        local = until.astimezone(ny) if until is not None else None
        when = f"{local:%a %b} {local.day} {local.hour % 12 or 12}:{local:%M} {'AM' if local.hour < 12 else 'PM'} {local:%Z}" if local else None
    except Exception:
        return False
    frontier = _frontier_text(st, now=cur_now)
    if until is None or until <= cur_now:   # no profile, or the guard has not run since it expired: only the standing allowance may speak
        if frontier is None:
            return False
        key, stamp = f"{session_id}#frontier", today
        if nudges.get(key) == stamp:
            return False
        print(f"[gates] frontier allowance: {frontier}.", flush=True)
        nudges.pop(key, None)
        nudges[key] = stamp
        return True
    key = f"{session_id}#profile"
    stamp = f"{raw_until}|{today}"
    if nudges.get(key) == stamp:
        return False
    name = raw_name if type(raw_name) is str and _PROFILE_NAME_RE.fullmatch(raw_name) else "gate"     # ASCII only, as ade_gates.NAME_RE
    if frontier is not None:
        print(f"[gates] {name} profile active until {when}: {frontier}. gate-profile clear restores normal routing.", flush=True)
    else:
        print(f"[gates] {name} profile active until {when}; gate-profile clear restores normal routing", flush=True)
    nudges.pop(key, None)
    nudges[key] = stamp
    return True


def _level_nudge(st: Any, session_id: str, nudges: dict[str, str]) -> bool:
    if type(st) is not dict:
        return False
    level = st.get("level")
    if type(level) is not str or level not in LEVELS:
        return False
    shown = nudges.get(session_id)
    shown = shown if type(shown) is str and shown in LEVELS else "ok"
    if level != "ok" and LEVELS.index(level) > LEVELS.index(shown):
        advice = st.get("advice")
        if type(advice) is str and advice.strip():
            safe_advice = _sanitize_diag(advice)
            if len(safe_advice) > MAX_ADVICE_LEN:
                safe_advice = safe_advice[:MAX_ADVICE_LEN]
            if safe_advice.strip():
                print(f"[quota-guard {level}] {safe_advice}", flush=True)
    if shown != level:
        nudges.pop(session_id, None)
        nudges[session_id] = level  # a drop is remembered too, so a later rise speaks again
        return True
    return False


def _validate_session_id(raw_sid: Any) -> str | None:
    if raw_sid is None or raw_sid == "":
        return "unknown"
    if type(raw_sid) is not str or len(raw_sid) > MAX_SESSION_ID_LEN:
        return None
    if raw_sid != raw_sid.strip() or _has_bad_control(raw_sid) or "#" in raw_sid:
        return None
    return raw_sid


def main() -> None:
    try:
        raw = _read_stdin_bounded(MAX_STDIN_BYTES)
    except Exception:
        return
    if raw is None:
        return
    if raw.strip():
        try:
            data = _parse_json_strict(raw, max_bytes=MAX_STDIN_BYTES)
        except Exception:
            return
    else:
        data = {}
    if type(data) is not dict:
        return
    session_id = _validate_session_id(data.get("session_id"))
    if session_id is None:
        return
    state = _load_guard_state()
    if state is None:
        return
    now = _now()
    with _nudge_lock() as held:
        if not held:
            return  # print nothing, change nothing: the next prompt tries again
        nudges = _load_nudges()
        dirty = _unreadable_nudge(state, session_id, nudges, now=now)
        st = _filter_fresh_guard_state(state, now=now)
        if st is not None:
            dirty = _level_nudge(st, session_id, nudges) or dirty
            dirty = _profile_nudge(st, session_id, nudges, now=now) or dirty
        if dirty:
            try:
                _save_nudges(dict(list(nudges.items())[-MAX_SESSIONS:]))
            except Exception:
                pass


if __name__ == "__main__":
    try:
        main()
    except Exception:
        pass
    sys.exit(0)
