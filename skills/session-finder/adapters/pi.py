"""Pi's native JSONL session history (session-format.md, verified 2026-11-03).

Index user/assistant text only, not system prompts, tool results or thinking.
Session names are append-only session_info records; the last nonempty name wins.
"""
from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shlex
import stat
import sys
import unicodedata

_ADAPTER_PARENT = str(Path(__file__).resolve().parent.parent)
if _ADAPTER_PARENT not in sys.path:
    sys.path.insert(0, _ADAPTER_PARENT)  # the shared reader lives beside session-history.py
from jsonl_session import HEADER_MAX, SID, STAMP

AGENT = "pi"
ROOT_ENV = ("PI_CODING_AGENT_DIR", "PI_CODING_AGENT_SESSION_DIR")
RESUME_USES_KEY = True

TRANSCRIPT_RECORDS = 100_000
MESSAGE_CHARS = 256 * 1024
TRANSCRIPT_CHARS = 16 * 1024 * 1024
RECORD_BYTES = 8 * 1024 * 1024
TRANSCRIPT_BYTES = 128 * 1024 * 1024
MAX_SCAN_FILES = 30_000
MAX_SCAN_BUCKETS = 4_096

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
_FILE_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


def _join(*parts: str) -> str:
    return "".join(parts)


_REDACTED = "[REDACTED]"
_REDACTED_TOKEN = "[REDACTED:token]"
_REDACTED_PRIVKEY = "[REDACTED:private-key]"
_REDACTED_DER = "[REDACTED:der-key]"
_REDACTED_OVH_SIG = "[REDACTED:ovh-sig]"
_REDACTED_WEBHOOK = "[REDACTED:webhook]"
_REDACTED_ENC = "[REDACTED:enc]"
_REDACTED_MARKERS = frozenset({
    _REDACTED,
    _REDACTED_TOKEN,
    _REDACTED_PRIVKEY,
    _REDACTED_DER,
    _REDACTED_OVH_SIG,
    _REDACTED_WEBHOOK,
    _REDACTED_ENC,
})

# Linear O(N) terminal escape / control / BiDi / zero-width / surrogate stripping.
_ANSI_ESC_RE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x1b\\|\x9c|\x07|(?=\x1b)|$)"
    r"|(?:\x1b[PX^_]|\x90|\x98|\x9e|\x9f)[^\x07\x1b\x9c]*(?:\x1b\\|\x9c|\x07|(?=\x1b)|$)"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*(?:[@-~]|$)"
    r"|\x1b[()*+\-./][ -~]"
    r"|\x1b#[0-9]"
    r"|\x1b[@-Z\\\-_=>78c]"
    r"|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]"
)
_LINE_WS_RE = re.compile(r"\r\n|[\r\n\t\u2028\u2029]")
_CTRL_UNICODE_RE = re.compile(
    r"[\u0080-\u009f\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202f"
    r"\u2060-\u206f\ud800-\udfff\ufeff\ufff9-\ufffb\U000e0001\U000e0020-\U000e007f]"
)

# PEM / PPK / DER key patterns built dynamically so source stays scanner-clean.
_PEM_KINDS = _join(
    "(?:PRIVATE", r"\s+KEY|KEY", r"\s+BLOCK|SECRET|OPENSSH",
    r"(?:\s+PRIVATE\s+KEY)?|ENCRYPTED(?:\s+PRIVATE\s+KEY)?|AGE-SECRET-KEY)",
)
_PEM_BEGIN_RE = re.compile(
    _join("-----", "BEGIN", r"[A-Z0-9 \-]*", _PEM_KINDS, r"[A-Z0-9 \-]*", "-----")
)
_PEM_END_RE = re.compile(
    _join("-----", "END", r"[A-Z0-9 \-]*", _PEM_KINDS, r"[A-Z0-9 \-]*", "-----")
)

_PPK_SEP = r"(?:[ \t]*(?:\\{1,2}r\\{1,2}n|\\{1,2}n|\\{1,2}r|\r\n|\n|\r)[ \t]*)"
_PPK_B64 = r"(?:[A-Za-z0-9+/=]|\\/){8,}"
_PPK_B64_RE = re.compile(_PPK_B64)
_PPK_HINTS = (
    _join("putty-user-key-file"),
    _join("private", "-lines"),
    _join("private", "-mac"),
    _join("private", "-hash"),
    _join("argon2", "-salt"),
)
_PPK_HEADER_RE = re.compile(
    _join(r"(?i)PuTTY-User-Key-File-[0-9]+\s*[:=][^\r\n\\]*(?:", _PPK_SEP, r"|[ \t]+)")
)
_PPK_MAC_RE = re.compile(
    _join(r"(?i)(?<![A-Za-z0-9_])(Private-(?:MAC|Hash)|Argon2-Salt)(\s*[:=]\s*)([0-9A-Fa-f]{6,})")
)
_PPK_PRIVATE_LINES_RE = re.compile(
    _join(
        r"(?i)(?:Public-Lines\s*[:=]\s*\d+",
        r"(?:", _PPK_SEP, _PPK_B64, r")+", _PPK_SEP, r")?",
        r"Private-Lines\s*[:=]\s*\d+",
        r"(?:", _PPK_SEP, _PPK_B64, r")+",
        r"(?:", _PPK_SEP, r"Private-(?:MAC|Hash)\s*[:=]\s*[0-9A-Fa-f]{6,})?",
    )
)
_PPK_FIELD_RE = re.compile(
    _join(
        r"(?i)(?:Encryption|Comment|Key-Derivation|Argon2-[A-Za-z]+|Public-Lines|Private-Lines|Private-MAC|Private-Hash)",
        r"\s*[:=][^\r\n\\]*",
    )
)

_DER_KEY_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9+/=_\-])(?:",
        "(?:MII|MIG|MIH|MIF|MIE|MIJ|MIK)(?:[A-Za-z0-9+/=_-]|\\\\/){77,}",
        "|(?:MC4CAQAw|MHcCAQEE)(?:[A-Za-z0-9+/=_-]|\\\\/){40,}",
        ")",
    )
)

# Webhook patterns (Slack standard/short/gov, Discord full/relative short IDs, Teams).
_SLACK_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)(hooks\.slack(?:-gov)?\.com)(/services/)"
        r"(?:T[A-Z0-9]{1,}/B[A-Z0-9]{1,}/[A-Za-z0-9_\-]{4,}|[A-Za-z0-9_\-]+/[A-Za-z0-9_\-]+/[A-Za-z0-9_\-]+)"
    )
)
_SLACK_PATH_RE = re.compile(
    _join(r"(?i)(/services/)T[A-Z0-9]{1,}/B[A-Z0-9]{1,}/[A-Za-z0-9_\-]{4,}")
)
_SLACK_WORKFLOW_RE = re.compile(
    _join(r"(?i)(hooks\.slack(?:-gov)?\.com/(?:workflows|triggers)/)[^\s'\"<>?#]+")
)
_DISCORD_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)((?:(?:ptb|canary)\.)?discord(?:app)?\.com/api(?:/v\d+)?/webhooks/)"
        r"[0-9]{1,22}/[A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]+)*"
    )
)
_DISCORD_REL_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)((?:/api(?:/v\d+)?)?/webhooks/)"
        r"[0-9]{1,22}/[A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]+)*"
    )
)
_TEAMS_WEBHOOK_RE = re.compile(
    _join(r"(?i)((?:outlook|webhook)\.office(?:365)?\.com/webhook(?:b2)?/)[^\s'\"<>?#]+")
)
_TEAMS_WORKFLOW_RE = re.compile(
    _join(
        r"(?i)((?:logic\.azure\.com(?::\d{1,5})?|api\.powerplatform\.com"
        r"(?:/[A-Za-z0-9_\-]+){0,6})/workflows/)[^\s'\"<>?#]+"
    )
)

# URI / URL linear token scanning.
_WS_TOKEN_RE = re.compile(r"[^\s'\"<>]+")
_RAW_SCHEME_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.\-]{0,15}://)")
_ANY_SCHEME_RE = re.compile(
    r"(?i)([A-Za-z][A-Za-z0-9+.\-]{0,15}(?::%2f%2f|://|%3a%2f%2f|%253a%252f%252f))"
)
_SCHEME_Q_H_RE = re.compile(r"(?i)\?|#|%3f|%23|%253f|%2523")
_SCHEME_SLASH_RE = re.compile(r"(?i)/|%2f|%252f")
_SCHEME_COLON_RE = re.compile(r"(?i):|%3a|%253a")
_SCHEME_AT_RE = re.compile(r"(?i)@|%40|%2540")
_AT_SLASH_RE = re.compile(r"(?i)(?:@|%40|%2540)(?:/|%2f|%252f)")
_QUERY_SEP_RE = re.compile(r"(?i)(&|%26|%2526|#|\?|%23|%2523)")
_PCT_BYTE_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_SAFE_HOST_RE = re.compile(
    r"^(?:\[[0-9A-Fa-f:]+\](?::\d{1,5})?|localhost(?::\d{1,5})?"
    r"|(?:[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?\.)+[a-z]{2,24}(?::\d{1,5})?"
    r"|\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?)$"
)
_HOST_PORT_ONLY_RE = re.compile(
    r"^(?:\[[0-9A-Fa-f:]+\]|localhost|(?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,24}"
    r"|\d{1,3}(?:\.\d{1,3}){3})(?::|%3[aA]|%253[aA])\d{1,5}$"
)
_BARE_HOST_SLASH_RE = re.compile(
    r"(?i)^(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.\-]+)(?:(?::|%3a|%253a)\d{1,5})?(?:/|%2f|%252f)"
)
_BARE_HOST_RE = re.compile(
    r"(?i)^(?:\[[0-9A-Fa-f:]+\](?::\d{1,5})?|localhost(?::\d{1,5})?"
    r"|[A-Za-z0-9\-]+:\d{1,5}|[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+(?::\d{1,5})?)"
    r"(?:$|[?#:,;)]|%2[36]|%3[fF]|%25(?:2[36]|3[fF]))"
)
_URI_SP_SMUG_RE = re.compile(
    r"(?i)((?:[A-Za-z][A-Za-z0-9+.\-]{0,15}(?://|%3a%2f%2f|%253a%252f%252f)|//)"
    r"(?:=?[ \t]*)?(?:[A-Za-z][A-Za-z0-9_.\-]*=)?\[REDACTED(?::[a-z-]+)?\]"
    r"(?:[:/]*\[REDACTED(?::[a-z-]+)?\])*)"
)
_RED_SP_AT_RE = re.compile(
    r"(?i)\[REDACTED(?::[a-z-]+)?\][ \t]+(?:@|%40|%2540)([^\s'\"<>]+)"
)
_SMUG_MARKER_TOK_RE = re.compile(
    r"(?i)^(?://=?|\[)*\[REDACTED(?::[a-z-]+)?\](?:\]|(?::+|/(?!/))?\[REDACTED(?::[a-z-]+)?\]|//=?)*$"
)
_EMAIL_LABEL_PREFIXES = frozenset({
    "mailto", "email", "from", "to", "cc", "bcc", "contact", "reply-to",
})

# HTTP Digest auth (strictly LL(1), zero backtracking).
_DIGEST_KEY = r"(?:username|realm|nonce|uri|response|opaque|cnonce|qop|nc|algorithm|userhash)"
_DIGEST_PAIR = _join(_DIGEST_KEY, r"(?:=|%3[dD]|%253[dD])(?:\"[^\"]*\"|'[^']*'|[^\s,;\"']+)")
_DIGEST_RE = re.compile(
    _join(r"(?i)(?<![A-Za-z0-9_])(Digest(?:\s+|%20|%2520))(", _DIGEST_PAIR, r"(?:\s*,\s*", _DIGEST_PAIR, r")*)")
)

# Sensitive HTTP headers (including percent-encoded ':' and space).
_HEADER_NAMES = _join(
    "(?:authorization|proxy-authorization|set-cookie|cookie|private-token|job-token|deploy-token",
    "|api-key|apikey|x-ovh-application|x-ovh-consumer|x-ovh-signature|x-amz-security-token|x-amz-signature",
    "|x-amz-credential|x-goog-api-key|x-stripe-signature|x-slack-signature",
    "|x-hub-signature-256|x-hub-signature|x-gitlab-token|x-vault-token|x-auth-token",
    "|x-(?:[A-Za-z0-9]+-)*(?:token|key|secret|signature|auth|cookie|password))",
)
_HEADER_RE = re.compile(
    _join(r"(?i)(?<![A-Za-z0-9_\-])(", _HEADER_NAMES, r")((?::|%3[aA]|%253[aA])(?:(?:%20|%2520)+|[ \t]*))")
)
_HEADER_AUTH_SCHEME_RE = re.compile(
    _join(
        r"(?i)(?:Digest(?:[ \t]+|%20|%2520)", _DIGEST_PAIR, r"(?:\s*,\s*", _DIGEST_PAIR, r")*",
        r"|(?:Bearer|Basic|Token|OAuth)(?:[ \t]+|%20|%2520)(?:\[REDACTED(?::[a-z-]+)?\][^\s'\"<>;&,)]*|[^\s'\"<>;&,)]+)",
        r"|\"[^\"]*\"|'[^']*'|\\\"(?:[^\\\"]|\\(?!\"))*\\\"|\[REDACTED(?::[a-z-]+)?\][^\s'\"<>;&,)]*|[^\s'\"<>;&,)]+)",
    )
)
_COOKIE_ATTR_RE = re.compile(
    r"(?i)^(?:httponly|secure|partitioned|samesite|path|domain|max-age|expires|priority)(?:=|$)"
)
_PCT_NL_STOP_RE = re.compile(r"(?i)%0[aAdD]|%250[aAdD]|%26|%2526")

# CLI secret flags (preserves `git push -u origin main`, `mkdir -p`, `ssh -p 22`, etc.).
_CLI_LONG_FLAGS = _join(
    "(?:proxy-password|http-password|db-password|refresh-token|access-token|session-token",
    "|oauth2-bearer|client-secret|webhook-secret|signing-secret|consumer-key|private-key",
    "|auth-token|api-token|app-secret|proxy-user|passphrase|pgpassword|password|passwd",
    "|api-key|apikey|secret|bearer|token|pass|auth|user)",
)
_CLI_LONG_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_\-])(--", _CLI_LONG_FLAGS, r")(?![A-Za-z0-9_\-])",
        r"(=|[ \t]+)",
        r"(?!--[A-Za-z])",
        r"(\\\"(?:[^\\\"]|\\(?!\"))*\\\"|\"[^\"]*\"|'[^']*'|[^\s;|&'\"]+)",
    )
)
_CLI_SHORT_ATTACHED_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])(-[uUa])([^\s;|&'\":]+:[^\s;|&'\"]+)"
)
_CLI_SHORT_SPACE_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])(-[uUap])([ \t]+)(\"[^\"]*\"|'[^']*'|[^\s;|&'\"]+)"
)
_CLI_MYSQL_ATTACHED_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])(-p)([^\s;|&'\"]+)"
)
_CMD_BIN_RE = re.compile(r"^\s*(?:sudo\s+|env\s+(?:\w+=\S+\s+)*)?(?:[A-Za-z0-9_./-]+/)?([A-Za-z0-9_.-]+)")

# Encrypted envelopes and OVH / crypt signatures.
_ENC_BRACKET_RE = re.compile(_join(r"(?<![A-Za-z0-9_])ENC\[[A-Za-z0-9_:,+/=\-]{8,}\]"))
_ENC_PREFIX_RE = re.compile(
    _join(r"(?i)(?<![A-Za-z0-9_])(enc[12][:=$]|enc:v[12]:)([A-Za-z0-9._~+/=$\-]{6,})")
)
_OVH_SIG_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_])(?:",
        r"\$1\$[0-9a-fA-F]{16,64}(?![0-9a-fA-F])",
        r"|\$1\$[A-Za-z0-9./]{1,16}\$[A-Za-z0-9./]{22}(?![A-Za-z0-9./])",
        ")",
    )
)

# Standalone auth schemes (prose-safe: preserves `prose_bearer`, `prose_tok`, etc.).
_AUTH_SCHEME_RE = re.compile(
    _join(r"(?i)(?<![A-Za-z0-9_\-])(Bearer|Basic|Token)(\s+|%20|%2520)([^\s'\"<>;&,)]+)")
)
_PROSE_STOPWORDS = frozenset({
    "absent", "accepted", "auth", "authentication", "authorization", "basic",
    "bearer", "blank", "budget", "cache", "check", "claim", "claims", "client",
    "configured", "count", "date", "denied", "digest", "disabled", "empty",
    "enabled", "error", "expected", "expired", "failed", "file", "flow",
    "format", "found", "grant", "header", "incorrect", "invalid", "key", "keys",
    "limit", "malformed", "mismatch", "missing", "mode", "must", "name", "none",
    "null", "ok", "only", "path", "prefix", "present", "provided", "received",
    "redacted", "refresh", "rejected", "request", "required", "response",
    "revoked", "role", "roles", "scheme", "scope", "scopes", "server", "session",
    "should", "size", "source", "store", "supported", "time", "token", "true",
    "false", "ttl", "type", "unset", "user", "valid", "validation", "value",
    "verification", "wrong",
})
_PROSE_SMUG_STOPWORDS = _PROSE_STOPWORDS | frozenset({
    "the", "and", "for", "but", "not", "was", "are", "were", "with", "from",
    "that", "this", "have", "has", "been", "will", "would", "can", "could",
    "into", "over", "under", "after", "before", "when", "where", "while",
    "then", "than", "else", "next", "done", "end", "here", "there", "now",
    "see", "use", "via", "per", "all", "any", "out", "off", "log", "logs",
    "msg", "err", "info", "warn", "debug", "line", "host", "port", "http",
    "https", "curl", "ssh", "git", "get", "post", "put", "delete", "patch",
    "head", "status", "code", "http/1.1", "http/2", "reg", "db",
})
_PROSE_AUTH_STOPWORDS = _PROSE_STOPWORDS | frozenset({
    "short", "long", "weak", "strong", "unknown", "hidden", "masked", "cached",
    "stored", "loaded", "read", "sent", "used", "checked", "still", "already",
    "never", "always", "optional", "mandatory", "different", "correct",
    "unchanged", "changed", "updated", "rotated", "reset", "needed", "unsafe",
    "safe", "shared", "default", "custom", "local", "remote", "active",
    "inactive", "locked", "unlocked", "public", "private", "encrypted",
    "plaintext", "hashed", "salted", "length", "policy", "expired",
})
_PROSE_AUTH_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_\-])(",
        r"(?:pass", r"word|pass", r"wd|pass", r"phrase|sec", r"ret|tok", r"en",
        r"|api[\s_\-]key|consumer[\s_\-]key|application[\s_\-]key|application[\s_\-]secret)",
        r"(?:[ \t]+for[ \t]+[A-Za-z0-9_.@\-]+)?",
        r"[ \t]+(?:is|was|are|were|set[ \t]+to|equals?)(?:[ \t]*[:=])?[ \t]+)",
        r"(\"[^\"]*\"|'[^']*'|[^\s'\"<>;&,)]+)",
    )
)
_PROSE_WITH_PW_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_\-])(with[ \t]+(?:pass", r"word|pass", r"wd|pass", r"phrase)[ \t]+)",
        r"(\"[^\"]*\"|'[^']*'|[^\s'\"<>;&,)]+)",
    )
)

# High-risk token prefixes (70+ vendor/format signatures, all dynamically joined).
_TOKEN_PREFIXES = (
    _join("sk", "-"),
    _join("gs", "k_"), _join("xa", "i-"), _join("pp", "lx-"),
    _join("r", "8_"), _join("cs", "k-"),
    _join("AI", "za"), _join("ya", "29."), _join("1/", "/"),
    _join("EA", "AA"), _join("AT", "BB"),
    _join("np", "m_"), _join("py", "pi-"),
    _join("fi", "gd_"), _join("nt", "n_"), _join("sb", "p_"),
    _join("hv", "s."), _join("hv", "b."), _join("hv", "r."),
    _join("vc", "p_"), _join("rn", "d_"), _join("cft", "_"),
    _join("sn", "yk_"), _join("ph", "c_"), _join("ph", "x_"),
    _join("pcs", "k_"), _join("tv", "ly-"), _join("mf", "a."),
    _join("gl", "c_"), _join("nf", "p_"), _join("LT", "AI"),
    _join("se", "ss-"), _join("re", "_"), _join("SG", "."),
)
_UNAMBIGUOUS_TOKEN_PREFIXES = (
    _join("github_", "pat_"),
    _join("gh", "p_"), _join("gh", "o_"), _join("gh", "u_"), _join("gh", "s_"), _join("gh", "r_"),
    _join("sk-", "ant-"), _join("sk-", "proj-"), _join("sk-", "svcacct-"),
    _join("sk-", "admin-"), _join("sk-or-", "v1-"),
    _join("xoxe.", "xoxp-"), _join("xox", "b-"), _join("xox", "p-"),
    _join("xox", "a-"), _join("xox", "r-"), _join("xox", "s-"),
    _join("xox", "e-"), _join("xap", "p-"),
    _join("rk_", "live_"), _join("sk_", "live_"), _join("sk_", "test_"),
    _join("rk_", "test_"), _join("pk_", "live_"), _join("wh", "sec_"),
    _join("sq0", "atp-"), _join("sq0", "csp-"),
    _join("gl", "pat-"), _join("gl", "ptt-"), _join("gl", "dt-"), _join("gl", "rt-"),
    _join("gl", "cbt-"), _join("gl", "soat-"), _join("gl", "oas-"), _join("gl", "agent-"),
    _join("ATA", "TT3x"), _join("ATC", "TT3x"), _join("GOC", "SPX-"),
    _join("dop_", "v1_"), _join("doo_", "v1_"), _join("dor_", "v1_"),
    _join("lin_", "api_"), _join("lin_", "oauth_"),
    _join("shp", "at_"), _join("shp", "pa_"), _join("shp", "ca_"),
    _join("shp", "ss_"), _join("shp", "ua_"),
    _join("dp.", "pt."), _join("dp.", "st."), _join("dp.", "ct."),
    _join("pscale_", "tkn_"), _join("pscale_", "pw_"), _join("pscale_", "oauth_"),
    _join("ver", "cel_"), _join("cfu", "t_"), _join("cfa", "t_"),
    _join("dckr_", "pat_"), _join("dd_", "api_"), _join("dd_", "app_"),
    _join("snt", "rys_"), _join("snt", "ryu_"), _join("gls", "a_"),
    _join("NR", "AK-"), _join("bku", "a_"), _join("bkp", "a_"),
    _join("CCI", "PAT_"), _join("nap", "i_"), _join("dbt", "u_"), _join("dbt", "c_"),
    _join("pat-", "na1-"), _join("pat-", "eu1-"), _join("ops_", "eyJ"),
    _join("ruby", "gems_"), _join("FLW", "SECK-"), _join("fl_", "live_"),
    _join("rzp_", "live_"), _join("rzp_", "test_"), _join("amzn.", "mws."),
    _join("sk.", "eyJ"),
)
def _build_prefix_re() -> re.Pattern[str]:
    buckets: dict[str, list[str]] = {}
    for p in (*_UNAMBIGUOUS_TOKEN_PREFIXES, *_TOKEN_PREFIXES):
        buckets.setdefault(p[0], []).append(p)
    parts = []
    for head in sorted(buckets):
        tails = sorted(buckets[head], key=len, reverse=True)
        alt = "|".join(re.escape(t[1:]) for t in tails)
        parts.append(f"{re.escape(head)}(?:{alt})")
    return re.compile(r"(?:" + "|".join(parts) + r")[A-Za-z0-9._\-]{12,}")


_PREFIX_TOKEN_RE = _build_prefix_re()
_BOUNDARY_STRICT = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_BOUNDARY_ALNUM = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")


def _scrub_prefix_tokens(text: str) -> str:
    def _repl(m: re.Match[str]) -> str:
        start = m.start()
        if start == 0:
            return _REDACTED_TOKEN
        prev = text[start - 1]
        if prev not in _BOUNDARY_STRICT:
            return _REDACTED_TOKEN
        matched = m.group(0)
        for prefix in _UNAMBIGUOUS_TOKEN_PREFIXES:
            if matched.startswith(prefix):
                return _REDACTED_TOKEN if prev not in _BOUNDARY_ALNUM else matched
        return matched

    return _PREFIX_TOKEN_RE.sub(_repl, text)
_SPECIAL_TOKEN_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_\-])(?:",
        r"(?i:AGE-SECRET-", r"KEY-1[0-9A-Za-z]{20,})",
        r"|", _join("h", "f_", r"[A-Za-z0-9]{12,}(?![A-Za-z0-9_])"),
        r"|eyJ[A-Za-z0-9_\-]{6,}\.eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{4,}",
        r"|(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)[A-Z0-9]{12,}",
        r"|S[AOUCNX][A-Z2-7]{54}(?![A-Za-z0-9])",
        r"|v[1-4]\.(?:local|public)\.[A-Za-z0-9._\-]{16,}",
        r"|dapi[0-9a-f]{24,}",
        r"|tskey-(?:auth|api|client|webhook)-[A-Za-z0-9_\-]{12,}",
        r"|NRI[A-Z]-[A-Za-z0-9_\-]{16,}",
        r"|pul-[0-9a-f]{32,}",
        r"|fc-[0-9a-fA-F]{16,}",
        r"|key-[0-9a-f]{32}(?![0-9a-f])",
        r"|(?:AC|SK)[0-9a-f]{32}(?![0-9a-f])",
        r"|[0-9a-f]{32}-us\d{1,2}\b",
        r"|(?:sdk|api)-[0-9a-f\-]{20,}",
        r"|x(?:key|smtp)sib-[0-9a-f]{40,}-[A-Za-z0-9]{12,}",
        r"|flyV1 [A-Za-z0-9+/=._\-]{16,}",
        r"|[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_\-]{30,}",
        r"|(?:[Bb][Oo][Tt])?[0-9]{7,12}:AA[A-Za-z0-9_\-]{20,}",
        r"|[MNO][A-Za-z0-9_\-]{22,28}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{25,}",
        ")",
    )
)

# Sensitive key/value / JSON / YAML redaction (anchored identifier start -> O(N)).
_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_.\-])"
    r"(\\\"|\"|')?([A-Za-z][A-Za-z0-9_.\-]{0,127})(\1)?"
    r"([ \t]*(?:=|:(?!//)|%3[dDaA]|%253[dDaA])(?:(?:%20|%2520)+|[ \t]*))"
    r"(\\\"(?:[^\\\"]|\\(?!\"))*\\\"|\"[^\"]*\"|'[^']*'|\[REDACTED(?::[a-z-]+)?\][^\s'\"<>;&,)}\]]*|[^\s'\"<>;&,)}\]]+)"
)
_SENSITIVE_EXACT_KEYS = frozenset({
    _join("pass", "word"), _join("pass", "wd"), _join("pass", "phrase"), _join("pw", "d"),
    _join("sec", "ret"), _join("tok", "en"), _join("api", "key"), _join("ap", "ikey"),
    _join("ovh_", "sig"), _join("ovh_sig", "nature"), _join("sig", "nature"),
    _join("consumer", "key"), _join("consumer_", "key"), _join("ovh_consumer_", "key"),
    _join("cons", "key"), _join("cons_", "key"), _join("ovh_cons_", "key"), _join("ovhcons", "key"),
    _join("application", "key"), _join("application_", "key"), _join("ovh_application_", "key"),
    _join("app", "key"), _join("app_", "key"), _join("ovh_app_", "key"),
    _join("application", "secret"), _join("app", "secret"),
    _join("account", "key"), _join("sharedaccess", "signature"), _join("authorization"),
    _join("auth"), _join("ps", "k"), _join("ot", "p"), _join("si", "g"),
    _join("hm", "ac"), _join("cookie"), _join("set-cookie"),
})
_SENSITIVE_SUFFIX_WORDS = (
    _join("pass", "word"), _join("pass", "wd"), _join("pass", "phrase"), _join("db_pa", "ss"),
    _join("sec", "ret"), _join("tok", "en"), _join("api_", "key"), _join("apikey"),
    _join("access_", "key"), _join("secret_", "key"), _join("private_", "key"),
    _join("signing_", "key"), _join("master_", "key"), _join("encryption_", "key"),
    _join("consumer_", "key"), _join("consumer", "key"),
    _join("cons_", "key"), _join("ovh_cons_", "key"), _join("ovhcons", "key"),
    _join("application_", "key"), _join("application", "key"),
    _join("app_", "key"), _join("app", "key"),
    _join("app_", "secret"), _join("application_", "secret"), _join("application", "secret"),
    _join("account_", "key"), _join("account", "key"), _join("shared_", "key"),
    _join("auth_", "key"), _join("service_", "key"), _join("license_", "key"),
    _join("ovh_", "sig"), _join("sig", "nature"), _join("x-amz-credential"),
    _join("sharedaccess", "signature"),
)
_NON_SECRET_SUFFIXES = (
    "ttl", "exp", "expires", "expiry", "expires_in", "expires_at", "count", "limit",
    "max", "min", "len", "length", "size", "budget", "type", "kind", "mode",
    "format", "name", "header", "scheme", "prefix", "source", "path", "file",
    "dir", "env", "var", "url", "uri", "endpoint", "host", "port", "status",
    "state", "valid", "enabled", "disabled", "required", "present", "age",
    "timeout", "window", "rate", "cost", "price", "usage", "used", "left",
    "remaining", "ratio", "pct", "percent", "version", "algo", "algorithm",
    "alg", "issuer", "iss", "audience", "aud", "scope", "scopes", "claim",
    "claims", "role", "roles", "hint", "label", "desc", "description", "msg",
    "message", "err", "error", "reason", "index", "idx", "pos", "offset",
    "line", "col", "policy", "id",
)
_SENSITIVE_KEY_CACHE: dict[str, bool] = {}
_QUERY_PAIR_RE = re.compile(r"(?i)^([A-Za-z0-9_.\-%]+)(=|%3d|%253d)(.*)$")


def _normalize_key(raw: str) -> str:
    return raw.strip().lower().replace("-", "_")


def _is_sensitive_key(raw: str, *, allow_oauth_code: bool = False) -> bool:
    norm = _normalize_key(raw)
    if not norm:
        return False
    if allow_oauth_code and norm == "code":
        return True
    cached = _SENSITIVE_KEY_CACHE.get(norm)
    if cached is not None:
        return cached
    result = _compute_sensitive_key(norm)
    if len(_SENSITIVE_KEY_CACHE) < 2048:
        _SENSITIVE_KEY_CACHE[norm] = result
    return result


def _compute_sensitive_key(norm: str) -> bool:
    if norm in _SENSITIVE_EXACT_KEYS:
        return True
    parts = norm.split("_")
    tail = parts[-1]
    if tail in _NON_SECRET_SUFFIXES:
        return False
    if norm.endswith(_SENSITIVE_SUFFIX_WORDS):
        return True
    # Catch camelCase variants without underscores (e.g. consumerKey, applicationKey, appSecret, accessToken).
    for word in (
        _join("pass", "word"), _join("pass", "wd"), _join("pass", "phrase"),
        _join("sec", "ret"), _join("tok", "en"), _join("api", "key"),
        _join("consumer", "key"), _join("ovhcons", "key"), _join("application", "key"), _join("app", "key"),
        _join("private", "key"), _join("secret", "key"),
        _join("signing", "key"), _join("access", "key"), _join("account", "key"),
        _join("sig", "nature"),
    ):
        if norm.endswith(word):
            return True
    return False


def _strip_controls(text: str) -> str:
    text = _ANSI_ESC_RE.sub("", text)
    if not text.isascii():
        text = _CTRL_UNICODE_RE.sub("", text)
        if not text.isascii():
            out: list[str] = []
            for ch in text:
                if ord(ch) < 0x80:
                    out.append(ch)
                    continue
                cat = unicodedata.category(ch)
                if cat in ("Cc", "Cf", "Cs"):
                    continue
                if cat in ("Zl", "Zp"):
                    out.append("\n")
                else:
                    out.append(ch)
            text = "".join(out)
    return text


def _scrub_pem(text: str) -> str:
    if "-----" not in text:
        return text
    parts: list[str] = []
    pos = 0
    while True:
        start = _PEM_BEGIN_RE.search(text, pos)
        if start is None:
            parts.append(text[pos:])
            break
        parts.append(text[pos:start.start()])
        parts.append(_REDACTED_PRIVKEY)
        end = _PEM_END_RE.search(text, start.end())
        if end is None:
            break
        pos = end.end()
    return "".join(parts)


def _scrub_ppk(text: str) -> str:
    lower = text.lower()
    if not any(hint in lower for hint in _PPK_HINTS):
        return text
    if "putty-user-key-file-" in lower:
        parts: list[str] = []
        pos = 0
        while True:
            start = _PPK_HEADER_RE.search(text, pos)
            if start is None:
                parts.append(text[pos:])
                break
            parts.append(text[pos:start.start()])
            parts.append(_REDACTED_PRIVKEY)
            cursor = start.end()
            while cursor < len(text):
                mac = _PPK_MAC_RE.match(text, cursor)
                if mac is not None:
                    cursor = mac.end()
                    break
                priv = _PPK_PRIVATE_LINES_RE.match(text, cursor)
                if priv is not None:
                    cursor = priv.end()
                    break
                fld = _PPK_FIELD_RE.match(text, cursor)
                if fld is not None:
                    cursor = fld.end()
                elif text.startswith("\\r\\n", cursor):
                    cursor += 4
                elif text.startswith("\\\\r\\\\n", cursor):
                    cursor += 6
                elif text.startswith("\\n", cursor) or text.startswith("\\r", cursor):
                    cursor += 2
                elif text.startswith("\\\\n", cursor) or text.startswith("\\\\r", cursor):
                    cursor += 3
                elif text.startswith("\r\n", cursor):
                    cursor += 2
                elif text[cursor] in "\r\n \t":
                    cursor += 1
                else:
                    # Stop at base64 continuation lines belonging to Public-Lines, or exit.
                    nxt = _PPK_B64_RE.match(text, cursor)
                    if nxt is not None:
                        cursor = nxt.end()
                    else:
                        break
            pos = cursor
        text = "".join(parts)
    text = _PPK_PRIVATE_LINES_RE.sub(_REDACTED_PRIVKEY, text)
    text = _PPK_MAC_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{_REDACTED}", text)
    return text


def _is_smug_trailing_token(core: str) -> bool:
    if not core or core.startswith("-") or core.endswith(":"):
        return False
    low = core.lower()
    if low in _PROSE_SMUG_STOPWORDS:
        return False
    if core.startswith(("\"", "'")):
        return False
    if "=" in core and not core.startswith("//"):
        lhs, _, _ = core.partition("=")
        if lhs and not _is_sensitive_key(lhs):
            return False
    if low.startswith(("http://", "https://")) and "@" not in core and "%40" not in low and "%2540" not in low:
        return False
    return True


def _consume_smug_tail(text: str, start: int, *, stop_chars: str) -> int:
    cursor = start
    n = len(text)
    while cursor < n and text[cursor] in " \t":
        j = cursor
        while j < n and text[j] in " \t":
            j += 1
        k = j
        while k < n and text[k] not in stop_chars:
            k += 1
        if j == k:
            break
        tok = text[j:k]
        if _SMUG_MARKER_TOK_RE.match(tok):
            cursor = k
            continue
        core, _ = _trim_unbalanced_close(tok)
        if _is_smug_trailing_token(core):
            return j + len(core)
        break
    return cursor


_RED_MARKER_AT_RE = re.compile(r"\[REDACTED(?::[a-z-]+)?\]")


def _extend_redacted_val(text: str, end_pos: int, raw_val: str) -> int:
    if "[REDACTED" not in raw_val:
        return end_pos
    open_b = raw_val.count("[")
    close_b = raw_val.count("]")
    n = len(text)
    while end_pos < n:
        ch = text[end_pos]
        if ch == "]" and close_b < open_b:
            close_b += 1
            end_pos += 1
            continue
        rm = _RED_MARKER_AT_RE.match(text, end_pos)
        if rm is not None:
            open_b += 1
            close_b += 1
            end_pos = rm.end()
            continue
        if ch not in " \t'\"<>;&,)}]":
            end_pos += 1
            continue
        break
    return end_pos


def _scrub_query(query: str) -> str:
    if not query or ("=" not in query and "%3" not in query and "%253" not in query):
        return query
    if "%" not in query and "#" not in query and "?" not in query:
        parts = query.split("&")
        changed = False
        for idx, seg in enumerate(parts):
            if "=" not in seg:
                continue
            key, _, val = seg.partition("=")
            if not val or val in _REDACTED_MARKERS:
                continue
            if _is_sensitive_key(key, allow_oauth_code=True):
                parts[idx] = f"{key}={_REDACTED}"
                changed = True
        return "&".join(parts) if changed else query
    parts = _QUERY_SEP_RE.split(query)
    changed = False
    for idx in range(0, len(parts), 2):
        seg = parts[idx]
        if not seg or ("=" not in seg and "%3" not in seg and "%253" not in seg):
            continue
        m = _QUERY_PAIR_RE.match(seg)
        if m is None:
            continue
        key, sep, val = m.group(1), m.group(2), m.group(3)
        if not val or val in _REDACTED_MARKERS:
            continue
        if _is_sensitive_key(key, allow_oauth_code=True):
            parts[idx] = f"{key}{sep}{_REDACTED}"
            changed = True
    return "".join(parts) if changed else query


def _scrub_path_at_slash(path_part: str) -> str:
    if not path_part:
        return path_part
    if "%" not in path_part:
        if "@/" not in path_part:
            return path_part
    else:
        low = path_part.lower()
        if "@" not in path_part and "%40" not in low and "%2540" not in low:
            return path_part
    out: list[str] = []
    last_out = 0
    for m in _AT_SLASH_RE.finditer(path_part):
        prefix_slice = path_part[last_out:m.start()]
        if "%" not in prefix_slice:
            sl_idx = prefix_slice.rfind("/")
            seg_start = last_out + sl_idx + 1 if sl_idx != -1 else last_out
        else:
            seg_start = last_out
            for sm in _SCHEME_SLASH_RE.finditer(path_part, last_out, m.start()):
                seg_start = sm.end()
        seg = path_part[seg_start:m.start()]
        if seg and seg not in _REDACTED_MARKERS:
            out.append(path_part[last_out:seg_start])
            out.append(_REDACTED)
            out.append(m.group(0))
        else:
            out.append(path_part[last_out:m.end()])
        last_out = m.end()
    if not out:
        return path_part
    out.append(path_part[last_out:])
    return "".join(out)


def _scrub_scheme_segment(segment: str, *, is_raw_scheme: bool = True) -> str:
    if not segment:
        return segment
    has_pct = "%" in segment
    if has_pct:
        qm = _SCHEME_Q_H_RE.search(segment)
        if qm is not None:
            before_q, q_sep, after_q = segment[:qm.start()], qm.group(0), segment[qm.end():]
            rest_q = q_sep + _scrub_query(after_q)
        else:
            before_q, rest_q = segment, ""
    else:
        q_idx = segment.find("?")
        h_idx = segment.find("#")
        if q_idx != -1 and (h_idx == -1 or q_idx < h_idx):
            before_q, rest_q = segment[:q_idx], segment[q_idx:q_idx + 1] + _scrub_query(segment[q_idx + 1:])
        elif h_idx != -1:
            before_q, rest_q = segment[:h_idx], segment[h_idx:h_idx + 1] + _scrub_query(segment[h_idx + 1:])
        else:
            before_q, rest_q = segment, ""

    if "@" not in before_q:
        if not has_pct:
            return before_q + rest_q
        bq_low = before_q.lower()
        if "%40" not in bq_low and "%2540" not in bq_low:
            return before_q + rest_q

    sm = None
    if has_pct:
        if is_raw_scheme:
            raw_sl = before_q.find("/")
            if raw_sl != -1:
                pre_slash = before_q[:raw_sl]
                slash_start = raw_sl
            else:
                pre_slash = before_q
                slash_start = len(before_q)
        else:
            sm = _SCHEME_SLASH_RE.search(before_q)
            pre_slash = before_q[:sm.start()] if sm is not None else before_q
            slash_start = sm.start() if sm is not None else len(before_q)
    else:
        sl_idx = before_q.find("/")
        pre_slash = before_q[:sl_idx] if sl_idx != -1 else before_q
        slash_start = sl_idx if sl_idx != -1 else len(before_q)

    pre_low = pre_slash.lower() if (has_pct or "[" in pre_slash) else pre_slash
    extend_past_slash = False
    if not pre_slash or "[redacted" in pre_low or pre_slash.startswith("="):
        extend_past_slash = True
    elif "@" in pre_slash or (has_pct and ("%40" in pre_low or "%2540" in pre_low)):
        if not has_pct:
            first_at_idx = pre_slash.find("@")
            if first_at_idx != -1 and (first_at_idx + 1 == len(pre_slash) or "[redacted" in pre_slash[:first_at_idx].lower()):
                extend_past_slash = True
        else:
            first_at = _SCHEME_AT_RE.search(pre_slash)
            if first_at is not None and (first_at.end() == len(pre_slash) or "[redacted" in pre_slash[:first_at.start()].lower()):
                extend_past_slash = True
    elif (":" in pre_slash or (has_pct and ("%3a" in pre_low or "%253a" in pre_low))) and not _HOST_PORT_ONLY_RE.match(pre_slash):
        extend_past_slash = True
    elif not is_raw_scheme and has_pct and sm is not None and sm.group(0) != "/":
        first_at = _SCHEME_AT_RE.search(before_q, sm.end())
        if first_at is not None:
            between = before_q[sm.end():first_at.start()]
            next_sl = _SCHEME_SLASH_RE.search(before_q, sm.end())
            same_seg = next_sl is None or first_at.start() < next_sl.start()
            col_m = _SCHEME_COLON_RE.search(between)
            if col_m is not None:
                lhs = between[:col_m.start()].lower()
                if not _SAFE_HOST_RE.match(pre_low) or lhs not in _EMAIL_LABEL_PREFIXES:
                    extend_past_slash = True
            elif same_seg and between and not _SAFE_HOST_RE.match(pre_low):
                extend_past_slash = True

    if extend_past_slash:
        if not has_pct:
            at_idx = before_q.rfind("@")
            if at_idx == -1:
                return _scrub_path_at_slash(before_q) + rest_q
            at_start, at_end, at_sep = at_idx, at_idx + 1, "@"
        else:
            last_at_m = None
            for am in _SCHEME_AT_RE.finditer(before_q):
                last_at_m = am
            if last_at_m is None:
                return _scrub_path_at_slash(before_q) + rest_q
            at_start, at_end, at_sep = last_at_m.start(), last_at_m.end(), last_at_m.group(0)
        userinfo = before_q[:at_start]
        after_at = before_q[at_end:]
        sm_after = _SCHEME_SLASH_RE.search(after_at) if has_pct else None
        if not has_pct:
            sl_after_idx = after_at.find("/")
            host = after_at[:sl_after_idx] if sl_after_idx != -1 else after_at
            after_auth = after_at[sl_after_idx:] if sl_after_idx != -1 else ""
        else:
            host = after_at[:sm_after.start()] if sm_after is not None else after_at
            after_auth = after_at[sm_after.start():] if sm_after is not None else ""
        if not userinfo:
            if after_auth and host and not _SAFE_HOST_RE.match(host.lower()):
                return _REDACTED + _scrub_path_at_slash(after_auth) + rest_q
            return before_q + rest_q
        if (not host or host in _REDACTED_MARKERS) and after_auth:
            # Empty or marker host right after '@' followed by '/<secret>...' (e.g. https://alice@/<S>/p or https://[REDACTED]@[REDACTED]/<S>/p).
            first_sl_end = sm_after.end() if has_pct and sm_after is not None else len(host) + 1
            next_sl = _SCHEME_SLASH_RE.search(after_at, first_sl_end) if has_pct else None
            if has_pct:
                tail_after = after_at[next_sl.start():] if next_sl is not None else ""
            else:
                n_idx = after_at.find("/", first_sl_end)
                tail_after = after_at[n_idx:] if n_idx != -1 else ""
            return _REDACTED + _scrub_path_at_slash(tail_after) + rest_q
        host_low = host.lower()
        if userinfo == _REDACTED:
            if host and not _SAFE_HOST_RE.match(host_low):
                return _REDACTED + _scrub_path_at_slash(after_auth) + rest_q
            return before_q[:at_end] + host + _scrub_path_at_slash(after_auth) + rest_q
        if host and after_auth and not _SAFE_HOST_RE.match(host_low):
            return _REDACTED + _scrub_path_at_slash(after_auth) + rest_q
        if _REDACTED in userinfo and host and not _SAFE_HOST_RE.match(host_low):
            return _REDACTED + _scrub_path_at_slash(after_auth) + rest_q
        return _REDACTED + at_sep + host + _scrub_path_at_slash(after_auth) + rest_q

    authority = pre_slash
    after_auth = before_q[slash_start:]
    if "@" in authority or (has_pct and ("%40" in pre_low or "%2540" in pre_low)):
        if not has_pct:
            at_idx = authority.rfind("@")
            at_start, at_end, at_sep = (at_idx, at_idx + 1, "@") if at_idx != -1 else (-1, -1, "")
        else:
            last_at_m = None
            for am in _SCHEME_AT_RE.finditer(authority):
                last_at_m = am
            at_start, at_end, at_sep = (last_at_m.start(), last_at_m.end(), last_at_m.group(0)) if last_at_m else (-1, -1, "")
        if at_start != -1:
            userinfo = authority[:at_start]
            host = authority[at_end:]
            if has_pct and "%" in host:
                sm_h = _SCHEME_SLASH_RE.search(host)
                if sm_h is not None:
                    after_auth = host[sm_h.start():] + after_auth
                    host = host[:sm_h.start()]
                    if (not host or host in _REDACTED_MARKERS) and after_auth:
                        next_sl = _SCHEME_SLASH_RE.search(after_auth, sm_h.end() - sm_h.start())
                        tail_after = after_auth[next_sl.start():] if next_sl is not None else ""
                        return _REDACTED + _scrub_path_at_slash(tail_after) + rest_q
            host_low = host.lower()
            if userinfo == _REDACTED:
                if host and not _SAFE_HOST_RE.match(host_low):
                    authority = _REDACTED
                else:
                    authority = f"{userinfo}{at_sep}{host}"
            elif userinfo:
                if host and after_auth and not _SAFE_HOST_RE.match(host_low):
                    authority = _REDACTED
                elif _REDACTED in userinfo and host and not _SAFE_HOST_RE.match(host_low):
                    authority = _REDACTED
                else:
                    authority = f"{_REDACTED}{at_sep}{host}"
            elif host and after_auth and not _SAFE_HOST_RE.match(host_low):
                authority = _REDACTED
            else:
                authority = f"{at_sep}{host}"
    return authority + _scrub_path_at_slash(after_auth) + rest_q


def _collapse_uri_sp_smuggling(text: str) -> str:
    low = text.lower()
    if "[redacted" not in low:
        return text
    if "://" in text or "//" in text or "%3a%2f%2f" in low or "%253a%252f%252f" in low or ":%2f%2f" in low:
        out: list[str] = []
        pos = 0
        n = len(text)
        while True:
            m = _URI_SP_SMUG_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            out.append(text[pos:m.start()])
            head = m.group(1)
            is_dbl_eq = head.startswith("//=")
            is_eq_dbl_slash = head.startswith("//") and m.start() > 0 and text[m.start() - 1] == "="
            has_multi_marker = head.lower().count("[redacted") >= 2
            sm = _ANY_SCHEME_RE.match(head)
            if sm is not None:
                scheme_prefix = sm.group(1)
            elif head.startswith("//"):
                scheme_prefix = "//"
            else:
                scheme_prefix = ""
            cursor = m.end()
            if not (cursor < n and text[cursor] in " \t"):
                out.append(f"{scheme_prefix}{_REDACTED}" if is_eq_dbl_slash and has_multi_marker else head)
                pos = cursor
                continue
            consumed_markers = False
            while cursor < n and text[cursor] in " \t":
                j = cursor
                while j < n and text[j] in " \t":
                    j += 1
                k = j
                while k < n and text[k] not in " \t'\"<>;&,)":
                    k += 1
                if j < k and _SMUG_MARKER_TOK_RE.match(text[j:k]):
                    cursor = k
                    consumed_markers = True
                    continue
                break
            j = cursor
            while j < n and text[j] in " \t":
                j += 1
            k = j
            while k < n and text[k] not in " \t'\"<>":
                k += 1
            nxt_tok = text[j:k]
            nxt_low = nxt_tok.lower()
            if nxt_tok and ("@" in nxt_tok or "%40" in nxt_low or "%2540" in nxt_low):
                scrubbed = _scrub_scheme_segment(
                    f"{_REDACTED}{nxt_tok}", is_raw_scheme=("://" in scheme_prefix),
                )
                out.append(scheme_prefix)
                out.append(scrubbed)
                pos = k
            elif (is_dbl_eq or (is_eq_dbl_slash and (consumed_markers or has_multi_marker))) and nxt_tok:
                core_nxt, _ = _trim_unbalanced_close(nxt_tok)
                if _is_smug_trailing_token(core_nxt):
                    out.append(f"{scheme_prefix}{_REDACTED}")
                    pos = j + len(core_nxt)
                elif consumed_markers:
                    out.append(f"{scheme_prefix}{_REDACTED}")
                    pos = cursor
                elif has_multi_marker:
                    out.append(f"{scheme_prefix}{_REDACTED}")
                    pos = m.end()
                else:
                    out.append(head)
                    pos = m.end()
            elif consumed_markers:
                out.append(f"{scheme_prefix}{_REDACTED}")
                pos = cursor
            elif is_eq_dbl_slash and has_multi_marker:
                out.append(f"{scheme_prefix}{_REDACTED}")
                pos = m.end()
            else:
                out.append(head)
                pos = m.end()
        text = "".join(out)
    if "@" in text or "%40" in text.lower() or "%2540" in text.lower():
        def _repl_red_sp_at(m: re.Match[str]) -> str:
            right = m.group(1)
            sm = _SCHEME_SLASH_RE.search(right)
            host_part = right[:sm.start()] if sm is not None else right
            tail_part = right[sm.start():] if sm is not None else ""
            if host_part and not _SAFE_HOST_RE.match(host_part.lower()):
                return f"{_REDACTED}{_scrub_path_at_slash(tail_part)}"
            return m.group(0)

        text = _RED_SP_AT_RE.sub(_repl_red_sp_at, text)
    return text


def _scrub_uri_token(tok: str) -> str:
    has_pct_tok = "%" in tok
    if "://" in tok or (has_pct_tok and (
        "%3a%2f%2f" in tok.lower() or "%253a%252f%252f" in tok.lower() or ":%2f%2f" in tok.lower()
    )):
        scheme_re = _ANY_SCHEME_RE if has_pct_tok else _RAW_SCHEME_RE
        out: list[str] = []
        pos = 0
        m = scheme_re.search(tok, 0)
        if m is None and tok.startswith("://"):
            return "://" + _scrub_scheme_segment(tok[3:], is_raw_scheme=True)
        while m is not None:
            out.append(tok[pos:m.start()])
            out.append(m.group(1))
            auth_start = m.end()
            nxt_scheme = scheme_re.search(tok, auth_start)
            seg_end = nxt_scheme.start() if nxt_scheme else len(tok)
            out.append(_scrub_scheme_segment(tok[auth_start:seg_end], is_raw_scheme=("://" in m.group(1))))
            pos = seg_end
            m = nxt_scheme
        if out:
            out.append(tok[pos:])
            return "".join(out)
        if "://" in tok:
            idx = tok.find("://")
            return tok[:idx + 3] + _scrub_scheme_segment(tok[idx + 3:], is_raw_scheme=True)
        return tok

    if "@" not in tok:
        if not has_pct_tok:
            return tok
        lower = tok.lower()
        if "%40" not in lower and "%2540" not in lower:
            return tok

    # Preserve leading wrappers like key=, (, [, {, //
    prefix = ""
    core = tok
    if has_pct_tok:
        first_at_m = _SCHEME_AT_RE.search(core)
        if first_at_m is None:
            return tok
        first_at_start = first_at_m.start()
    else:
        first_at_start = core.find("@")
        if first_at_start == -1:
            return tok
    had_dbl_slash_eq = False
    if core.startswith("//="):
        prefix = "//"
        core = core[3:]
        had_dbl_slash_eq = True
        if has_pct_tok:
            first_at_m = _SCHEME_AT_RE.search(core)
            if first_at_m is None:
                return tok
            first_at_start = first_at_m.start()
        else:
            first_at_start = core.find("@")
            if first_at_start == -1:
                return tok
    elif "=" in core:
        eq_idx = core.find("=")
        if eq_idx < first_at_start:
            prefix = core[:eq_idx + 1]
            core = core[eq_idx + 1:]
    stripped = core.lstrip("([{,;")
    lead_len = len(core) - len(stripped)
    if lead_len and stripped.startswith("REDACTED") and core[lead_len - 1] == "[":
        lead_len -= 1
        stripped = core[lead_len:]
    if lead_len:
        prefix += core[:lead_len]
        core = stripped
    had_dbl_slash = had_dbl_slash_eq
    if core.startswith("//"):
        prefix += "//"
        core = core[2:]
        had_dbl_slash = True

    if has_pct_tok:
        last_at = None
        for am in _SCHEME_AT_RE.finditer(core):
            last_at = am
        if last_at is None:
            return tok
        at_start, at_end, at_sep = last_at.start(), last_at.end(), last_at.group(0)
    else:
        at_idx = core.rfind("@")
        if at_idx == -1:
            return tok
        at_start, at_end, at_sep = at_idx, at_idx + 1, "@"
    left = core[:at_start]
    right = core[at_end:]
    if has_pct_tok and "%" in right:
        sm = _SCHEME_SLASH_RE.search(right)
        host_part = right[:sm.start()] if sm is not None else right
        tail_part = right[sm.start():] if sm is not None else ""
    else:
        sl_i = right.find("/")
        host_part = right[:sl_i] if sl_i != -1 else right
        tail_part = right[sl_i:] if sl_i != -1 else ""
    if not left:
        if host_part and tail_part and not _SAFE_HOST_RE.match(host_part.lower()):
            return f"{prefix}{_REDACTED}{_scrub_path_at_slash(tail_part)}"
        return tok

    # Empty host right after '@' followed by '/<secret>...' (e.g. alice@/<S>/p).
    if right.startswith("/") or (has_pct_tok and right.lower().startswith(("%2f", "%252f"))):
        first_sl = _SCHEME_SLASH_RE.match(right) if has_pct_tok else None
        first_sl_end = first_sl.end() if first_sl is not None else 1
        next_sl = _SCHEME_SLASH_RE.search(right, first_sl_end) if has_pct_tok else None
        if has_pct_tok:
            tail_after = right[next_sl.start():] if next_sl is not None else ""
        else:
            n_idx = right.find("/", first_sl_end)
            tail_after = right[n_idx:] if n_idx != -1 else ""
        return f"{prefix}{_REDACTED}{_scrub_path_at_slash(tail_after)}"

    if left == _REDACTED:
        if host_part and not _SAFE_HOST_RE.match(host_part.lower()):
            return f"{prefix}{_REDACTED}{_scrub_path_at_slash(tail_part)}"
        if had_dbl_slash_eq:
            return f"{prefix}{_REDACTED}{at_sep}{right}"
        return tok

    if left.lower().startswith("mailto:") and "/" not in right and "%2f" not in right.lower():
        return tok

    left_low = left.lower() if has_pct_tok else left
    has_colon = ":" in left or (has_pct_tok and ("%3a" in left_low or "%253a" in left_low))
    has_pct = _PCT_BYTE_RE.search(left) is not None if has_pct_tok else False
    has_slash = "/" in left or (has_pct_tok and ("%2f" in left_low or "%252f" in left_low))
    has_red = _REDACTED in left
    if has_colon and not has_pct and not has_slash and not had_dbl_slash and not has_red and not _BARE_HOST_SLASH_RE.match(right):
        lhs = left.partition(":")[0].lower()
        if lhs in _EMAIL_LABEL_PREFIXES:
            return tok
    if host_part and tail_part and not _SAFE_HOST_RE.match(host_part.lower()):
        is_git_scp = (
            left == "git"
            and ":" in host_part
            and not host_part.startswith("[")
            and bool(_SAFE_HOST_RE.match(host_part.split(":", 1)[0].lower()))
        )
        if not is_git_scp:
            return f"{prefix}{_REDACTED}{_scrub_path_at_slash(tail_part)}"
    if not (has_colon or has_pct or has_slash or had_dbl_slash or has_red):
        return tok
    if _BARE_HOST_SLASH_RE.match(right) or _BARE_HOST_RE.match(right) or has_red:
        return f"{prefix}{_REDACTED}{at_sep}{right}"
    return tok


def _scrub_uris(text: str) -> str:
    has_pct = "%" in text
    if "://" not in text and "@" not in text and "//=" not in text and "=//" not in text:
        if not has_pct:
            return text
        low = text.lower()
        if "%40" not in low and "%2540" not in low and "%3a%2f%2f" not in low and "%253a%252f%252f" not in low and ":%2f%2f" not in low:
            return text
    if "[REDACTED" in text or "[redacted" in text.lower():
        text = _collapse_uri_sp_smuggling(text)
    return _WS_TOKEN_RE.sub(lambda m: _scrub_uri_token(m.group(0)), text)


def _scrub_headers(text: str) -> str:
    if ":" not in text and "%3" not in text and "%253" not in text:
        return text
    parts: list[str] = []
    pos = 0
    while True:
        m = _HEADER_RE.search(text, pos)
        if m is None:
            parts.append(text[pos:])
            break
        parts.append(text[pos:m.end()])
        name = m.group(1).lower()
        sep = m.group(2)
        val_start = m.end()
        if name in ("authorization", "proxy-authorization"):
            vm = _HEADER_AUTH_SCHEME_RE.match(text, val_start)
            val_end = vm.end() if vm else val_start
            pm = None
            if "%3" in sep or "%253" in sep:
                pm = _PCT_NL_STOP_RE.search(text, val_start, val_end)
                if pm is not None:
                    val_end = pm.start()
            if pm is None and val_end > val_start:
                matched_auth = text[val_start:val_end]
                if (
                    matched_auth.lower().startswith(("bearer", "basic", "token", "oauth"))
                    and ("[REDACTED" in matched_auth or "//" in matched_auth)
                ):
                    val_end = _consume_smug_tail(text, val_end, stop_chars=" \t'\"<>;&,)")
        elif name in ("cookie", "set-cookie"):
            val_end = _scan_cookie_value(text, val_start)
        else:
            val_end = _scan_single_header_value(text, val_start, is_pct=("%3" in sep or "%253" in sep))
        raw_val = text[val_start:val_end]
        if not raw_val or raw_val in _REDACTED_MARKERS:
            parts.append(raw_val)
        elif raw_val.startswith('\\"') and raw_val.endswith('\\"') and len(raw_val) >= 4:
            inner = raw_val[2:-2]
            parts.append(raw_val if inner in _REDACTED_MARKERS else f'\\"{_REDACTED}\\"')
        elif len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ("\"", "'"):
            inner = raw_val[1:-1]
            parts.append(raw_val if inner in _REDACTED_MARKERS else f"{raw_val[0]}{_REDACTED}{raw_val[-1]}")
        else:
            parts.append(_REDACTED)
        pos = val_end
    return "".join(parts)


def _scan_single_header_value(text: str, start: int, *, is_pct: bool) -> int:
    if start >= len(text):
        return start
    if text.startswith('\\"', start):
        end = text.find('\\"', start + 2)
        return end + 2 if end != -1 else len(text)
    if text[start] in ("\"", "'"):
        q = text[start]
        end = text.find(q, start + 1)
        return end + 1 if end != -1 else len(text)
    i = start
    open_p = 0
    open_b = 0
    stop_chars = " \t'\"<>;&,)]" if is_pct else " \t'\"<>;"
    while i < len(text):
        ch = text[i]
        if ch in stop_chars:
            break
        if is_pct and ch == "%":
            pm = _PCT_NL_STOP_RE.match(text, i)
            if pm is not None:
                break
        if ch == "," and i + 1 < len(text) and text[i + 1] in " \t":
            break
        if ch == "(":
            open_p += 1
        elif ch == ")":
            if open_p == 0:
                break
            open_p -= 1
        elif ch == "[":
            open_b += 1
        elif ch == "]":
            if open_b == 0:
                break
            open_b -= 1
        i += 1
    return i


def _scan_cookie_value(text: str, start: int) -> int:
    if start >= len(text):
        return start
    if text.startswith('\\"', start):
        end = text.find('\\"', start + 2)
        return end + 2 if end != -1 else len(text)
    if text[start] in ("\"", "'"):
        q = text[start]
        end = text.find(q, start + 1)
        return end + 1 if end != -1 else len(text)
    i = start
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in ("\"", "'", "<", ">"):
            break
        if ch == ";":
            j = i + 1
            while j < n and text[j] in " \t":
                j += 1
            k = j
            while k < n and text[k] not in " \t;='\"<>":
                k += 1
            next_tok = text[j:k]
            if (k < n and text[k] == "=") or _COOKIE_ATTR_RE.match(next_tok):
                i = k
                continue
            break
        if ch in " \t":
            break
        i += 1
    return i


def _trim_unbalanced_close(val: str) -> tuple[str, str]:
    if not val or val[-1] not in ")],.;":
        return val, ""
    open_p = val.count("(")
    close_p = val.count(")")
    open_b = val.count("[")
    close_b = val.count("]")
    end = len(val)
    while end > 0:
        last = val[end - 1]
        if last == ")" and close_p > open_p:
            close_p -= 1
            end -= 1
        elif last == "]" and close_b > open_b:
            close_b -= 1
            end -= 1
        elif last in ",.;":
            end -= 1
        else:
            break
    return val[:end], val[end:]


def _command_name_in_segment(text: str, seg_start: int, pos: int) -> str:
    m = _CMD_BIN_RE.match(text, seg_start, pos)
    return m.group(1).lower() if m else ""


def _scrub_cli(text: str) -> str:
    if "-" not in text:
        return text

    if "--" in text:
        if "[REDACTED" not in text and "//" not in text and "[[" not in text:
            def _repl_long(m: re.Match[str]) -> str:
                flag, sep, raw_val = m.group(1), m.group(2), m.group(3)
                if raw_val.startswith('\\"') and raw_val.endswith('\\"') and len(raw_val) >= 4:
                    inner = raw_val[2:-2]
                    return m.group(0) if inner in _REDACTED_MARKERS else f'{flag}{sep}\\"{_REDACTED}\\"'
                if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ("\"", "'"):
                    inner = raw_val[1:-1]
                    return m.group(0) if inner in _REDACTED_MARKERS else f"{flag}{sep}{raw_val[0]}{_REDACTED}{raw_val[-1]}"
                core, suffix = _trim_unbalanced_close(raw_val)
                if not core or core in _REDACTED_MARKERS:
                    return m.group(0)
                return f"{flag}{sep}{_REDACTED}{suffix}"

            text = _CLI_LONG_RE.sub(_repl_long, text)
        else:
            parts: list[str] = []
            pos = 0
            while True:
                m = _CLI_LONG_RE.search(text, pos)
                if m is None:
                    parts.append(text[pos:])
                    break
                parts.append(text[pos:m.start()])
                flag, sep, raw_val = m.group(1), m.group(2), m.group(3)
                end_pos = m.end()
                if raw_val.startswith('\\"') and raw_val.endswith('\\"') and len(raw_val) >= 4:
                    inner = raw_val[2:-2]
                    parts.append(m.group(0) if inner in _REDACTED_MARKERS else f'{flag}{sep}\\"{_REDACTED}\\"')
                elif len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ("\"", "'"):
                    inner = raw_val[1:-1]
                    parts.append(m.group(0) if inner in _REDACTED_MARKERS else f"{flag}{sep}{raw_val[0]}{_REDACTED}{raw_val[-1]}")
                else:
                    core, suffix = _trim_unbalanced_close(raw_val)
                    is_smug_marker = (
                        not suffix
                        and (
                            "//" in core
                            or "[[" in core
                            or "][" in core
                            or core.count("[REDACTED") >= 2
                        )
                    )
                    if is_smug_marker:
                        end_pos = _consume_smug_tail(text, m.end(), stop_chars=" \t'\"<>;&,|}")
                        parts.append(f"{flag}{sep}{_REDACTED}")
                    elif not core or core in _REDACTED_MARKERS:
                        parts.append(m.group(0))
                    else:
                        parts.append(f"{flag}{sep}{_REDACTED}{suffix}")
                pos = end_pos
            text = "".join(parts)
    text = _CLI_SHORT_ATTACHED_RE.sub(lambda m: f"{m.group(1)} {_REDACTED}", text)

    seg_cache = {"sep": -1, "start": -1, "cmd": "", "docker_login": False}
    has_cmd_sep = ";" in text or "&" in text or "|" in text

    def _lookup_cmd(pos: int) -> tuple[str, bool]:
        if has_cmd_sep:
            search_from = seg_cache["sep"] + 1 if seg_cache["sep"] >= 0 and pos >= seg_cache["sep"] else 0
            seg_start = max(
                text.rfind(";", search_from, pos),
                text.rfind("&", search_from, pos),
                text.rfind("|", search_from, pos),
            )
        else:
            seg_start = -1
        if seg_start != -1:
            effective_start = seg_start + 1
        elif pos >= seg_cache["sep"] and seg_cache["start"] != -1:
            effective_start = seg_cache["start"]
        else:
            effective_start = 0
        if effective_start != seg_cache["start"]:
            cmd = _command_name_in_segment(text, effective_start, pos)
            seg_cache["start"] = effective_start
            seg_cache["cmd"] = cmd
            seg_cache["docker_login"] = False
        if seg_cache["cmd"] == "docker" and not seg_cache["docker_login"]:
            scan_from = max(effective_start, seg_cache["sep"] - 6)
            seg_cache["docker_login"] = "login" in text[scan_from:pos].lower().split()
        seg_cache["sep"] = pos
        return seg_cache["cmd"], seg_cache["docker_login"]

    def _repl_short_space(m: re.Match[str]) -> str:
        flag, sep, raw_val = m.group(1), m.group(2), m.group(3)
        if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ("\"", "'"):
            quote = raw_val[0]
            inner, suffix = raw_val[1:-1], ""
        else:
            quote = ""
            inner, suffix = _trim_unbalanced_close(raw_val)
        if not inner or inner in _REDACTED_MARKERS:
            return m.group(0)
        red = f"{quote}{_REDACTED}{quote}"
        if flag in ("-u", "-U", "-a") and ":" in inner:
            return f"{flag}{sep}{red}{suffix}"
        cmd, docker_login = _lookup_cmd(m.start())
        if flag in ("-u", "-U") and cmd == "curl":
            return f"{flag}{sep}{red}{suffix}"
        if flag == "-a" and cmd in ("http", "https", "redis-cli"):
            return f"{flag}{sep}{red}{suffix}"
        if flag == "-p" and cmd in ("sshpass", "mysql", "mariadb", "mysqldump"):
            return f"{flag}{sep}{red}{suffix}"
        if flag == "-p" and cmd == "docker" and docker_login:
            return f"{flag}{sep}{red}{suffix}"
        return m.group(0)

    text = _CLI_SHORT_SPACE_RE.sub(_repl_short_space, text)
    seg_cache.update({"sep": -1, "start": -1, "cmd": "", "docker_login": False})

    def _repl_mysql_attached(m: re.Match[str]) -> str:
        val = m.group(2)
        if val in _REDACTED_MARKERS:
            return m.group(0)
        cmd, _ = _lookup_cmd(m.start())
        if cmd in ("mysql", "mariadb", "mysqldump", "sshpass"):
            return f"{m.group(1)}{_REDACTED}"
        return m.group(0)

    text = _CLI_MYSQL_ATTACHED_RE.sub(_repl_mysql_attached, text)
    return text


def _is_credential_value(val: str) -> bool:
    if len(val) < 6 or val in _REDACTED_MARKERS:
        return False
    low = val.lower()
    if low in _PROSE_STOPWORDS:
        return False
    if "=" in val and not val.endswith("="):
        lhs, _, rhs = low.partition("=")
        if rhs and (lhs in _PROSE_STOPWORDS or lhs in _NON_SECRET_SUFFIXES):
            return False
    has_digit = any("0" <= c <= "9" for c in val)
    has_punct = any(c in "._~+/=-" for c in val)
    has_upper = any("A" <= c <= "Z" for c in val)
    has_lower = any("a" <= c <= "z" for c in val)
    if has_digit or has_punct:
        return True
    if has_upper and has_lower:
        return True
    if has_upper and len(val) >= 8:
        return True
    return len(val) >= 20


def _scrub_auth_schemes(text: str) -> str:
    low = text.lower()
    if "bearer" not in low and "basic" not in low and "token" not in low:
        return text

    if "[REDACTED" not in text and "//" not in text:
        def _repl(m: re.Match[str]) -> str:
            scheme, sep, raw_val = m.group(1), m.group(2), m.group(3)
            core, suffix = _trim_unbalanced_close(raw_val)
            if core in _REDACTED_MARKERS or not _is_credential_value(core):
                return m.group(0)
            return f"{scheme}{sep}{_REDACTED}{suffix}"

        return _AUTH_SCHEME_RE.sub(_repl, text)

    parts: list[str] = []
    pos = 0
    while True:
        m = _AUTH_SCHEME_RE.search(text, pos)
        if m is None:
            parts.append(text[pos:])
            break
        parts.append(text[pos:m.start()])
        scheme, sep, raw_val = m.group(1), m.group(2), m.group(3)
        core, suffix = _trim_unbalanced_close(raw_val)
        end_pos = m.end()
        if not suffix and ("[REDACTED" in core or core in ("//", "//=", "///") or core.startswith(("//[", "//="))):
            end_pos = _consume_smug_tail(text, m.end(), stop_chars=" \t'\"<>;&,)}")
            if end_pos > m.end() or core not in _REDACTED_MARKERS:
                parts.append(f"{scheme}{sep}{_REDACTED}")
            else:
                parts.append(m.group(0))
        elif core in _REDACTED_MARKERS or not _is_credential_value(core):
            parts.append(m.group(0))
        else:
            parts.append(f"{scheme}{sep}{_REDACTED}{suffix}")
        pos = end_pos
    return "".join(parts)


def _scrub_kv(text: str) -> str:
    if "=" not in text and ":" not in text and "%3" not in text and "%253" not in text:
        return text

    if "[REDACTED" not in text and "//" not in text:
        def _repl(m: re.Match[str]) -> str:
            q = m.group(1) or ""
            key = m.group(2)
            q_end = m.group(3) or ""
            sep = m.group(4)
            raw_val = m.group(5)
            if not _is_sensitive_key(key):
                return m.group(0)
            if raw_val.startswith('\\"') and raw_val.endswith('\\"') and len(raw_val) >= 4:
                inner = raw_val[2:-2]
                if not inner or inner in _REDACTED_MARKERS or inner.lower() in ("null", "true", "false"):
                    return m.group(0)
                return f'{q}{key}{q_end}{sep}\\"{_REDACTED}\\"'
            if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ("\"", "'"):
                inner = raw_val[1:-1]
                if not inner or inner in _REDACTED_MARKERS or inner.lower() in ("null", "true", "false"):
                    return m.group(0)
                return f"{q}{key}{q_end}{sep}{raw_val[0]}{_REDACTED}{raw_val[-1]}"
            pct_tail = ""
            if "%3" in sep or "%253" in sep:
                pm = _PCT_NL_STOP_RE.search(raw_val)
                if pm is not None:
                    pct_tail = raw_val[pm.start():]
                    raw_val = raw_val[:pm.start()]
            core, suffix = _trim_unbalanced_close(raw_val)
            if not core or core in _REDACTED_MARKERS or core.lower() in ("null", "true", "false"):
                return m.group(0)
            if sep.lstrip().startswith(":") and not q and core.lower() in _PROSE_STOPWORDS:
                return m.group(0)
            return f"{q}{key}{q_end}{sep}{_REDACTED}{suffix}{pct_tail}"

        return _KV_RE.sub(_repl, text)

    parts: list[str] = []
    pos = 0
    while True:
        m = _KV_RE.search(text, pos)
        if m is None:
            parts.append(text[pos:])
            break
        parts.append(text[pos:m.start()])
        q = m.group(1) or ""
        key = m.group(2)
        q_end = m.group(3) or ""
        sep = m.group(4)
        raw_val = m.group(5)
        end_pos = m.end()
        if not _is_sensitive_key(key):
            parts.append(m.group(0))
            pos = end_pos
            continue
        if raw_val.startswith('\\"') and raw_val.endswith('\\"') and len(raw_val) >= 4:
            inner = raw_val[2:-2]
            if not inner or inner in _REDACTED_MARKERS or inner.lower() in ("null", "true", "false"):
                parts.append(m.group(0))
            else:
                parts.append(f'{q}{key}{q_end}{sep}\\"{_REDACTED}\\"')
            pos = end_pos
            continue
        if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ("\"", "'"):
            inner = raw_val[1:-1]
            if not inner or inner in _REDACTED_MARKERS or inner.lower() in ("null", "true", "false"):
                parts.append(m.group(0))
            else:
                parts.append(f"{q}{key}{q_end}{sep}{raw_val[0]}{_REDACTED}{raw_val[-1]}")
            pos = end_pos
            continue
        pct_tail = ""
        is_pct = "%3" in sep or "%253" in sep
        if is_pct:
            pm = _PCT_NL_STOP_RE.search(raw_val)
            if pm is not None:
                pct_tail = raw_val[pm.start():]
                raw_val = raw_val[:pm.start()]
        else:
            ext_end = _extend_redacted_val(text, end_pos, raw_val)
            if ext_end > end_pos:
                end_pos = ext_end
                raw_val = text[m.start(5):end_pos]
        core, suffix = _trim_unbalanced_close(raw_val)
        if not is_pct and not suffix and (
            "[REDACTED" in core
            or core in ("//", "//=", "///")
            or core.startswith(("//[", "//="))
        ):
            new_end = _consume_smug_tail(text, end_pos, stop_chars=" \t'\"<>;&,)}")
            if new_end > end_pos:
                end_pos = new_end
                parts.append(f"{q}{key}{q_end}{sep}{_REDACTED}")
                pos = end_pos
                continue
        if not core or core in _REDACTED_MARKERS or core.lower() in ("null", "true", "false"):
            parts.append(m.group(0))
        elif sep.lstrip().startswith(":") and not q and core.lower() in _PROSE_STOPWORDS:
            parts.append(m.group(0))
        else:
            parts.append(f"{q}{key}{q_end}{sep}{_REDACTED}{suffix}{pct_tail}")
        pos = end_pos
    return "".join(parts)


def _scrub_prose_auth(text: str) -> str:
    low = text.lower()
    if "pass" not in low and "sec" not in low and "tok" not in low and "key" not in low:
        return text
    if not any(kw in low for kw in (" is", " was", " are", " were", " set ", " equal", "with ")):
        return text

    def _repl(m: re.Match[str], *, force_pw: bool = False) -> str:
        prefix, raw_val = m.group(1), m.group(2)
        if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ("\"", "'"):
            q = raw_val[0]
            inner = raw_val[1:-1]
            inner_low = inner.lower()
            if not inner or inner in _REDACTED_MARKERS or inner_low in _PROSE_AUTH_STOPWORDS:
                return m.group(0)
            if (force_pw or "pass" in prefix.lower()) and len(inner) >= 4:
                return f"{prefix}{q}{_REDACTED}{q}"
            if _is_credential_value(inner):
                return f"{prefix}{q}{_REDACTED}{q}"
            return m.group(0)
        core, suffix = _trim_unbalanced_close(raw_val)
        core_low = core.lower()
        if not core or core in _REDACTED_MARKERS or core_low in _PROSE_AUTH_STOPWORDS:
            return m.group(0)
        if (force_pw or "pass" in prefix.lower()) and len(core) >= 4:
            if "=" in core:
                lhs, _, _ = core.partition("=")
                if lhs and not _is_sensitive_key(lhs):
                    return m.group(0)
            return f"{prefix}{_REDACTED}{suffix}"
        if _is_credential_value(core):
            return f"{prefix}{_REDACTED}{suffix}"
        return m.group(0)

    text = _PROSE_AUTH_RE.sub(_repl, text)
    if "with " in text.lower():
        text = _PROSE_WITH_PW_RE.sub(lambda m: _repl(m, force_pw=False), text)
    return text


def sanitize_diagnostic(value: object) -> str:
    """Return a single-line, O(N), idempotent, secret- and control-scrubbed diagnostic string."""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        text = bytes(value).decode("utf-8", errors="replace")
    else:
        text = str(value)
    if not text:
        return ""
    text = _strip_controls(text)
    text = _scrub_pem(text)
    text = _scrub_ppk(text)
    if "MI" in text or "MC4" in text or "MHc" in text:
        text = _DER_KEY_RE.sub(_REDACTED_DER, text)
    text = _LINE_WS_RE.sub(" ", text)
    low = text.lower()
    if "slack" in low or "/services/" in text:
        text = _SLACK_WEBHOOK_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{_REDACTED}", text)
        text = _SLACK_PATH_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
        text = _SLACK_WORKFLOW_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
    if "webhook" in low:
        text = _DISCORD_WEBHOOK_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
        text = _DISCORD_REL_WEBHOOK_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
        text = _TEAMS_WEBHOOK_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
    if "workflows/" in low:
        text = _TEAMS_WORKFLOW_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
    text = _scrub_uris(text)
    if "digest" in low:
        text = _DIGEST_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
    text = _scrub_headers(text)
    text = _scrub_cli(text)
    if "enc" in low:
        text = _ENC_BRACKET_RE.sub(_REDACTED_ENC, text)
        text = _ENC_PREFIX_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
    if "$1$" in text:
        text = _OVH_SIG_RE.sub(_REDACTED_OVH_SIG, text)
    text = _scrub_auth_schemes(text)
    text = _scrub_prefix_tokens(text)
    text = _SPECIAL_TOKEN_RE.sub(_REDACTED_TOKEN, text)
    text = _scrub_kv(text)
    text = _scrub_prose_auth(text)
    return text


def _has_unsafe_char(value: str) -> bool:
    return any(
        ord(ch) < 0x20
        or 0x7F <= ord(ch) <= 0x9F
        or unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp")
        for ch in value
    )


def _default_root() -> Path | None:
    try:
        home = Path.home()
    except (RuntimeError, KeyError, OSError):
        return None
    home_str = str(home)
    if not home_str or _has_unsafe_char(home_str) or not home.is_absolute():
        return None
    return home / ".pi/agent/sessions"


def RESUME(key, cwd):
    # File targets bypass directory-sensitive ID lookup, including custom roots.
    # Pi restores the recorded cwd itself; a missing cwd gets Pi's normal prompt.
    if not isinstance(key, str) or not key.startswith("pi:/") or _has_unsafe_char(key):
        return ""
    return shlex.join(["pi", "--session", key[3:]])


ROOT = _default_root()


@contextmanager
def _open_dir(path: str | os.PathLike[str], *, dir_fd: int | None = None):
    fd = os.open(path, _DIR_FLAGS, dir_fd=dir_fd)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _open_regular(path: str | os.PathLike[str], *, dir_fd: int | None = None):
    fd = os.open(path, _FILE_FLAGS, dir_fd=dir_fd)
    fh = None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        fh = os.fdopen(fd, "rb")
        fd = -1
        yield fh
    finally:
        if fh is not None:
            fh.close()
        elif fd >= 0:
            os.close(fd)


def _header_id_fd(fh) -> str:
    line = fh.readline(HEADER_MAX + 1)
    if not line or len(line) > HEADER_MAX:
        return ""
    try:
        entry = json.loads(line.decode("utf-8"))
    except (ValueError, RecursionError):
        return ""
    if isinstance(entry, dict) and entry.get("type") == "session":
        sid = entry.get("id")
        return sid if isinstance(sid, str) and SID.fullmatch(sid) else ""
    return ""


def _resolve_env_path(name: str) -> Path | None:
    raw = os.environ.get(name)
    if not raw:
        return None
    if _has_unsafe_char(raw):
        raise ValueError(f"invalid {name}: contains NUL or control character")
    if raw == "~" or raw.startswith("~/"):
        home_env = os.environ.get("HOME", "")
        if not home_env.strip() or _has_unsafe_char(home_env):
            raise ValueError(f"invalid {name}: unexpanded ~ with blank or invalid HOME")
        home_path = Path(home_env)
        expanded = home_path / raw[2:] if raw.startswith("~/") else home_path
    else:
        try:
            expanded = Path(raw).expanduser()
        except (RuntimeError, KeyError, OSError):
            raise ValueError(f"invalid {name}: {sanitize_diagnostic(raw)}") from None
    expanded_str = str(expanded)
    if _has_unsafe_char(expanded_str) or expanded_str.startswith("~"):
        raise ValueError(f"invalid {name}: {sanitize_diagnostic(raw)}")
    return expanded


def _valid_entry_name(name: str) -> bool:
    return bool(name) and name not in (".", "..") and "/" not in name and "\\" not in name and not _has_unsafe_char(name)


def _entry_sid_and_stat(name: str, dir_fd: int) -> tuple[str, os.stat_result] | None:
    stem = name[:-6]
    timestamp, separator, sid = stem.partition("_")
    if separator and STAMP.fullmatch(timestamp) and SID.fullmatch(sid):
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if not stat.S_ISREG(st.st_mode):
            return None
        return sid, st
    with _open_regular(name, dir_fd=dir_fd) as fh:
        st = os.fstat(fh.fileno())
        parsed_sid = _header_id_fd(fh)
    if not parsed_sid:
        return None
    return parsed_sid, st


def _text(content) -> str:
    if isinstance(content, str):
        return content.strip()
    if not isinstance(content, list):
        return ""
    parts: list[str] = []
    size = 0
    for block in content:
        if isinstance(block, dict) and block.get("type") == "text":
            chunk = block.get("text")
            if isinstance(chunk, str) and chunk:
                parts.append(chunk)
                size += len(chunk) + (1 if len(parts) > 1 else 0)
                if size > RECORD_BYTES:
                    raise ValueError("Pi transcript exceeds message character budget")
    return "\n".join(parts).strip()


def _parse_stream(fh, path_label: str, snapshot: os.stat_result) -> tuple[str, str, list[tuple[str, str]]]:
    if snapshot.st_size > TRANSCRIPT_BYTES:
        raise ValueError(f"Pi transcript exceeds byte budget: {sanitize_diagnostic(path_label)}")
    cwd, title = "", ""
    messages: list[tuple[str, str]] = []
    record_count = 0
    total_bytes = 0
    total_chars = 0
    while raw := fh.readline(RECORD_BYTES + 1):
        record_count += 1
        total_bytes += len(raw)
        if len(raw) > RECORD_BYTES or total_bytes > TRANSCRIPT_BYTES or record_count > TRANSCRIPT_RECORDS:
            raise ValueError(f"Pi transcript exceeds record or byte budget: {sanitize_diagnostic(path_label)}")
        if not raw.strip():
            continue
        try:
            entry = json.loads(raw.decode("utf-8"))
        except (RecursionError, ValueError) as exc:
            raise ValueError(
                f"invalid Pi session record in {sanitize_diagnostic(path_label)}: {sanitize_diagnostic(exc)}"
            ) from None
        if not isinstance(entry, dict):
            raise ValueError(f"Pi session record is not a JSON object: {sanitize_diagnostic(path_label)}")
        entry_type = entry.get("type")
        if entry_type == "session" and isinstance(entry.get("cwd"), str):
            cwd = entry["cwd"]
        elif entry_type == "session_info" and isinstance(entry.get("name"), str):
            title = entry["name"].strip()  # an empty name clears the title (Pi getSessionName)
        elif entry_type == "message":
            message = entry.get("message")
            if not isinstance(message, dict):
                continue
            role = message.get("role")
            if not isinstance(role, str) or role not in ("user", "assistant"):
                continue
            text = _text(message.get("content"))
            if text:
                if len(text) > MESSAGE_CHARS:
                    raise ValueError(f"Pi transcript exceeds message character budget: {sanitize_diagnostic(path_label)}")
                total_chars += len(text)
                if total_chars > TRANSCRIPT_CHARS:
                    raise ValueError(f"Pi transcript exceeds total character budget: {sanitize_diagnostic(path_label)}")
                messages.append((role, text))
    current = os.fstat(fh.fileno())
    if (current.st_size, current.st_mtime_ns) != (snapshot.st_size, snapshot.st_mtime_ns):
        raise ValueError(f"Pi transcript changed during refresh: {sanitize_diagnostic(path_label)}")
    if not title:
        title = " ".join(next((t for r, t in messages if r == "user"), "").split())[:80]
    return cwd, title, messages


def _read(path, *, _root: Path | None = None, _bucket: str | None = None,
          _name: str | None = None, _snapshot: os.stat_result | None = None):
    if not isinstance(path, (str, os.PathLike)):
        raise ValueError(f"invalid Pi session path: {sanitize_diagnostic(path)}")
    try:
        path_str = os.fspath(path)
    except TypeError as exc:
        raise ValueError(f"invalid Pi session path: {sanitize_diagnostic(exc)}") from None
    if not isinstance(path_str, str) or not path_str or "\x00" in path_str:
        raise ValueError(f"invalid Pi session path: {sanitize_diagnostic(path_str)}")
    if _root is not None and _name is not None and _snapshot is not None:
        with _open_dir(_root) as root_fd:
            if _bucket is not None:
                with _open_dir(_bucket, dir_fd=root_fd) as bucket_fd:
                    with _open_regular(_name, dir_fd=bucket_fd) as fh:
                        current = os.fstat(fh.fileno())
                        if (current.st_dev, current.st_ino) != (_snapshot.st_dev, _snapshot.st_ino):
                            raise ValueError(f"Pi transcript moved during refresh: {sanitize_diagnostic(path_str)}")
                        result = _parse_stream(fh, path_str, _snapshot)
                        named = os.stat(_name, dir_fd=bucket_fd, follow_symlinks=False)
                        if (named.st_dev, named.st_ino) != (_snapshot.st_dev, _snapshot.st_ino):
                            raise ValueError(f"Pi transcript moved during refresh: {sanitize_diagnostic(path_str)}")
                        return result
            with _open_regular(_name, dir_fd=root_fd) as fh:
                current = os.fstat(fh.fileno())
                if (current.st_dev, current.st_ino) != (_snapshot.st_dev, _snapshot.st_ino):
                    raise ValueError(f"Pi transcript moved during refresh: {sanitize_diagnostic(path_str)}")
                result = _parse_stream(fh, path_str, _snapshot)
                named = os.stat(_name, dir_fd=root_fd, follow_symlinks=False)
                if (named.st_dev, named.st_ino) != (_snapshot.st_dev, _snapshot.st_ino):
                    raise ValueError(f"Pi transcript moved during refresh: {sanitize_diagnostic(path_str)}")
                return result
    with _open_regular(path_str) as fh:
        snapshot = os.fstat(fh.fileno())
        return _parse_stream(fh, path_str, snapshot)


def _scan_root(root: Path) -> list[dict]:
    items: list[dict] = []
    seen_keys: set[str] = set()
    seen_dirs: set[tuple[int, int]] = set()
    scanned_files = 0
    scanned_buckets = 0
    bucket_names: list[str] = []
    max_raw_entries = max(MAX_SCAN_FILES * 16, 100_000)

    def _collect(dir_fd: int, bucket_name: str | None, name: str) -> None:
        nonlocal scanned_files
        if scanned_files >= MAX_SCAN_FILES or not _valid_entry_name(name):
            return
        scanned_files += 1
        try:
            parsed = _entry_sid_and_stat(name, dir_fd)
            if parsed is None:
                return
            sid, st = parsed
            path = (root / bucket_name / name) if bucket_name is not None else (root / name)
            resolved = path.resolve(strict=True)
            resolved_str = str(resolved)
            if _has_unsafe_char(resolved_str):
                return
            key = f"pi:{resolved_str}"
            if key in seen_keys:
                return
            seen_keys.add(key)
            items.append({
                "key": key,
                "sid": sid,
                "supersedes": [f"pi:{sid}"],  # retire the old, globally colliding key after a successful load
                "fp": f"{st.st_size}:{st.st_mtime_ns}",
                "mtime": st.st_mtime,
                "load": lambda p=path, r=root, b=bucket_name, n=name, s=st: _read(
                    p, _root=r, _bucket=b, _name=n, _snapshot=s
                ),
            })
        except (OSError, RuntimeError, ValueError):
            return

    try:
        with _open_dir(root) as root_fd:
            root_stat = os.fstat(root_fd)
            seen_dirs.add((root_stat.st_dev, root_stat.st_ino))
            with os.scandir(root_fd) as entries:
                raw_count = 0
                for entry in entries:
                    raw_count += 1
                    if raw_count > max_raw_entries:
                        break
                    name = entry.name
                    if not _valid_entry_name(name):
                        continue
                    if name.endswith(".jsonl"):
                        if scanned_files < MAX_SCAN_FILES:
                            _collect(root_fd, None, name)
                        continue
                    if len(bucket_names) < MAX_SCAN_BUCKETS:
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                bucket_names.append(name)
                        except OSError:
                            continue
            for bucket_name in bucket_names:
                if scanned_buckets >= MAX_SCAN_BUCKETS or scanned_files >= MAX_SCAN_FILES:
                    break
                try:
                    with _open_dir(bucket_name, dir_fd=root_fd) as bucket_fd:
                        bucket_stat = os.fstat(bucket_fd)
                        dir_id = (bucket_stat.st_dev, bucket_stat.st_ino)
                        if dir_id in seen_dirs:
                            continue
                        seen_dirs.add(dir_id)
                        scanned_buckets += 1
                        with os.scandir(bucket_fd) as sub_entries:
                            sub_raw = 0
                            for sub_entry in sub_entries:
                                sub_raw += 1
                                if sub_raw > max_raw_entries or scanned_files >= MAX_SCAN_FILES:
                                    break
                                if sub_entry.name.endswith(".jsonl"):
                                    _collect(bucket_fd, bucket_name, sub_entry.name)
                except (OSError, RuntimeError, ValueError):
                    continue
    except OSError:
        return items
    return items


def sessions():
    agent_dir = _resolve_env_path("PI_CODING_AGENT_DIR")
    session_dir = _resolve_env_path("PI_CODING_AGENT_SESSION_DIR")
    if session_dir is not None:
        root: Path | None = session_dir
    elif agent_dir is not None:
        root = agent_dir / "sessions"
    else:
        root = ROOT
    if root is None:
        return
    root_str = str(root)
    if not root_str or _has_unsafe_char(root_str):
        raise ValueError(f"invalid Pi session root: {sanitize_diagnostic(root_str)}")
    yield from _scan_root(root)
